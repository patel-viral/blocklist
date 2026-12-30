#!/usr/bin/env python3
"""Combine, normalize, deduplicate, and validate AdGuard Home DNS blocklists.

Zero third-party dependencies (Python 3.9+ stdlib only) so it runs identically
on Windows, macOS, Linux, Raspberry Pi, and GitHub Actions.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

USER_AGENT = "adguard-combined-list-builder/1.0 (+https://github.com)"

# Sinkhole/loopback IPs accepted in hosts-format blocklists
HOSTS_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}

# Non-routable/special hostnames that should never be emitted as block rules
SPECIAL_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
    "127.0.0.1",
}

# AdGuard Home supported DNS filtering modifiers
# https://adguard-dns.io/kb/general/dns-filtering-syntax/
SUPPORTED_DNS_MODIFIERS = {
    "important",
    "badfilter",
    "client",
    "dnstype",
    "dnsrewrite",
    "ctag",
    "denyallow",
    "app",
}

# Markers that indicate browser-only cosmetic/HTML/scriptlet rules ignored by AdGuard Home DNS
COSMETIC_MARKERS = ("##", "#@#", "#?#", "#%#", "#$#", "#@$#", "#$?#", "#@$?#", "$$", "$@$")

# Strict FQDN validation (allows internal '_' used by some tracker subdomains, forbids leading/trailing '_' or '-')
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")
TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
ADBLOCK_DOMAIN_RE = re.compile(r"^(@@)?\|\|([a-z0-9_.*-]+)\^?(?:\$(.*))?$", re.IGNORECASE)
BARE_BADFILTER_RE = re.compile(r"^([a-z0-9_.-]+)\$badfilter$", re.IGNORECASE)
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
WILDCARD_DOMAIN_RE = re.compile(r"^[a-z0-9_.*-]+$")
# File extension or substring markers common in browser-only path filters
BROWSER_SUBSTR_SUFFIXES = (".js", ".css", ".php", ".html", ".htm", ".png", ".jpg", ".gif", ".svg", ".webp", ".woff", ".woff2", ".json")


def is_valid_public_ipv4(value: str) -> bool:
    """Return True if value is a valid globally routable IPv4 address."""
    if not IPV4_RE.match(value):
        return False
    try:
        ip = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return False
    return ip.is_global


def is_valid_wildcard_domain(pattern: str) -> bool:
    """Return True for valid AdGuard DNS wildcard domain rules like foo-*.bar.com."""
    if not pattern or "*" not in pattern or len(pattern) > 253 or "." not in pattern:
        return False
    if pattern.startswith(".") or pattern.endswith(".") or ".." in pattern:
        return False
    if not WILDCARD_DOMAIN_RE.match(pattern):
        return False
    # Require a concrete non-wildcard TLD (prevents overly broad rules like ||foo.*^)
    tld = pattern.rsplit(".", 1)[-1]
    return bool(TLD_RE.match(tld))


@dataclass
class SourceStats:
    name: str
    url: str
    ok: bool = False
    error: str = ""
    raw_lines: int = 0
    bytes_downloaded: int = 0
    valid_dns_rules: int = 0
    skipped_comments_empty: int = 0
    skipped_special_hosts: int = 0
    skipped_browser_only: int = 0
    skipped_invalid: int = 0
    sample_invalid: list[str] = field(default_factory=list)


def is_valid_domain(domain: str) -> bool:
    """Return True if domain is a syntactically valid FQDN (not a raw IP)."""
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    if domain in SPECIAL_HOSTS or domain.startswith(".") or domain.endswith("."):
        return False
    if ".." in domain or IPV4_RE.match(domain):
        return False
    labels = domain.split(".")
    if not TLD_RE.match(labels[-1]):
        return False
    return all(LABEL_RE.match(label) for label in labels)


def parse_modifiers(mod_str: str) -> tuple[bool, str]:
    """Validate and canonically format AdGuard Home DNS rule modifiers.

    Returns (is_dns_supported, normalized_mod_str).
    """
    if not mod_str:
        return True, ""
    parts = [p.strip() for p in mod_str.split(",") if p.strip()]
    if not parts:
        return False, ""
    normalized: list[str] = []
    for part in parts:
        if "=" in part:
            key, val = part.split("=", 1)
            key_l = key.strip().lower()
            val_s = val.strip()
            if key_l not in SUPPORTED_DNS_MODIFIERS or not val_s:
                return False, ""
            # Preserve exact value casing/quoting for client=, dnsrewrite=, etc.
            normalized.append(f"{key_l}={val_s}")
        else:
            key_l = part.lower()
            if key_l not in SUPPORTED_DNS_MODIFIERS:
                return False, ""
            # Note: drop unsupported negated browser flags; DNS modifiers use exact names
            normalized.append(key_l)
    # Sort for deterministic deduplication
    return True, ",".join(sorted(set(normalized)))


def is_valid_regex_rule(rule: str) -> bool:
    """Return True if rule is a syntactically valid /pattern/ regex (optional $modifiers)."""
    if not rule.startswith("/"):
        return False
    # Split trailing $modifiers if present outside the closing slash
    last_slash = rule.rfind("/")
    if last_slash <= 0:
        return False
    pattern = rule[1:last_slash]
    tail = rule[last_slash + 1 :]
    if tail:
        if not tail.startswith("$"):
            return False
        ok, _ = parse_modifiers(tail[1:])
        if not ok:
            return False
    if not pattern:
        return False
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True


def normalize_upstream_line(line: str) -> tuple[str, str | None]:
    """Parse a single line from an upstream blocklist.

    Returns (status, normalized_rule) where status is one of:
      'rule', 'comment', 'special', 'browser', 'invalid'.
    """
    s = line.strip()
    if not s or s.startswith("!") or s.startswith("["):
        return "comment", None

    # Cosmetic / element-hiding / scriptlet rules (browser-only)
    if any(marker in s for marker in COSMETIC_MARKERS):
        return "browser", None

    # Pure comment lines (hosts-style)
    if s.startswith("#"):
        return "comment", None

    # Adblock regex rules: keep only DNS-relevant patterns (skip URL-path regexes & browser path rules)
    if s.startswith("/") and len(s) > 2:
        if s.count("/") == 1 or (not re.search(r"/(\$[a-z0-9_,=~-]+)?$", s, re.IGNORECASE)):
            # Starts with / but doesn't end as /regex/ -> browser URL path pattern (e.g. /popup.js)
            return "browser", None
        if is_valid_regex_rule(s):
            # Browser lists frequently contain URL-path regexes with escaped slashes or query strings
            if "\\/" in s or "?" in s or "http" in s.lower():
                return "browser", None
            return "rule", s
        return "invalid", None

    # Bare domain$badfilter rule (used in official AdGuard DNS filter)
    bm = BARE_BADFILTER_RE.match(s)
    if bm and is_valid_domain(bm.group(1).lower()):
        return "rule", f"{bm.group(1).lower()}$badfilter"

    # Inline comment stripping only for hosts-style lines (avoid breaking adblock rules)
    parts = s.split()
    if len(parts) >= 2 and parts[0].lower() in HOSTS_IPS:
        host_tokens: list[str] = []
        for tok in parts[1:]:
            if tok.startswith("#"):
                break
            if "#" in tok:
                tok = tok.split("#", 1)[0]
                if tok:
                    host_tokens.append(tok)
                break
            host_tokens.append(tok)
        if not host_tokens:
            return "comment", None
        # Return handled specially by caller for multi-host lines
        normalized_domains: list[str] = []
        saw_special = False
        for tok in host_tokens:
            dom = tok.strip().lower().rstrip(".")
            if dom in SPECIAL_HOSTS:
                saw_special = True
                continue
            if not is_valid_domain(dom):
                return "invalid", None
            normalized_domains.append(f"||{dom}^")
        if not normalized_domains:
            return "special" if saw_special else "comment", None
        return "rule", "\n".join(normalized_domains)

    # Reject browser URL-path rules (e.g., ||example.com/ads.js or |https://...)
    if s.startswith("|") and not s.startswith("||"):
        return "browser", None
    if s.startswith("@@|") and not s.startswith("@@||"):
        return "browser", None

    # Adblock domain syntax: [@@]||domain[^][$modifiers]
    if s.startswith("||") or s.startswith("@@||"):
        m = ADBLOCK_DOMAIN_RE.match(s)
        if not m:
            # Usually a URL-path rule like ||example.com/track.js or ||example.com:8080/
            return "browser", None
        prefix = m.group(1) or ""
        raw_domain_orig = m.group(2).lower()
        raw_mods = m.group(3) or ""
        # Reject trailing-dot prefix rules (e.g., ||adservice.google. matching all TLDs)
        # before stripping dots so we never mangle them into bogus brand-TLD blocks.
        if raw_domain_orig.endswith("."):
            return "browser", None
        raw_domain = raw_domain_orig
        if raw_domain in SPECIAL_HOSTS:
            return "special", None
        if "*" in raw_domain:
            if not is_valid_wildcard_domain(raw_domain):
                return "browser", None
        elif IPV4_RE.match(raw_domain):
            if not is_valid_public_ipv4(raw_domain):
                return "invalid", None
        elif not is_valid_domain(raw_domain):
            return "invalid", None
        if raw_mods:
            ok, norm_mods = parse_modifiers(raw_mods)
            if not ok:
                return "browser", None
            return "rule", f"{prefix}||{raw_domain}^${norm_mods}"
        return "rule", f"{prefix}||{raw_domain}^"

    # Plain domain syntax (e.g., ads.example.com)
    plain_raw = s.split("#", 1)[0].strip().lower()
    if not plain_raw:
        return "comment", None
    # Skip browser URL/filename/substring patterns BEFORE domain validation
    # (prevents rules like _adobe_analytics.js from being treated as a .js TLD!)
    if (
        any(ch in s for ch in ("/", "*", "?", "=", "&", ";", "$", ":"))
        or plain_raw.startswith(("-", "_", "."))
        or plain_raw.endswith(".")
        or plain_raw.endswith(BROWSER_SUBSTR_SUFFIXES)
    ):
        return "browser", None
    if plain_raw in SPECIAL_HOSTS:
        return "special", None
    if is_valid_domain(plain_raw):
        return "rule", f"||{plain_raw}^"

    return "invalid", None


def validate_output_rule(rule: str, *, is_custom: bool = False) -> tuple[bool, str]:
    """Validate every rule destined for the final AdGuard Home filter file."""
    if not rule or "\r" in rule or "\n" in rule:
        return False, "empty or contains newline"
    if rule.startswith("!"):
        return False, "comment leaked into rule list"
    if any(marker in rule for marker in COSMETIC_MARKERS):
        return False, "browser cosmetic marker present"

    if rule.startswith("/"):
        if is_valid_regex_rule(rule):
            return True, ""
        return False, "invalid regex rule"

    bm = BARE_BADFILTER_RE.match(rule)
    if bm and is_valid_domain(bm.group(1).lower()):
        return True, ""

    m = ADBLOCK_DOMAIN_RE.match(rule)
    if not m:
        return False, "does not match AdGuard DNS syntax"
    dom = m.group(2).lower().rstrip(".")
    if dom in SPECIAL_HOSTS:
        return False, "special/loopback host"
    if "*" in dom:
        if not is_valid_wildcard_domain(dom):
            return False, "invalid wildcard domain syntax"
    elif IPV4_RE.match(dom):
        if not is_valid_public_ipv4(dom):
            return False, "non-public or invalid IPv4 rule"
    elif not is_valid_domain(dom):
        return False, "invalid domain syntax"
    mods = m.group(3) or ""
    if mods:
        ok, _ = parse_modifiers(mods)
        if not ok:
            return False, "unsupported or malformed DNS modifier"
    return True, ""


def fetch_url(url: str, timeout: int = 30, retries: int = 3) -> bytes:
    """Download a blocklist URL with retries and exponential backoff."""
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2 ** (attempt - 1))
    assert last_err is not None
    raise last_err


def process_source(
    source: dict, timeout: int, retries: int, *, as_allowlist: bool = False
) -> tuple[SourceStats, list[str]]:
    stats = SourceStats(name=source["name"], url=source["url"])
    try:
        raw_bytes = fetch_url(source["url"], timeout=timeout, retries=retries)
    except Exception as exc:
        stats.error = str(exc)
        return stats, []

    stats.bytes_downloaded = len(raw_bytes)
    text = raw_bytes.decode("utf-8", errors="replace")
    rules: list[str] = []

    for raw_line in text.splitlines():
        stats.raw_lines += 1
        status, norm = normalize_upstream_line(raw_line)
        if status == "comment":
            stats.skipped_comments_empty += 1
        elif status == "special":
            stats.skipped_special_hosts += 1
        elif status == "browser":
            stats.skipped_browser_only += 1
        elif status == "invalid":
            stats.skipped_invalid += 1
            if len(stats.sample_invalid) < 5:
                stats.sample_invalid.append(raw_line.strip()[:120])
        elif status == "rule" and norm is not None:
            for item in norm.split("\n"):
                if as_allowlist and not item.startswith("@@"):
                    item = f"@@{item}"
                rules.append(item)
                stats.valid_dns_rules += 1

    stats.ok = stats.valid_dns_rules > 0
    if not stats.ok and not stats.error:
        stats.error = "downloaded successfully but produced 0 valid DNS rules"
    return stats, rules


def compress_subdomains(
    plain_blocks: set[str],
    exception_domains: set[str],
) -> tuple[set[str], int]:
    """Losslessly drop plain ||sub.example.com^ when ||example.com^ is already blocked.

    A subdomain rule is ONLY dropped if:
      - a plain parent domain block exists, AND
      - no allowlist exception (@@||...) exists for the subdomain or any
        intermediate domain between the subdomain and the blocking parent.
    """
    domains = {r[2:-1] for r in plain_blocks}
    kept: set[str] = set()
    removed = 0

    for dom in domains:
        labels = dom.split(".")
        blocked_by_parent = False
        # Walk from closest parent upward (example: a.b.c -> b.c -> c)
        # If we hit an exception domain first, we must NOT assume parent block covers dom identically.
        if dom in exception_domains:
            kept.add(f"||{dom}^")
            continue
        for i in range(1, len(labels) - 1):
            parent = ".".join(labels[i:])
            if parent in exception_domains:
                # Exception between dom and any higher parent block: stop searching
                break
            if parent in domains:
                blocked_by_parent = True
                break
        if blocked_by_parent:
            removed += 1
        else:
            kept.add(f"||{dom}^")

    return kept, removed


def load_custom_rules(path: Path) -> tuple[list[str], list[tuple[str, str]]]:
    """Load custom rules/exclusions verbatim, preserving order and ignoring comments/blank lines."""
    rules: list[str] = []
    invalid: list[tuple[str, str]] = []
    if not path.exists():
        return rules, invalid
    seen: set[str] = set()
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        s = raw_line.strip()
        if not s or s.startswith("!"):
            continue
        ok, reason = validate_output_rule(s, is_custom=True)
        if not ok:
            invalid.append((s, reason))
            continue
        if s not in seen:
            seen.add(s)
            rules.append(s)
    return rules, invalid


def extract_protected_domains(rules: Iterable[str]) -> set[str]:
    """Collect domain names protected from subdomain compression (@@||... and $badfilter)."""
    protected: set[str] = set()
    for r in rules:
        if r.startswith("@@||"):
            m = ADBLOCK_DOMAIN_RE.match(r)
            if m:
                protected.add(m.group(2).lower().rstrip("."))
        elif "$badfilter" in r:
            bm = BARE_BADFILTER_RE.match(r)
            if bm:
                protected.add(bm.group(1).lower().rstrip("."))
            else:
                m = ADBLOCK_DOMAIN_RE.match(r)
                if m:
                    protected.add(m.group(2).lower().rstrip("."))
    return protected


def write_github_summary(report: dict) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    lines = [
        "## AdGuard Combined Blocklist Build Summary",
        "",
        f"- **Final Rules:** `{report['final_rules']:,}` ({report['output_bytes'] / (1024 * 1024):.2f} MB)",
        f"- **Raw Downloaded Rules (valid DNS):** `{report['total_valid_dns_rules']:,}`",
        f"- **Exact Duplicates Removed:** `{report['exact_duplicates_removed']:,}`",
        f"- **Redundant Subdomains Removed:** `{report['subdomains_removed']:,}`",
        f"- **Browser-only / Cosmetic Skipped:** `{report['total_skipped_browser_only']:,}`",
        f"- **Custom Rules Preserved:** `{report['custom_rules_count']:,}`",
        f"- **Validation Failures:** `{report['validation_failures']}`",
        f"- **SHA-256:** `{report['sha256']}`",
        "",
        "| Source | Status | Raw Lines | Valid DNS | Browser Skipped | Invalid |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for s in report["sources"]:
        status = "OK" if s["ok"] else f"FAILED: {s['error']}"
        lines.append(
            f"| {s['name']} | {status} | {s['raw_lines']:,} | {s['valid_dns_rules']:,} | {s['skipped_browser_only']:,} | {s['skipped_invalid']:,} |"
        )
    Path(summary_path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build combined deduplicated AdGuard Home blocklist.")
    parser.add_argument("--sources", type=Path, default=Path("lists/blocklists.json"))
    parser.add_argument("--custom-rules", type=Path, default=Path("lists/custom-rules.txt"))
    parser.add_argument("--output", type=Path, default=Path("dist/adguard-combined.txt"))
    parser.add_argument("--report", type=Path, default=Path("dist/build-report.json"))
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--retries", type=int, default=3)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--no-compress-subdomains", action="store_true")
    parser.add_argument("--strict", action="store_true", help="Fail if any enabled source fails or any rule fails validation.")
    args = parser.parse_args()

    config = json.loads(args.sources.read_text(encoding="utf-8"))
    enabled_sources = [
        (s, False) for s in config.get("sources", []) if s.get("enabled", True)
    ] + [
        (s, True) for s in config.get("allowlist_sources", []) if s.get("enabled", True)
    ]
    if not enabled_sources:
        print("ERROR: No enabled sources found.", file=sys.stderr)
        return 1

    print(f"Fetching {len(enabled_sources)} enabled source list(s)...")
    results: list[tuple[SourceStats, list[str]]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        future_map = {
            pool.submit(process_source, src, args.timeout, args.retries, as_allowlist=is_allow): src["name"]
            for src, is_allow in enabled_sources
        }
        for fut in concurrent.futures.as_completed(future_map):
            results.append(fut.result())

    # Restore config order for deterministic reporting
    order = {s["name"]: idx for idx, (s, _) in enumerate(enabled_sources)}
    results.sort(key=lambda pair: order[pair[0].name])

    all_stats = [r[0] for r in results]
    failed_sources = [s for s in all_stats if not s.ok]
    for s in all_stats:
        mark = "OK" if s.ok else "FAIL"
        print(
            f"  [{mark}] {s.name}: raw={s.raw_lines:,}, valid_dns={s.valid_dns_rules:,}, "
            f"browser_skipped={s.skipped_browser_only:,}, invalid={s.skipped_invalid:,}"
            + (f" ({s.error})" if s.error else "")
        )

    if failed_sources and args.strict:
        print(f"ERROR: {len(failed_sources)} source(s) failed in --strict mode.", file=sys.stderr)
        return 1

    # Load custom rules / exclusions first so exceptions are known before compression
    custom_rules, custom_invalid = load_custom_rules(args.custom_rules)
    if custom_invalid:
        print(f"ERROR: Invalid custom rule(s) in {args.custom_rules}: {custom_invalid}", file=sys.stderr)
        return 1
    custom_set = set(custom_rules)

    # Exact deduplication of upstream rules
    upstream_all: list[str] = []
    for _, rule_list in results:
        upstream_all.extend(rule_list)
    total_valid_dns_rules = len(upstream_all)

    dedup_upstream = set(upstream_all)
    exact_duplicates_removed = total_valid_dns_rules - len(dedup_upstream)

    # Separate plain upstream block rules (eligible for lossless subdomain compression)
    # from modifier / exception / regex upstream rules.
    plain_blocks: set[str] = set()
    other_upstream: set[str] = set()
    for r in dedup_upstream:
        if r in custom_set:
            # Keep custom rules explicitly in their dedicated section
            continue
        if r.startswith("||") and r.endswith("^") and "$" not in r and "*" not in r and not IPV4_RE.match(r[2:-1]):
            plain_blocks.add(r)
        else:
            other_upstream.add(r)

    protected_domains = extract_protected_domains(custom_rules) | extract_protected_domains(other_upstream)

    subdomains_removed = 0
    if not args.no_compress_subdomains:
        plain_blocks, subdomains_removed = compress_subdomains(plain_blocks, protected_domains)

    # Sort deterministically for clean Git diffs
    upstream_final = sorted(plain_blocks | other_upstream)
    final_rules = upstream_final + custom_rules

    # Final validation pass across EVERY emitted entry
    validation_errors: list[tuple[str, str]] = []
    for r in upstream_final:
        ok, reason = validate_output_rule(r, is_custom=False)
        if not ok:
            validation_errors.append((r, reason))
    for r in custom_rules:
        ok, reason = validate_output_rule(r, is_custom=True)
        if not ok:
            validation_errors.append((r, reason))

    if validation_errors:
        print(f"ERROR: {len(validation_errors)} rule(s) failed final validation:", file=sys.stderr)
        for rule, reason in validation_errors[:20]:
            print(f"  - {rule!r}: {reason}", file=sys.stderr)
        if args.strict:
            return 1
        bad_set = {rule for rule, _ in validation_errors}
        upstream_final = [r for r in upstream_final if r not in bad_set]
        custom_rules = [r for r in custom_rules if r not in bad_set]
        final_rules = upstream_final + custom_rules

    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # Omit volatile timestamp from the blocklist header so GitHub Actions only
    # commits dist/adguard-combined.txt when the actual rules change.
    header_lines = [
        "! Title: Combined AdGuard Home DNS Blocklist",
        f"! Sources enabled: {len(enabled_sources) - len(failed_sources)}/{len(enabled_sources)}",
        f"! Total rules: {len(final_rules)} ({len(upstream_final)} upstream + {len(custom_rules)} custom)",
        f"! Raw valid DNS rules before dedup: {total_valid_dns_rules}",
        f"! Exact duplicates removed: {exact_duplicates_removed}",
        f"! Redundant subdomains removed: {subdomains_removed}",
        "! Syntax: AdGuard Home DNS filtering",
        "!",
    ]
    body_lines = list(upstream_final)
    if custom_rules:
        body_lines.append("!")
        body_lines.append("! === Custom rules & exclusions (from lists/custom-rules.txt) ===")
        body_lines.extend(custom_rules)

    output_text = "\n".join(header_lines + body_lines) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(output_text, encoding="utf-8", newline="\n")

    sha256 = hashlib.sha256(output_text.encode("utf-8")).hexdigest()
    output_bytes = len(output_text.encode("utf-8"))

    report = {
        "generated_at": timestamp,
        "output_file": str(args.output).replace("\\", "/"),
        "output_bytes": output_bytes,
        "sha256": sha256,
        "enabled_sources": len(enabled_sources),
        "failed_sources": len(failed_sources),
        "total_raw_lines": sum(s.raw_lines for s in all_stats),
        "total_downloaded_bytes": sum(s.bytes_downloaded for s in all_stats),
        "total_valid_dns_rules": total_valid_dns_rules,
        "total_skipped_browser_only": sum(s.skipped_browser_only for s in all_stats),
        "total_skipped_special_hosts": sum(s.skipped_special_hosts for s in all_stats),
        "total_skipped_invalid": sum(s.skipped_invalid for s in all_stats),
        "exact_duplicates_removed": exact_duplicates_removed,
        "subdomains_removed": subdomains_removed,
        "upstream_final_rules": len(upstream_final),
        "custom_rules_count": len(custom_rules),
        "final_rules": len(final_rules),
        "validation_failures": len(validation_errors),
        "sources": [asdict(s) for s in all_stats],
    }

    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    write_github_summary(report)

    print("\nBuild complete:")
    print(f"  Output:                {args.output} ({output_bytes / (1024 * 1024):.2f} MB)")
    print(f"  Downloaded total:      {report['total_downloaded_bytes'] / (1024 * 1024):.2f} MB")
    print(f"  Raw valid DNS rules:   {total_valid_dns_rules:,}")
    print(f"  Exact dedup removed:   {exact_duplicates_removed:,}")
    print(f"  Subdomains removed:    {subdomains_removed:,}")
    print(f"  Browser-only skipped:  {report['total_skipped_browser_only']:,}")
    print(f"  Custom rules kept:     {len(custom_rules):,}")
    print(f"  Final rules:           {len(final_rules):,}")
    print(f"  Validation failures:   {len(validation_errors)}")
    print(f"  SHA-256:               {sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

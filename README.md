# AdGuard Home Combined Blocklist Builder

Python 3 (standard-library only) builder that fetches your configured AdGuard Home blocklists (and optional allowlists), normalizes hosts/domain/adblock formats, removes browser-only rules and duplicates, performs **lossless subdomain compression**, merges your custom block/allow rules from a separate file, and validates every emitted rule.

## Directory Layout

```text
lists/
  blocklists.json       # Upstream blocklist & allowlist URLs (enabled: true/false)
  custom-rules.txt      # Your custom block & allowlist rules (AdGuard Home syntax)
scripts/
  build_blocklist.py    # Stdlib-only fetcher, normalizer, deduplicator, validator
dist/
  adguard-combined.txt  # Single combined blocklist to import in AdGuard Home
  build-report.json     # Per-source metrics, validation status, SHA-256 checksum
.github/workflows/
  build-blocklist.yml   # GitHub Actions workflow (manual, 1st of month, push to main)
```

## Managing Lists

### Add, Remove, or Toggle Upstream Blocklists
Edit `lists/blocklists.json`:
- Set `"enabled": false` to keep a list documented without including it.
- Set `"enabled": true` to include it in the next build.
- Add or remove entries under `"sources"` (blocklists) or `"allowlist_sources"` (optional external allowlists—entries are automatically prefixed with `@@` if plain domains/hosts).

### Custom Block & Allowlist Rules
Edit `lists/custom-rules.txt` using standard [AdGuard Home DNS filtering syntax](https://adguard-dns.io/kb/general/dns-filtering-syntax/):
- **Block rule:** `||example.com^` or `||example.com^$important`
- **Allowlist (exclusion):** `@@||example.com^` or `@@||example.com^$important`
- **Regex rule:** `/^speechs.*-pa\.googleapis\.com$/`
- **Comments:** lines starting with `!`

Custom rules are **always preserved verbatim** in their own section at the bottom of `dist/adguard-combined.txt`, and allowlist exceptions (`@@||...`) and `$badfilter` targets are protected during subdomain compression.

## Running Locally

```bash
python scripts/build_blocklist.py --strict
```

Optional flags:
- `--no-compress-subdomains` — keep redundant `||sub.example.com^` entries even when `||example.com^` is blocked
- `--sources`, `--custom-rules`, `--output`, `--report` — override file paths

## GitHub Actions Schedule & AdGuard Home Import

The workflow runs on:
- **Manual trigger** (`workflow_dispatch`)
- **Monthly schedule** on the 1st of every month (`03:00 UTC` / `08:30 IST`)
- **Any push to `main`** (ignoring `dist/**` so automated output commits don't loop)

In **Settings → Actions → General → Workflow permissions**, ensure **Read and write permissions** is enabled.

Single raw URL to import in **AdGuard Home → Filters → DNS blocklists**:
```text
https://raw.githubusercontent.com/patel-viral/blocklist/main/dist/adguard-combined.txt
```

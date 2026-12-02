# Secure API Credential Configuration Guide

This guide explains how to configure commercial intelligence API keys securely for local proof-of-concept validation without exposing secrets in code, terminal output, logs, or Git history.

---

## 1. Security Rules

1. **Never hardcode API keys, tokens, usernames, or passwords** in Python scripts, test fixtures, notebooks, or Markdown documentation.
2. **Never commit `.env` files containing real credentials.** Confirm `.env` remains listed in the repository root [`.gitignore`](../../.gitignore) and inspect `git status` / `git diff --staged` before every commit.
3. **Never pass API credentials in URL query parameters** (`?apiKey=...` or `?token=...`), where they can leak into proxy logs, exception messages, or HTTP referrers. All Task 2 PoC clients enforce **HTTP header-only authentication** and actively reject URLs containing secret-shaped query parameters.
4. **Use least-privilege, read-only keys** with auto-recharge / paid overage **disabled** in provider billing settings.

---

## 2. Environment Variable Reference

Template file: [`experiments/commercial_intel/.env.example`](../../experiments/commercial_intel/.env.example)

| Environment Variable | Provider | HTTP Header Used | Required for PoC? |
|---|---|---|---|
| `URLSCAN_API_KEY` | urlscan.io | `API-Key: <value>` | Optional *(30 req/min public search works keyless; key unlocks `*keyword*` infix wildcards & ~1,000/day)* |
| `MNEMONIC_API_KEY` | Mnemonic Argus PassiveDNS v3 | `Argus-API-Key: <value>` | Optional *(`TLP:WHITE` public tier works keyless up to `limit=1000`)* |
| `CERTSPOTTER_API_KEY` | SSLMate CertSpotter v1 | `Authorization: Bearer <value>` | Optional *(Small $0 free tier works keyless at 100 host/hr, 10 subdomain/hr)* |
| `SHODAN_API_KEY` | Shodan | *Reserved (InternetDB is keyless)* | Optional *(never required for InternetDB)* |
| `WHOISFREAKS_API_KEY` | WhoisFreaks | `X-WhoisFreaks-Api-Key: <value>` | Required when testing WhoisFreaks endpoints |
| `WHOISXML_API_KEY` | WhoisXML API / DRS | `Authorization: Bearer <value>` / JSON body | Required when testing WhoisXML endpoints |
| `SECURITYTRAILS_API_KEY` | SecurityTrails | `APIKEY: <value>` | Required when testing SecurityTrails endpoints |
| `VALIDIN_API_KEY` | Validin | `Authorization: Bearer <value>` | Required when testing Validin endpoints |
| `DNSDB_API_KEY` | DomainTools Farsight DNSDB v2 | `X-API-Key: <value>` | Required once Academic Grant is approved |
| `SPAMHAUS_PDNS_USERNAME` / `SPAMHAUS_PDNS_PASSWORD` | Spamhaus Passive DNS | Used once on `POST /api/v1/login` -> `Authorization: Bearer <jwt>` | Required once 30-day evaluation trial is provisioned |

---

## 3. Recommended Configuration Methods

### Option A — Ephemeral Shell Session Variables (Recommended for One-Off Validation)

Session variables disappear automatically when the terminal closes and never touch disk:

**Windows PowerShell:**
```powershell
$env:URLSCAN_API_KEY = Read-Host -Prompt "Enter URLSCAN_API_KEY" -MaskInput
python experiments/commercial_intel/urlscan_poc.py --mode keyword --query usps --exclude-apex usps.com --limit 5
```

**Linux / macOS (Bash / Zsh):**
```bash
read -rsp "Enter URLSCAN_API_KEY: " URLSCAN_API_KEY && echo
export URLSCAN_API_KEY
python3 experiments/commercial_intel/urlscan_poc.py --mode keyword --query usps --exclude-apex usps.com --limit 5
```

> **Tip:** Using `Read-Host -MaskInput` (PowerShell 7+) or `read -rsp` (Bash) prevents your API key from being saved in `~/.bash_history` or PowerShell `PSReadLine` command history!

### Option B — Local Gitignored `.env` File via `--env-file`

1. Copy the template to a gitignored path (for example `.env` at the repository root, or a dedicated file outside the repository):
   ```bash
   cp experiments/commercial_intel/.env.example .env
   ```
2. Populate only the key(s) you have legitimately obtained. Leave unused keys blank (`KEY=`).
3. Pass `--env-file .env` to any PoC client:
   ```bash
   python experiments/commercial_intel/certspotter_poc.py --domain usps.com --limit 10 --env-file .env
   ```

**Isolation Guarantee:** `load_env_secret()` in [`experiments/commercial_intel/base.py`](../../experiments/commercial_intel/base.py) parses **only** the single variable requested by that client, ignores placeholder strings (`your-api-key-here`, `replace-me`, `changeme`), and **never mutates `os.environ`** or reads database credentials (`DATABASE_URL`, `PROTEUS_DATABASE_URL`).

---

## 4. Built-In Redaction & Verification Checks

Every PoC client wraps loaded credentials in `Secret`:
- `repr(secret)` -> `"Secret('***REDACTED***')"`
- `str(secret)` -> `"***REDACTED***"`
- `repr(client)` -> `"UrlscanPoCClient(authenticated=True, api_key='***REDACTED***', ...)"`
- All error messages pass through `redact_secrets()`, which scrubs both the exact raw secret (raw and URL-encoded) and common header/token shapes (`Bearer ...`, `API-Key: ...`, `Argus-API-Key: ...`).

Before committing any new sample or report, run the automated secret-hygiene check included in the unit test suite:

```bash
python -m pytest --noconftest -p no:cacheprovider -q tests/test_commercial_intel_poc.py
```

# apiscrap v2

`apiscrap` is a Python (standard-library only) security scanner for **explicitly authorized** websites and same-origin web assets. It detects exposed secrets in page/source content, with a focused workflow for **LLM API key discovery and opt-in live validation**.

> **Authorized use only.** This tool is intended for bug bounty programs (in-scope targets), internal AppSec reviews, and explicitly authorized penetration tests. It does **not** bypass authentication/WAF/CAPTCHA controls and it refuses unscoped scans.

---

## Highlights

- **Scope-first scanning**: refuses to run without an authorized host/domain allowlist.
- **Safe defaults**:
  - `http/https` only
  - redirect targets are re-validated against scope
  - private/loopback/link-local/reserved IP targets blocked by default
  - TLS certificate/hostname verification enabled (no insecure TLS mode)
- **Bounded asset discovery** (optional): same-origin discovery of JS/CSS/JSON/HTML-like assets from pages.
- **Secret detection**:
  - provider-specific LLM key patterns
  - context/name-based LLM classification for ambiguous formats
  - generic secret patterns (AWS/Slack/Stripe/private keys/etc.)
  - optional custom regex
- **Opt-in live validation** (`--validate`) for supported providers using lightweight/read-only endpoints where possible.
- **Clear validation states**: `AUTHENTICATED`, `INVALID`, `RESTRICTED`, `RATE_LIMITED`, `INCONCLUSIVE`, `NETWORK_ERROR`, `UNSUPPORTED`.
- **Safe output handling**:
  - refuses to overwrite existing outputs unless `--overwrite` or `--append` is passed
  - generic findings written as **masked JSONL**
  - authenticated LLM keys written as **plaintext** (explicit requirement) to a protected local file

---

## Project status

- **Version:** 2.0.0
- **Maturity:** Functional beta / controlled pilot
- **Dependencies:** None (Python standard library only)
- **Tests:** Included (`unittest`, mocked network/validators; no real keys required)

---

## Requirements

- **Python 3.10+**
- Linux recommended (works on other OSes with Python 3.10+)
- Network access to authorized targets (for scanning)
- Permission/authorization to test the targets you scan

No third-party packages are required.

---

## Project layout

```text
apiscrap/
  __init__.py
  __main__.py
  cli.py
  config.py
  core/
    scanner.py        # scan orchestration, rate limiting, validation flow
    fetcher.py        # HTTP fetching with size/timeout/retry handling
    crawler.py        # bounded same-origin asset discovery
    scope.py          # scope enforcement and URL/IP safety checks
    concurrency.py    # concurrency helpers
  detectors/
    base.py
    generic.py        # generic secret candidate detection
    llm.py            # LLM key candidate detection
    patterns.py       # regex patterns
    classifier.py     # provider/context classification
  validators/
    base.py           # HTTP helpers + validation result/status types
    openai.py
    anthropic.py
    google.py
    groq.py
    mistral.py
    other_providers.py
    __init__.py       # validator registry / dispatch
  reporting/
    findings.py       # finding model/masking
    output.py         # safe file writing (private perms, atomic writes)
  tests/
    ...               # unit tests (mocked)
```

A backward-compatible wrapper may also exist at the project root as `apiscrap.py`.

---

## Installation

No installation is required.

Clone/copy the project and run it with Python:

```bash
cd /path/to/project-root
python3 -m apiscrap --help
```

### Important: run location

If you are **inside** the `apiscrap/` package directory, this may fail:

```bash
python3 -m apiscrap --help
# -> No module named apiscrap
```

Run it from the **parent/project root directory** that contains the `apiscrap` package:

```bash
cd /path/to/Downloads   # example: parent folder containing apiscrap/
python3 -m apiscrap --help
```

Or use the wrapper script (if present in the project root):

```bash
cd /path/to/project-root
python3 apiscrap.py --help
```

---

## Quick start

### 1) Create a URL list (authorized targets only)

`authorized_urls.txt`:

```text
https://example.com/
https://app.example.com/login
https://app.example.com/static/app.js
```

### 2) Create a scope allowlist (required)

`authorized_hosts.txt`:

```text
example.com
*.example.com
app.example.org
```

You can also pass scope entries directly via `--scope`.

### 3) Run a detection-only scan (default)

```bash
python3 -m apiscrap \
  -f authorized_urls.txt \
  --scope-file authorized_hosts.txt
```

This detects candidates and writes masked generic findings, but **does not** perform live provider validation and **does not** save authenticated plaintext LLM keys.

### 4) Run with same-origin asset discovery

```bash
python3 -m apiscrap \
  -f authorized_urls.txt \
  --scope-file authorized_hosts.txt \
  --discover-assets \
  --max-depth 2 \
  --max-assets 200
```

### 5) Run with live validation (opt-in)

```bash
python3 -m apiscrap \
  -f authorized_urls.txt \
  --scope-file authorized_hosts.txt \
  --validate \
  --output found_llm_keys.txt
```

Only keys validated as `AUTHENTICATED` are written to `found_llm_keys.txt`.

---

## Usage

```bash
python3 -m apiscrap [urls ...] [options]
```

You can provide URLs as positional arguments and/or via `-f/--file`.

### Common examples

#### Scan a single URL (in scope)

```bash
python3 -m apiscrap https://example.com --scope example.com
```

#### Scan multiple URLs + custom thread/timeout settings

```bash
python3 -m apiscrap \
  https://example.com https://example.com/app.js \
  --scope example.com \
  --threads 10 \
  --timeout 10
```

#### Use a file of URLs and a file of scope hosts

```bash
python3 -m apiscrap \
  -f authorized_urls.txt \
  --scope-file authorized_hosts.txt
```

#### Include custom regex for generic secret hunting

```bash
python3 -m apiscrap \
  -f authorized_urls.txt \
  --scope-file authorized_hosts.txt \
  --regex 'MYCOMPANY_[A-Z0-9]{20,}'
```

#### Scan discovered same-origin assets and source maps (in scope)

```bash
python3 -m apiscrap \
  -f authorized_urls.txt \
  --scope-file authorized_hosts.txt \
  --discover-assets \
  --include-source-maps \
  --max-depth 2 \
  --max-assets 300
```

#### Validate detected LLM keys (opt-in)

```bash
python3 -m apiscrap \
  -f authorized_urls.txt \
  --scope-file authorized_hosts.txt \
  --validate \
  --validate-timeout 10
```

#### Overwrite or append existing outputs (explicit only)

```bash
python3 -m apiscrap -f authorized_urls.txt --scope-file authorized_hosts.txt --overwrite
# or
python3 -m apiscrap -f authorized_urls.txt --scope-file authorized_hosts.txt --append
```

#### Authorized internal assessment (private network targets)

```bash
python3 -m apiscrap \
  -f internal_urls.txt \
  --scope-file internal_scope.txt \
  --allow-private-networks
```

Use `--allow-private-networks` **only** when you are explicitly authorized to test internal/private targets.

---

## CLI options

### Target/scope

- `urls` (positional): One or more target URLs to scan (must be in scope)
- `-f, --file`: File with one URL per line
- `--scope`: Authorized host/domain (repeatable). Supports `example.com` or `*.example.com`
- `--scope-file`: File containing authorized hosts/domains (one per line)

### Scan behavior

- `-t, --threads`: Number of worker threads (default: `10`)
- `-T, --timeout`: HTTP request timeout in seconds (default: `10`)
- `--retries`: Retries for transient network errors (default: `2`)
- `--max-response-bytes`: Max response size per request in bytes (default: `2097152` / 2MB)
- `--max-url-length`: Max URL length (default: `2048`)
- `--per-host-rps`: Per-host request rate limit (default: `5.0`)

### Discovery (optional)

- `--discover-assets`: Discover same-origin assets from HTML pages (bounded)
- `--max-depth`: Max HTML discovery depth when discovery is enabled (default: `1`)
- `--max-assets`: Max discovered/scanned assets total (default: `200`)
- `--include-source-maps`: Fetch and scan `sourceMappingURL` targets when in scope and same-origin

### Detection / validation

- `-r, --regex`: Extra regex for generic secret scanning
- `--validate`: Enable live provider validation (opt-in)
- `--validate-timeout`: Timeout for provider validation requests in seconds (default: `10`)

### HTTP/request customization

- `-u, --ua`: User-Agent header
- `-c, --cookie`: Cookie header (sent only to in-scope requests)

### Output/reporting

- `-o, --output`: Output file for authenticated LLM keys (plaintext; default: `found_llm_keys.txt`)
- `--generic-output`: Output file for generic candidate findings (JSONL, masked; default: `found_generic_secrets.jsonl`)
- `--overwrite`: Overwrite existing output files explicitly
- `--append`: Append to existing output files explicitly
- `--show-generic`: Print generic candidate findings to console (masked)
- `-v, --verbose`: Verbose logging

### Network/safety override

- `--allow-private-networks`: Allow private/loopback/link-local targets (only for explicitly authorized internal assessments)

---

## Output files

### 1) Authenticated LLM keys (plaintext) — `found_llm_keys.txt`

This file is written for **authenticated LLM credentials only** when `--validate` is enabled.

**Important:** The file contains **actual plaintext API keys** (by design / explicit requirement). Handle it as sensitive secret material.

Example:

```text
provider=openai
key=sk-proj-...ACTUAL_KEY...
masked=sk-proj-...ABCD
source=https://app.example.com/assets/app.js
line=42
validation_status=AUTHENTICATED
validation_detail=HTTP 200
---
```

Security notes:
- The file is created with restrictive permissions where supported (`0600`).
- Do **not** commit this file to Git.
- Rotate/revoke exposed keys immediately after confirming exposure.

### 2) Generic/candidate findings (masked JSONL) — `found_generic_secrets.jsonl`

This file stores masked candidate findings for manual review/triage. Raw generic secrets are not written in plaintext reports.

Typical fields include:
- `secret_type`
- `provider`
- `confidence`
- `source_url`
- `line_number`
- `detection_method`
- `context`
- `masked_secret`
- `validation_status` / `validation_detail` (when applicable)

---

## What gets detected (current)

### LLM provider signatures / candidates

The detector includes signature and/or context-assisted detection for providers such as:

- OpenAI (`sk-proj-...`, `sk-svcacct-...`, ambiguous `sk-...` with context)
- Anthropic (`sk-ant-...`)
- Google Gemini API keys (`AIza...` when LLM context is present)
- Groq (`gsk_...`)
- OpenRouter (`sk-or-v1-...`)
- Perplexity (`pplx-...`)
- Hugging Face (`hf_...`)
- Replicate (`r8_...`)
- Fireworks (`fw_...`)
- xAI (`xai-...`)
- DeepSeek / Together / Mistral (context-assisted / ambiguous-format handling)

> Detection is pattern- and context-based. It can produce false positives and can miss obfuscated/runtime-generated secrets.

### Generic secret patterns

Examples include:
- AWS access key IDs
- Google API key / OAuth token patterns
- Slack tokens/webhooks
- Stripe live/restricted keys
- Private key blocks
- GitHub token patterns
- SendGrid / Twilio / Square / Google OAuth client ID patterns
- Custom user-supplied regex (`--regex`)

---

## Live validation (opt-in)

Validation runs only when `--validate` is passed.

### Validation statuses

- `AUTHENTICATED`: provider accepted the credential for the tested endpoint
- `INVALID`: provider rejected the credential (e.g., 401)
- `RESTRICTED`: credential recognized but restricted/forbidden for tested endpoint (e.g., 403)
- `RATE_LIMITED`: provider rate-limited the check (429)
- `INCONCLUSIVE`: timeout/5xx/ambiguous response
- `NETWORK_ERROR`: DNS/TLS/connectivity error
- `UNSUPPORTED`: no validator implemented or intentionally not auto-validated

### Implemented provider validators (current)

Read-only/lightweight checks (best effort):

- OpenAI: `GET /v1/models`
- Anthropic: `GET /v1/models`
- Google Gemini: `GET /v1beta/models?key=...`
- Groq: `GET /openai/v1/models`
- OpenRouter: `GET /api/v1/key`
- Mistral: `GET /v1/models`
- Cohere: `GET /v1/models`
- Hugging Face: `GET /api/whoami-v2`
- Replicate: `GET /v1/account`
- DeepSeek: `GET /models`
- Together: `GET /v1/models`
- Fireworks: `GET /inference/v1/models`
- xAI: `GET /v1/models`

### Notes on validation behavior

- `Perplexity` is currently marked **unsupported** for live validation to avoid completion/cost-generating requests (no confirmed read-only auth endpoint used by this tool).
- A key may validate on one endpoint but still lack permissions for other APIs/models.
- Validation is a best-effort signal, not a full entitlement audit.

---

## Scope and safety model

`apiscrap` is designed to reduce accidental out-of-scope scanning:

- Scope is **required** (`--scope` or `--scope-file`)
- Only hosts/domains matching the allowlist are scanned
- Redirect targets are revalidated before following
- URL credentials (`user:pass@host`) are rejected
- Private/loopback/link-local/reserved/multicast/unspecified targets are blocked by default
- `--allow-private-networks` relaxes some checks for explicitly authorized internal testing only

### Responsible use

- Scan only systems you own or are explicitly authorized to test.
- Respect program scope, rate limits, and rules of engagement.
- Do not use this tool for credential theft, unauthorized access, or evasion.

---

## Limitations

- Static analysis only (no browser JS execution).
- May miss secrets that are obfuscated, split across chunks at runtime, or loaded only after complex authenticated flows.
- May report false positives (especially for ambiguous token formats).
- Discovery is bounded (`--max-depth`, `--max-assets`, response size limits).
- Source maps are scanned only when explicitly enabled and in-scope/same-origin.
- A clean result does **not** prove no secrets exist.

---

## Testing

Run the unit tests from the project root (the directory containing the `apiscrap` package):

```bash
python3 -m unittest discover -s apiscrap/tests -p 'test_*.py'
```

The tests use mocked HTTP/validation behavior and do not require real provider API keys.

---

## Troubleshooting

### `No module named apiscrap`
You are likely running the command from inside the `apiscrap/` package directory. Change to the parent/project root and rerun:

```bash
cd ..
python3 -m apiscrap --help
```

### `Authorized scope is required...`
Add `--scope` or `--scope-file`. This is intentional.

### `Host not in authorized scope...`
The URL host does not match your allowlist. Add the correct domain/host (or wildcard) if it is authorized.

### Output file already exists
Use `--overwrite` or `--append` explicitly.

### No authenticated keys saved
This can happen if:
- `--validate` was not used
- no LLM keys were detected
- detected keys were invalid/restricted/inconclusive/unsupported

---

## Security reminder

If you discover exposed credentials:

1. Stop unnecessary scanning.
2. Securely store evidence.
3. Report through the authorized channel.
4. Rotate/revoke affected keys as soon as possible.
5. Delete plaintext key artifacts after remediation/reporting requirements are met.

---

## Footer

**robust by magicianslime**  
https://github.com/magicianKaif

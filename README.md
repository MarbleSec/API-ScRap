# apiscrap

`apiscrap` is a Python script that scans URLs (or JavaScript/web content endpoints) for exposed secrets, with a focused workflow for finding and saving **valid LLM API keys**.

> Use this tool only on targets you own or have explicit permission to test.

## Features

- Scans one or more URLs concurrently for exposed secrets/tokens
- Robust LLM API key detection for common providers/formats, including:
  - OpenAI (`sk-proj-...`, `sk-svcacct-...`, generic `sk-...`)
  - Anthropic (`sk-ant-...`)
  - Google / Gemini (`AIza...`, context-aware)
  - Groq (`gsk_...`)
  - Perplexity (`pplx-...`)
  - HuggingFace (`hf_...`)
  - Replicate (`r8_...`)
  - Fireworks (`fw_...`)
  - xAI (`xai-...`)
  - OpenRouter (`sk-or-v1-...`)
  - DeepSeek / Together / Mistral-compatible keys (context + validation based)
- Validates discovered LLM API keys before saving
- Saves **only validated LLM API keys** to a text file
- Deduplicates URLs and discovered keys
- Supports custom headers/cookies, extra regex, and generic secret output

## Requirements

- Python 3.8+
- No external dependencies (standard library only)

## Installation

Clone/download this repository and run the script directly:

```bash
python3 apiscrap.py --help
```

## Usage

Scan a single URL:

```bash
python3 apiscrap.py https://example.com/app.js
```

Scan multiple URLs from a file:

```bash
python3 apiscrap.py -f urls.txt
```

Save validated LLM keys to a custom file:

```bash
python3 apiscrap.py -f urls.txt -o found_llm_keys.txt
```

Show generic (non-LLM) matches in console and save them separately:

```bash
python3 apiscrap.py -f urls.txt --show-generic --all-output all_secrets.txt
```

Adjust timeouts and concurrency:

```bash
python3 apiscrap.py -f urls.txt -t 20 -T 10 --validate-timeout 10
```

## Output

By default, validated LLM keys are saved to:

- `found_llm_keys.txt`

Each line contains:

- `provider` (validated provider)
- `key` (the validated key)
- `masked` (masked key for quick reference)
- `source` (URL where it was found)
- `line` (line number in the fetched content)

Example:

```text
provider=openai	key=sk-...	masked=sk-abcde...wxyz	source=https://example.com/app.js	line=42
```

## CLI Options

- `urls` - URLs to scan (positional)
- `-f, --file` - File containing one URL per line
- `-t, --threads` - Number of worker threads (default: 20)
- `-T, --timeout` - HTTP fetch timeout in seconds (default: 10)
- `--validate-timeout` - LLM key validation timeout in seconds (default: 10)
- `-u, --ua` - Custom User-Agent
- `-c, --cookie` - Cookie header
- `-r, --regex` - Extra regex for generic secret scanning
- `-o, --output` - Output file for **valid LLM keys only** (default: `found_llm_keys.txt`)
- `--all-output` - Optional file to save all generic secret hits
- `-v, --verbose` - Show URLs with no findings
- `--show-generic` - Print generic secret matches to console
- `--no-validate` - Disable validation (not recommended; unverified keys are not saved)

## How LLM Key Validation Works

When a potential LLM key is detected:

1. The script classifies the likely provider (from key format and/or nearby context).
2. It calls a lightweight provider endpoint to verify authentication.
3. The key is written to the output file **only if validation passes**.

If a provider returns an auth failure (e.g. `401/403`) or validation is inconclusive (network/rate-limit/etc.), the key is not saved.

## Notes

- Validation makes real requests to provider APIs.
- Some keys may be valid but still fail validation due to permissions, quota, network issues, or provider-side restrictions.
- Keep any discovered keys private and rotate them immediately if exposed.

## Credits

- LLM API key detection and validation function written by https://github.com/magicianKaif

#!/usr/bin/env python3
"""
apiscrap - Scan URLs for exposed secrets, with a focus on LLM API keys.

Features:
- Robust LLM API key detection (OpenAI, Anthropic, Gemini/Google, Groq, Mistral,
  Cohere, HuggingFace, Replicate, OpenRouter, Perplexity, xAI, DeepSeek, Together,
  Fireworks, and generic sk- keys).
- Validates discovered LLM API keys before saving them.
- Saves only validated LLM API keys to a text file (default: found_llm_keys.txt).
- Concurrent scanning with clear progress output.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from queue import Empty, Queue
from typing import Dict, Iterable, List, Optional, Tuple

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) "
    "Gecko/20100101 Firefox/133.0"
)

# Generic/non-LLM secret patterns (kept for broad scanning / context).
SECRETS_PATTERNS = [
    r'COGNITO_IDENTITY[A-Z0-9_]*:\s*"[^"]+"',
    r'(?P<key>CANDEX_[A-Z_]+):\s*"(?P<value>[^"]+)"',
    r'REACT_APP_[A-Z_]+:\s*"([^"]+)"',
    r'com\.amplify\.Cognito\.[a-z0-9-]+\.([a-zA-Z0-9]+)\.identityId',
    r'\bBasic [A-Za-z0-9+/]{15,}={0,2}\b',
    r'\b(xox[pboa]-[0-9]{10,13}-[0-9]{10,13}(?:-[0-9]{10,13})?-[a-zA-Z0-9]{16,32})\b',
    r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,}/B[a-zA-Z0-9_]{8,}/[a-zA-Z0-9_]{20,}',
    r'(?i)(?:facebook|fb)[^\s"\']{0,30}["\']?\s*[:=]\s*["\']?[0-9a-f]{32}\b',
    r'(?i)(?:twitter)[^\s"\']{0,30}["\']?\s*[:=]\s*["\']?[0-9a-zA-Z]{35,50}\b',
    r'(?i)(?:heroku)[^\s"\']{0,30}\b[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\b',
    r'\bkey-[0-9a-zA-Z]{32}\b',
    r'\b[0-9a-f]{32}-us[0-9]{1,2}\b',
    r'\bsk_live_[0-9a-zA-Z]{24,}\b',
    r'\b[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com\b',
    r'\bAIza[0-9A-Za-z\-_]{35}\b',
    r'\bya29\.[0-9A-Za-z\-_]+\b',
    r'\bAKIA[0-9A-Z]{16}\b',
    r'\bASIA[0-9A-Z]{16}\b',
    r'\bamzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b',
    r'\b(?:s3\.amazonaws\.com[/]+|[a-zA-Z0-9._-]+\.s3\.amazonaws\.com)\b',
    r'\bEAACEdEose0cBA[0-9A-Za-z]+\b',
    r'\bSK[0-9a-fA-F]{32}\b',
    r'\bAC[a-zA-Z0-9_\-]{32}\b',
    r'\bAP[a-zA-Z0-9_\-]{32}\b',
    r'\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b',
    r'\bsq0csp-[0-9A-Za-z\-_]{43}\b',
    r'\bsqOatp-[0-9A-Za-z\-_]{22}\b',
    r'\brk_live_[0-9a-zA-Z]{24,}\b',
    r'\b[a-zA-Z0-9._-]+:[a-zA-Z0-9_\-]+@github\.com\b',
    r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]{100,}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----',
]

# LLM provider-specific patterns. Order matters (more specific first).
LLM_KEY_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("openrouter", re.compile(r'\bsk-or-v1-[a-f0-9]{64}\b')),
    ("openai", re.compile(r'\bsk-proj-[A-Za-z0-9_-]{20,}\b')),
    ("openai", re.compile(r'\bsk-svcacct-[A-Za-z0-9_-]{20,}\b')),
    ("anthropic", re.compile(r'\bsk-ant-(?:admin01|api0[3-9]|sid01)-[A-Za-z0-9_\-]{20,}\b')),
    ("groq", re.compile(r'\bgsk_[A-Za-z0-9]{20,}\b')),
    ("perplexity", re.compile(r'\bpplx-[A-Za-z0-9]{20,}\b')),
    ("huggingface", re.compile(r'\bhf_[A-Za-z0-9]{20,}\b')),
    ("replicate", re.compile(r'\br8_[A-Za-z0-9]{20,}\b')),
    ("fireworks", re.compile(r'\bfw_[A-Za-z0-9]{20,}\b')),
    ("xai", re.compile(r'\bxai-[A-Za-z0-9]{20,}\b')),
    # Generic OpenAI-style keys (also used by DeepSeek and others) - keep last among sk- patterns.
    ("openai_compatible", re.compile(r'\bsk-[A-Za-z0-9_-]{20,}\b')),
    # Google AI Studio / Gemini API keys (AIza...) are also common LLM keys.
    ("google", re.compile(r'\bAIza[0-9A-Za-z\-_]{35}\b')),
]

# Names that indicate an LLM-related context when scanning generic env assignments.
LLM_CONTEXT_KEYWORDS = [
    "openai", "anthropic", "claude", "gemini", "google_ai", "googleai", "groq",
    "mistral", "cohere", "huggingface", "hf_token", "replicate", "openrouter",
    "perplexity", "xai", "grok", "deepseek", "together", "fireworks", "llm",
    "ai_api_key", "ai_key", "model_api_key", "genai", "vertex_ai", "palm",
]

ENV_PATTERNS_RAW = [
    "zopim_account_key", "zhuliang_gh_token", "zensonatypepassword",
    "zendesk_api_token", "zendesk_api_key", "zendesk_token",
    "yt_server_api_key", "yt_partner_refresh_token", "yt_partner_client_secret",
    "yt_client_secret", "yt_api_key", "yt_account_refresh_token",
    "yt_account_client_secret", "yangshun_gh_token", "yangshun_gh_password",
    "wpt_ssh_private_key_base64", "wpt_report_api_key", "wpt_db_user", "wpt_db_password",
    "wordpress_db_user", "wordpress_db_password",
    "watson_password", "wakatime_api_key", "vscetoken",
    "visual_recognition_api_key", "virustotal_apikey",
    "twitter_consumer_secret", "twitter_consumer_key",
    "twilio_token", "twilio_sid", "twilio_api_secret", "twilio_api_key",
    "travis_token", "travis_api_token", "travis_access_token",
    "stripe_public", "stripe_private", "stripe_secret_key", "stripe_publishable_key",
    "sentry_key", "sentry_secret", "sentry_auth_token",
    "sendgrid_key", "sendgrid_api_key",
    "secret_key_base", "secret_key", "secretaccesskey",
    "s3_secret_key", "s3_access_key_id", "s3_access_key",
    "refresh_token", "rabbitmq_password",
    "prod_secret_key", "prod_password", "prod_access_key_id",
    "postgresql_pass", "postgres_password", "mysql_password",
    "paypal_client_secret", "npm_token", "npm_auth_token", "npm_api_token",
    "mailgun_secret_api_key", "mailgun_api_key", "mailchimp_api_key",
    "jwt_secret", "heroku_api_key", "heroku_token",
    "google_maps_api_key", "google_client_secret", "google_client_id",
    "github_token", "github_oauth_token", "github_api_token", "github_access_token",
    "gh_token", "firebase_token", "firebase_key", "firebase_api_token",
    "dockerhub_password", "docker_password", "docker_token",
    "digitalocean_access_token", "datadog_app_key", "datadog_api_key",
    "cloudflare_api_key", "cloudflare_auth_key",
    "client_secret", "auth_token", "access_token", "access_secret",
    "aws_secret_access_key", "aws_access_key_id", "aws_access_key", "aws_secret_key",
    "api_secret", "api_key_secret", "api_key",
    # LLM-specific env names
    "openai_api_key", "openai_key", "anthropic_api_key", "claude_api_key",
    "gemini_api_key", "google_api_key", "groq_api_key", "mistral_api_key",
    "cohere_api_key", "huggingface_api_key", "hf_api_key", "hf_token",
    "replicate_api_token", "openrouter_api_key", "perplexity_api_key",
    "xai_api_key", "deepseek_api_key", "together_api_key", "fireworks_api_key",
    "llm_api_key", "ai_api_key",
]


def build_env_patterns() -> List[re.Pattern]:
    pats: List[re.Pattern] = []
    for name in ENV_PATTERNS_RAW:
        parts = [p for p in name.split("_") if p]
        sep = r"[_\-]?"
        pattern_str = (
            r"(?i)(?:[\"']?"
            + sep.join(re.escape(p) for p in parts)
            + r"[\"']?)\s*[:=]\s*[\"']?([A-Za-z0-9_\-\.=+/]{8,200})[\"']?"
        )
        try:
            pats.append(re.compile(pattern_str))
        except re.error:
            pass
    return pats


def _mask_secret(secret: str) -> str:
    if len(secret) <= 12:
        return "*" * len(secret)
    return secret[:8] + "..." + secret[-4:]


def _http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    timeout: int = 10,
) -> Tuple[int, str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", DEFAULT_UA)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return e.code, body
    except Exception:
        return 0, ""


@dataclass
class ValidationResult:
    valid: bool
    provider: str
    detail: str


def _looks_like_placeholder(secret: str) -> bool:
    s = secret.strip().strip("\"'")
    lower = s.lower()
    placeholders = [
        "your_api_key", "your-api-key", "yourkey", "api_key_here", "apikey_here",
        "replace_me", "replaceme", "changeme", "example", "sample", "dummy",
        "test_key", "test-api-key", "xxxx", "yyyy", "zzzz", "<api", "<your",
        "todo", "null", "none", "undefined", "insert_", "put_your", "sk-xxx",
        "sk_test", "fake", "mock",
    ]
    if any(p in lower for p in placeholders):
        return True
    # Repeated chars / too low entropy heuristic
    if len(s) > 12 and len(set(s)) < 6:
        return True
    return False


def classify_llm_key(secret: str, context: str = "") -> List[str]:
    """Return candidate provider names for a secret. Empty list if not an LLM key."""
    s = secret.strip().strip("\"'")
    if not s or _looks_like_placeholder(s):
        return []

    ctx = (context or "").lower()
    candidates: List[str] = []

    # Specific prefixes first
    if s.startswith("sk-or-v1-"):
        return ["openrouter"]
    if s.startswith("sk-proj-") or s.startswith("sk-svcacct-"):
        return ["openai"]
    if s.startswith("sk-ant-"):
        return ["anthropic"]
    if s.startswith("gsk_"):
        return ["groq"]
    if s.startswith("pplx-"):
        return ["perplexity"]
    if s.startswith("hf_"):
        return ["huggingface"]
    if s.startswith("r8_"):
        return ["replicate"]
    if s.startswith("fw_"):
        return ["fireworks"]
    if s.startswith("xai-"):
        return ["xai"]
    if s.startswith("AIza") and len(s) == 39:
        # Could be Google Maps or Gemini; treat as LLM candidate (Gemini validator will confirm)
        return ["google"]
    if s.startswith("sk-"):
        # Ambiguous: could be OpenAI, DeepSeek, or other compatible providers.
        providers = []
        if "deepseek" in ctx:
            providers.append("deepseek")
        if "openai" in ctx:
            providers.append("openai")
        if "together" in ctx:
            providers.append("together")
        if "fireworks" in ctx:
            providers.append("fireworks")
        if "mistral" in ctx:
            providers.append("mistral")
        for p in ("openai", "deepseek", "groq", "together", "fireworks", "mistral"):
            if p not in providers:
                providers.append(p)
        return providers

    # Context-based detection for less distinctive keys
    has_llm_context = any(k in ctx for k in LLM_CONTEXT_KEYWORDS)
    if has_llm_context:
        if "cohere" in ctx:
            candidates.append("cohere")
        if "mistral" in ctx:
            candidates.append("mistral")
        if "together" in ctx:
            candidates.append("together")
        if "deepseek" in ctx:
            candidates.append("deepseek")
        if "openrouter" in ctx:
            candidates.append("openrouter")
        if "perplexity" in ctx:
            candidates.append("perplexity")
        if "anthropic" in ctx or "claude" in ctx:
            candidates.append("anthropic")
        if "groq" in ctx:
            candidates.append("groq")
        if "gemini" in ctx or "google" in ctx:
            candidates.append("google")
        if "openai" in ctx:
            candidates.append("openai")
        if not candidates:
            candidates.extend(["openai", "groq", "together", "deepseek"])
    return candidates


def validate_llm_api_key(secret: str, provider: str, timeout: int = 10) -> ValidationResult:
    """Validate an LLM API key against the provider's lightweight endpoint.

    A key is considered valid when the provider authenticates it successfully
    (typically HTTP 200). 401/403 indicate invalid/unauthorized. Other errors
    are reported as inconclusive (valid=False with detail).
    """
    s = secret.strip().strip("\"'")
    if not s or _looks_like_placeholder(s):
        return ValidationResult(False, provider, "placeholder/empty")

    def ok(code: int, body: str) -> ValidationResult:
        return ValidationResult(True, provider, f"HTTP {code}")

    def bad(code: int, body: str) -> ValidationResult:
        snippet = (body or "").strip().replace("\n", " ")[:160]
        return ValidationResult(False, provider, f"HTTP {code}: {snippet}")

    def inconclusive(msg: str) -> ValidationResult:
        return ValidationResult(False, provider, msg)

    try:
        if provider == "openai":
            code, body = _http_request(
                "https://api.openai.com/v1/models",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            # Some keys may lack models scope; try a harmless models retrieve fallback is not possible without id.
            return inconclusive(f"HTTP {code}")

        if provider == "anthropic":
            code, body = _http_request(
                "https://api.anthropic.com/v1/models",
                headers={
                    "x-api-key": s,
                    "anthropic-version": "2023-06-01",
                },
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        if provider == "google":
            # Gemini API key validation via models list.
            url = "https://generativelanguage.googleapis.com/v1beta/models?key=" + urllib.parse.quote(s, safe="")
            code, body = _http_request(url, timeout=timeout)
            if code == 200:
                return ok(code, body)
            if code in (400, 401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        if provider == "groq":
            code, body = _http_request(
                "https://api.groq.com/openai/v1/models",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        if provider == "openrouter":
            code, body = _http_request(
                "https://openrouter.ai/api/v1/auth/key",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        if provider == "perplexity":
            # Perplexity uses OpenAI-like API; models endpoint may work, else do a minimal chat completion.
            code, body = _http_request(
                "https://api.perplexity.ai/models",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            # fallback: tiny request (may fail for other reasons) - only trust 401/403 as invalid.
            payload = json.dumps({
                "model": "sonar",
                "messages": [{"role": "user", "content": "ping"}],
                "max_tokens": 1,
            }).encode("utf-8")
            code2, body2 = _http_request(
                "https://api.perplexity.ai/chat/completions",
                method="POST",
                headers={"Authorization": f"Bearer {s}", "Content-Type": "application/json"},
                data=payload,
                timeout=timeout,
            )
            if code2 == 200:
                return ok(code2, body2)
            if code2 in (401, 403):
                return bad(code2, body2)
            return inconclusive(f"HTTP {code}/{code2}")

        if provider == "mistral":
            code, body = _http_request(
                "https://api.mistral.ai/v1/models",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        if provider == "cohere":
            code, body = _http_request(
                "https://api.cohere.com/v1/models",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        if provider == "huggingface":
            code, body = _http_request(
                "https://huggingface.co/api/whoami-v2",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        if provider == "replicate":
            code, body = _http_request(
                "https://api.replicate.com/v1/account",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        if provider == "deepseek":
            code, body = _http_request(
                "https://api.deepseek.com/models",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        if provider == "together":
            code, body = _http_request(
                "https://api.together.xyz/v1/models",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        if provider == "fireworks":
            code, body = _http_request(
                "https://api.fireworks.ai/inference/v1/models",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        if provider == "xai":
            code, body = _http_request(
                "https://api.x.ai/v1/models",
                headers={"Authorization": f"Bearer {s}"},
                timeout=timeout,
            )
            if code == 200:
                return ok(code, body)
            if code in (401, 403):
                return bad(code, body)
            return inconclusive(f"HTTP {code}")

        return inconclusive("no validator for provider")
    except Exception as e:
        return inconclusive(f"error: {e}")


def validate_llm_api_key_candidates(secret: str, providers: Iterable[str], timeout: int = 10) -> ValidationResult:
    """Try providers in order and return the first successful validation.

    If none succeed, return the most informative failure (prefer explicit 401/403 over network errors).
    """
    best: Optional[ValidationResult] = None
    for provider in providers:
        res = validate_llm_api_key(secret, provider, timeout=timeout)
        if res.valid:
            return res
        # Prefer an explicit auth failure over inconclusive.
        if best is None:
            best = res
        else:
            if ("HTTP 401" in res.detail or "HTTP 403" in res.detail) and not (
                "HTTP 401" in best.detail or "HTTP 403" in best.detail
            ):
                best = res
    return best or ValidationResult(False, "unknown", "no candidates")


class ScannerEngine:
    def __init__(self) -> None:
        self.compiled: List[re.Pattern] = []
        for p in SECRETS_PATTERNS:
            try:
                self.compiled.append(re.compile(p))
            except re.error:
                pass
        self.env_patterns = build_env_patterns()

    def fetch(self, url: str, user_agent: str, cookie: str = "", timeout: int = 10) -> Tuple[str, str]:
        if not re.match(r"^https?://", url, re.I):
            return "", "URL must start with http:// or https://"
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url)
        req.add_header("User-Agent", user_agent or DEFAULT_UA)
        req.add_header("Accept", "*/*")
        if cookie:
            req.add_header("Cookie", cookie)
        try:
            resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
            # Limit read to avoid huge memory usage (10 MB).
            max_bytes = 10 * 1024 * 1024
            chunks = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total >= max_bytes:
                    chunks.append(b"\n[...truncated...]")
                    break
            raw = b"".join(chunks)
            charset = resp.headers.get_content_charset() or "utf-8"
            try:
                return raw.decode(charset, errors="replace"), ""
            except LookupError:
                return raw.decode("utf-8", errors="replace"), ""
        except urllib.error.HTTPError as e:
            return "", f"HTTP {e.code}"
        except urllib.error.URLError as e:
            return "", f"URL error: {e.reason}"
        except Exception as e:
            return "", str(e)

    def scan_body(self, body: str, extra: Optional[re.Pattern] = None) -> Tuple[List[Tuple[str, int, str]], List[Tuple[str, int, str]]]:
        """Return (generic_hits, llm_hits).

        generic_hits: (secret, line_no, pattern_label)
        llm_hits: (secret, line_no, context_label)
        """
        generic: List[Tuple[str, int, str]] = []
        llm: List[Tuple[str, int, str]] = []
        seen_generic: set = set()
        seen_llm: set = set()

        def add_generic(secret: str, start: int, label: str) -> None:
            s = secret.strip()
            if not s or len(s) < 6 or s in seen_generic:
                return
            # Skip obvious placeholders
            if _looks_like_placeholder(s):
                return
            seen_generic.add(s)
            generic.append((s, body.count("\n", 0, start) + 1, label))

        def add_llm(secret: str, start: int, context: str) -> None:
            s = secret.strip().strip("\"'")
            if not s or len(s) < 10 or s in seen_llm:
                return
            if _looks_like_placeholder(s):
                return
            # Only add if it classifies as an LLM key candidate
            if not classify_llm_key(s, context=context):
                return
            seen_llm.add(s)
            llm.append((s, body.count("\n", 0, start) + 1, context[:120]))

        # Generic secret patterns
        patterns = list(self.compiled)
        if extra is not None:
            patterns.append(extra)
        for pattern in patterns:
            for m in pattern.finditer(body):
                secret = m.group(0)
                add_generic(secret, m.start(), pattern.pattern[:40])

        # Env-style assignments (also used to detect LLM keys by name/context)
        for pattern in self.env_patterns:
            for m in pattern.finditer(body):
                full = m.group(0)
                secret = m.group(1) if m.lastindex and m.lastindex >= 1 else full
                name_ctx = full.split("=", 1)[0].split(":", 1)[0]
                # If the env name/context suggests LLM, treat as LLM candidate
                if any(k in name_ctx.lower() for k in LLM_CONTEXT_KEYWORDS) or classify_llm_key(secret, name_ctx):
                    add_llm(secret, m.start(), name_ctx)
                else:
                    add_generic(full, m.start(), "env-assignment")

        # Dedicated LLM key patterns (high confidence)
        for provider, pattern in LLM_KEY_PATTERNS:
            for m in pattern.finditer(body):
                secret = m.group(0)
                # Grab a bit of surrounding context for classification/validation hints
                ctx_start = max(0, m.start() - 80)
                ctx_end = min(len(body), m.end() + 80)
                context = body[ctx_start:ctx_end]
                # Avoid classifying generic AIza as LLM unless context hints; classify_llm_key handles this.
                if provider == "google":
                    if any(k in context.lower() for k in ("gemini", "generativelanguage", "google ai", "googleai", "palm", "vertex", "aistudio", "llm", "genai")):
                        add_llm(secret, m.start(), context)
                    else:
                        # Still record as generic google api key hit
                        add_generic(secret, m.start(), "google-api-key")
                elif provider == "openai_compatible":
                    add_llm(secret, m.start(), context)
                else:
                    add_llm(secret, m.start(), context)

        return generic, llm


# ANSI colors
G = "\033[92m"   # green
R = "\033[91m"   # red
Y = "\033[93m"   # yellow
C = "\033[96m"   # cyan
M = "\033[95m"   # magenta
D = "\033[90m"   # dim
W = "\033[0m"    # reset
B = "\033[1m"     # bold

print_lock = threading.Lock()
stats = {"done": 0, "found": 0, "llm_found": 0, "llm_valid": 0, "total": 0}
stop_event = threading.Event()
seen_llm_keys_global: set = set()
seen_llm_keys_lock = threading.Lock()


def log(line: str) -> None:
    with print_lock:
        print("\r" + " " * 120 + "\r", end="")
        print(line, flush=True)
        print(
            f"{D}[{stats['done']}/{stats['total']}] "
            f"secrets:{stats['found']} llm:{stats['llm_found']} valid_llm:{stats['llm_valid']}{W}",
            end="",
            flush=True,
        )


def status(msg: str) -> None:
    with print_lock:
        msg = msg[:100]
        print(f"\r{D}[*] {msg}{W}" + " " * 30, end="", flush=True)


def update_counter() -> None:
    with print_lock:
        print(
            f"\r{D}[{stats['done']}/{stats['total']}] "
            f"secrets:{stats['found']} llm:{stats['llm_found']} valid_llm:{stats['llm_valid']}{W}" + " " * 20,
            end="",
            flush=True,
        )


def _append_valid_key(output_path: str, record: Dict[str, str]) -> None:
    # Thread-safe append; write as simple readable lines.
    line = (
        f"provider={record['provider']}\tkey={record['key']}\t"
        f"masked={record['masked']}\tsource={record['source']}\tline={record['line']}\n"
    )
    with print_lock:
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "a", encoding="utf-8") as f:
            f.write(line)


def worker(q: Queue, engine: ScannerEngine, args, extra: Optional[re.Pattern], results: List[dict], llm_results: List[dict]) -> None:
    while not stop_event.is_set():
        try:
            url = q.get_nowait()
        except Empty:
            return
        status(f"fetching {url}")
        body, err = engine.fetch(url, args.ua, args.cookie, timeout=args.timeout)
        if err:
            log(f"{R}[-]{W} {url} {D}{err}{W}")
        else:
            try:
                generic_hits, llm_hits = engine.scan_body(body, extra)
            except Exception as e:
                log(f"{R}[-]{W} {url} {D}scan error: {e}{W}")
                generic_hits, llm_hits = [], []

            # Report generic secrets (optional, but useful)
            if generic_hits:
                with print_lock:
                    stats["found"] += len(generic_hits)
                for secret, line_no, label in generic_hits:
                    short = secret[:160] + ("..." if len(secret) > 160 else "")
                    if args.show_generic:
                        log(f"{Y}[!]{W} {url} {D}line {line_no}{W}  {short}")
                    results.append({"url": url, "secret": secret, "line": line_no, "label": label})
            elif args.verbose:
                log(f"{D}[ ] {url} - no generic secrets found{W}")

            # Validate and save LLM keys
            for secret, line_no, context in llm_hits:
                with seen_llm_keys_lock:
                    if secret in seen_llm_keys_global:
                        continue
                    seen_llm_keys_global.add(secret)

                with print_lock:
                    stats["llm_found"] += 1

                candidates = classify_llm_key(secret, context=context)
                if not candidates:
                    continue

                masked = _mask_secret(secret)
                if args.no_validate:
                    log(f"{Y}[LLM KEY FOUND]{W} {candidates[0]} {url} {D}line {line_no}{W}  {masked}  {D}(validation disabled, not saved){W}")
                    continue

                status(f"validating {candidates[0]} key from {url}")
                v = validate_llm_api_key_candidates(secret, candidates, timeout=args.validate_timeout)

                if v.valid:
                    with print_lock:
                        stats["llm_valid"] += 1
                    record = {
                        "provider": v.provider,
                        "key": secret,
                        "masked": masked,
                        "source": url,
                        "line": str(line_no),
                        "detail": v.detail,
                    }
                    llm_results.append(record)
                    log(f"{G}[VALID LLM]{W} {B}{v.provider}{W} {url} {D}line {line_no}{W}  {masked}  {D}{v.detail}{W}")
                    try:
                        _append_valid_key(args.output, record)
                    except Exception as e:
                        log(f"{R}[-]{W} failed to write key to {args.output}: {e}")
                else:
                    log(f"{R}[INVALID LLM]{W} {candidates[0]} {url} {D}line {line_no}{W}  {masked}  {D}{v.detail}{W}")

        with print_lock:
            stats["done"] += 1
        update_counter()
        q.task_done()


def banner() -> str:
    return r"""
          ▄       ▄    ▄▄▄▄        ▄       ▄       ▄       ▄       ▄
        ▄░░░▄   ▄░░░▄  ▀░░▀      ▄░░░▄   ▄░░░▄   ▄░░░▄   ▄░░░▄   ▄░░░▄
       ░░▀ ▀░░ ░░▀ ▀░░  ░░      ░░▀ ▀░░ ░░▀ ▀░░ ░░▀ ▀░░ ░░▀ ▀░░ ░░▀ ▀░░
       ▒▒   ▒▒ ▒▒   ▒▒  ▒▒      ▒▒   ▀▀ ▒▒   ▒▒ ▒▒   ▒▒ ▒▒   ▒▒ ▒▒   ▒▒
       ▓▓▓▓▓▓▓ ▓▓  ▄▓▓  ▓▓      ▀▓▓▄    ▓▓      ▓▓  ▄▓▓ ▓▓▓▓▓▓▓ ▓▓  ▄▓▓
       ▓▓   ▓▓ ▓▓▓▓▓▀   ▓▓        ▀▓▓▄  ▓▓      ▓▓▓▓▓▀  ▓▓   ▓▓ ▓▓▓▓▓▀
       ▒▒   ▒▒ ▒▒       ▒▒      ▄▄  ▀▒▒ ▒▒   ▒▒ ▒▒ ▀▒▒▄ ▒▒   ▒▒ ▒▒
       ░░   ░░ ░░       ░░      ░░▄ ▄░░ ░░▄ ▄░░ ░░   ░░ ░░   ░░ ░░
       ██   ██ ██      ▄██▄      ▀███▀   ▀███▀  ██   ██ ██   ██ ██
       ▀▀   ▀▀ ▀▀      ▀▀▀▀        ▀       ▀    ▀▀   ▀▀ ▀▀   ▀▀ ▀▀
====================================================================================       
| Makers: Slime, MarbleSec                                                         |      
====================================================================================
|API Secrets Finder    Written In: Python3                                         |
====================================================================================
|[!] Use only on targets you have permission to test.                              |
------------------------------------------------------------------------------------
"""


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="apiscrap",
        description="Scan URLs for exposed secrets and validate LLM API keys before saving.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("urls", nargs="*", help="URLs to scan")
    parser.add_argument("-f", "--file", help="File with one URL per line")
    parser.add_argument("-t", "--threads", type=int, default=20, help="Number of worker threads")
    parser.add_argument("-T", "--timeout", type=int, default=10, help="HTTP request timeout (seconds)")
    parser.add_argument("--validate-timeout", type=int, default=10, help="Timeout for LLM key validation requests (seconds)")
    parser.add_argument("-u", "--ua", default=DEFAULT_UA, help="User-Agent header")
    parser.add_argument("-c", "--cookie", default="", help="Cookie header")
    parser.add_argument("-r", "--regex", default="", help="Extra regex to scan for (generic secrets)")
    parser.add_argument("-o", "--output", default="found_llm_keys.txt", help="Output file for VALID LLM keys only")
    parser.add_argument("--all-output", default="", help="Optional file to save all scanned generic secrets")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show URLs with no findings")
    parser.add_argument("--show-generic", action="store_true", help="Print generic (non-LLM) secret matches to console")
    parser.add_argument("--no-validate", action="store_true", help="Do not validate LLM keys (not recommended; invalid keys will not be saved)")
    return parser.parse_args(argv)


def load_urls(args: argparse.Namespace) -> List[str]:
    urls = list(args.urls or [])
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    urls.append(line)
        except OSError as e:
            sys.exit(f"cannot read {args.file}: {e}")
    # Normalize / dedupe while preserving order
    out: List[str] = []
    seen = set()
    for u in urls:
        u = u.strip()
        if not u:
            continue
        if u in seen:
            continue
        seen.add(u)
        out.append(u)
    return out


def main(argv: Optional[List[str]] = None) -> None:
    args = parse_args(argv)
    print(banner())

    urls = load_urls(args)
    if not urls:
        print("No URLs provided. Pass URLs as arguments or use -f file.txt", file=sys.stderr)
        sys.exit(2)

    extra = None
    if args.regex:
        try:
            extra = re.compile(args.regex)
        except re.error as e:
            sys.exit(f"invalid regex: {e}")

    engine = ScannerEngine()
    stats["total"] = len(urls)

    # Reset output file at start (only the valid-keys file). This makes runs predictable.
    try:
        out_dir = os.path.dirname(args.output) or "."
        os.makedirs(out_dir, exist_ok=True)
        # Don't truncate if user points to an existing file they want to append to? 
        # Safer default: truncate to ensure "only valid keys found this run" are present.
        with open(args.output, "w", encoding="utf-8") as f:
            f.write("")
    except OSError as e:
        sys.exit(f"cannot write output file {args.output}: {e}")

    print(f"{C}apiscrap{W} - {len(urls)} URLs, {max(1, args.threads)} threads, {len(engine.compiled)} generic patterns")
    print(f"{D}[*] LLM validation: {'disabled' if args.no_validate else 'enabled'} | valid keys output: {args.output}{W}")
    print(f"{D}[*] starting scan...{W}")

    q: Queue = Queue()
    for u in urls:
        q.put(u)
    results: List[dict] = []
    llm_results: List[dict] = []

    # If validation disabled, we still detect but do not save invalid/unverified keys.
    if args.no_validate:
        print(f"{Y}[!] --no-validate set: LLM keys will be detected but NOT saved (only validated keys are saved).{W}")

    workers = max(1, min(args.threads, len(urls)))
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(worker, q, engine, args, extra, results, llm_results) for _ in range(workers)]
            for f in futures:
                f.result()
    except KeyboardInterrupt:
        stop_event.set()
        print(f"\n\n{Y}[!] Stopped by user{W}")

    # If no-validate mode was requested, don't save unverified keys. (User asked to only save if pass.)
    # llm_results only contains validated keys anyway.

    print(
        f"\n{C}Done:{W} {stats['done']}/{stats['total']} scanned, "
        f"{stats['found']} generic secrets, {stats['llm_found']} LLM candidates, {stats['llm_valid']} valid LLM keys"
    )

    if llm_results:
        print(f"{G}Saved {len(llm_results)} valid LLM key(s) to {args.output}{W}")
    else:
        print(f"{Y}No validated LLM keys found. Output file is empty: {args.output}{W}")

    if args.all_output and results:
        try:
            with open(args.all_output, "w", encoding="utf-8") as f:
                for r in results:
                    secret = r["secret"]
                    f.write(f"{r['url']}\tline {r['line']}\t{secret}\n")
            print(f"Saved {len(results)} generic secret hit(s) to {args.all_output}")
        except OSError as e:
            print(f"{R}Failed to save generic secrets to {args.all_output}: {e}{W}")


if __name__ == "__main__":
    main()

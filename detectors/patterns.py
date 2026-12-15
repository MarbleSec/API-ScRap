from __future__ import annotations

import re
from typing import Dict, List, Pattern, Tuple

# Generic/non-LLM secret patterns (broad scanning). Keep conservative labels.
SECRETS_PATTERNS: List[Tuple[str, str]] = [
    ("slack-token", r"\b(xox[pboa]-[0-9]{10,13}-[0-9]{10,13}(?:-[0-9]{10,13})?-[a-zA-Z0-9]{16,32})\b"),
    ("slack-webhook", r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,}/B[a-zA-Z0-9_]{8,}/[a-zA-Z0-9_]{20,}"),
    ("aws-access-key-id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("google-api-key", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ("google-oauth-token", r"\bya29\.[0-9A-Za-z\-_]+\b"),
    ("stripe-secret-key", r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
    ("stripe-restricted-key", r"\brk_live_[0-9a-zA-Z]{24,}\b"),
    ("private-key-block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]{40,}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("github-token-generic", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    ("sendgrid-key", r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
    ("twilio-sid", r"\bAC[a-zA-Z0-9_\-]{32}\b"),
    ("google-client-id", r"\b[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com\b"),
    ("mailgun-key", r"\bkey-[0-9a-zA-Z]{32}\b"),
    ("square-access-token", r"\bsqOatp-[0-9A-Za-z\-_]{22}\b"),
    ("square-client-secret", r"\bsq0csp-[0-9A-Za-z\-_]{43}\b"),
]

# LLM provider-specific patterns. More specific first.
LLM_KEY_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    ("openrouter", re.compile(r"\b(sk-or-v1-[a-f0-9]{64})\b")),
    ("openai", re.compile(r"\b(sk-proj-[A-Za-z0-9_-]{20,})\b")),
    ("openai", re.compile(r"\b(sk-svcacct-[A-Za-z0-9_-]{20,})\b")),
    ("anthropic", re.compile(r"\b(sk-ant-(?:admin01|api0[3-9]|sid01)-[A-Za-z0-9_\-]{20,})\b")),
    ("groq", re.compile(r"\b(gsk_[A-Za-z0-9]{20,})\b")),
    ("perplexity", re.compile(r"\b(pplx-[A-Za-z0-9]{20,})\b")),
    ("huggingface", re.compile(r"\b(hf_[A-Za-z0-9]{20,})\b")),
    ("replicate", re.compile(r"\b(r8_[A-Za-z0-9]{20,})\b")),
    ("fireworks", re.compile(r"\b(fw_[A-Za-z0-9]{20,})\b")),
    ("xai", re.compile(r"\b(xai-[A-Za-z0-9]{20,})\b")),
    # Generic sk- keys are ambiguous (OpenAI/DeepSeek/Together/Mistral-compatible etc.)
    ("generic_sk", re.compile(r"\b(sk-[A-Za-z0-9_-]{20,})\b")),
    # Google AI Studio / Gemini keys share AIza prefix with other Google keys.
    ("google", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
]

LLM_CONTEXT_KEYWORDS = [
    "openai", "anthropic", "claude", "gemini", "google_ai", "googleai", "groq",
    "mistral", "cohere", "huggingface", "hf_token", "replicate", "openrouter",
    "perplexity", "xai", "grok", "deepseek", "together", "fireworks", "llm",
    "ai_api_key", "ai_key", "model_api_key", "genai", "vertex_ai", "palm", "aistudio",
    "generativelanguage", "chatgpt",
]

# Env/assignment names that suggest LLM credentials.
LLM_ENV_NAME_HINTS = [
    "openai", "anthropic", "claude", "gemini", "google_api_key", "groq", "mistral",
    "cohere", "huggingface", "hf_token", "hf_api_key", "replicate", "openrouter",
    "perplexity", "xai", "deepseek", "together", "fireworks", "llm", "genai", "ai_api_key",
]

# Generic env assignment patterns (name = value). Used as context detector.
ENV_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    (?:
      ["']?([A-Z][A-Z0-9_]{2,80})["']?             # NAME
      | ["']([a-zA-Z_][a-zA-Z0-9_\-]{2,80})["']     # "name"
      | ([a-zA-Z_][a-zA-Z0-9_\-]{2,80})             # name
    )
    \s*[:=]\s*
    ["'`]?
    ([A-Za-z0-9_\-\.=+/]{8,400})
    ["'`]?
    """
)

PLACEHOLDER_MARKERS = [
    "your_api_key", "your-api-key", "yourkey", "api_key_here", "apikey_here",
    "replace_me", "replaceme", "changeme", "change_me", "example", "sample",
    "dummy", "test_key", "test-api-key", "xxxx", "yyyy", "zzzz", "<api", "<your",
    "todo", "null", "none", "undefined", "insert_", "put_your", "sk-xxx",
    "sk_test", "fake", "mock", "placeholder", "redacted", "your_token",
]

PUBLIC_IDENTIFIER_MARKERS = [
    "pk_live_", "pk_test_", "publishable", "public_key", "client_id", "project_id",
    "measurementid", "google_analytics", "gtm-", "g-",
]


def compile_generic_patterns() -> List[Tuple[str, Pattern[str]]]:
    compiled: List[Tuple[str, Pattern[str]]] = []
    for name, pat in SECRETS_PATTERNS:
        try:
            compiled.append((name, re.compile(pat)))
        except re.error:
            continue
    return compiled

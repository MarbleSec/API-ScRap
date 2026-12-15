from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from .patterns import LLM_CONTEXT_KEYWORDS, LLM_ENV_NAME_HINTS, PLACEHOLDER_MARKERS, PUBLIC_IDENTIFIER_MARKERS


@dataclass
class Classification:
    provider: str
    confidence: str  # high/medium/low
    reason: str
    candidates: List[str]


def _lower(s: str) -> str:
    return (s or "").lower()


def _looks_like_strong_provider_key(s: str) -> bool:
    prefixes = ("sk-or-v1-", "sk-proj-", "sk-svcacct-", "sk-ant-", "gsk_", "pplx-", "hf_", "r8_", "fw_", "xai-", "sk-")
    if s.startswith(prefixes):
        return len(s) >= 20
    if s.startswith("AIza") and len(s) == 39:
        return True
    return False


def is_placeholder(secret: str) -> bool:
    s = (secret or "").strip().strip("\"'`")
    lower = _lower(s)
    if not s:
        return True
    # obvious templating
    if ("${" in s) or ("{{" in s) or ("<%" in s):
        return True
    # low entropy / repeated chars heuristic (conservative)
    if len(s) >= 16 and len(set(s)) <= 4:
        return True
    if _looks_like_strong_provider_key(s):
        explicit = ["your_api_key", "your-api-key", "api_key_here", "replace_me", "changeme", "change_me", "example_key", "<api", "<your", "todo", "insert_", "put_your", "sk-xxx", "replaceme"]
        return any(m in lower for m in explicit)
    if any(m in lower for m in PLACEHOLDER_MARKERS):
        return True
    return False


def is_public_identifier(secret: str, context: str = "") -> bool:
    s = (secret or "").strip()
    lower = _lower(s)
    ctx = _lower(context)
    if any(lower.startswith(m) or m in lower for m in PUBLIC_IDENTIFIER_MARKERS):
        return True
    # common public-ish env names
    if any(k in ctx for k in ("public_key", "publishable", "client_id", "app_id", "measurement_id")):
        return True
    return False


def has_llm_context(text: str) -> bool:
    t = _lower(text)
    return any(k in t for k in LLM_CONTEXT_KEYWORDS) or any(k in t for k in LLM_ENV_NAME_HINTS)


def classify_llm_secret(secret: str, context: str = "", name_hint: str = "") -> Classification:
    """Classify a candidate secret. Returns provider candidates for validation.

    This does NOT authenticate the secret. Ambiguous formats return multiple candidates
    but low/medium confidence.
    """
    s = (secret or "").strip().strip("\"'`")
    ctx = _lower(context)
    hint = _lower(name_hint)
    blob = " ".join([ctx, hint])

    if is_placeholder(s):
        return Classification(provider="unknown", confidence="low", reason="placeholder", candidates=[])
    if is_public_identifier(s, blob):
        return Classification(provider="unknown", confidence="low", reason="public_identifier", candidates=[])

    # Provider-specific unambiguous prefixes/formats
    if s.startswith("sk-or-v1-") and len(s) >= 20:
        return Classification("openrouter", "high", "openrouter_prefix", ["openrouter"])
    if s.startswith("sk-proj-") or s.startswith("sk-svcacct-"):
        return Classification("openai", "high", "openai_project_service_prefix", ["openai"])
    if s.startswith("sk-ant-"):
        return Classification("anthropic", "high", "anthropic_prefix", ["anthropic"])
    if s.startswith("gsk_"):
        return Classification("groq", "high", "groq_prefix", ["groq"])
    if s.startswith("pplx-"):
        return Classification("perplexity", "high", "perplexity_prefix", ["perplexity"])
    if s.startswith("hf_"):
        return Classification("huggingface", "high", "huggingface_prefix", ["huggingface"])
    if s.startswith("r8_"):
        return Classification("replicate", "high", "replicate_prefix", ["replicate"])
    if s.startswith("fw_"):
        return Classification("fireworks", "high", "fireworks_prefix", ["fireworks"])
    if s.startswith("xai-"):
        return Classification("xai", "high", "xai_prefix", ["xai"])

    # Google AIza keys are shared across Google services. Treat as LLM candidate only with context.
    if s.startswith("AIza") and len(s) == 39:
        if any(k in blob for k in ("gemini", "generativelanguage", "google ai", "googleai", "palm", "aistudio", "genai", "vertex", "llm")):
            return Classification("google", "medium", "google_aiza_with_llm_context", ["google"])
        # Not classified as LLM credential by default; could be Maps/other.
        return Classification("unknown", "low", "google_aiza_without_llm_context", [])

    # Ambiguous generic sk- keys.
    if s.startswith("sk-") and len(s) >= 20:
        candidates: List[str] = []
        # context-first ordering
        context_map = [
            ("deepseek", "deepseek"),
            ("openai", "openai"),
            ("together", "together"),
            ("fireworks", "fireworks"),
            ("mistral", "mistral"),
        ]
        for needle, provider in context_map:
            if needle in blob and provider not in candidates:
                candidates.append(provider)
        # If name explicitly indicates openai, prefer openai only-ish but keep compatible fallback.
        if not candidates:
            # Unknown generic sk-; do not guess. But we can try a small safe candidate set only when llm context exists.
            if has_llm_context(blob):
                candidates = ["openai", "deepseek"]  # common ambiguous cases; still not certain
                return Classification("unknown", "low", "ambiguous_sk_with_llm_context", candidates)
            return Classification("unknown", "low", "ambiguous_sk_no_context", [])
        return Classification(candidates[0], "medium", "ambiguous_sk_with_context", candidates)

    # Context-only classification for non-prefixed secrets (rare/unreliable). Be conservative.
    if has_llm_context(blob):
        # Only classify when name strongly indicates a provider and value looks key-like.
        if len(s) < 20:
            return Classification("unknown", "low", "llm_context_but_too_short", [])
        provider_hints = [
            ("openrouter", "openrouter"),
            ("anthropic", "anthropic"),
            ("claude", "anthropic"),
            ("groq", "groq"),
            ("perplexity", "perplexity"),
            ("mistral", "mistral"),
            ("cohere", "cohere"),
            ("huggingface", "huggingface"),
            ("replicate", "replicate"),
            ("deepseek", "deepseek"),
            ("together", "together"),
            ("fireworks", "fireworks"),
            ("xai", "xai"),
            ("gemini", "google"),
            ("google", "google"),
            ("openai", "openai"),
        ]
        for needle, provider in provider_hints:
            if needle in hint or needle in ctx:
                return Classification(provider, "low", f"context_hint_{needle}", [provider])
    return Classification("unknown", "low", "no_llm_signature", [])

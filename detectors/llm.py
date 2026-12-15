from __future__ import annotations

import re
from typing import Iterable, List, Tuple

from ..reporting.findings import Finding, mask_secret
from .classifier import classify_llm_secret, has_llm_context, is_placeholder
from .patterns import ENV_ASSIGNMENT_RE, LLM_KEY_PATTERNS


def _line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _context_window(text: str, start: int, end: int, radius: int = 100) -> str:
    s = max(0, start - radius)
    e = min(len(text), end + radius)
    snippet = text[s:e].replace('\n', ' ').replace('\r', ' ').strip()
    return snippet[:240]


def detect_llm_candidates(text: str, source_url: str) -> List[Finding]:
    findings: List[Finding] = []
    seen = set()

    # 1) Signature-based patterns
    for provider_hint, pattern in LLM_KEY_PATTERNS:
        for m in pattern.finditer(text):
            secret = m.group(1) if m.groups() else m.group(0)
            if not secret or is_placeholder(secret):
                continue
            ctx = _context_window(text, m.start(), m.end())
            name_hint = _extract_name_hint(text, m.start())
            cls = classify_llm_secret(secret, context=ctx, name_hint=name_hint)
            # Special handling for generic_sk / google
            if provider_hint == 'generic_sk':
                # only accept if classifier returns candidates or llm context
                if not cls.candidates and cls.provider == 'unknown':
                    continue
            if provider_hint == 'google' and not cls.candidates:
                # not an LLM-classified google key; skip here (generic detector may catch)
                continue
            if not cls.candidates and cls.provider == 'unknown':
                continue
            key = (cls.provider or provider_hint, secret, source_url, _line_no(text, m.start()))
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                secret_type='llm_credential_candidate',
                provider=cls.provider if cls.provider != 'unknown' else (provider_hint if provider_hint != 'generic_sk' else 'unknown'),
                confidence=cls.confidence,
                source_url=source_url,
                line_number=_line_no(text, m.start()),
                detection_method=f'pattern:{provider_hint}',
                context=ctx,
                masked_secret=mask_secret(secret),
                secret=secret,
            ))

    # 2) Assignment-based detection (catches JSON/JS/env/config style)
    for m in ENV_ASSIGNMENT_RE.finditer(text):
        name = (m.group(1) or m.group(2) or m.group(3) or '').strip()
        value = (m.group(4) or '').strip()
        if not name or not value:
            continue
        if is_placeholder(value):
            continue
        # avoid obvious non-secret booleans/numbers
        if value.lower() in {'true', 'false', 'null', 'none', 'undefined'}:
            continue
        blob_hint = name
        ctx = _context_window(text, m.start(), m.end())
        if not (has_llm_context(blob_hint) or has_llm_context(ctx)):
            continue
        cls = classify_llm_secret(value, context=ctx, name_hint=name)
        if not cls.candidates:
            # If name strongly suggests LLM key but value is generic, still surface as candidate with unknown provider only when it looks secret-like.
            if has_llm_context(name) and len(value) >= 20 and not value.startswith('AIza'):
                # unknown provider candidate - keep but mark low confidence; no validator candidates except maybe none
                pass
            # Skip to reduce false positives
            if not cls.candidates:
                continue
        key = (cls.provider, value, source_url, _line_no(text, m.start()))
        if key in seen:
            continue
        seen.add(key)
        findings.append(Finding(
            secret_type='llm_credential_candidate',
            provider=cls.provider,
            confidence=cls.confidence,
            source_url=source_url,
            line_number=_line_no(text, m.start()),
            detection_method='assignment:llm_context',
            context=f'{name} = *** | {ctx}'[:240],
            masked_secret=mask_secret(value),
            secret=value,
        ))

    return findings


def _extract_name_hint(text: str, pos: int) -> str:
    # Look backwards for a nearby key/name like OPENAI_API_KEY = "..."
    start = max(0, pos - 120)
    window = text[start:pos]
    # find last identifier-like token before quote/value
    m = list(re.finditer(r'([A-Za-z_][A-Za-z0-9_\-]{2,80})\s*[:=]\s*["\'`]?$', window))
    if m:
        return m[-1].group(1)
    return ''

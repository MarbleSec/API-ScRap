from __future__ import annotations

from typing import List

from ..reporting.findings import Finding, mask_secret
from .classifier import is_placeholder, is_public_identifier
from .patterns import compile_generic_patterns


def _line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def detect_generic_secrets(text: str, source_url: str) -> List[Finding]:
    findings: List[Finding] = []
    seen = set()
    for name, pattern in compile_generic_patterns():
        for m in pattern.finditer(text):
            secret = m.group(1) if m.groups() else m.group(0)
            if not secret:
                continue
            secret = secret.strip()
            if is_placeholder(secret):
                continue
            ctx_start = max(0, m.start() - 60)
            ctx_end = min(len(text), m.end() + 60)
            ctx = text[ctx_start:ctx_end].replace('\n', ' ').strip()[:200]
            if is_public_identifier(secret, ctx):
                # skip obvious public identifiers
                continue
            key = (name, secret, source_url, _line_no(text, m.start()))
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                secret_type='generic_secret_candidate',
                provider=name,
                confidence='medium',
                source_url=source_url,
                line_number=_line_no(text, m.start()),
                detection_method=f'pattern:{name}',
                context=ctx,
                masked_secret=mask_secret(secret),
                secret=secret,
            ))
    return findings

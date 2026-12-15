from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional


def mask_secret(secret: str) -> str:
    s = (secret or "").strip()
    if len(s) <= 12:
        return "*" * len(s)
    return s[:8] + "..." + s[-4:]


@dataclass
class Finding:
    secret_type: str          # 'llm_credential_candidate' | 'generic_secret_candidate' | etc.
    provider: str             # provider name or 'unknown'/'generic'
    confidence: str           # high/medium/low
    source_url: str
    line_number: int
    detection_method: str
    context: str = ""
    masked_secret: str = ""
    secret: str = ""          # actual secret (kept in-memory; never logged)
    validation_status: str = "NOT_VALIDATED"
    validation_detail: str = ""

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "secret_type": self.secret_type,
            "provider": self.provider,
            "confidence": self.confidence,
            "source_url": self.source_url,
            "line_number": self.line_number,
            "detection_method": self.detection_method,
            "context": self.context,
            "masked_secret": self.masked_secret or mask_secret(self.secret),
            "validation_status": self.validation_status,
            "validation_detail": self.validation_detail,
        }

    def identity_key(self) -> tuple:
        # Do not include raw secret in logs; identity used for dedupe in memory.
        return (self.provider, self.secret, self.source_url, self.line_number)

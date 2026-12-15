from __future__ import annotations

from typing import Iterable, Optional

from .base import ValidationResult, ValidationStatus
from .openai import validate as validate_openai
from .anthropic import validate as validate_anthropic
from .google import validate as validate_google
from .groq import validate as validate_groq
from .mistral import validate as validate_mistral
from .other_providers import VALIDATORS as OTHER_VALIDATORS

# Provider validators. Only providers with real endpoints are included.
VALIDATORS = {
    "openai": validate_openai,
    "anthropic": validate_anthropic,
    "google": validate_google,
    "groq": validate_groq,
    "mistral": validate_mistral,
    **OTHER_VALIDATORS,
}

SUPPORTED_PROVIDERS = sorted(VALIDATORS.keys())


def validate_key(provider: str, key: str, timeout: int = 10) -> ValidationResult:
    fn = VALIDATORS.get(provider)
    if not fn:
        return ValidationResult(provider=provider, status=ValidationStatus.UNSUPPORTED,
                                detail="No validator implemented for provider")
    return fn(key, timeout=timeout)


def validate_key_candidates(key: str, providers: Iterable[str], timeout: int = 10) -> ValidationResult:
    """Try providers in order. Return first AUTHENTICATED; otherwise best informative result.

    Priority of non-success results: INVALID > RESTRICTED > RATE_LIMITED > INCONCLUSIVE > NETWORK_ERROR > UNSUPPORTED.
    """
    best: Optional[ValidationResult] = None
    priority = {
        ValidationStatus.AUTHENTICATED: 0,
        ValidationStatus.INVALID: 1,
        ValidationStatus.RESTRICTED: 2,
        ValidationStatus.RATE_LIMITED: 3,
        ValidationStatus.INCONCLUSIVE: 4,
        ValidationStatus.NETWORK_ERROR: 5,
        ValidationStatus.UNSUPPORTED: 6,
    }
    for provider in providers:
        res = validate_key(provider, key, timeout=timeout)
        if res.status == ValidationStatus.AUTHENTICATED:
            return res
        if best is None or priority.get(res.status, 99) < priority.get(best.status, 99):
            best = res
    return best or ValidationResult(provider="unknown", status=ValidationStatus.UNSUPPORTED, detail="No provider candidates")

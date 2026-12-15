from __future__ import annotations

import json

from .base import ValidationResult, ValidationStatus, http_request, result_from_status


def _bearer_get(provider: str, url: str, key: str, timeout: int) -> ValidationResult:
    try:
        status, body, _ = http_request(url, headers={"Authorization": f"Bearer {key}"}, timeout=timeout)
        return result_from_status(provider, status, body)
    except TimeoutError as e:
        return ValidationResult(provider, ValidationStatus.INCONCLUSIVE, f"timeout: {e}")
    except Exception as e:
        return ValidationResult(provider, ValidationStatus.NETWORK_ERROR, f"network error: {e}")


def validate_openrouter(key: str, timeout: int = 10) -> ValidationResult:
    # Official documented endpoint: https://openrouter.ai/docs/api/api-reference/api-keys/get-current-api-key
    return _bearer_get("openrouter", "https://openrouter.ai/api/v1/key", key, timeout)


def validate_perplexity(key: str, timeout: int = 10) -> ValidationResult:
    # Perplexity API validation: no clearly documented read-only key-check endpoint was implemented here.
    # To avoid generating completions/cost, live auth validation is not auto-performed.
    return ValidationResult(
        "perplexity",
        ValidationStatus.UNSUPPORTED,
        "Live validation not implemented (no confirmed read-only auth endpoint; avoiding completion requests)",
    )


def validate_cohere(key: str, timeout: int = 10) -> ValidationResult:
    return _bearer_get("cohere", "https://api.cohere.com/v1/models", key, timeout)


def validate_huggingface(key: str, timeout: int = 10) -> ValidationResult:
    return _bearer_get("huggingface", "https://huggingface.co/api/whoami-v2", key, timeout)


def validate_replicate(key: str, timeout: int = 10) -> ValidationResult:
    # Replicate uses Token auth scheme in docs, but Bearer often works; prefer Token.
    try:
        status, body, _ = http_request(
            "https://api.replicate.com/v1/account",
            headers={"Authorization": f"Token {key}"},
            timeout=timeout,
        )
        if status in (401, 403):
            # fallback to Bearer only to be safe
            status2, body2, _ = http_request(
                "https://api.replicate.com/v1/account",
                headers={"Authorization": f"Bearer {key}"},
                timeout=timeout,
            )
            return result_from_status("replicate", status2, body2)
        return result_from_status("replicate", status, body)
    except TimeoutError as e:
        return ValidationResult("replicate", ValidationStatus.INCONCLUSIVE, f"timeout: {e}")
    except Exception as e:
        return ValidationResult("replicate", ValidationStatus.NETWORK_ERROR, f"network error: {e}")


def validate_deepseek(key: str, timeout: int = 10) -> ValidationResult:
    return _bearer_get("deepseek", "https://api.deepseek.com/models", key, timeout)


def validate_together(key: str, timeout: int = 10) -> ValidationResult:
    return _bearer_get("together", "https://api.together.xyz/v1/models", key, timeout)


def validate_fireworks(key: str, timeout: int = 10) -> ValidationResult:
    # Fireworks has account API; models endpoint also used for OpenAI compat. Use accounts endpoint is not clearly public.
    # Use OpenAI-compatible models endpoint.
    return _bearer_get("fireworks", "https://api.fireworks.ai/inference/v1/models", key, timeout)


def validate_xai(key: str, timeout: int = 10) -> ValidationResult:
    return _bearer_get("xai", "https://api.x.ai/v1/models", key, timeout)


VALIDATORS = {
    "openrouter": validate_openrouter,
    "perplexity": validate_perplexity,
    "cohere": validate_cohere,
    "huggingface": validate_huggingface,
    "replicate": validate_replicate,
    "deepseek": validate_deepseek,
    "together": validate_together,
    "fireworks": validate_fireworks,
    "xai": validate_xai,
}

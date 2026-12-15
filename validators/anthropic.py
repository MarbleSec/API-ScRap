from __future__ import annotations

from .base import ValidationResult, ValidationStatus, http_request, result_from_status


def validate(key: str, timeout: int = 10) -> ValidationResult:
    try:
        status, body, _ = http_request(
            "https://api.anthropic.com/v1/models",
            headers={
                "x-api-key": key,
                "anthropic-version": "2023-06-01",
            },
            timeout=timeout,
        )
        return result_from_status("anthropic", status, body)
    except TimeoutError as e:
        return ValidationResult("anthropic", ValidationStatus.INCONCLUSIVE, f"timeout: {e}")
    except Exception as e:
        return ValidationResult("anthropic", ValidationStatus.NETWORK_ERROR, f"network error: {e}")

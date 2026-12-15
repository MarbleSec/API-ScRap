from __future__ import annotations

from .base import ValidationResult, ValidationStatus, http_request, result_from_status


def validate(key: str, timeout: int = 10) -> ValidationResult:
    try:
        status, body, _ = http_request(
            "https://api.groq.com/openai/v1/models",
            headers={"Authorization": f"Bearer {key}"},
            timeout=timeout,
        )
        return result_from_status("groq", status, body)
    except TimeoutError as e:
        return ValidationResult("groq", ValidationStatus.INCONCLUSIVE, f"timeout: {e}")
    except Exception as e:
        return ValidationResult("groq", ValidationStatus.NETWORK_ERROR, f"network error: {e}")

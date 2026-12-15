from __future__ import annotations

import urllib.parse

from .base import ValidationResult, ValidationStatus, http_request, result_from_status


def validate(key: str, timeout: int = 10) -> ValidationResult:
    # Read-only models list endpoint for Gemini API key.
    url = "https://generativelanguage.googleapis.com/v1beta/models?key=" + urllib.parse.quote(key, safe="")
    try:
        status, body, _ = http_request(url, timeout=timeout)
        # 400 can occur for malformed key; 403 can be restricted/disabled API; map via base but keep detail.
        return result_from_status("google", status, body)
    except TimeoutError as e:
        return ValidationResult("google", ValidationStatus.INCONCLUSIVE, f"timeout: {e}")
    except Exception as e:
        return ValidationResult("google", ValidationStatus.NETWORK_ERROR, f"network error: {e}")

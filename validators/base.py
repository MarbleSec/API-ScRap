from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


class ValidationStatus:
    AUTHENTICATED = "AUTHENTICATED"
    INVALID = "INVALID"
    RESTRICTED = "RESTRICTED"
    RATE_LIMITED = "RATE_LIMITED"
    INCONCLUSIVE = "INCONCLUSIVE"
    NETWORK_ERROR = "NETWORK_ERROR"
    UNSUPPORTED = "UNSUPPORTED"


@dataclass
class ValidationResult:
    provider: str
    status: str
    detail: str
    http_status: Optional[int] = None

    @property
    def valid(self) -> bool:
        return self.status == ValidationStatus.AUTHENTICATED


def _ssl_context() -> ssl.SSLContext:
    # Secure by default: verifies certs and hostnames.
    return ssl.create_default_context()


def http_request(url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None,
                 data: Optional[bytes] = None, timeout: int = 10) -> Tuple[int, str, Dict[str, str]]:
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header('User-Agent', 'apiscrap/2.0')
    req.add_header('Accept', 'application/json, text/plain, */*')
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=_ssl_context())
        try:
            body = resp.read(65536).decode('utf-8', errors='replace')
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return getattr(resp, 'status', resp.getcode()), body, hdrs
        finally:
            try:
                resp.close()
            except Exception:
                pass
    except urllib.error.HTTPError as e:
        try:
            body = e.read(65536).decode('utf-8', errors='replace')
        except Exception:
            body = ''
        hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        return e.code, body, hdrs
    except urllib.error.URLError as e:
        reason = getattr(e, 'reason', e)
        raise ConnectionError(reason) from e
    except TimeoutError as e:
        raise TimeoutError(str(e)) from e


def classify_http_status(status: int, body: str = "") -> str:
    if status == 200:
        return ValidationStatus.AUTHENTICATED
    if status in (401,):
        return ValidationStatus.INVALID
    if status == 403:
        # 403 can mean valid key but restricted scope/IP/project; don't claim invalid.
        return ValidationStatus.RESTRICTED
    if status == 429:
        return ValidationStatus.RATE_LIMITED
    if 500 <= status <= 599:
        return ValidationStatus.INCONCLUSIVE
    if status in (400, 404, 405):
        # ambiguous; could be endpoint/params issue. Treat as inconclusive to avoid false negatives/positives.
        return ValidationStatus.INCONCLUSIVE
    return ValidationStatus.INCONCLUSIVE


def result_from_status(provider: str, status_code: int, body: str = "") -> ValidationResult:
    vstatus = classify_http_status(status_code, body)
    snippet = (body or '').strip().replace('\n', ' ')[:160]
    detail = f"HTTP {status_code}" + (f": {snippet}" if snippet and vstatus != ValidationStatus.AUTHENTICATED else "")
    return ValidationResult(provider=provider, status=vstatus, detail=detail, http_status=status_code)


def safe_json_loads(text: str):
    try:
        return json.loads(text)
    except Exception:
        return None

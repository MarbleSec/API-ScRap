from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

from ..config import DEFAULT_UA
from .scope import ScopeError, ScopePolicy


class FetchError(Exception):
    def __init__(self, kind: str, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.status = status


@dataclass
class FetchResponse:
    url: str
    status: int
    headers: Dict[str, str]
    body: str
    content_type: str = ""
    elapsed_ms: int = 0
    truncated: bool = False


class Fetcher:
    def __init__(self, scope: ScopePolicy, timeout: int = 10, max_bytes: int = 2 * 1024 * 1024,
                 user_agent: str = DEFAULT_UA, retries: int = 2, backoff_base: float = 0.5):
        self.scope = scope
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.user_agent = user_agent or DEFAULT_UA
        self.retries = max(0, retries)
        self.backoff_base = backoff_base
        self._ssl_context = ssl.create_default_context()  # verifies certs + hostnames by default

    def _build_request(self, url: str, method: str = 'GET', headers: Optional[Dict[str, str]] = None,
                       data: Optional[bytes] = None, origin_host: Optional[str] = None) -> urllib.request.Request:
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header('User-Agent', self.user_agent)
        req.add_header('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8')
        req.add_header('Accept-Encoding', 'identity')
        req_host = (urllib.parse.urlsplit(url).hostname or '').lower()
        for k, v in (headers or {}).items():
            # Sensitive headers are only sent to same-origin host as the initial request.
            if k.lower() in ('cookie', 'authorization'):
                if origin_host and req_host != origin_host.lower():
                    continue
            req.add_header(k, v)
        return req

    def fetch(self, url: str, method: str = 'GET', headers: Optional[Dict[str, str]] = None,
              data: Optional[bytes] = None, allow_redirects: bool = True,
              max_redirects: int = 5) -> FetchResponse:
        try:
            current = self.scope.validate_url(url)
        except ScopeError as e:
            raise FetchError('scope_error', str(e)) from e
        origin_host = (urllib.parse.urlsplit(current).hostname or '').lower()
        redirects = 0
        attempt = 0
        while True:
            attempt += 1
            start = time.time()
            req = self._build_request(current, method=method, headers=headers, data=data, origin_host=origin_host)
            try:
                # Manual redirect handling to enforce scope on each hop.
                opener = urllib.request.build_opener(
                    urllib.request.HTTPSHandler(context=self._ssl_context),
                    urllib.request.HTTPHandler(),
                    _NoRedirectHandler(),
                )
                resp = opener.open(req, timeout=self.timeout)
                try:
                    status = getattr(resp, 'status', resp.getcode())
                    hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    # redirect?
                    if allow_redirects and status in (301, 302, 303, 307, 308):
                        location = hdrs.get('location')
                        if not location:
                            raise FetchError('redirect_error', f'Redirect {status} missing Location header', status=status)
                        redirects += 1
                        if redirects > max_redirects:
                            raise FetchError('redirect_error', f'Too many redirects (>{max_redirects})', status=status)
                        current = self.scope.validate_redirect(current, location)
                        # 303/301/302 -> GET for subsequent (standard behavior simplification)
                        if status in (301, 302, 303):
                            method = 'GET'
                            data = None
                        attempt = 0
                        continue
                    body, truncated = self._read_body(resp)
                    ct = (hdrs.get('content-type') or '').split(';', 1)[0].strip().lower()
                    charset = _charset_from_content_type(hdrs.get('content-type') or '') or 'utf-8'
                    text = self._decode(body, charset)
                    elapsed_ms = int((time.time() - start) * 1000)
                    return FetchResponse(url=current, status=status, headers=hdrs, body=text,
                                         content_type=ct, elapsed_ms=elapsed_ms, truncated=truncated)
                finally:
                    try:
                        resp.close()
                    except Exception:
                        pass
            except ScopeError as e:
                raise FetchError('scope_error', str(e)) from e
            except urllib.error.HTTPError as e:
                # HTTPError can also be redirect-like; handle manually
                status = e.code
                hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                if allow_redirects and status in (301, 302, 303, 307, 308):
                    location = hdrs.get('location')
                    if not location:
                        raise FetchError('redirect_error', f'Redirect {status} missing Location header', status=status)
                    redirects += 1
                    if redirects > max_redirects:
                        raise FetchError('redirect_error', f'Too many redirects (>{max_redirects})', status=status)
                    try:
                        current = self.scope.validate_redirect(current, location)
                    except ScopeError as se:
                        raise FetchError('scope_error', str(se)) from se
                    if status in (301, 302, 303):
                        method = 'GET'
                        data = None
                    attempt = 0
                    continue
                body = b''
                try:
                    body = e.read(self.max_bytes + 1) or b''
                except Exception:
                    body = b''
                truncated = len(body) > self.max_bytes
                if truncated:
                    body = body[:self.max_bytes]
                text = self._decode(body, _charset_from_content_type(hdrs.get('content-type', '')) or 'utf-8')
                ct = (hdrs.get('content-type') or '').split(';', 1)[0].strip().lower()
                elapsed_ms = int((time.time() - start) * 1000)
                return FetchResponse(url=current, status=status, headers=hdrs, body=text,
                                     content_type=ct, elapsed_ms=elapsed_ms, truncated=truncated)
            except urllib.error.URLError as e:
                reason = getattr(e, 'reason', e)
                if isinstance(reason, ssl.SSLCertVerificationError):
                    raise FetchError('tls_error', f'TLS certificate verification failed: {reason}') from e
                if isinstance(reason, ssl.SSLError):
                    raise FetchError('tls_error', f'TLS error: {reason}') from e
                # retry transient network errors
                if attempt <= self.retries and _is_transient_reason(reason):
                    time.sleep(self.backoff_base * (2 ** (attempt - 1)))
                    continue
                raise FetchError('network_error', f'Network error: {reason}') from e
            except TimeoutError as e:
                if attempt <= self.retries:
                    time.sleep(self.backoff_base * (2 ** (attempt - 1)))
                    continue
                raise FetchError('timeout', f'Timeout after {self.timeout}s') from e
            except OSError as e:
                if attempt <= self.retries:
                    time.sleep(self.backoff_base * (2 ** (attempt - 1)))
                    continue
                raise FetchError('network_error', f'Network/OS error: {e}') from e

    def _read_body(self, resp) -> Tuple[bytes, bool]:
        chunks = []
        total = 0
        truncated = False
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > self.max_bytes:
                truncated = True
                # keep only up to max_bytes
                overflow = total - self.max_bytes
                if overflow > 0:
                    chunks[-1] = chunks[-1][:-overflow]
                break
        return b''.join(chunks), truncated

    @staticmethod
    def _decode(body: bytes, charset: str) -> str:
        try:
            return body.decode(charset, errors='replace')
        except (LookupError, UnicodeDecodeError):
            return body.decode('utf-8', errors='replace')


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _charset_from_content_type(content_type: str) -> Optional[str]:
    # very small parser
    if not content_type:
        return None
    parts = content_type.split(';')
    for part in parts[1:]:
        part = part.strip()
        if part.lower().startswith('charset='):
            val = part.split('=', 1)[1].strip().strip('"\'')
            return val or None
    return None


def _is_transient_reason(reason) -> bool:
    msg = str(reason).lower()
    transient = ['temporar', 'timeout', 'timed out', 'connection reset', 'connection refused',
                 'name or service not known', 'try again', 'network is unreachable']
    # DNS temporary failure can be transient; we retry selectively
    return any(t in msg for t in transient)

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Iterable, List, Optional, Set
from urllib.parse import urlsplit, urlunsplit


class ScopeError(ValueError):
    pass


def _normalize_host(host: str) -> str:
    host = (host or "").strip().lower().rstrip('.')
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    return host


def _host_matches(host: str, pattern: str) -> bool:
    host = _normalize_host(host)
    pattern = _normalize_host(pattern)
    if not host or not pattern:
        return False
    if pattern.startswith('*.'):
        suffix = pattern[2:]
        return host == suffix or host.endswith('.' + suffix)
    return host == pattern


@dataclass
class ScopePolicy:
    allowed_hosts: List[str]
    allow_private_networks: bool = False
    max_url_length: int = 2048

    @classmethod
    def from_lines(cls, lines: Iterable[str], **kwargs) -> "ScopePolicy":
        hosts: List[str] = []
        for line in lines:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            # allow URL or bare host
            if '://' in line:
                parsed = urlsplit(line)
                host = _normalize_host(parsed.hostname or '')
            else:
                host = _normalize_host(line.split('/')[0].split(':')[0])
            if host:
                hosts.append(host)
        # dedupe preserve order
        seen: Set[str] = set()
        uniq = []
        for h in hosts:
            if h not in seen:
                seen.add(h)
                uniq.append(h)
        return cls(allowed_hosts=uniq, **kwargs)

    def is_host_allowed(self, host: str) -> bool:
        host = _normalize_host(host)
        return any(_host_matches(host, p) for p in self.allowed_hosts)

    def _resolve_ips(self, hostname: str) -> List[ipaddress._BaseAddress]:
        ips: List[ipaddress._BaseAddress] = []
        try:
            infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror as e:
            raise ScopeError(f"DNS resolution failed for {hostname}: {e}") from e
        for info in infos:
            sockaddr = info[4]
            ip_str = sockaddr[0]
            try:
                ips.append(ipaddress.ip_address(ip_str))
            except ValueError:
                continue
        # dedupe
        uniq = []
        seen = set()
        for ip in ips:
            s = str(ip)
            if s not in seen:
                seen.add(s)
                uniq.append(ip)
        return uniq

    def _is_forbidden_ip(self, ip: ipaddress._BaseAddress) -> bool:
        if self.allow_private_networks:
            # Even in internal mode, block unspecified/multicast where inappropriate? keep minimal.
            return ip.is_multicast or ip.is_unspecified
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )

    def validate_url(self, url: str, source_url: Optional[str] = None) -> str:
        if not isinstance(url, str) or not url.strip():
            raise ScopeError("URL is empty")
        url = url.strip()
        if len(url) > self.max_url_length:
            raise ScopeError(f"URL exceeds max length ({self.max_url_length})")
        try:
            parts = urlsplit(url)
        except ValueError as e:
            raise ScopeError(f"Malformed URL: {e}") from e
        scheme = (parts.scheme or '').lower()
        if scheme not in ('http', 'https'):
            raise ScopeError(f"Unsupported URL scheme: {parts.scheme!r}")
        if not parts.hostname:
            raise ScopeError("URL missing hostname")
        hostname = _normalize_host(parts.hostname)
        if parts.username or parts.password:
            raise ScopeError("URLs with embedded credentials are not allowed")
        # Disallow weird ports? allow any explicit port but still validate host/IP.
        if not self.allowed_hosts:
            raise ScopeError("No authorized scope configured (allowed host list is empty)")
        if not self.is_host_allowed(hostname):
            raise ScopeError(f"Host not in authorized scope: {hostname}")
        # IP literal check
        try:
            ip = ipaddress.ip_address(hostname)
            ips = [ip]
        except ValueError:
            ips = self._resolve_ips(hostname)
        if not ips:
            raise ScopeError(f"No DNS records for {hostname}")
        for ip in ips:
            if self._is_forbidden_ip(ip):
                raise ScopeError(f"Resolved IP not allowed for {hostname}: {ip}")
        # normalize: strip fragment
        normalized = urlunsplit((scheme, parts.netloc, parts.path or '/', parts.query, ''))
        return normalized

    def validate_redirect(self, current_url: str, location: str) -> str:
        # Resolve relative redirects against current URL
        current = urlsplit(current_url)
        try:
            target = urlsplit(location)
        except ValueError as e:
            raise ScopeError(f"Malformed redirect URL: {e}") from e
        if not target.scheme:
            # relative
            # manual join to avoid importing urllib.parse.urljoin quirks
            from urllib.parse import urljoin
            location = urljoin(current_url, location)
        return self.validate_url(location, source_url=current_url)

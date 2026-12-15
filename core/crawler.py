from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Iterable, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit

from .scope import ScopePolicy


ASSET_EXTENSIONS = (
    '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.json', '.css', '.map', '.html', '.htm', '.txt', '.yaml', '.yml', '.env'
)

SKIP_EXTENSIONS = (
    '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.avif', '.woff', '.woff2', '.ttf', '.eot', '.mp4', '.mp3', '.webm', '.pdf', '.zip', '.gz'
)


class _AssetHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.refs: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr = {k.lower(): (v or '') for k, v in attrs}
        tag = tag.lower()
        if tag == 'script':
            src = attr.get('src')
            if src:
                self.refs.append(src)
            # inline modulepreload etc not needed
        elif tag == 'link':
            href = attr.get('href')
            rel = (attr.get('rel') or '').lower()
            as_attr = (attr.get('as') or '').lower()
            if href and ('stylesheet' in rel or as_attr in ('script', 'fetch', 'style') or rel in ('modulepreload', 'preload', 'manifest')):
                self.refs.append(href)
        elif tag in ('a', 'iframe', 'frame'):
            # do not crawl navigation broadly; but may include .js/.json links
            href = attr.get('href') or attr.get('src')
            if href:
                self.refs.append(href)
        elif tag in ('source', 'img'):
            # only include if obvious asset-like (e.g. source map manifests unlikely)
            src = attr.get('src')
            if src and _looks_like_asset(src):
                self.refs.append(src)
        # meta tags sometimes contain config URLs; ignore to avoid scope creep


def _looks_like_asset(url: str) -> bool:
    path = urlsplit(url).path.lower()
    if any(path.endswith(ext) for ext in SKIP_EXTENSIONS):
        return False
    if any(path.endswith(ext) for ext in ASSET_EXTENSIONS):
        return True
    # common JS bundle patterns
    if '/assets/' in path or '/static/' in path or '/_next/' in path or '/build/' in path:
        return not any(path.endswith(ext) for ext in SKIP_EXTENSIONS)
    return False


def extract_asset_refs(html: str, base_url: str) -> List[str]:
    parser = _AssetHTMLParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        # best-effort on malformed HTML
        pass
    out: List[str] = []
    seen: Set[str] = set()
    for ref in parser.refs:
        ref = (ref or '').strip()
        if not ref or ref.startswith(('data:', 'javascript:', 'mailto:', 'tel:', '#')):
            continue
        abs_url = urljoin(base_url, ref)
        abs_url = urlsplit(abs_url)._replace(fragment='').geturl()
        if abs_url not in seen:
            seen.add(abs_url)
            out.append(abs_url)
    return out


def extract_sourcemap_ref(js_text: str, js_url: str) -> Optional[str]:
    # Look for sourceMappingURL comment near end.
    tail = js_text[-4096:] if len(js_text) > 4096 else js_text
    # JS/CSS style //# sourceMappingURL=...
    import re
    m = None
    for match in re.finditer(r'(?://#|/\*#)\s*sourceMappingURL\s*=\s*([^\s\*]+)', tail, re.IGNORECASE):
        m = match
    if not m:
        return None
    ref = m.group(1).strip()
    if not ref or ref.startswith('data:'):
        return None
    return urlsplit(urljoin(js_url, ref))._replace(fragment='').geturl()


def same_origin(url: str, other: str) -> bool:
    a, b = urlsplit(url), urlsplit(other)
    return (a.scheme.lower(), a.hostname.lower() if a.hostname else '', a.port) == (
        b.scheme.lower(), b.hostname.lower() if b.hostname else '', b.port)


def discover_assets(seed_urls: Iterable[str], scope: ScopePolicy, fetcher, max_depth: int = 1,
                    max_assets: int = 200, include_source_maps: bool = False) -> List[str]:
    """Discover same-origin assets from seed HTML pages. Returns scoped URLs to scan."""
    discovered: List[str] = []
    seen: Set[str] = set()
    queue = deque()
    for u in seed_urls:
        try:
            nu = scope.validate_url(u)
        except Exception:
            continue
        if nu not in seen:
            seen.add(nu)
            discovered.append(nu)
            queue.append((nu, 0))

    # Also include seed URLs themselves
    while queue and len(discovered) < max_assets:
        url, depth = queue.popleft()
        if depth >= max_depth:
            continue
        try:
            resp = fetcher.fetch(url)
        except Exception:
            continue
        if resp.status >= 400 or not resp.body:
            continue
        ct = (resp.content_type or '').lower()
        is_html = 'html' in ct or resp.body.lstrip().lower().startswith(('<!doctype html', '<html'))
        is_js = ct in ('application/javascript', 'text/javascript', 'application/x-javascript') or urlsplit(url).path.lower().endswith(('.js', '.mjs', '.cjs'))
        refs: List[str] = []
        if is_html:
            refs = extract_asset_refs(resp.body, resp.url)
        if include_source_maps and is_js:
            sm = extract_sourcemap_ref(resp.body, resp.url)
            if sm:
                refs.append(sm)
        for ref in refs:
            if len(discovered) >= max_assets:
                break
            try:
                ref_norm = scope.validate_url(ref)
            except Exception:
                continue
            # stay same-origin by default for discovery
            if not same_origin(url, ref_norm):
                continue
            if not _looks_like_asset(ref_norm) and not (is_html or is_js):
                continue
            if ref_norm in seen:
                continue
            seen.add(ref_norm)
            discovered.append(ref_norm)
            # only crawl deeper from HTML pages
            path = urlsplit(ref_norm).path.lower()
            if is_html and (path.endswith(('.html', '.htm', '/')) or ('.' not in path.split('/')[-1])):
                queue.append((ref_norm, depth + 1))
    return discovered[:max_assets]

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..config import ScanConfig
from ..detectors.generic import detect_generic_secrets
from ..detectors.llm import detect_llm_candidates
from ..detectors.classifier import classify_llm_secret
from ..reporting.findings import Finding
from ..reporting.output import FindingsWriter, write_generic_findings_jsonl
from ..validators import ValidationStatus, validate_key, validate_key_candidates
from .crawler import discover_assets
from .fetcher import FetchError, Fetcher
from .scope import ScopeError, ScopePolicy


@dataclass
class ScanStats:
    urls_supplied: int = 0
    urls_scanned: int = 0
    assets_discovered: int = 0
    assets_scanned: int = 0
    generic_candidates: int = 0
    llm_candidates: int = 0
    authenticated_credentials: int = 0
    invalid_credentials: int = 0
    restricted_credentials: int = 0
    inconclusive_validations: int = 0
    errors: int = 0


class RateLimiter:
    def __init__(self, per_host_rps: float):
        self.per_host_rps = max(0.1, float(per_host_rps))
        self.min_interval = 1.0 / self.per_host_rps
        self._lock = threading.Lock()
        self._next: Dict[str, float] = {}

    def wait(self, host: str) -> None:
        with self._lock:
            now = time.monotonic()
            due = self._next.get(host, now)
            if due > now:
                sleep_for = due - now
            else:
                sleep_for = 0.0
            self._next[host] = max(now, due) + self.min_interval
        if sleep_for > 0:
            time.sleep(sleep_for)


class Scanner:
    def __init__(self, config: ScanConfig):
        self.config = config
        self.scope = ScopePolicy.from_lines(config.scope_hosts, allow_private_networks=config.allow_private_networks,
                                            max_url_length=config.max_url_length)
        self.fetcher = Fetcher(self.scope, timeout=config.timeout, max_bytes=config.max_response_bytes,
                               user_agent=config.user_agent, retries=config.retries)
        self.stats = ScanStats()
        self._lock = threading.Lock()
        self._seen_llm: set = set()
        self._seen_generic: set = set()
        self._rate = RateLimiter(config.per_host_rps)
        self._generic_findings: List[Finding] = []
        self._llm_writer: Optional[FindingsWriter] = None
        self._extra_regex = None
        if config.extra_regex:
            self._extra_regex = re.compile(config.extra_regex)

    def _log(self, msg: str) -> None:
        with self._lock:
            print(msg, flush=True)

    def _vlog(self, msg: str) -> None:
        if self.config.verbose:
            self._log(msg)

    def _host_of(self, url: str) -> str:
        try:
            from urllib.parse import urlsplit
            return (urlsplit(url).hostname or '').lower()
        except Exception:
            return ''

    def _record_generic(self, finding: Finding) -> None:
        key = (finding.provider, finding.secret, finding.source_url, finding.line_number)
        with self._lock:
            if key in self._seen_generic:
                return
            self._seen_generic.add(key)
            self.stats.generic_candidates += 1
            self._generic_findings.append(finding)

    def _record_llm_candidate(self) -> None:
        with self._lock:
            self.stats.llm_candidates += 1

    def _update_validation_stats(self, status: str) -> None:
        with self._lock:
            if status == ValidationStatus.AUTHENTICATED:
                self.stats.authenticated_credentials += 1
            elif status == ValidationStatus.INVALID:
                self.stats.invalid_credentials += 1
            elif status == ValidationStatus.RESTRICTED:
                self.stats.restricted_credentials += 1
            elif status in (ValidationStatus.RATE_LIMITED, ValidationStatus.INCONCLUSIVE, ValidationStatus.NETWORK_ERROR, ValidationStatus.UNSUPPORTED):
                self.stats.inconclusive_validations += 1
            else:
                self.stats.inconclusive_validations += 1

    def _write_valid_llm(self, finding: Finding) -> None:
        if not self._llm_writer:
            self._llm_writer = FindingsWriter(self.config.output, overwrite=self.config.overwrite, append=self.config.append)
            self._llm_writer.prepare()
        self._llm_writer.append_finding(finding)

    def _scan_text(self, url: str, text: str) -> None:
        # Generic findings
        for f in detect_generic_secrets(text, url):
            self._record_generic(f)
            if self.config.show_generic:
                self._log(f"[GENERIC] {f.provider} {f.source_url}:{f.line_number} {f.masked_secret}")

        # Extra user regex (generic)
        if self._extra_regex:
            for m in self._extra_regex.finditer(text):
                secret = m.group(0)
                line = text.count('\n', 0, m.start()) + 1
                f = Finding(
                    secret_type='generic_secret_candidate', provider='custom-regex', confidence='low',
                    source_url=url, line_number=line, detection_method='custom-regex',
                    context=text[max(0, m.start()-40):m.end()+40].replace('\n', ' ')[:160],
                    masked_secret=secret[:6] + '...' + secret[-4:] if len(secret) > 12 else '*'*len(secret),
                    secret=secret,
                )
                self._record_generic(f)
                if self.config.show_generic:
                    self._log(f"[GENERIC] custom-regex {url}:{line} {f.masked_secret}")

        # LLM findings
        for f in detect_llm_candidates(text, url):
            dedupe = (f.provider, f.secret)
            with self._lock:
                if dedupe in self._seen_llm:
                    continue
                self._seen_llm.add(dedupe)
            self._record_llm_candidate()

            cls = classify_llm_secret(f.secret, context=f.context)
            candidates = cls.candidates
            if not candidates and f.provider != 'unknown':
                candidates = [f.provider]
            if not candidates:
                # no safe provider to validate against
                f.validation_status = ValidationStatus.UNSUPPORTED
                f.validation_detail = 'No supported provider classification for validation'
                self._update_validation_stats(f.validation_status)
                self._vlog(f"[LLM] unsupported {url}:{f.line_number} {f.masked_secret}")
                continue

            if not self.config.validate:
                f.validation_status = 'DETECTED_NOT_VALIDATED'
                f.validation_detail = 'Live validation disabled (use --validate to authenticate)'
                self._vlog(f"[LLM] detected (not validated) {candidates[0]} {url}:{f.line_number} {f.masked_secret}")
                continue

            result = validate_key_candidates(f.secret, candidates, timeout=self.config.validate_timeout)
            f.provider = result.provider if result.provider else f.provider
            f.validation_status = result.status
            f.validation_detail = result.detail
            self._update_validation_stats(result.status)

            if result.status == ValidationStatus.AUTHENTICATED:
                with self._lock:
                    self._write_valid_llm(f)
                self._log(f"[VALID] {f.provider} {url}:{f.line_number} {f.masked_secret} ({result.detail})")
            elif result.status in (ValidationStatus.INVALID,):
                self._vlog(f"[INVALID] {f.provider} {url}:{f.line_number} {f.masked_secret} ({result.detail})")
            elif result.status == ValidationStatus.RESTRICTED:
                self._log(f"[RESTRICTED] {f.provider} {url}:{f.line_number} {f.masked_secret} ({result.detail})")
            else:
                self._log(f"[INCONCLUSIVE] {f.provider} {url}:{f.line_number} {f.masked_secret} ({result.status}: {result.detail})")

    def scan_url(self, url: str) -> None:
        host = self._host_of(url)
        self._rate.wait(host)
        try:
            resp = self.fetcher.fetch(url, headers={"Cookie": self.config.cookie} if self.config.cookie else None)
        except (FetchError, ScopeError) as e:
            with self._lock:
                self.stats.errors += 1
            self._log(f"[ERROR] {url} ({getattr(e, 'kind', 'error')}): {e}")
            return
        except Exception as e:
            with self._lock:
                self.stats.errors += 1
            self._log(f"[ERROR] {url}: {e}")
            return
        finally:
            with self._lock:
                self.stats.urls_scanned += 1
                self.stats.assets_scanned += 1

        if resp.status >= 400:
            self._vlog(f"[HTTP {resp.status}] {resp.url}")
            return
        if resp.truncated:
            self._vlog(f"[WARN] truncated response {resp.url} ({self.config.max_response_bytes} bytes limit)")
        self._scan_text(resp.url, resp.body)

    def run(self) -> ScanStats:
        # Pre-validate URLs and scope
        if not self.config.scope_hosts:
            raise ScopeError("At least one authorized scope host is required (--scope or --scope-file)")
        scoped_urls: List[str] = []
        for u in self.config.urls:
            try:
                scoped_urls.append(self.scope.validate_url(u))
            except ScopeError as e:
                raise
        # dedupe
        seen = set()
        uniq_urls = []
        for u in scoped_urls:
            if u not in seen:
                seen.add(u)
                uniq_urls.append(u)
        self.stats.urls_supplied = len(self.config.urls)

        targets = uniq_urls
        if self.config.discover_assets:
            self._log(f"[*] Discovering same-origin assets (max_depth={self.config.max_depth}, max_assets={self.config.max_assets})...")
            targets = discover_assets(
                uniq_urls, self.scope, self.fetcher,
                max_depth=self.config.max_depth,
                max_assets=self.config.max_assets,
                include_source_maps=self.config.include_source_maps,
            )
            self.stats.assets_discovered = len(targets)
        else:
            self.stats.assets_discovered = len(targets)

        # Prepare output writer early to fail fast on bad path/permissions.
        if self.config.validate:
            self._llm_writer = FindingsWriter(self.config.output, overwrite=self.config.overwrite, append=self.config.append)
            self._llm_writer.prepare()

        workers = max(1, min(self.config.threads, len(targets) or 1))
        self._log(f"[*] Scanning {len(targets)} target(s) with {workers} thread(s)...")
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = [ex.submit(self.scan_url, url) for url in targets]
            for fut in as_completed(futures):
                try:
                    fut.result()
                except Exception as e:
                    with self._lock:
                        self.stats.errors += 1
                    self._log(f"[ERROR] worker failure: {e}")

        # Save generic findings
        if self.config.generic_output or self.config.all_output:
            out = self.config.generic_output or self.config.all_output
            try:
                write_generic_findings_jsonl(out, self._generic_findings, overwrite=self.config.overwrite, append=self.config.append)
                self._log(f"[*] Generic findings saved to {out}")
            except Exception as e:
                self._log(f"[ERROR] failed writing generic findings: {e}")

        return self.stats

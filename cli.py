from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from .config import DEFAULT_UA, ScanConfig
from .core.scanner import Scanner
from .core.scope import ScopeError


BANNER = r"""APISCRAP V2
Authorized LLM credential exposure scanner
"""


def _load_lines_file(path: str) -> List[str]:
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return [line.rstrip('\n') for line in f]
    except OSError as e:
        raise SystemExit(f"cannot read {path}: {e}")


def load_urls(args: argparse.Namespace) -> List[str]:
    urls: List[str] = list(args.urls or [])
    if args.file:
        for line in _load_lines_file(args.file):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            urls.append(line)
    # dedupe preserve order
    out: List[str] = []
    seen = set()
    for u in urls:
        u = u.strip()
        if not u or u in seen:
            continue
        seen.add(u)
        out.append(u)
    return out


def load_scope_hosts(args: argparse.Namespace) -> List[str]:
    hosts: List[str] = []
    for h in (args.scope or []):
        h = h.strip()
        if h:
            hosts.append(h)
    if args.scope_file:
        for line in _load_lines_file(args.scope_file):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            hosts.append(line)
    # dedupe
    out = []
    seen = set()
    for h in hosts:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='apiscrap',
        description='Scan authorized website assets for exposed secrets and validate LLM API keys.',
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument('urls', nargs='*', help='Target URLs to scan (must be in authorized scope)')
    p.add_argument('-f', '--file', help='File with one URL per line')
    p.add_argument('--scope', action='append', default=[], help='Authorized host/domain (repeatable). Supports example.com or *.example.com')
    p.add_argument('--scope-file', help='File with authorized hosts/domains (one per line)')
    p.add_argument('-t', '--threads', type=int, default=10, help='Number of worker threads')
    p.add_argument('-T', '--timeout', type=int, default=10, help='HTTP request timeout (seconds)')
    p.add_argument('--validate-timeout', type=int, default=10, help='Timeout for provider validation requests (seconds)')
    p.add_argument('-u', '--ua', default=DEFAULT_UA, help='User-Agent header')
    p.add_argument('-c', '--cookie', default='', help='Cookie header (sent only to in-scope requests)')
    p.add_argument('-r', '--regex', default='', help='Extra regex for generic secret scanning')
    p.add_argument('-o', '--output', default='found_llm_keys.txt', help='Output file for authenticated LLM keys (plaintext as requested)')
    p.add_argument('--generic-output', default='found_generic_secrets.jsonl', help='Output file for generic candidate findings (JSONL, masked)')
    p.add_argument('--all-output', default='', help=argparse.SUPPRESS)  # backward compat
    p.add_argument('-v', '--verbose', action='store_true', help='Verbose logging')
    p.add_argument('--show-generic', action='store_true', help='Print generic candidate findings to console (masked)')
    p.add_argument('--validate', action='store_true', help='Enable live provider validation (opt-in). Without this, keys are only detected.')
    p.add_argument('--discover-assets', action='store_true', help='Discover same-origin assets from HTML pages (bounded)')
    p.add_argument('--max-depth', type=int, default=1, help='Max HTML discovery depth when --discover-assets is enabled')
    p.add_argument('--max-assets', type=int, default=200, help='Max discovered/scanned assets total')
    p.add_argument('--max-response-bytes', type=int, default=2 * 1024 * 1024, help='Max response size per request in bytes')
    p.add_argument('--max-url-length', type=int, default=2048, help='Max URL length')
    p.add_argument('--per-host-rps', type=float, default=5.0, help='Per-host request rate limit (requests/second)')
    p.add_argument('--retries', type=int, default=2, help='Retries for transient network errors')
    p.add_argument('--overwrite', action='store_true', help='Overwrite existing output files explicitly')
    p.add_argument('--append', action='store_true', help='Append to existing output files explicitly')
    p.add_argument('--allow-private-networks', action='store_true', help='Allow private/loopback/link-local targets (only for explicitly authorized internal assessments)')
    p.add_argument('--include-source-maps', action='store_true', help='Fetch and scan sourceMappingURL targets when in scope and same-origin')
    return p


def validate_args(args: argparse.Namespace) -> None:
    if args.threads < 1 or args.threads > 100:
        raise SystemExit('--threads must be between 1 and 100')
    if args.timeout < 1 or args.timeout > 120:
        raise SystemExit('--timeout must be between 1 and 120')
    if args.validate_timeout < 1 or args.validate_timeout > 120:
        raise SystemExit('--validate-timeout must be between 1 and 120')
    if args.max_depth < 0 or args.max_depth > 5:
        raise SystemExit('--max-depth must be between 0 and 5')
    if args.max_assets < 1 or args.max_assets > 5000:
        raise SystemExit('--max-assets must be between 1 and 5000')
    if args.max_response_bytes < 1024 or args.max_response_bytes > 50 * 1024 * 1024:
        raise SystemExit('--max-response-bytes must be between 1024 and 52428800')
    if args.max_url_length < 32 or args.max_url_length > 8192:
        raise SystemExit('--max-url-length must be between 32 and 8192')
    if args.per_host_rps <= 0 or args.per_host_rps > 100:
        raise SystemExit('--per-host-rps must be > 0 and <= 100')
    if args.retries < 0 or args.retries > 10:
        raise SystemExit('--retries must be between 0 and 10')
    if args.overwrite and args.append:
        raise SystemExit('Use only one of --overwrite or --append')


def main(argv: Optional[List[str]] = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    print(BANNER)
    validate_args(args)

    urls = load_urls(args)
    scope_hosts = load_scope_hosts(args)

    if not urls:
        parser.error('No URLs provided. Pass URLs as arguments or use -f file.txt')
    if not scope_hosts:
        parser.error('Authorized scope is required. Use --scope or --scope-file (this tool refuses unscoped scans).')

    config = ScanConfig(
        urls=urls,
        scope_hosts=scope_hosts,
        threads=args.threads,
        timeout=args.timeout,
        validate_timeout=args.validate_timeout,
        user_agent=args.ua,
        cookie=args.cookie,
        extra_regex=args.regex,
        output=args.output,
        generic_output=args.generic_output,
        all_output=args.all_output,
        verbose=args.verbose,
        show_generic=args.show_generic,
        validate=args.validate,
        discover_assets=args.discover_assets,
        max_depth=args.max_depth,
        max_assets=args.max_assets,
        max_response_bytes=args.max_response_bytes,
        max_url_length=args.max_url_length,
        per_host_rps=args.per_host_rps,
        retries=args.retries,
        overwrite=args.overwrite,
        append=args.append,
        allow_private_networks=args.allow_private_networks,
        include_source_maps=args.include_source_maps,
    )

    scanner = Scanner(config)
    try:
        stats = scanner.run()
    except ScopeError as e:
        print(f"[SCOPE ERROR] {e}", file=sys.stderr)
        raise SystemExit(2)
    except FileExistsError as e:
        print(f"[OUTPUT ERROR] {e}", file=sys.stderr)
        raise SystemExit(2)
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user", file=sys.stderr)
        raise SystemExit(130)

    print("")
    print("Scan completed.")
    print(f"URLs supplied: {stats.urls_supplied}")
    print(f"URLs scanned: {stats.urls_scanned}")
    print(f"Assets discovered: {stats.assets_discovered}")
    print(f"Assets scanned: {stats.assets_scanned}")
    print(f"Generic candidates: {stats.generic_candidates}")
    print(f"LLM candidates: {stats.llm_candidates}")
    print(f"Authenticated credentials: {stats.authenticated_credentials}")
    print(f"Invalid credentials: {stats.invalid_credentials}")
    print(f"Restricted credentials: {stats.restricted_credentials}")
    print(f"Inconclusive validations: {stats.inconclusive_validations}")
    print(f"Errors: {stats.errors}")
    print("")
    if config.validate:
        print(f"Authenticated LLM keys (plaintext) saved to: {config.output}")
    else:
        print("Validation disabled. No keys were authenticated or saved. Re-run with --validate for live checks.")
    generic_out = config.generic_output or config.all_output
    if generic_out:
        print(f"Generic candidate findings (masked JSONL) saved to: {generic_out}")


if __name__ == '__main__':
    main()

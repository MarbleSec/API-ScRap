from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional


DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
)


@dataclass
class ScanConfig:
    urls: List[str] = field(default_factory=list)
    scope_hosts: List[str] = field(default_factory=list)
    threads: int = 10
    timeout: int = 10
    validate_timeout: int = 10
    user_agent: str = DEFAULT_UA
    cookie: str = ""
    extra_regex: str = ""
    output: str = "found_llm_keys.txt"
    generic_output: str = "found_generic_secrets.txt"
    all_output: str = ""  # backward-compatible alias
    verbose: bool = False
    show_generic: bool = False
    validate: bool = False
    discover_assets: bool = False
    max_depth: int = 1
    max_assets: int = 200
    max_response_bytes: int = 2 * 1024 * 1024
    max_url_length: int = 2048
    per_host_rps: float = 5.0
    retries: int = 2
    overwrite: bool = False
    append: bool = False
    allow_private_networks: bool = False
    include_source_maps: bool = False

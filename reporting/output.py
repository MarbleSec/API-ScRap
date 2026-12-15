from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from typing import Iterable, List, Optional

from .findings import Finding, mask_secret


def ensure_private_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        # Best effort (e.g., non-POSIX or restrictive FS)
        pass


def _set_private_file_mode(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_private_file(path: str) -> None:
    if os.path.exists(path):
        _set_private_file_mode(path)
        return
    # create atomically with restrictive mode
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8'):
        pass


def write_text_atomic(path: str, content: str, overwrite: bool = False) -> None:
    directory = os.path.dirname(path) or '.'
    ensure_private_dir(directory)
    if os.path.exists(path) and not overwrite:
        raise FileExistsError(f"Output file already exists: {path}")
    fd, tmp = tempfile.mkstemp(prefix='.tmp-apiscrap-', dir=directory)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(content)
        _set_private_file_mode(tmp)
        os.replace(tmp, path)
        _set_private_file_mode(path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def append_lines_atomic_safe(path: str, lines: Iterable[str]) -> None:
    """Append lines by read+write temp+replace to avoid partial writes.

    Not a concurrent multi-process lock, but safe for this process's single-writer model.
    """
    directory = os.path.dirname(path) or '.'
    ensure_private_dir(directory)
    existing = ''
    if os.path.exists(path):
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            existing = f.read()
    else:
        ensure_private_file(path)
        existing = ''
    new_content = existing + ''.join(lines)
    write_text_atomic(path, new_content, overwrite=True)


class FindingsWriter:
    def __init__(self, path: str, overwrite: bool = False, append: bool = False):
        self.path = path
        self.overwrite = overwrite
        self.append = append
        self._prepared = False

    def prepare(self) -> None:
        directory = os.path.dirname(self.path) or '.'
        ensure_private_dir(directory)
        if os.path.exists(self.path):
            if self.append:
                _set_private_file_mode(self.path)
                self._prepared = True
                return
            if not self.overwrite:
                raise FileExistsError(
                    f"Output file already exists: {self.path}. Use --overwrite or --append."
                )
            # overwrite explicitly
            write_text_atomic(self.path, '', overwrite=True)
            self._prepared = True
            return
        ensure_private_file(self.path)
        self._prepared = True

    def append_finding(self, finding: Finding) -> None:
        if not self._prepared:
            self.prepare()
        line = format_llm_finding_line(finding)
        append_lines_atomic_safe(self.path, [line])


def format_llm_finding_line(finding: Finding) -> str:
    # Plaintext key as explicitly requested.
    return (
        f"provider={finding.provider}\n"
        f"key={finding.secret}\n"
        f"masked={finding.masked_secret or mask_secret(finding.secret)}\n"
        f"source={finding.source_url}\n"
        f"line={finding.line_number}\n"
        f"validation_status={finding.validation_status}\n"
        f"validation_detail={finding.validation_detail}\n"
        "---\n"
    )


def write_generic_findings_jsonl(path: str, findings: List[Finding], overwrite: bool = False, append: bool = False) -> None:
    directory = os.path.dirname(path) or '.'
    ensure_private_dir(directory)
    if os.path.exists(path) and not (overwrite or append):
        raise FileExistsError(f"Output file already exists: {path}. Use --overwrite or --append.")
    content = ''
    if os.path.exists(path) and append:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read()
    elif os.path.exists(path) and overwrite:
        content = ''
    lines = []
    for fnd in findings:
        d = fnd.to_safe_dict()
        # never include raw secret in generic report
        d.pop('secret', None)
        lines.append(json.dumps(d, ensure_ascii=False) + '\n')
    write_text_atomic(path, content + ''.join(lines), overwrite=True)

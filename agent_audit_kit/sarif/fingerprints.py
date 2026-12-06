"""The two fingerprints AAK writes for a finding, computed in one place.

SARIF results carry both (`fingerprints.primaryLocationFingerprint` and
`partialFingerprints.primaryLocationLineHash`); the JSON report carries the
second as each finding's `fingerprint`. GitHub code scanning matches alerts on
`primaryLocationLineHash` alone, so anything that has to recognise "the same
finding" across runs (an alert, a waiver, a baseline entry) keys on
`partial_fingerprint`, and it survives a line move exactly as an alert does.

The values are the ones `output/sarif.py` wrote before this module existed: a
change to a single byte here re-keys every code-scanning alert every user has.
`tests/test_fingerprints.py` keeps a copy of the old functions and compares the
two over every finding the examples raise and over line-ending edge cases.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from agent_audit_kit.models import Finding

__all__ = [
    "FINGERPRINT_MAX_BYTES",
    "LineCache",
    "full_fingerprint",
    "partial_fingerprint",
    "partial_fingerprint_from_line",
]

#: A file larger than this is not read for its line; the finding gets the
#: location hash instead. Keeps fingerprinting a scan with findings in a large
#: generated file cheap.
FINGERPRINT_MAX_BYTES = 2_000_000

# What `LineCache` remembers about a path it could not use: not a regular file
# or not readable (the next candidate is tried), or over the size cap (no line,
# and no further candidate, which is what the per-finding reader did).
_UNREADABLE = "unreadable"
_TOO_LARGE = "too-large"


class LineCache:
    """The source lines of the files findings point at, each file read once.

    `line(file_path, n)` looks for the file at `project_root / file_path`, then
    at `file_path` as given (relative to the working directory), and returns
    line `n` (1-based) of the first one that is a regular file and has that
    line. A file over `FINGERPRINT_MAX_BYTES` ends the search with no line.

    Lines are split the way iterating a text-mode file splits them, on `\\n`,
    `\\r\\n` and a lone `\\r` (universal newlines) and nowhere else.
    `str.splitlines()` would also split on `\\f`, `\\v`, `\\x1c` to `\\x1e`,
    `\\x85`, U+2028 and U+2029, which moves every later line and so changes the
    fingerprint of every finding below one of them.
    """

    def __init__(self, project_root: Path | None) -> None:
        self.project_root = project_root
        self._files: dict[Path, list[str] | str] = {}

    def line(self, file_path: str, line_number: int | None) -> str | None:
        """Line `line_number` of `file_path` without its line ending, or None."""
        if not line_number or not file_path:
            return None
        candidates: list[Path] = []
        if self.project_root:
            candidates.append(self.project_root / file_path)
        candidates.append(Path(file_path))
        for candidate in candidates:
            lines = self._lines(candidate)
            if isinstance(lines, str):
                if lines == _TOO_LARGE:
                    return None
                continue
            if 1 <= line_number <= len(lines):
                return lines[line_number - 1]
        return None

    def file_lines(self, path: Path) -> list[str] | None:
        """Every line of the file at exactly `path`, or None when it is not a
        regular readable file or is over `FINGERPRINT_MAX_BYTES`.

        No fallback to the working directory: the inline suppression reader
        (`suppression/inline.py`) reads only files under the scanned directory,
        and shares the lines the fingerprints already read.
        """
        lines = self._lines(path)
        return None if isinstance(lines, str) else lines

    def _lines(self, candidate: Path) -> list[str] | str:
        cached = self._files.get(candidate)
        if cached is None:
            cached = self._files[candidate] = _read_lines(candidate)
        return cached


def _read_lines(candidate: Path) -> list[str] | str:
    try:
        if not candidate.is_file():
            return _UNREADABLE
        if candidate.stat().st_size > FINGERPRINT_MAX_BYTES:
            return _TOO_LARGE
        # Text mode with the default newline=None translates `\r\n` and a lone
        # `\r` to `\n` as it decodes, so splitting on `\n` gives the lines a
        # `for line in fh` loop gives, without their endings.
        with candidate.open("r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return _UNREADABLE
    lines = text.split("\n")
    # A final line ending does not start another line: "a\n" is one line, and
    # an empty file has none.
    if lines[-1] == "":
        lines.pop()
    return lines


def full_fingerprint(finding: Finding) -> str:
    """SARIF `primaryLocationFingerprint`: SHA-256 of rule, path, line and title."""
    data = f"{finding.rule_id}:{finding.file_path}:{finding.line_number or 0}:{finding.title}"
    return hashlib.sha256(data.encode()).hexdigest()


def partial_fingerprint_from_line(finding: Finding, line_content: str | None) -> str:
    """SARIF `primaryLocationLineHash` from an already-read source line.

    SHA-256 of the line's text, a NUL and the rule id, so the value follows the
    line when code above it moves and changes when the line itself changes.
    When the line cannot be read (no line number, file missing, over the size
    cap, line past the end) it falls back to SHA-256 of `rule:path:line`, so
    every finding still has a stable value.
    """
    if line_content is not None:
        data = f"{line_content}\0{finding.rule_id}"
    else:
        data = f"{finding.rule_id}:{finding.file_path}:{finding.line_number or 0}"
    return hashlib.sha256(data.encode()).hexdigest()


def partial_fingerprint(finding: Finding, cache: LineCache) -> str:
    """SARIF `primaryLocationLineHash` and the JSON report's `fingerprint`."""
    return partial_fingerprint_from_line(finding, cache.line(finding.file_path, finding.line_number))

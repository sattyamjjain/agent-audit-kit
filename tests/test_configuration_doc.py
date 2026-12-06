"""docs/reference/configuration.md lists every `.agent-audit-kit.yml` key `aak scan` reads.

The keys are read with `config.get("<key>", ...)` in `commands/_common.py` and
`suppression/__init__.py`. A key added there without a row here would be a
setting nobody can find; a row for a key nothing reads would be a setting that
does nothing.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PAGE = REPO / "docs" / "reference" / "configuration.md"
READERS = (
    REPO / "agent_audit_kit" / "commands" / "_common.py",
    REPO / "agent_audit_kit" / "suppression" / "__init__.py",
)
_READ_RE = re.compile(r'config\.get\("([a-z-]+)"')
_ROW_RE = re.compile(r"^\| `([a-z-]+)` \|", re.M)


def _read_keys() -> set[str]:
    return {key for path in READERS for key in _READ_RE.findall(path.read_text(encoding="utf-8"))}


def _documented_keys() -> set[str]:
    text = PAGE.read_text(encoding="utf-8")
    keys_section = text.split("## Keys", 1)[1].split("\n## ", 1)[0]
    return set(_ROW_RE.findall(keys_section))


def test_every_key_the_scan_reads_has_a_row() -> None:
    read = _read_keys()
    assert {"waivers", "baseline", "inline-suppressions", "sarif-suppressed"} <= read
    assert sorted(read - _documented_keys()) == []


def test_every_row_is_a_key_the_scan_reads() -> None:
    assert sorted(_documented_keys() - _read_keys()) == []

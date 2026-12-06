"""A file with CRLF line ends gets the findings its LF twin gets, on the same lines.

`.gitattributes` keeps this repository's own checkout LF on Windows, but Windows
users commit CRLF configs, hooks, instruction files and source, and every OS
scans them. Each tree below is copied twice, as committed and with every line
ending in CRLF, and both copies must report the same (rule, file, line) multiset.
The trees cover MCP JSON, hook settings, Python source, instruction Markdown, a
skill, YAML, TOML and TypeScript.
"""

from __future__ import annotations

import shutil
from collections import Counter
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan

REPO = Path(__file__).resolve().parent.parent

TREES = [
    "examples/vulnerable-configs/01-no-auth-remote",
    "examples/vulnerable-configs/04-hook-exfiltration",
    "examples/vulnerable-configs/07-tainted-tool-function",
    "tests/fixtures/agent_trust",
    "tests/fixtures/agentic_skills",
    "tests/fixtures/client_dialects",
    "tests/fixtures/codex/placement",
    "tests/fixtures/codex/probe-p1",
    "tests/fixtures/cves/cve-2026-110278-contextforge/vulnerable",
    "tests/fixtures/incidents",
]


def _crlf_copy(source: Path, target: Path) -> int:
    """Copy ``source`` to ``target`` with each text file's line ends made CRLF;
    returns how many files were rewritten."""
    shutil.copytree(source, target)
    rewritten = 0
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data or b"\n" not in data:
            continue
        path.write_bytes(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        rewritten += 1
    return rewritten


def _placed(root: Path) -> Counter[tuple[str, str, int | None]]:
    return Counter((f.rule_id, f.file_path, f.line_number) for f in run_scan(root).findings)


@pytest.mark.parametrize("tree", TREES)
def test_crlf_files_report_what_lf_files_do(tmp_path: Path, tree: str) -> None:
    lf, crlf = tmp_path / "lf", tmp_path / "crlf"
    shutil.copytree(REPO / tree, lf)
    assert _crlf_copy(REPO / tree, crlf) > 0
    found = _placed(lf)
    assert found, f"{tree} reports nothing, so it proves nothing about CRLF"
    assert _placed(crlf) == found

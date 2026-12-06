"""`aak check-file` is fast enough to run before every agent edit.

Each measurement is taken once. The bounds leave room for a loaded CI runner: on
an Apple M4, a cold `aak check-file` of an MCP config took 0.19 to 0.23 s wall at a
load average of 3, and 0.41 to 0.64 s at a load average of 30 (docs/check-file.md).
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agent_audit_kit.fastpath import check_file

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE = REPO_ROOT / "tests" / "fixtures" / "check_file" / "remote_noauth"
ENV = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}


def _cli(*args: str) -> tuple[float, float]:
    """Run the CLI once in a fresh interpreter: `(wall seconds, child CPU seconds)`."""
    before = os.times()
    started = time.perf_counter()
    subprocess.run(
        [sys.executable, "-m", "agent_audit_kit.cli", *args],
        cwd=REPO_ROOT, env=ENV, capture_output=True, check=False, timeout=600,
    )
    wall = time.perf_counter() - started
    after = os.times()
    cpu = (after.children_user - before.children_user) + (after.children_system - before.children_system)
    return wall, cpu or wall


def _check_args() -> list[str]:
    return ["check-file", str(FIXTURE / ".mcp.json"), "--project-root", str(FIXTURE), "--format", "json",
            "--fail-on", "none"]


def test_a_cold_check_of_one_config_takes_under_two_seconds() -> None:
    wall, _cpu = _cli(*_check_args())
    assert wall < 2.0, wall


def test_a_warm_check_in_process_takes_under_half_a_second() -> None:
    check_file(FIXTURE / ".mcp.json", project_root=FIXTURE)
    started = time.perf_counter()
    check = check_file(FIXTURE / ".mcp.json", project_root=FIXTURE)
    assert time.perf_counter() - started < 0.5
    assert "AAK-MCP-001" in {f.rule_id for f in check.result.findings}


def test_a_check_costs_less_than_a_scan_of_a_small_project() -> None:
    """Against `aak scan examples/` (47 files): the scanners a check does not import
    are most of a small scan's cost."""
    _wall, check_cpu = _cli(*_check_args())
    _wall, scan_cpu = _cli("scan", str(REPO_ROOT / "examples"), "--format", "json", "--fail-on", "none")
    assert check_cpu < 0.75 * scan_cpu, (check_cpu, scan_cpu)


@pytest.mark.skipif(os.environ.get("AAK_FULL_PARITY") != "1", reason="a full scan of the repository takes minutes")
def test_a_check_is_far_faster_than_a_full_scan_of_the_repository() -> None:
    _wall, check_cpu = _cli(*_check_args())
    _wall, scan_cpu = _cli("scan", str(REPO_ROOT), "--format", "json", "--fail-on", "none")
    assert check_cpu * 20 < scan_cpu, (check_cpu, scan_cpu)

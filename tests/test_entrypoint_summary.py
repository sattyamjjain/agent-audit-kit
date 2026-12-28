"""The Action's summary tells a crashed scan apart from findings over the threshold.

Both end in exit 1, and entrypoint.sh used to print "FAILED (findings exceed
--fail-on ...)" for either, so a run in which a scanner crashed (#743) read as a
run that merely found something. These tests run the real entrypoint.sh against a
stand-in `agent-audit-kit` that writes a SARIF file and exits 1.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ENTRYPOINT = Path(__file__).resolve().parent.parent / "entrypoint.sh"

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("bash") is None,
    reason="needs bash; entrypoint.sh runs only in the Linux image",
)


def _run(
    tmp_path: Path, results: list[dict], exit_code: int, rules: list[dict] | None = None,
    cwd: Path | None = None,
) -> tuple[subprocess.CompletedProcess[str], str]:
    sarif = {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "agent-audit-kit", "rules": rules or []}}, "results": results}],
    }
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "agent-audit-kit"
    fake.write_text(
        "#!/usr/bin/env bash\n"
        "out=''\n"
        'while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; fi; shift; done\n'
        f"printf '%s' '{json.dumps(sarif)}' > \"$out\"\n"
        f"exit {exit_code}\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    summary = tmp_path / "summary.md"
    env = {
        key: value for key, value in os.environ.items()
        if key not in ("GITHUB_EVENT_NAME", "GITHUB_TOKEN", "GITHUB_EVENT_PATH")
    }
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    env["GITHUB_STEP_SUMMARY"] = str(summary)
    # path, severity, fail-on, format, upload-sarif, include-user-config,
    # rules, exclude-rules, preset, ignore-paths, config, comment-on-pr
    args = [".", "low", "high", "sarif", "false", "false", "", "", "", "", "", "false"]
    proc = subprocess.run(
        ["bash", str(ENTRYPOINT), *args], cwd=cwd or tmp_path, env=env, capture_output=True, text=True
    )
    return proc, summary.read_text(encoding="utf-8")


def _result(rule_id: str) -> dict:
    return {"ruleId": rule_id, "level": "note", "message": {"text": rule_id}}


def test_a_crashed_scanner_is_reported_as_incomplete(tmp_path: Path) -> None:
    proc, summary = _run(tmp_path, [_result("AAK-INTERNAL-SCANNER-FAIL")], exit_code=1)

    assert proc.returncode == 1
    assert "Result: INCOMPLETE (1 scanner failure(s): a crash, a refused file or the time budget" in proc.stdout
    assert "**Result: INCOMPLETE**" in summary
    assert "findings exceed" not in proc.stdout


def test_findings_over_the_threshold_still_read_as_failed(tmp_path: Path) -> None:
    proc, summary = _run(tmp_path, [_result("AAK-MCP-001")], exit_code=1)

    assert proc.returncode == 1
    assert "Result: FAILED (findings exceed --fail-on high threshold)" in proc.stdout
    assert "**Result: FAILED**" in summary
    assert "INCOMPLETE" not in proc.stdout


def test_accepted_suppressions_are_not_counted(tmp_path: Path) -> None:
    """With `sarif-suppressed: include`, a waived or baselined CRITICAL result is in
    the SARIF with an accepted suppression; it must not count as a CRITICAL
    finding. A rejected one (an expired waiver) is an open finding and does."""
    accepted = {"kind": "external", "status": "accepted", "justification": "lab"}
    rejected = {"kind": "external", "status": "rejected", "justification": "old"}
    results = [
        {**_result("AAK-MCP-001"), "suppressions": [accepted]},
        {**_result("AAK-MCP-001"), "suppressions": [accepted]},
        {**_result("AAK-MCP-001"), "suppressions": [rejected]},
    ]
    rules = [{"id": "AAK-MCP-001", "properties": {"security-severity": "9.5"}}]
    proc, summary = _run(tmp_path, results, exit_code=1, rules=rules)

    assert "  Findings:  1\n" in proc.stdout
    assert "  Critical:  1\n" in proc.stdout
    assert "| Critical | 1 |" in summary


def test_every_python_call_in_the_bridge_runs_isolated() -> None:
    """`-I` keeps the working directory, the scanned repository, off `sys.path`."""
    calls = [
        line for line in ENTRYPOINT.read_text(encoding="utf-8").splitlines()
        if re.search(r"\bpython3?\b", line) and not line.lstrip().startswith("#")
    ]
    assert len(calls) >= 8
    assert [line for line in calls if not re.search(r"\bpython3? -I\b", line)] == []


@pytest.mark.parametrize("name", ["agent-audit-results.sarif", "agent-audit-pr-summary.md"])
@pytest.mark.parametrize("linked", [True, False])
def test_what_the_checkout_holds_under_a_report_name_goes_first(tmp_path: Path, name: str, linked: bool) -> None:
    """A pull request can commit a link, or a summary of its own, under either name. The
    stand-in scan fails before it writes, so whatever is left is the checkout's."""
    repo, victim = tmp_path / "repo", tmp_path / "victim"
    repo.mkdir()
    victim.write_text("kept", encoding="utf-8")
    if linked:
        (repo / name).symlink_to(victim)
    else:
        (repo / name).write_text('{"runs": [{"results": [{"ruleId": "PLANTED"}]}]}', encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "agent-audit-kit").write_text("#!/usr/bin/env bash\nexit 2\n", encoding="utf-8")
    (bin_dir / "agent-audit-kit").chmod(0o755)
    env = {key: value for key, value in os.environ.items() if not key.startswith("GITHUB_")}
    env.update(PATH=f"{bin_dir}{os.pathsep}{env.get('PATH', '')}", GITHUB_WORKSPACE=str(repo))
    args = [".", "low", "high", "sarif", "true", "false", "", "", "", "", "", "false"]

    proc = subprocess.run(["bash", str(ENTRYPOINT), *args], cwd=repo, env=env, capture_output=True, text=True)

    assert proc.returncode == 2
    assert "  Findings:  0\n" in proc.stdout
    assert not os.path.lexists(repo / name)
    assert victim.read_text(encoding="utf-8") == "kept"


def test_a_module_in_the_working_directory_is_not_imported(tmp_path: Path) -> None:
    """A `json.py` at the top of the scanned repository is not what the counts import."""
    repo = tmp_path / "repo"
    repo.mkdir()
    marker = tmp_path / "IMPORTED"
    (repo / "json.py").write_text(
        f"open({str(marker)!r}, 'w').close()\nraise ImportError('shadow')\n", encoding="utf-8"
    )
    rules = [{"id": "AAK-MCP-001", "properties": {"security-severity": "9.5"}}]
    proc, summary = _run(tmp_path, [_result("AAK-MCP-001")], exit_code=1, rules=rules, cwd=repo)

    assert not marker.exists()
    assert "  Findings:  1\n" in proc.stdout
    assert "  Critical:  1\n" in proc.stdout
    assert "| Critical | 1 |" in summary

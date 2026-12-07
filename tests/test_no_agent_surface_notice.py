"""A scan that read no agent surface says so instead of printing an all-clear.

Through 0.6.39 `aak scan` on an empty directory, or on a checkout holding only
README.md, package.json or app.py, printed the green "No findings" line and exited
0, which read as a clean bill for agent configuration it never saw. The engine now
counts the agent surfaces among the files the scanners read
(`ScanResult.agent_surface_files`), and every report of a clean-looking run with
none says so: the console in place of the clean line, stderr for `-q`, `-o`, JSON
and SARIF runs, a SARIF warning notification, the PR summary, and the count in
JSON and in SARIF's run properties. The exit code does not change.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner, Result

from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Finding, ScanResult, Severity, SCANNER_FAIL_RULE_ID
from agent_audit_kit.output import coverage_map
from agent_audit_kit.output.console import format_results as console_results
from agent_audit_kit.output.json_report import format_results as json_results
from agent_audit_kit.output.notices import NO_AGENT_SURFACE_NOTICE_ID, no_agent_surface_notice
from agent_audit_kit.output.pr_summary import render_markdown
from agent_audit_kit.output.sarif import format_results as sarif_results
from agent_audit_kit.rules.builtin import RETIRED_RULE_IDS, RULES
from agent_audit_kit.surfaces import is_agent_surface

REPO_ROOT = Path(__file__).resolve().parent.parent
NOTICE = "NOTICE: no agent configuration was found in "
CLEAN = "No findings at or above"

# A Node project that draws no finding: a declared licence and a lockfile.
_CLEAN_PACKAGE = {
    "package.json": '{"name": "app", "version": "1.0.0", "license": "MIT"}\n',
    "package-lock.json": '{"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": {}}\n',
}

NO_SURFACE = {
    "empty": {},
    "readme-only": {"README.md": "# app\n"},
    "source-only": {"app.py": "print('hello')\n", "lib/util.py": "def add(a, b):\n    return a + b\n"},
    "node-project": _CLEAN_PACKAGE,
}

SURFACE = {
    "mcp-json": {".mcp.json": '{"mcpServers": {}}\n'},
    "claude-md-only": {"CLAUDE.md": "# Project\n\nRun the tests before committing.\n"},
    "skill-only": {"skills/x/SKILL.md": "---\nname: x\ndescription: does x\n---\nDo x.\n"},
    "slash-command-only": {".claude/commands/fmt.md": "Format the changed files.\n"},
}


def _tree(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, body in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf-8")
    return root


def _runner() -> CliRunner:
    """A runner whose results keep stderr apart from stdout on Click 8.1 (the
    Python 3.9 leg) and on 8.2, which always does and dropped the argument."""
    try:
        return CliRunner(mix_stderr=False)  # type: ignore[call-arg]
    except TypeError:
        return CliRunner()


def _scan(root: Path, *args: str) -> Result:
    return _runner().invoke(cli, ["scan", str(root), "--no-step-summary", *args])


def _notifications(sarif: dict) -> list[dict]:
    return sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]


def _surface_notes(sarif: dict) -> list[dict]:
    return [n for n in _notifications(sarif) if n.get("descriptor", {}).get("id") == NO_AGENT_SURFACE_NOTICE_ID]


# ---- the CLI -----------------------------------------------------------------------------------


@pytest.mark.parametrize("files", NO_SURFACE.values(), ids=list(NO_SURFACE))
def test_a_directory_without_agent_configuration_gets_the_notice_not_the_all_clear(
    tmp_path: Path, files: dict[str, str],
) -> None:
    root = _tree(tmp_path / "project", files)
    result = _scan(root)
    assert result.exit_code == 0, result.output
    assert f"{NOTICE}{root} (MCP client config, hook settings, skill, plugin manifest or agent " in result.stdout
    assert "run `aak discover` or `aak scan --include-user-config`." in result.stdout
    assert CLEAN not in result.stdout and "\u2705" not in result.stdout
    assert NOTICE not in result.stderr  # the console report carries it; stderr does not repeat it


def test_the_notice_says_how_many_other_files_were_read(tmp_path: Path) -> None:
    assert "; no file was scanned." in _scan(_tree(tmp_path / "a", {})).stdout
    assert "; 1 other file was scanned." in _scan(_tree(tmp_path / "b", {"README.md": "# x\n"})).stdout
    source = {"app.py": "x = 1\n", "README.md": "# x\n"}
    assert "; 2 other files were scanned." in _scan(_tree(tmp_path / "c", source)).stdout


@pytest.mark.parametrize("files", SURFACE.values(), ids=list(SURFACE))
def test_a_directory_with_an_agent_surface_gets_no_notice(tmp_path: Path, files: dict[str, str]) -> None:
    """`--severity critical` puts the skill's HIGH finding below the floor, so what
    keeps the notice away there is the surface the scan read, not the finding."""
    root = _tree(tmp_path / "project", files)
    result = _scan(root, "--severity", "critical")
    assert result.exit_code == 0, result.output
    assert NOTICE not in result.stdout and NOTICE not in result.stderr
    assert f"{CLEAN} critical severity." in result.stdout


def test_quiet_prints_the_notice_on_stderr(tmp_path: Path) -> None:
    """`-q` prints only findings on stdout; the notice is the point of the run, so it
    goes to stderr rather than being dropped."""
    result = _scan(_tree(tmp_path / "project", {"app.py": "x = 1\n"}), "-q")
    assert result.exit_code == 0, result.output
    assert NOTICE not in result.stdout
    assert result.stderr.count(NOTICE) == 1


def test_ci_mode_warns_on_stderr_writes_the_sarif_notification_and_exits_0(tmp_path: Path) -> None:
    root = _tree(tmp_path / "project", {"README.md": "# app\n"})
    out = tmp_path / "report.sarif"
    result = _scan(root, "--ci", "-o", str(out))
    assert result.exit_code == 0, result.output
    assert result.stderr.count(NOTICE) == 1
    sarif = json.loads(out.read_text(encoding="utf-8"))
    [note] = _surface_notes(sarif)
    assert note["level"] == "warning"
    assert note["message"]["text"].startswith(f"{NOTICE}{root} ")
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True
    assert sarif["runs"][0]["properties"]["agentSurfaceFiles"] == 0
    assert sarif["runs"][0]["results"] == []


def test_ci_mode_on_a_project_with_an_mcp_config_has_no_notification(tmp_path: Path) -> None:
    out = tmp_path / "report.sarif"
    result = _scan(_tree(tmp_path / "project", SURFACE["mcp-json"]), "--ci", "-o", str(out))
    assert result.exit_code == 0, result.output
    assert NOTICE not in result.stderr
    sarif = json.loads(out.read_text(encoding="utf-8"))
    assert _surface_notes(sarif) == []
    assert sarif["runs"][0]["properties"]["agentSurfaceFiles"] == 1


def test_json_carries_the_count_and_keeps_stdout_parseable(tmp_path: Path) -> None:
    bare = _scan(_tree(tmp_path / "bare", {"app.py": "x = 1\n"}), "--format", "json")
    assert bare.exit_code == 0, bare.output
    assert json.loads(bare.stdout)["summary"]["agentSurfaceFiles"] == 0
    assert bare.stderr.count(NOTICE) == 1
    with_config = _scan(_tree(tmp_path / "configured", SURFACE["mcp-json"]), "--format", "json")
    assert json.loads(with_config.stdout)["summary"]["agentSurfaceFiles"] == 1
    assert NOTICE not in with_config.stderr


def test_sarif_on_stdout_stays_parseable(tmp_path: Path) -> None:
    result = _scan(_tree(tmp_path / "project", {}), "--format", "sarif")
    assert result.exit_code == 0, result.output
    assert len(_surface_notes(json.loads(result.stdout))) == 1
    assert result.stderr.count(NOTICE) == 1


def test_a_console_report_written_to_a_file_carries_the_notice_and_stderr_does_too(tmp_path: Path) -> None:
    out = tmp_path / "report.txt"
    result = _scan(_tree(tmp_path / "project", {}), "-o", str(out))
    assert result.exit_code == 0, result.output
    assert NOTICE in out.read_text(encoding="utf-8")
    assert result.stderr.count(NOTICE) == 1


def test_ignoring_the_only_agent_surface_brings_the_notice_back(tmp_path: Path) -> None:
    root = _tree(tmp_path / "project", SURFACE["mcp-json"])
    assert NOTICE not in _scan(root).stdout
    ignored = _scan(root, "--ignore-paths", ".mcp.json")
    assert ignored.exit_code == 0, ignored.output
    assert NOTICE in ignored.stdout


def test_findings_at_the_floor_replace_the_notice_and_findings_below_it_do_not(tmp_path: Path) -> None:
    """A package.json with no licence and no lockfile draws two MEDIUM findings. At
    the default floor they are the report, which is no all-clear; at `--severity
    high` nothing is reported and the scan read no agent configuration."""
    root = _tree(tmp_path / "project", {"package.json": '{"name": "app", "version": "1.0.0"}\n'})
    shown = _scan(root)
    assert shown.exit_code == 0, shown.output
    assert "MEDIUM" in shown.stdout and NOTICE not in shown.stdout and NOTICE not in shown.stderr
    floored = _scan(root, "--severity", "high")
    assert NOTICE in floored.stdout


def test_the_notice_never_changes_the_exit_code(tmp_path: Path) -> None:
    root = _tree(tmp_path / "project", {})
    for args in ((), ("--fail-on", "low"), ("--ci", "-o", str(tmp_path / "r.sarif")), ("-q",)):
        result = _scan(root, *args)
        assert result.exit_code == 0, (args, result.output)


def test_a_user_config_read_under_include_user_config_counts(tmp_path: Path, _isolated_home: Path) -> None:
    settings = _isolated_home / ".claude" / "settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text('{"permissions": {"allow": []}}\n', encoding="utf-8")
    root = _tree(tmp_path / "project", {})
    assert NOTICE in _scan(root).stdout
    result = _scan(root, "--include-user-config", "--format", "json")
    assert json.loads(result.stdout)["summary"]["agentSurfaceFiles"] >= 1
    assert NOTICE not in result.stderr


def test_an_example_project_gets_no_notice() -> None:
    result = _scan(REPO_ROOT / "examples" / "vulnerable-configs" / "01-no-auth-remote", "--fail-on", "none")
    assert NOTICE not in result.stdout and NOTICE not in result.stderr


# ---- the engine --------------------------------------------------------------------------------


def test_the_engine_counts_surfaces_among_the_files_it_read(tmp_path: Path) -> None:
    root = _tree(tmp_path / "project", {
        ".mcp.json": '{"mcpServers": {}}\n',
        "CLAUDE.md": "# Project\n",
        "README.md": "# app\n",
        "app.py": "x = 1\n",
    })
    result = run_scan(root)
    assert result.agent_surface_files == 2
    assert result.files_scanned >= 4
    assert run_scan(root, ignore_paths=["CLAUDE.md"]).agent_surface_files == 1


def test_a_surface_no_scanner_reads_is_not_counted(tmp_path: Path) -> None:
    """The count is taken from what the scanners read, never from a walk of the tree:
    a Cursor rule file below a subdirectory is an agent surface by name, but the rule
    readers read the project root's alone."""
    rel = "packages/web/.cursor/rules/style.mdc"
    assert is_agent_surface(rel)
    result = run_scan(_tree(tmp_path / "project", {rel: "Prefer tabs.\n"}))
    assert result.agent_surface_files == 0


# ---- the formatters, on hand-built results ----------------------------------------------------


def _finding(severity: Severity, rule_id: str = "AAK-MCP-001", file_path: str = "app.py") -> Finding:
    return Finding(
        rule_id=rule_id, title="t", description="d", severity=severity,
        category=Category.MCP_CONFIG, file_path=file_path, line_number=1,
        evidence="e", remediation="r",
    )


def test_the_notice_applies_only_to_a_run_that_would_read_as_clean() -> None:
    bare = ScanResult(files_scanned=3)
    assert no_agent_surface_notice(bare, Severity.LOW, "/work/app") == (
        "NOTICE: no agent configuration was found in /work/app (MCP client config, hook settings, skill, "
        "plugin manifest or agent instruction file); 3 other files were scanned. If your agents are "
        "configured per user, run `aak discover` or `aak scan --include-user-config`."
    )
    assert "in the scanned directory (" in (no_agent_surface_notice(bare) or "")
    assert no_agent_surface_notice(ScanResult(files_scanned=3, agent_surface_files=1)) is None
    assert no_agent_surface_notice(ScanResult(findings=[_finding(Severity.LOW)])) is None
    below = ScanResult(findings=[_finding(Severity.LOW)])
    assert no_agent_surface_notice(below, Severity.HIGH) is not None
    # A scanner failure is reported at any floor, and an incomplete run is not a clean one.
    crashed = ScanResult(findings=[_finding(Severity.INFO, rule_id=SCANNER_FAIL_RULE_ID)])
    assert no_agent_surface_notice(crashed, Severity.CRITICAL) is None


def test_the_console_names_the_directory_and_the_count_shows_in_json_and_sarif() -> None:
    bare = ScanResult(files_scanned=1)
    console = console_results(bare, project_root=Path("/work/app"))
    # The directory as the OS spells it (`\work\app` on Windows): it names a place on
    # this machine, not a path inside the scan.
    assert f"{NOTICE}{Path('/work/app')} (" in console and CLEAN not in console
    assert console_results(bare, quiet=True) == ""
    assert json.loads(json_results(bare))["summary"]["agentSurfaceFiles"] == 0
    configured = ScanResult(files_scanned=1, agent_surface_files=1)
    assert "\u2705 No findings at or above low severity." in console_results(configured)
    assert json.loads(json_results(configured))["summary"]["agentSurfaceFiles"] == 1
    sarif = json.loads(sarif_results(configured))
    assert sarif["runs"][0]["properties"] == {"agentSurfaceFiles": 1}
    assert _surface_notes(sarif) == []


def test_the_pr_summary_says_so_instead_of_no_security_findings() -> None:
    bare = ScanResult(rules_evaluated=10, files_scanned=2)
    body = render_markdown(bare, project_root="/work/app")
    assert "no agent configuration found" in body and "no security findings" not in body
    assert f"{NOTICE}/work/app (" in body
    configured = ScanResult(rules_evaluated=10, files_scanned=2, agent_surface_files=1)
    assert "no security findings" in render_markdown(configured)
    # The table lists every finding; one below the report's floor leaves the notice above it.
    below = ScanResult(rules_evaluated=10, files_scanned=2, findings=[_finding(Severity.INFO)])
    body = render_markdown(below, min_severity=Severity.LOW)
    assert body.index(NOTICE) < body.index("| Rule | Severity |")
    assert NOTICE not in render_markdown(below, min_severity=Severity.INFO)


def test_the_notification_id_is_no_rule_and_no_reserved_prefix() -> None:
    assert NO_AGENT_SURFACE_NOTICE_ID not in RULES
    assert NO_AGENT_SURFACE_NOTICE_ID not in RETIRED_RULE_IDS
    for spec in coverage_map._RESERVED_2026_07_28:
        assert not NO_AGENT_SURFACE_NOTICE_ID.startswith(spec["rule_id_prefix"] + "-")

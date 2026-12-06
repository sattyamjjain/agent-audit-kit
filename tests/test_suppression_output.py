"""How each report shows suppressed findings and suppression notices.

SARIF keeps suppressed results with a SARIF `suppressions` object (unless
`--sarif-suppressed omit`), JSON lists them under `suppressedFindings`, the
console counts them in the Summary band and lists them with `--show-suppressed`,
and the PR summary says how many. Every count, score and gate reads only open
findings.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.commands.scan import scan_cmd
from agent_audit_kit.models import ScanResult, Suppression
from agent_audit_kit.output import json_report, pr_summary
from agent_audit_kit.scanners._helpers import make_finding

REPO = Path(__file__).resolve().parent.parent
RULE = "AAK-MCP-009"
GITHUB_LINE = "GitHub code scanning ignores that property"


def _project(root: Path, expires: str | None = "2099-12-31", **config: Any) -> Path:
    (root / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"s": {"url": "http://10.0.0.5:3000/mcp"}}}, indent=2), encoding="utf-8",
    )
    (root / "a.py").write_text("x = 1  # aak-ignore: AAK-MCP-009 fine here\n", encoding="utf-8")
    if expires:
        config["waivers"] = [{"rule": RULE, "path": ".mcp.json", "reason": "lab box", "owner": "sec@example.com",
                              "expires": expires, "ticket": "SEC-1"}]
    (root / ".agent-audit-kit.yml").write_text(yaml.safe_dump(config), encoding="utf-8")
    return root


def _run(runner: CliRunner, root: Path, *args: str, env: dict[str, str] | None = None) -> Any:
    return runner.invoke(
        scan_cmd, [str(root), "--rules", RULE, "--fail-on", "none", "--no-step-summary", *args], env=env,
    )


def _sarif(runner: CliRunner, root: Path, *args: str, env: dict[str, str] | None = None) -> dict:
    invoked = _run(runner, root, "--format", "sarif", *args, env=env)
    assert invoked.exit_code == 0, invoked.output
    return json.loads(invoked.stdout)


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------

def test_a_waived_result_carries_its_suppression(tmp_path: Path, split_runner: CliRunner) -> None:
    run = _sarif(split_runner, _project(tmp_path))["runs"][0]
    (result,) = [r for r in run["results"] if r["ruleId"] == RULE]
    assert result["suppressions"] == [{
        "kind": "external",
        "status": "accepted",
        "justification": "lab box",
        "properties": {
            "aakKind": "waiver", "source": ".agent-audit-kit.yml waivers[0]",
            "owner": "sec@example.com", "expires": "2099-12-31", "ticket": "SEC-1",
        },
    }]
    assert result["partialFingerprints"]["primaryLocationLineHash"]
    assert RULE in [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    notes = run["invocations"][0]["toolConfigurationNotifications"]
    assert [(n["level"], n["properties"]["aakNotice"]) for n in notes] == [("note", "waiver-long")]
    assert notes[0]["descriptor"]["id"] == "AAK-NOTICE-SUPPRESSION"


def test_an_expired_waiver_is_an_open_result_with_a_rejected_suppression(tmp_path: Path, split_runner: CliRunner) -> None:
    run = _sarif(split_runner, _project(tmp_path, expires="2000-01-01"))["runs"][0]
    (result,) = [r for r in run["results"] if r["ruleId"] == RULE]
    assert result["suppressions"][0]["status"] == "rejected"
    notes = run["invocations"][0]["toolConfigurationNotifications"]
    assert ("warning", "waiver-expired") in [(n["level"], n["properties"]["aakNotice"]) for n in notes]


def test_an_inline_suppression_is_in_source_with_its_location() -> None:
    from agent_audit_kit.output import sarif

    finding = make_finding(RULE, "a.py", "e", 4)
    finding.suppression = Suppression("inline", "accepted", "fine", "a.py:3", path="a.py", line=3)
    doc = json.loads(sarif.format_results(ScanResult(suppressed=[finding])))
    (entry,) = doc["runs"][0]["results"][0]["suppressions"]
    assert entry["kind"] == "inSource"
    assert entry["location"]["physicalLocation"] == {
        "artifactLocation": {"uri": "a.py", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 3},
    }
    assert entry["properties"] == {"aakKind": "inline", "source": "a.py:3"}


def test_omit_leaves_suppressed_results_out(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _project(tmp_path)
    assert not [r for r in _sarif(split_runner, root, "--sarif-suppressed", "omit")["runs"][0]["results"] if r["ruleId"] == RULE]
    _project(tmp_path, **{"sarif-suppressed": "omit"})
    assert not [r for r in _sarif(split_runner, root)["runs"][0]["results"] if r["ruleId"] == RULE]
    # The command line wins over the config.
    assert [r for r in _sarif(split_runner, root, "--sarif-suppressed", "include")["runs"][0]["results"] if r["ruleId"] == RULE]


def test_a_bad_sarif_suppressed_config_value_is_an_error(tmp_path: Path) -> None:
    _project(tmp_path, **{"sarif-suppressed": "sometimes"})
    invoked = CliRunner().invoke(scan_cmd, [str(tmp_path), "--no-step-summary"])
    assert invoked.exit_code == 2 and "sarif-suppressed" in invoked.output


def test_with_a_baseline_every_result_has_a_baseline_state(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _project(tmp_path, expires=None)
    baseline = tmp_path / "b.json"
    assert _run(split_runner, root, "--create-baseline", str(baseline)).exit_code == 0
    servers = {"s": {"url": "http://10.0.0.5:3000/mcp"}, "t": {"url": "http://10.0.0.6:3000/mcp"}}
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")
    results = _sarif(split_runner, root, "--baseline", str(baseline))["runs"][0]["results"]
    states = sorted((r["baselineState"], "suppressions" in r) for r in results)
    assert states == [("new", False), ("unchanged", True)]
    assert "baselineState" not in _sarif(split_runner, root)["runs"][0]["results"][0]


def test_github_actions_gets_a_line_when_suppressed_results_are_kept(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _project(tmp_path)
    kept = _run(split_runner, root, "--format", "sarif", env={"GITHUB_ACTIONS": "true"})
    assert GITHUB_LINE in kept.stderr and "--sarif-suppressed omit" in kept.stderr
    omitted = _run(split_runner, root, "--format", "sarif", "--sarif-suppressed", "omit", env={"GITHUB_ACTIONS": "true"})
    assert GITHUB_LINE not in omitted.stderr
    outside = _run(split_runner, root, "--format", "sarif", env={"GITHUB_ACTIONS": ""})
    assert GITHUB_LINE not in outside.stderr


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def test_without_suppressions_json_writes_only_the_zero_counts() -> None:
    doc = json.loads(json_report.format_results(ScanResult(findings=[make_finding(RULE, ".mcp.json", "e", 3)])))
    assert doc["summary"]["suppressed"] == 0
    assert doc["summary"]["suppressedBy"] == {"inline": 0, "waiver": 0, "baseline": 0}
    assert "suppressedFindings" not in doc and "notices" not in doc and "suppression" not in doc["findings"][0]


# ---------------------------------------------------------------------------
# Console, PR summary, framework reports, score
# ---------------------------------------------------------------------------

def test_the_console_counts_suppressed_findings_and_lists_them_on_request(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _project(tmp_path)
    plain = _run(split_runner, root).stdout
    assert "Suppressed: 1 (waiver 1); --show-suppressed lists them" in plain
    assert "NOTE: .agent-audit-kit.yml waivers[0] (AAK-MCP-009) runs to 2099-12-31" in plain
    listed = _run(split_runner, root, "--show-suppressed").stdout
    assert "Suppressed ━━━" in listed
    assert "waiver .agent-audit-kit.yml waivers[0], owner sec@example.com, expires 2099-12-31: lab box" in listed


def test_verbose_shows_each_finding_s_fingerprint(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _project(tmp_path, expires=None)
    doc = json.loads(_run(split_runner, root, "--format", "json").stdout)
    prefix = doc["findings"][0]["fingerprint"][:16]
    assert f"Fingerprint: {prefix}" in _run(split_runner, root, "-v").stdout
    assert "Fingerprint:" not in _run(split_runner, root).stdout


def test_notices_go_to_stderr_when_the_console_footer_is_not_shown(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _project(tmp_path)
    for args in (("--format", "json"), ("-q",), ("-o", str(tmp_path / "out.txt"))):
        invoked = _run(split_runner, root, *args)
        assert "NOTE: .agent-audit-kit.yml waivers[0] (AAK-MCP-009) runs to" in invoked.stderr, args


def test_the_pr_summary_says_how_many_are_suppressed() -> None:
    open_ = make_finding(RULE, ".mcp.json", "e", 3)
    open_.suppression = Suppression("waiver", "rejected", "old", "w[1]", owner="o", expires="2000-01-01")
    waived = make_finding(RULE, ".mcp.json", "e", 4)
    waived.suppression = Suppression("waiver", "accepted", "r", "w[0]", owner="o", expires="2099-12-31")
    commented = make_finding(RULE, "a.py", "e", 2)
    commented.suppression = Suppression("inline", "accepted", "fine", "a.py:1")
    body = pr_summary.render_markdown(ScanResult(findings=[open_], suppressed=[waived, commented]))
    assert "_2 suppressed (inline 1, waiver 1); expired waivers: 1_" in body
    quiet = pr_summary.render_markdown(ScanResult(suppressed=[waived]))
    assert "no unsuppressed findings" in quiet and "_1 suppressed (waiver 1); expired waivers: 0_" in quiet


def test_a_framework_report_says_it_leaves_suppressed_findings_out(tmp_path: Path, split_runner: CliRunner) -> None:
    invoked = _run(split_runner, _project(tmp_path), "--owasp-report")
    assert "1 suppressed finding(s) are left out of this report" in invoked.stderr


def test_aak_score_reads_the_project_s_suppressions(tmp_path: Path) -> None:
    root = _project(tmp_path, expires=None)
    before = CliRunner().invoke(cli, ["score", str(root)])
    _project(tmp_path)
    after = CliRunner().invoke(cli, ["score", str(root)])
    score = lambda out: int(out.split("Security Score:")[1].split("/100")[0].strip())  # noqa: E731
    assert score(after.output) > score(before.output)


def test_aak_score_exits_2_on_a_malformed_waiver(tmp_path: Path) -> None:
    (tmp_path / ".agent-audit-kit.yml").write_text("waivers: [{rule: AAK-MCP-009}]\n", encoding="utf-8")
    invoked = CliRunner().invoke(cli, ["score", str(tmp_path)])
    assert invoked.exit_code == 2 and "waivers[0]" in invoked.output

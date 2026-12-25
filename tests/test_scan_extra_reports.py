"""`aak scan --extra-report FORMAT=PATH` and the four new `--format` values, end to end.

One run writes its main report and each extra report from the same result
(`output.FORMATTERS`), so every file must hold the same findings. The flag is
command line only: a scanned repository's `.agent-audit-kit.yml` must not choose
where a scan writes, so an `extra-report` key there is ignored with a warning.
"""

from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit.commands._config_keys import SCAN_FORMATS
from agent_audit_kit.commands.scan import scan_cmd
from agent_audit_kit.output import FORMATTERS

REPO = Path(__file__).resolve().parent.parent
EXAMPLES = REPO / "examples" / "vulnerable-configs"


def _sarif_ids(path: Path) -> Counter[str]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    return Counter(r["ruleId"] for r in doc["runs"][0]["results"])


def _junit_ids(path: Path) -> Counter[str]:
    root = ET.fromstring(path.read_bytes())
    return Counter(c.get("classname") or "" for c in root.iter("testcase") if c.get("classname") != "agent-audit-kit")


def _csv_ids(path: Path) -> Counter[str]:
    rows = list(csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"), newline="")))
    return Counter(r["rule_id"] for r in rows)


def _gitlab_ids(path: Path) -> Counter[str]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    return Counter(v["identifiers"][0]["value"] for v in doc["vulnerabilities"])


def _html_ids(path: Path) -> Counter[str]:
    """The rule heading each row of the per-severity findings tables."""
    page = path.read_text(encoding="utf-8")
    ids: Counter[str] = Counter()
    for table in re.findall(r'<table id="table-[a-z]+">(.*?)</table>', page, re.S):
        ids.update(re.findall(r'<tr><th scope="row">(?:<a href="[^"]*">)?([^<]+)<', table))
    return ids


def test_the_format_choices_are_the_formatters_table() -> None:
    option = next(p for p in scan_cmd.params if p.name == "output_format")
    assert tuple(option.type.choices) == SCAN_FORMATS == tuple(FORMATTERS)  # type: ignore[attr-defined]
    assert {"console", "json", "json-v1", "sarif", "compact", "junit", "gitlab-sast", "csv", "html"} == set(FORMATTERS)


def test_extra_reports_hold_the_same_findings_as_the_main_sarif(tmp_path: Path) -> None:
    out = {name: tmp_path / name for name in ("main.sarif", "r.xml", "r.csv", "gl.json", "r.html")}
    result = CliRunner().invoke(scan_cmd, [
        str(EXAMPLES), "--format", "sarif", "-o", str(out["main.sarif"]), "--fail-on", "none",
        "--extra-report", f"junit={out['r.xml']}", "--extra-report", f"csv={out['r.csv']}",
        "--extra-report", f"gitlab-sast={out['gl.json']}", "--extra-report", f"html={out['r.html']}",
    ])
    assert result.exit_code == 0, result.output
    main = _sarif_ids(out["main.sarif"])
    assert sum(main.values()) > 20
    assert _junit_ids(out["r.xml"]) == main
    assert _csv_ids(out["r.csv"]) == main
    assert _gitlab_ids(out["gl.json"]) == main
    assert _html_ids(out["r.html"]) == main


@pytest.mark.parametrize("fmt", ["junit", "gitlab-sast", "csv", "html"])
def test_each_new_format_is_a_main_format_on_stdout(fmt: str, split_runner: CliRunner) -> None:
    result = split_runner.invoke(scan_cmd, [str(EXAMPLES), "--format", fmt, "--fail-on", "none"])
    assert result.exit_code == 0, result.output
    text = result.stdout
    if fmt == "junit":
        assert ET.fromstring(text.strip().encode("utf-8")).tag == "testsuites"
    elif fmt == "gitlab-sast":
        assert json.loads(text)["version"] == "15.2.4"
    elif fmt == "csv":
        assert text.startswith("severity,rule_id,title,")
    else:
        assert text.startswith("<!DOCTYPE html>")


def test_the_junit_failures_follow_the_runs_fail_on(tmp_path: Path) -> None:
    report = tmp_path / "r.xml"
    result = CliRunner().invoke(
        scan_cmd, [str(EXAMPLES), "--fail-on", "critical", "--format", "junit", "-o", str(report)],
    )
    assert result.exit_code == 1
    suite = ET.fromstring(report.read_bytes()).find("testsuite")
    assert suite is not None and int(suite.get("failures") or 0) > 0
    failing = {c.get("classname") for c in suite.iter("testcase") if c.find("failure") is not None}
    assert "AAK-TRANSPORT-001" in failing


@pytest.mark.parametrize(
    "value", ["bogus=x.txt", "junit", "junit=", "=x.xml", "JUNIT=x.xml"],
)
def test_a_bad_extra_report_exits_2_before_the_scan(value: str, tmp_path: Path) -> None:
    result = CliRunner().invoke(scan_cmd, [str(tmp_path), "--extra-report", value])
    assert result.exit_code == 2, result.output
    assert "--extra-report" in result.output


def test_the_same_file_twice_exits_2(tmp_path: Path) -> None:
    target = tmp_path / "out.xml"
    twice = CliRunner().invoke(
        scan_cmd, [str(tmp_path), "--extra-report", f"junit={target}", "--extra-report", f"html={target}"],
    )
    assert twice.exit_code == 2 and "named twice" in twice.output
    clash = CliRunner().invoke(scan_cmd, [str(tmp_path), "-o", str(target), "--extra-report", f"junit={target}"])
    assert clash.exit_code == 2 and "already writes" in clash.output
    assert not target.exists()


def test_extra_report_in_a_config_is_ignored_with_a_warning(tmp_path: Path, split_runner: CliRunner) -> None:
    (tmp_path / ".agent-audit-kit.yml").write_text(
        "fail-on: none\nextra-report:\n  - junit=planted.xml\n", encoding="utf-8",
    )
    result = split_runner.invoke(scan_cmd, [str(tmp_path), "--format", "json"])
    assert result.exit_code == 0, result.output
    assert "extra-report is ignored: only the command line sets it (--extra-report)" in result.stderr
    assert not (tmp_path / "planted.xml").exists()
    assert not (Path.cwd() / "planted.xml").exists()


def test_a_config_format_names_a_new_report_and_a_bad_one_exits_2(tmp_path: Path, split_runner: CliRunner) -> None:
    config = tmp_path / ".agent-audit-kit.yml"
    config.write_text("format: csv\nfail-on: none\n", encoding="utf-8")
    result = split_runner.invoke(scan_cmd, [str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("severity,rule_id,")
    config.write_text("format: htlm\nfail-on: none\n", encoding="utf-8")
    result = split_runner.invoke(scan_cmd, [str(tmp_path)])
    assert result.exit_code == 2
    assert "format in the config must be one of" in result.stderr and "'htlm'" in result.stderr


def test_stdin_takes_neither_extra_reports_nor_the_new_formats(tmp_path: Path) -> None:
    base = [str(tmp_path), "--stdin", "--as", ".mcp.json"]
    extra = CliRunner().invoke(scan_cmd, [*base, "--extra-report", f"junit={tmp_path / 'r.xml'}"], input="{}")
    assert extra.exit_code == 2 and "--extra-report cannot be combined with --stdin" in extra.output
    html = CliRunner().invoke(scan_cmd, [*base, "--format", "html"], input="{}")
    assert html.exit_code == 2 and "--format html cannot be combined with --stdin" in html.output


def _csv_ids_text(text: str) -> list[str]:
    return [r["rule_id"] for r in csv.DictReader(io.StringIO(text, newline=""))]


def test_hidden_advisory_findings_are_counted_in_every_report(tmp_path: Path, split_runner: CliRunner) -> None:
    """`aak scan` hides advisory-tier findings unless --include-advisory (rules/tiers.py),
    and each report says how many: a JUnit property, a GitLab scan message, an HTML
    summary note, and for CSV, whose table has no room for a note, a line on stderr."""
    from agent_audit_kit.rules.tiers import ADVISORY

    out = {name: tmp_path / name for name in ("r.xml", "gl.json", "r.html")}
    result = split_runner.invoke(scan_cmd, [
        str(EXAMPLES), "--format", "csv", "--fail-on", "none",
        "--extra-report", f"junit={out['r.xml']}", "--extra-report", f"gitlab-sast={out['gl.json']}",
        "--extra-report", f"html={out['r.html']}",
    ])
    assert result.exit_code == 0, result.output
    match = re.search(r"^(\d+) advisory findings hidden", result.stderr, re.M)
    assert match, result.stderr
    hidden = int(match.group(1))
    assert hidden > 1
    assert not set(_csv_ids_text(result.stdout)) & set(ADVISORY)
    props = {p.get("name"): p.get("value") for p in ET.fromstring(out["r.xml"].read_bytes()).iter("property")}
    assert props["aak.advisory_hidden"] == str(hidden)
    messages = [m["value"] for m in json.loads(out["gl.json"].read_text(encoding="utf-8"))["scan"]["messages"]]
    assert (f"{hidden} advisory findings hidden (posture checks that fire on nearly every config): "
            "--include-advisory shows them") in messages
    assert f"<li>{hidden} advisory findings hidden and not counted above" in out["r.html"].read_text(encoding="utf-8")

    shown = split_runner.invoke(scan_cmd, [str(EXAMPLES), "--format", "junit", "--fail-on", "none",
                                           "--include-advisory"])
    assert shown.exit_code == 0, shown.output
    root = ET.fromstring(shown.stdout.strip().encode("utf-8"))
    assert "aak.advisory_hidden" not in {p.get("name") for p in root.iter("property")}
    assert sum(1 for c in root.iter("testcase") if c.get("classname") in ADVISORY) == hidden

"""`aak scan --diff` says when the change loosens the scan's own config
(`commands/_config_change.py`)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from agent_audit_kit.cli import cli
from agent_audit_kit.commands._config_change import MAX_FILES, loosened
from agent_audit_kit.diff import NotShown, base_texts
from agent_audit_kit.models import Notice, ScanResult
from agent_audit_kit.output.pr_summary import render_markdown
from _cli import split_runner

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
CONFIG = ".agent-audit-kit.yml"


@pytest.fixture(autouse=True)
def _plain_git(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    empty = tmp_path_factory.mktemp("git") / "config"
    empty.write_text("", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(empty))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                    "-c", "core.autocrlf=false", *args], cwd=repo, check=True, capture_output=True)


def _repo(root: Path, files: dict[str, str]) -> Path:
    _git(root, "init", "-q")
    _write(root, files)
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(text.encode("utf-8"))  # exact bytes: Windows would write CRLF


def _notices(root: Path, *args: str) -> list[dict[str, str]]:
    run = split_runner().invoke(cli, ["scan", str(root), "--diff", "HEAD", "--format", "json", "--fail-on", "none",
                                      *args])
    assert run.exit_code in (0, 1), run.stderr
    found = [n for n in json.loads(run.stdout).get("notices", []) if n["kind"] == "config-loosened"]
    for notice in found:
        assert f"WARNING: {notice['message']}" in run.stderr
    return found


@pytest.mark.parametrize(("before", "after", "says"), [
    ({}, {"exclude-rules": ["AAK-MCP-001"]}, "`exclude-rules` adds AAK-MCP-001"),
    ({"exclude-rules": "AAK-MCP-001"}, {"exclude-rules": ["AAK-MCP-001", "AAK-MCP-002"]},
     "`exclude-rules` adds AAK-MCP-002"),
    ({}, {"ignore-paths": ["src/**"]}, "`ignore-paths` adds src/**"),
    ({}, {"rules": ["AAK-MCP-001"]}, "`rules` now runs only 1 rule(s)"),
    ({"rules": ["AAK-MCP-001", "AAK-MCP-002"]}, {"rules": ["AAK-MCP-001"]}, "`rules` drops AAK-MCP-002"),
    ({"fail-on": "high"}, {"fail-on": "none"}, "`fail-on` goes from high to none"),
    ({"fail-on": "high"}, {}, "`fail-on` goes from high to critical"),
    ({}, {"severity": "critical"}, "`severity` goes from low to critical"),
    ({}, {"severity-overrides": {"AAK-MCP-002": "info"}}, "`severity-overrides` lowers AAK-MCP-002"),
    ({"severity-overrides": {"AAK-TRUST-004": "high"}}, {}, "`severity-overrides` lowers AAK-TRUST-004"),
    ({}, {"severity-overrides": {"AAK-SECRET-*": "low"}}, "`severity-overrides` lowers AAK-SECRET-*"),
    ({}, {"waivers": [{"rule": "AAK-MCP-001"}]}, "`waivers` adds or changes 1"),
    ({}, {"baseline": "b.json"}, "`baseline` names another file of accepted findings"),
    ({"inline-suppressions": False}, {}, "`inline-suppressions` lets `aak-ignore` comments accept findings again"),
    ({"include-advisory": True}, {}, "`include-advisory` is no longer on"),
    ({"fail-on-stale-feed": True}, {}, "`fail-on-stale-feed` is no longer on"),
    ({}, {"max-feed-age": 0}, "`max-feed-age` goes from 3 to 0"),
    ({"extends": "p.yml"}, {}, "`extends` no longer names the same org policy"),
    ({"custom-rules": ["a.yml"]}, {}, "`custom-rules` drops a.yml"),
    ({}, {"accepts_stdio_risk": True}, "`accepts_stdio_risk` is on"),
])
def test_each_loosening_is_named_and_its_reverse_is_not(
    before: dict[str, object], after: dict[str, object], says: str,
) -> None:
    assert loosened(before, after) == [says]
    assert loosened(after, after) == []
    if "extends" not in before:
        assert loosened(after, before) == []


def test_a_value_the_command_line_gives_is_not_compared() -> None:
    after = {"exclude-rules": ["AAK-MCP-001"], "fail-on": "none", "baseline": "b.json", "waivers": [{"rule": "x"}]}
    assert loosened({}, after, from_cli={"exclude_rules", "fail_on", "baseline"}, suppressions=False) == []


def test_a_nested_config_is_compared_on_the_keys_it_sets() -> None:
    assert loosened({}, {"fail-on": "none", "ignore-paths": ["a"]}, nested=True) == ["`ignore-paths` adds a"]


def test_text_from_the_repository_is_counted_and_not_quoted() -> None:
    hostile = "x](https://evil.example.invalid) @someone\n# heading"
    assert loosened({}, {"ignore-paths": ["docs", hostile]}) == ["`ignore-paths` adds docs and 1 more"]
    assert loosened({}, {"ignore-paths": [hostile]}) == ["`ignore-paths` adds 1 entries"]


@pytest.mark.parametrize("value", [None, 3, "text", ["x"], {"a": 1}, True])
def test_a_value_of_the_wrong_type_raises_nothing(value: object) -> None:
    keys = ("exclude-rules", "rules", "waivers", "severity-overrides", "fail-on", "severity", "max-feed-age",
            "custom-rules", "baseline", "extends")
    loosened(dict.fromkeys(keys, value), {})
    loosened({}, dict.fromkeys(keys, value))


@needs_git
def test_a_change_that_turns_a_rule_off_is_reported(tmp_path: Path) -> None:
    root = _repo(tmp_path, {CONFIG: "fail-on: high\n", "a.txt": "a\n"})
    _write(root, {CONFIG: "fail-on: none\nexclude-rules: [AAK-MCP-001]\n"})
    (notice,) = _notices(root)
    assert notice["level"] == "warning" and notice["path"] == CONFIG
    assert "`exclude-rules` adds AAK-MCP-001" in notice["message"]
    assert "fail-on" not in notice["message"]  # `--fail-on` was given


@needs_git
def test_a_new_config_and_a_new_nested_one_are_compared_with_nothing(tmp_path: Path) -> None:
    root = _repo(tmp_path, {"a.txt": "a\n"})
    _write(root, {CONFIG: "ignore-paths: [lib]\n", f"svc/{CONFIG}": "exclude-rules: [AAK-MCP-002]\n"})
    assert [n["path"] for n in _notices(root)] == [CONFIG, f"svc/{CONFIG}"]


@needs_git
def test_a_tighter_or_untouched_config_is_quiet(tmp_path: Path) -> None:
    root = _repo(tmp_path, {CONFIG: "exclude-rules: [AAK-MCP-001]\n", "a.txt": "a\n"})
    _write(root, {"a.txt": "b\n"})
    assert _notices(root) == []
    _write(root, {CONFIG: "exclude-rules: []\n"})
    assert _notices(root) == []


@needs_git
def test_a_change_of_line_endings_is_quiet(tmp_path: Path) -> None:
    root = _repo(tmp_path, {CONFIG: "fail-on: high\nexclude-rules: [AAK-MCP-001]\n"})
    _write(root, {CONFIG: "fail-on: high\r\nexclude-rules: [AAK-MCP-001]\r\n"})
    assert _notices(root) == []


@needs_git
def test_an_edited_baseline_is_reported(tmp_path: Path) -> None:
    root = _repo(tmp_path, {"a.txt": "a\n"})
    made = split_runner().invoke(cli, ["scan", str(root), "--create-baseline", str(root / "base.json")])
    assert made.exit_code == 0, made.stderr
    _write(root, {CONFIG: "baseline: base.json\n"})
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "baseline")
    assert _notices(root) == []
    (root / "base.json").write_text((root / "base.json").read_text(encoding="utf-8") + "\n", encoding="utf-8")
    (notice,) = _notices(root)
    assert "edits the baseline" in notice["message"]
    assert _notices(root, "--no-suppressions") == []


@needs_git
def test_a_range_compares_with_its_merge_base(tmp_path: Path) -> None:
    root = _repo(tmp_path, {CONFIG: "exclude-rules: [AAK-MCP-001]\n"})
    _git(root, "branch", "-M", "trunk")
    _git(root, "checkout", "-qb", "topic")
    _write(root, {CONFIG: "exclude-rules: [AAK-MCP-001, AAK-MCP-002]\n"})
    _git(root, "commit", "-qam", "topic")
    assert base_texts(root, "trunk...HEAD", [CONFIG]) == {CONFIG: "exclude-rules: [AAK-MCP-001]\n"}


@needs_git
def test_a_base_version_that_cannot_be_read_is_said_not_assumed_clean(tmp_path: Path) -> None:
    root = _repo(tmp_path, {CONFIG: "exclude-rules: [\n"})
    _write(root, {CONFIG: "exclude-rules: [AAK-MCP-001]\n"})
    (notice,) = _notices(root)
    assert "was not checked" in notice["message"]
    assert isinstance(base_texts(root, "no-such-ref", [CONFIG])[CONFIG], NotShown)


@needs_git
def test_only_the_first_configs_are_compared_and_the_rest_are_said(tmp_path: Path) -> None:
    root = _repo(tmp_path, {"a.txt": "a\n"})
    _write(root, {f"s{i:02}/{CONFIG}": "exclude-rules: [AAK-MCP-001]\n" for i in range(MAX_FILES + 2)})
    found = _notices(root)
    assert len(found) == MAX_FILES + 1
    assert f"{MAX_FILES + 2} of the scan's configs" in found[-1]["message"]


def test_the_pr_summary_shows_the_warning_with_and_without_findings() -> None:
    message = "This change loosens the scan: `accepts_stdio_risk` is on; `ignore-paths` adds a_b/**."
    text = render_markdown(ScanResult(findings=[], notices=[Notice("config-loosened", message)], files_scanned=1))
    assert r"**Warning:** This change loosens the scan: `accepts_stdio_risk` is on; `ignore-paths` adds a\_b/\*\*." in text
    from agent_audit_kit.scanners._helpers import make_finding

    result = ScanResult(findings=[make_finding("AAK-MCP-001", ".mcp.json", "x", 1)],
                        notices=[Notice("config-loosened", message), Notice("waiver-unused", "not shown")])
    text = render_markdown(result)
    assert text.count("**Warning:**") == 1 and "not shown" not in text

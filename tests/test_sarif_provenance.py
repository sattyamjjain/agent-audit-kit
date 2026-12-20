"""SARIF provenance: which commit a run read, when it ran, and the code it exited with.

SARIF 2.1.0 gives each a place: `runs[].versionControlProvenance` (section 3.23)
for the repository and revision, and `runs[].invocations[]` for `exitCode`
(3.20.9) and `startTimeUtc` / `endTimeUtc` (3.20.7, 3.20.8). Without them a SARIF
file names no commit, so a finding cannot be tied to the code it was found in
(LFD126 brief item 3, requirement C12).

The checkout is read from its files, never by running git: the default
`aak scan` starts no program (tests/test_runs_nothing.py), git reads a
repository's config, where some settings make it run one, and the Action's image
has no git. The exit code is decided once, before any report is written, so the
SARIF says the code the process exits with.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from agent_audit_kit.cli import cli
from agent_audit_kit.models import ScanResult
from agent_audit_kit.output.sarif import format_results
from agent_audit_kit.vcs import version_control
from _cli import split_runner

SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER_SHA = "89abcdef0123456789abcdef0123456789abcdef"
START = datetime(2026, 12, 20, 9, 30, 0, 250000, tzinfo=timezone.utc)
END = datetime(2026, 12, 20, 9, 30, 4, tzinfo=timezone.utc)
_GITHUB_ENV = ("GITHUB_WORKSPACE", "GITHUB_SHA", "GITHUB_REPOSITORY", "GITHUB_SERVER_URL", "GITHUB_REF")


@pytest.fixture(autouse=True)
def _no_github_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """CI itself runs on GitHub Actions; its variables must not leak into a case."""
    for name in _GITHUB_ENV:
        monkeypatch.delenv(name, raising=False)


def _checkout(root: Path, head: str = "ref: refs/heads/main\n", url: str | None = "https://github.com/acme/tools.git") -> Path:
    git = root / ".git"
    (git / "refs" / "heads").mkdir(parents=True)
    (git / "HEAD").write_text(head, encoding="utf-8")
    (git / "refs" / "heads" / "main").write_text(SHA + "\n", encoding="utf-8")
    config = "[core]\n\trepositoryformatversion = 0\n"
    if url is not None:
        config += f'[remote "origin"]\n\turl = {url}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n'
    (git / "config").write_text(config, encoding="utf-8")
    return root


def _invocation(doc: dict) -> dict:
    return doc["runs"][0]["invocations"][0]


# ---- the writer ---------------------------------------------------------------------------------


def test_the_writer_records_the_revision_the_times_and_the_exit_code() -> None:
    vc = {"repositoryUri": "https://github.com/acme/tools", "revisionId": SHA, "branch": "main"}
    doc = json.loads(format_results(ScanResult(), started=START, finished=END, exit_code=1, version_control=vc))
    run = doc["runs"][0]
    assert run["versionControlProvenance"] == [vc]
    invocation = _invocation(doc)
    assert {key: invocation[key] for key in ("exitCode", "startTimeUtc", "endTimeUtc")} == {
        "exitCode": 1,
        "startTimeUtc": "2026-12-20T09:30:00.250Z",
        "endTimeUtc": "2026-12-20T09:30:04.000Z",
    }


def test_without_them_the_writer_writes_none_of_the_keys() -> None:
    doc = json.loads(format_results(ScanResult()))
    assert "versionControlProvenance" not in doc["runs"][0]
    assert set(_invocation(doc)) == {"executionSuccessful", "toolExecutionNotifications"}


def test_a_time_in_another_zone_is_written_in_utc() -> None:
    from datetime import timedelta

    ist = timezone(timedelta(hours=5, minutes=30))
    doc = json.loads(format_results(ScanResult(), started=datetime(2026, 12, 20, 15, 0, tzinfo=ist)))
    assert _invocation(doc)["startTimeUtc"] == "2026-12-20T09:30:00.000Z"


def test_exit_code_zero_is_written() -> None:
    assert _invocation(json.loads(format_results(ScanResult(), exit_code=0)))["exitCode"] == 0


# ---- reading the checkout ----------------------------------------------------------------------


def test_a_branch_checkout_gives_its_commit_branch_and_origin(tmp_path: Path) -> None:
    vc = version_control(_checkout(tmp_path))
    assert vc == {
        "repositoryUri": "https://github.com/acme/tools.git",
        "revisionId": SHA,
        "branch": "main",
        "mappedTo": {"uriBaseId": "%SRCROOT%"},
    }


def test_a_detached_checkout_has_no_branch(tmp_path: Path) -> None:
    vc = version_control(_checkout(tmp_path, head=OTHER_SHA + "\n"))
    assert vc is not None and vc["revisionId"] == OTHER_SHA and "branch" not in vc


def test_a_folder_inside_the_checkout_is_not_mapped_to_its_root(tmp_path: Path) -> None:
    sub = _checkout(tmp_path) / "packages" / "web"
    sub.mkdir(parents=True)
    vc = version_control(sub)
    assert vc is not None and vc["revisionId"] == SHA and "mappedTo" not in vc


@pytest.mark.parametrize(
    "url, uri",
    [
        ("https://x-access-token:ghs_abc123@github.com/acme/tools.git", "https://github.com/acme/tools.git"),
        ("https://deploy@git.example.invalid:8443/acme/tools?token=abc#frag", "https://git.example.invalid:8443/acme/tools"),
        ("git@github.com:acme/tools.git", "ssh://github.com/acme/tools.git"),
        ("ssh://git@github.com/acme/tools.git", "ssh://github.com/acme/tools.git"),
        ('"https://github.com/acme/tools.git"', "https://github.com/acme/tools.git"),
    ],
    ids=["token-in-userinfo", "user-port-query", "scp-like", "ssh-url", "quoted"],
)
def test_the_origin_url_loses_its_credentials(tmp_path: Path, url: str, uri: str) -> None:
    vc = version_control(_checkout(tmp_path, url=url))
    assert vc is not None and vc["repositoryUri"] == uri
    assert "ghs_" not in json.dumps(vc) and "token" not in json.dumps(vc)


@pytest.mark.parametrize(
    "url", [None, "/srv/git/tools.git", "file:///srv/git/tools.git", "file://fileserver.example.invalid/srv/tools.git",
            "../tools", "ftp://git.example.invalid/acme/tools.git"],
)
def test_no_usable_origin_and_no_workspace_gives_no_provenance(tmp_path: Path, url: str | None) -> None:
    # SARIF requires `repositoryUri`; a local path would publish a directory name.
    assert version_control(_checkout(tmp_path, url=url)) is None


def test_no_checkout_gives_no_provenance(tmp_path: Path) -> None:
    assert version_control(tmp_path) is None


def test_inside_the_actions_workspace_the_variables_fill_the_gaps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "repo"
    project.mkdir()
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("GITHUB_SHA", OTHER_SHA)
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/tools")
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.example.invalid")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/release")
    assert version_control(project) == {
        "repositoryUri": "https://github.example.invalid/acme/tools",
        "revisionId": OTHER_SHA,
        "branch": "release",
    }


def test_the_checkout_wins_over_the_variables(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("GITHUB_SHA", OTHER_SHA)
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/other")
    vc = version_control(_checkout(tmp_path))
    assert vc is not None and (vc["revisionId"], vc["repositoryUri"]) == (SHA, "https://github.com/acme/tools.git")


def test_outside_the_actions_workspace_the_variables_are_not_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # `aak scan /elsewhere` inside a workflow did not scan the workflow's commit.
    workspace, elsewhere = tmp_path / "ws", tmp_path / "elsewhere"
    workspace.mkdir()
    elsewhere.mkdir()
    monkeypatch.setenv("GITHUB_WORKSPACE", str(workspace))
    monkeypatch.setenv("GITHUB_SHA", OTHER_SHA)
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/tools")
    assert version_control(elsewhere) is None


def test_a_malformed_sha_or_repository_variable_gives_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The variables describe GITHUB_SHA's commit; without a commit id they describe nothing.
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("GITHUB_SHA", "not-a-sha")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/tools")
    assert version_control(tmp_path) is None
    monkeypatch.setenv("GITHUB_SHA", OTHER_SHA)
    assert version_control(tmp_path) == {"repositoryUri": "https://github.com/acme/tools", "revisionId": OTHER_SHA}
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/tools/../../x")
    assert version_control(tmp_path) is None


@pytest.mark.parametrize("checked_out, branch", [(OTHER_SHA, "release"), (SHA, None)], ids=["same", "other"])
def test_the_variables_fill_only_for_the_workflows_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, checked_out: str, branch: str | None,
) -> None:
    # A workflow run for a push to `release` that checked out some other commit,
    # detached and with no origin: neither the branch nor the repository is that commit's.
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("GITHUB_SHA", OTHER_SHA)
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/tools")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/release")
    vc = version_control(_checkout(tmp_path, head=checked_out + "\n", url=None))
    if branch is None:
        assert vc is None
    else:
        assert vc == {"repositoryUri": "https://github.com/acme/tools", "revisionId": OTHER_SHA, "branch": branch,
                      "mappedTo": {"uriBaseId": "%SRCROOT%"}}


# ---- the exit code is the process's ------------------------------------------------------------

_HIGH_SERVER = {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]}}}
_DEEP = '{"mcpServers": ' + "[" * 5000 + "]" * 5000 + "}"


@pytest.mark.parametrize(
    "files, args, expected",
    [
        ({}, ["--fail-on", "high"], 0),
        ({".mcp.json": json.dumps(_HIGH_SERVER)}, ["--fail-on", "high"], 1),
        ({".mcp.json": json.dumps(_HIGH_SERVER)}, ["--fail-on", "none"], 0),
        ({".mcp.json": _DEEP}, ["--fail-on", "none"], 1),
        ({".mcp.json": _DEEP}, ["--fail-on", "none", "--allow-scanner-failure"], 0),
    ],
    ids=["clean", "over-threshold", "no-threshold", "incomplete", "incomplete-allowed"],
)
def test_the_sarif_exit_code_is_the_one_the_scan_exits_with(
    tmp_path: Path, files: dict[str, str], args: list[str], expected: int,
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    for name, text in files.items():
        (project / name).write_text(text, encoding="utf-8")
    out = tmp_path / "out.sarif"
    res = split_runner().invoke(cli, ["scan", str(project), "--format", "sarif", "-o", str(out), *args])
    assert res.exit_code == expected, res.output
    invocation = _invocation(json.loads(out.read_text(encoding="utf-8")))
    assert invocation["exitCode"] == expected
    assert invocation["startTimeUtc"] <= invocation["endTimeUtc"]


def test_an_extra_sarif_report_carries_the_exit_code_too(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    (project / ".mcp.json").write_text(json.dumps(_HIGH_SERVER), encoding="utf-8")
    extra = tmp_path / "extra.sarif"
    res = split_runner().invoke(cli, ["scan", str(project), "--format", "json", "--fail-on", "high",
                                      "--extra-report", f"sarif={extra}"])
    assert res.exit_code == 1, res.output
    assert _invocation(json.loads(extra.read_text(encoding="utf-8")))["exitCode"] == 1


def test_the_stale_feed_gate_is_the_exit_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit.commands import scan as scan_cmd

    monkeypatch.setattr(scan_cmd, "stale_feed_warnings", lambda feeds: ["WARNING: test feed is stale"])
    out = tmp_path / "out.sarif"
    res = split_runner().invoke(cli, ["scan", str(tmp_path), "--format", "sarif", "-o", str(out),
                                      "--fail-on", "none", "--fail-on-stale-feed"])
    assert res.exit_code == 2, res.output
    assert _invocation(json.loads(out.read_text(encoding="utf-8")))["exitCode"] == 2


def test_create_baseline_exits_zero_over_the_threshold(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    (project / ".mcp.json").write_text(json.dumps(_HIGH_SERVER), encoding="utf-8")
    out = tmp_path / "out.sarif"
    res = split_runner().invoke(cli, ["scan", str(project), "--format", "sarif", "-o", str(out), "--fail-on", "high",
                                      "--create-baseline", str(tmp_path / "baseline.json")])
    assert res.exit_code == 0, res.output
    assert _invocation(json.loads(out.read_text(encoding="utf-8")))["exitCode"] == 0


def test_the_scan_records_the_checkout_it_read(tmp_path: Path) -> None:
    project = _checkout(tmp_path / "proj")
    out = tmp_path / "out.sarif"
    split_runner().invoke(cli, ["scan", str(project), "--format", "sarif", "-o", str(out), "--fail-on", "none"])
    run = json.loads(out.read_text(encoding="utf-8"))["runs"][0]
    assert run["versionControlProvenance"][0]["revisionId"] == SHA


_LITERAL = "Zq8RkT3vLmN5pW7xY2bC4dF6gH9jK1sQ0aE3uI5o"  # no provider's format, as in test_held_rule_stand_down.py


@pytest.mark.parametrize("held, expected", [(True, 0), (False, 1)], ids=["held", "gating"])
def test_a_held_rule_over_the_threshold_is_exit_code_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, held: bool, expected: int,
) -> None:
    from agent_audit_kit.rules import gating

    rule = "AAK-MCP-003"
    monkeypatch.setattr(gating, "NOT_GATING", gating.NOT_GATING | {rule} if held else gating.NOT_GATING - {rule})
    config = tmp_path / "proj" / ".cursor" / "mcp.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({"mcpServers": {"s": {"command": "node", "args": ["server.js"],
                                                       "env": {"SERVICE_API_KEY": _LITERAL}}}}), encoding="utf-8")
    out = tmp_path / "out.sarif"
    res = split_runner().invoke(cli, ["scan", str(tmp_path / "proj"), "--rules", rule, "--format", "sarif",
                                      "-o", str(out), "--fail-on", "high"])
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert [r["ruleId"] for r in doc["runs"][0]["results"]] == [rule]
    assert (res.exit_code, _invocation(doc)["exitCode"]) == (expected, expected), res.output


def test_a_stale_feed_comes_before_an_incomplete_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit.commands import scan as scan_cmd

    monkeypatch.setattr(scan_cmd, "stale_feed_warnings", lambda feeds: ["WARNING: test feed is stale"])
    project = tmp_path / "proj"
    project.mkdir()
    (project / ".mcp.json").write_text(_DEEP, encoding="utf-8")
    out = tmp_path / "out.sarif"
    res = split_runner().invoke(cli, ["scan", str(project), "--format", "sarif", "-o", str(out),
                                      "--fail-on", "none", "--fail-on-stale-feed"])
    assert res.exit_code == 2, res.output
    assert _invocation(json.loads(out.read_text(encoding="utf-8")))["exitCode"] == 2


def _sarif_scan(project: Path, out: Path) -> str:
    split_runner().invoke(cli, ["scan", str(project), "--format", "sarif", "-o", str(out), "--fail-on", "none"])
    return out.read_text(encoding="utf-8")


def test_source_date_epoch_pins_both_times(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1766223000")
    project = tmp_path / "proj"
    project.mkdir()
    (project / ".mcp.json").write_text(json.dumps(_HIGH_SERVER), encoding="utf-8")
    first = _sarif_scan(project, tmp_path / "a.sarif")
    invocation = _invocation(json.loads(first))
    assert (invocation["startTimeUtc"], invocation["endTimeUtc"]) == ("2025-12-20T09:30:00.000Z",) * 2
    assert _sarif_scan(project, tmp_path / "b.sarif") == first, "a rebuild must write the same bytes"


@pytest.mark.parametrize("epoch", ["", "soon", "-5", "1.5", "9" * 30])
def test_a_source_date_epoch_that_is_no_time_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, epoch: str,
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", epoch)
    project = tmp_path / "proj"
    project.mkdir()
    invocation = _invocation(json.loads(_sarif_scan(project, tmp_path / "a.sarif")))
    assert invocation["startTimeUtc"] >= "2026-", "the scan's own clock, not an ignored or wrapped value"

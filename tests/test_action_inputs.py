"""The Action's inputs, their fixed argument slots, and `write-sarif`.

A Docker action hands its inputs to the container as positional arguments, so
action.yml's `runs.args` order and the `$N` that entrypoint.sh reads each input
from have to agree, and an input added or removed in the middle would shift every
later one. The slots are therefore fixed: a new input takes the next number and a
removed one keeps its slot as ''. `SLOTS` below is that table; a PR that adds an
input appends it here.

`upload-sarif` (slot 5) never uploaded; it only printed a pointer to the upload
step. It is now the deprecated name of `write-sarif` (slot 15): set, it prints a
deprecation warning and its value is used for `write-sarif`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
ENTRYPOINT = REPO / "entrypoint.sh"
SARIF_NAME = "agent-audit-results.sarif"

SLOTS = [
    "path",                   # 1
    "severity",               # 2
    "fail-on",                # 3
    "format",                 # 4
    "upload-sarif",           # 5, deprecated name of write-sarif
    "include-user-config",    # 6
    "rules",                  # 7
    "exclude-rules",          # 8
    "preset",                 # 9
    "ignore-paths",           # 10
    "config",                 # 11
    "comment-on-pr",          # 12
    "fingerprint-strategy",   # 13
    "update-feeds",           # 14
    "write-sarif",            # 15
    "baseline",               # 16
    "sarif-suppressed",       # 17
    "badge-json",             # 18
    "feed-bundle",            # 19
    "extra-reports",          # 20
    "org-policy",             # 21
    "allow-policy-fetch",     # 22
    "require-policy-sha256",  # 23
    "no-suppressions",        # 24
]


def _action() -> dict:
    return yaml.safe_load((REPO / "action.yml").read_text(encoding="utf-8"))


def _defaults() -> dict[str, str]:
    """What GitHub passes for each input when a workflow sets none of them."""
    return {name: str(spec.get("default", "")) for name, spec in _action()["inputs"].items()}


def test_args_follow_the_slot_table() -> None:
    action = _action()
    assert action["runs"]["args"] == [f"${{{{ inputs.{name} }}}}" for name in SLOTS]
    # Declared in slot order too, so the table is readable in one place.
    assert list(action["inputs"]) == SLOTS


def test_the_entrypoint_reads_each_input_from_its_slot_with_the_same_default() -> None:
    text = ENTRYPOINT.read_text(encoding="utf-8")
    documented = re.findall(r'^#\s+\$(\d+)\s+=\s+([a-z0-9-]+)\s+\(default: "([^"]*)"', text, re.M)
    assert [(int(n), name) for n, name, _ in documented] == list(enumerate(SLOTS, start=1))

    read = {
        int(n): (name, default)
        for name, n, default in re.findall(r'^INPUT_([A-Z0-9_]+)="\$\{(\d+):-(.*)\}"$', text, re.M)
    }
    defaults = _defaults()
    for slot, name in enumerate(SLOTS, start=1):
        assert read[slot][0] == name.upper().replace("-", "_"), slot
        assert read[slot][1] == defaults[name], name
    for _, name, default in documented:
        assert default == defaults[name], name


def test_upload_sarif_is_a_deprecated_alias_and_write_sarif_defaults_on() -> None:
    inputs = _action()["inputs"]
    upload = inputs["upload-sarif"]
    assert upload["default"] == ""   # so the entrypoint can tell "set" from "not set"
    assert "write-sarif" in upload["deprecationMessage"]
    assert "0.9.0" in upload["deprecationMessage"]
    assert inputs["write-sarif"]["default"] == "true"


# ---------------------------------------------------------------------------
# The entrypoint, run against a stand-in CLI that writes a one-result SARIF.
# ---------------------------------------------------------------------------

_SARIF = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "agent-audit-kit", "rules": []}},
        "results": [{"ruleId": "AAK-MCP-001", "level": "error", "message": {"text": "x"}}],
    }],
}
_DEPRECATION = "::warning title=AgentAuditKit::upload-sarif is deprecated"
_POINTER = "::notice title=AgentAuditKit SARIF::"


def _run(
    tmp_path: Path, exit_code: int = 0, slots: int = len(SLOTS), score_exit: int = 0, update_exit: int = 0,
    real_cli: bool = False, **inputs: str,
) -> tuple[subprocess.CompletedProcess[str], dict[str, str], Path]:
    """Run entrypoint.sh as the Action would, with ``inputs`` (underscores for
    hyphens) over action.yml's defaults, passing the first ``slots`` arguments.
    Returns the process, the step outputs and the workspace, which is also the
    working directory, as in a Docker action. The stand-in CLI logs every call
    to ``calls.txt``; its `score` writes ``{}`` to its ``-o`` file and exits
    ``score_exit``, writing nothing when that is not 0; its `update` exits
    ``update_exit``. With ``real_cli`` it is this checkout's CLI instead."""
    workspace, bin_dir = tmp_path / "ws", tmp_path / "bin"
    workspace.mkdir(exist_ok=True)
    bin_dir.mkdir()
    fake = bin_dir / "agent-audit-kit"
    fake.write_text(
        "#!/usr/bin/env bash\n"
        f"printf '%s\\n' \"$*\" >> '{tmp_path / 'calls.txt'}'\n"
        f"if [ \"$1\" = update ]; then exit {update_exit}; fi\n"
        f"if [ \"$1\" = scan ]; then printf '%s\\n' \"$@\" > '{tmp_path / 'args.txt'}'; fi\n"
        'if [ "$1" = score ]; then\n'
        '  out=""; while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; fi; shift; done\n'
        f'  if [ {score_exit} -eq 0 ]; then mkdir -p "$(dirname "$out")"; printf "{{}}" > "$out"; fi\n'
        f"  exit {score_exit}\n"
        "fi\n"
        "out=''\n"
        'while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; fi; shift; done\n'
        f"printf '%s' '{json.dumps(_SARIF)}' > \"$out\"\n"
        f"exit {exit_code}\n",
        encoding="utf-8",
    )
    if real_cli:
        fake.write_text(
            f'#!/usr/bin/env bash\nPYTHONPATH="{REPO}" exec "{sys.executable}" -m agent_audit_kit.cli "$@"\n',
            encoding="utf-8",
        )
    fake.chmod(0o755)
    values = {**_defaults(), "update-feeds": "false", "comment-on-pr": "false"}
    values.update({key.replace("_", "-"): value for key, value in inputs.items()})
    outputs_file = tmp_path / "outputs.txt"
    env = {
        key: value for key, value in os.environ.items()
        if key not in ("GITHUB_EVENT_NAME", "GITHUB_TOKEN", "GITHUB_EVENT_PATH")
    }
    env.update(
        PATH=f"{bin_dir}{os.pathsep}{env.get('PATH', '')}",
        GITHUB_OUTPUT=str(outputs_file),
        GITHUB_WORKSPACE=str(workspace),
        GITHUB_STEP_SUMMARY=str(tmp_path / "summary.md"),
    )
    proc = subprocess.run(
        ["bash", str(ENTRYPOINT), *[values[name] for name in SLOTS[:slots]]],
        cwd=workspace, env=env, capture_output=True, text=True,
    )
    outputs = dict(
        line.split("=", 1) for line in outputs_file.read_text(encoding="utf-8").splitlines()
    )
    return proc, outputs, workspace


needs_bash = pytest.mark.skipif(
    os.name == "nt" or shutil.which("bash") is None,
    reason="needs bash; entrypoint.sh runs only in the Linux image",
)


@needs_bash
def test_by_default_the_sarif_is_written_and_pointed_at(tmp_path: Path) -> None:
    proc, outputs, workspace = _run(tmp_path)

    assert proc.returncode == 0, proc.stderr
    assert outputs["sarif-file"] == SARIF_NAME
    assert (workspace / SARIF_NAME).is_file()
    assert _POINTER in proc.stdout
    assert "does NOT upload to Code Scanning" in proc.stdout
    assert _DEPRECATION not in proc.stdout


@needs_bash
@pytest.mark.parametrize("scan_exit", [0, 1])
def test_upload_sarif_true_warns_and_keeps_working(tmp_path: Path, scan_exit: int) -> None:
    proc, outputs, workspace = _run(tmp_path, exit_code=scan_exit, upload_sarif="true")

    assert proc.returncode == scan_exit
    assert outputs["exit-code"] == str(scan_exit)
    assert _DEPRECATION in proc.stdout
    assert "rename it to write-sarif" in proc.stdout
    assert outputs["sarif-file"] == SARIF_NAME
    assert (workspace / SARIF_NAME).is_file()
    assert _POINTER in proc.stdout


@needs_bash
@pytest.mark.parametrize(
    "inputs",
    [{"write_sarif": "false"}, {"upload_sarif": "false"}, {"upload_sarif": "false", "write_sarif": "true"}],
    ids=["write-sarif-false", "upload-sarif-false", "upload-sarif-wins"],
)
def test_false_keeps_the_report_out_of_the_workspace(tmp_path: Path, inputs: dict[str, str]) -> None:
    proc, outputs, workspace = _run(tmp_path, exit_code=1, **inputs)

    assert proc.returncode == 1
    assert "sarif-file" not in outputs
    assert not (workspace / SARIF_NAME).exists()
    assert _POINTER not in proc.stdout
    # The counts still come from the report, written outside the workspace.
    assert outputs["findings-count"] == "1"
    assert (_DEPRECATION in proc.stdout) == ("upload_sarif" in inputs)


@needs_bash
def test_the_pointer_is_for_sarif_only(tmp_path: Path) -> None:
    proc, outputs, _ = _run(tmp_path, format="json")

    assert proc.returncode == 0, proc.stderr
    assert _POINTER not in proc.stdout
    assert outputs["sarif-file"] == SARIF_NAME


@needs_bash
def test_an_args_list_without_slot_15_gets_write_sarif_on(tmp_path: Path) -> None:
    """An args list that stops at update-feeds, as every release before
    write-sarif passed, leaves slot 15 to its default."""
    proc, outputs, workspace = _run(tmp_path, slots=14)

    assert proc.returncode == 0, proc.stderr
    assert outputs["sarif-file"] == SARIF_NAME
    assert (workspace / SARIF_NAME).is_file()
    assert _POINTER in proc.stdout


def _scan_args(tmp_path: Path) -> list[str]:
    return (tmp_path / "args.txt").read_text(encoding="utf-8").splitlines()


@needs_bash
def test_suppressed_results_are_omitted_and_no_baseline_is_passed_by_default(tmp_path: Path) -> None:
    """GitHub code scanning ignores SARIF suppressions[], so the Action leaves
    suppressed results out unless asked (`sarif-suppressed`)."""
    proc, _, _ = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    args = _scan_args(tmp_path)
    assert args[args.index("--sarif-suppressed") + 1] == "omit"
    assert "--baseline" not in args


@needs_bash
def test_the_baseline_and_sarif_suppressed_inputs_reach_the_scan(tmp_path: Path) -> None:
    proc, _, _ = _run(tmp_path, baseline=".aak-baseline.json", sarif_suppressed="include")
    assert proc.returncode == 0, proc.stderr
    args = _scan_args(tmp_path)
    assert args[args.index("--baseline") + 1] == ".aak-baseline.json"
    assert args[args.index("--sarif-suppressed") + 1] == "include"


# ---------------------------------------------------------------------------
# no-suppressions (slot 24): a pull request cannot loosen its own verdict.
# ---------------------------------------------------------------------------


@needs_bash
def test_no_suppressions_is_off_by_default(tmp_path: Path) -> None:
    proc, _, _ = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "--no-suppressions" not in _scan_args(tmp_path)


@needs_bash
def test_an_older_workflow_without_the_slot_runs_with_suppressions(tmp_path: Path) -> None:
    proc, _, _ = _run(tmp_path, slots=23)
    assert proc.returncode == 0, proc.stderr
    assert "--no-suppressions" not in _scan_args(tmp_path)


@needs_bash
def test_no_suppressions_true_reaches_the_scan(tmp_path: Path) -> None:
    proc, _, _ = _run(tmp_path, no_suppressions="true")
    assert proc.returncode == 0, proc.stderr
    assert "--no-suppressions" in _scan_args(tmp_path)


@needs_bash
def test_a_baseline_input_beside_no_suppressions_is_dropped_with_a_warning(tmp_path: Path) -> None:
    proc, _, _ = _run(tmp_path, no_suppressions="true", baseline=".aak-baseline.json")
    assert proc.returncode == 0, proc.stderr
    args = _scan_args(tmp_path)
    assert "--no-suppressions" in args and "--baseline" not in args
    assert "::warning title=AgentAuditKit suppressions::the baseline input" in proc.stdout


@needs_bash
def test_a_pull_request_cannot_baseline_its_own_finding_away(tmp_path: Path) -> None:
    """The threat model's open row: a pull request adds a baseline (or a waiver,
    or an aak-ignore comment) through the repository's own config and passes.
    Run end to end through entrypoint.sh with this checkout's CLI."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    shutil.copy(REPO / "examples" / "vulnerable-configs" / "01-no-auth-remote" / ".mcp.json", workspace / ".mcp.json")
    created = subprocess.run(
        [sys.executable, "-m", "agent_audit_kit.cli", "scan", str(workspace), "--create-baseline",
         str(workspace / ".aak-baseline.json"), "--format", "json", "--no-step-summary"],
        env={**os.environ, "PYTHONPATH": str(REPO)}, capture_output=True, text=True,
    )
    assert created.returncode == 0, created.stderr
    (workspace / ".agent-audit-kit.yml").write_text("baseline: .aak-baseline.json\n", encoding="utf-8")

    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    loosened, _, _ = _run(tmp_path / "a", real_cli=True, path=str(workspace))
    assert loosened.returncode == 0, loosened.stdout + loosened.stderr

    held, outputs, _ = _run(tmp_path / "b", real_cli=True, path=str(workspace), no_suppressions="true")
    assert held.returncode == 1, held.stdout + held.stderr
    assert int(outputs["critical-count"]) >= 1


# ---------------------------------------------------------------------------
# badge-json (slot 18): `score --badge-json` after the scan, never by default.
# ---------------------------------------------------------------------------

_BADGE_WARNING = "::warning title=AgentAuditKit badge::"


def _calls(tmp_path: Path) -> list[str]:
    return (tmp_path / "calls.txt").read_text(encoding="utf-8").splitlines()


def test_badge_json_defaults_to_empty() -> None:
    assert _action()["inputs"]["badge-json"]["default"] == ""


@needs_bash
def test_no_badge_is_written_by_default(tmp_path: Path) -> None:
    proc, _, _ = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert [call.split()[0] for call in _calls(tmp_path)] == ["scan"]


@needs_bash
def test_a_linked_badge_directory_deletes_nothing_outside(tmp_path: Path) -> None:
    """The badge step removes an old badge first; `badges -> ../outside` in the checkout
    must not make that a file outside it."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "badge.json").write_text("kept", encoding="utf-8")
    (tmp_path / "ws").mkdir()
    (tmp_path / "ws" / "badges").symlink_to(outside, target_is_directory=True)
    _run(tmp_path, score_exit=2, badge_json="badges/badge.json")
    assert (outside / "badge.json").read_text(encoding="utf-8") == "kept"


@needs_bash
def test_badge_json_scores_the_scanned_path_after_the_scan(tmp_path: Path) -> None:
    proc, _, workspace = _run(tmp_path, exit_code=1, path="server", badge_json=".aak/badge.json")

    assert proc.returncode == 1   # the scan's exit code, not the score's
    calls = _calls(tmp_path)
    assert calls[0].startswith("scan server ")
    assert calls[1:] == ["score server --badge-json -o .aak/badge.json"]
    assert (workspace / ".aak" / "badge.json").read_text(encoding="utf-8") == "{}"
    assert _BADGE_WARNING not in proc.stdout


@needs_bash
def test_a_failed_badge_warns_keeps_the_scan_exit_and_leaves_no_old_badge(tmp_path: Path) -> None:
    """A score that did not finish writes nothing, and the badge an earlier run
    left at the path is gone, so an attest step reading it fails instead of
    signing an old grade."""
    old = tmp_path / "ws" / ".aak" / "badge.json"
    old.parent.mkdir(parents=True)
    old.write_text('{"message": "A"}', encoding="utf-8")

    proc, _, _ = _run(tmp_path, score_exit=1, badge_json=".aak/badge.json")

    assert proc.returncode == 0, proc.stderr
    assert not old.exists()
    warnings = [line for line in proc.stdout.splitlines() if line.startswith(_BADGE_WARNING)]
    assert len(warnings) == 1 and "exited 1" in warnings[0]


# ---------------------------------------------------------------------------
# feed-bundle (slot 19): import a bundle instead of downloading the feeds.
# ---------------------------------------------------------------------------

_FEEDS_WARNING = "::warning title=AgentAuditKit feeds::"


def test_feed_bundle_defaults_to_empty() -> None:
    assert _defaults()["feed-bundle"] == ""


@needs_bash
@pytest.mark.parametrize("update_feeds", ["true", "false"])
def test_a_feed_bundle_is_imported_before_the_scan_instead_of_the_update(tmp_path: Path, update_feeds: str) -> None:
    proc, _, _ = _run(tmp_path, feed_bundle="feeds/aak-feeds-0.7.0.tar.gz", update_feeds=update_feeds)

    assert proc.returncode == 0, proc.stderr
    calls = _calls(tmp_path)
    assert calls[0] == "update --import feeds/aak-feeds-0.7.0.tar.gz"
    assert calls[1].startswith("scan . ") and len(calls) == 2
    assert _FEEDS_WARNING not in proc.stdout


@needs_bash
def test_a_refused_import_warns_and_scans_with_the_feeds_on_hand(tmp_path: Path) -> None:
    proc, outputs, _ = _run(tmp_path, update_exit=2, feed_bundle="aak-feeds.tar.gz")

    assert proc.returncode == 0, proc.stderr
    assert outputs["exit-code"] == "0"
    assert [call.split()[0] for call in _calls(tmp_path)] == ["update", "scan"]
    warnings = [line for line in proc.stdout.splitlines() if line.startswith(_FEEDS_WARNING)]
    assert warnings == [f"{_FEEDS_WARNING}agent-audit-kit update --import exited 2; scanning with the feeds "
                        "already on hand (the scan names any stale one)."]


@needs_bash
def test_without_a_feed_bundle_update_feeds_still_decides(tmp_path: Path) -> None:
    _run(tmp_path, update_feeds="true")
    assert _calls(tmp_path)[0] == "update --nvd-days 0"


# ---------------------------------------------------------------------------
# extra-reports (slot 20): one --extra-report per FORMAT=PATH line.
# ---------------------------------------------------------------------------


def test_extra_reports_defaults_to_empty() -> None:
    assert _action()["inputs"]["extra-reports"]["default"] == ""


@needs_bash
def test_no_extra_report_is_passed_by_default(tmp_path: Path) -> None:
    proc, _, _ = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "--extra-report" not in _scan_args(tmp_path)


@needs_bash
def test_each_extra_reports_line_becomes_one_extra_report(tmp_path: Path) -> None:
    lines = "junit=aak-junit.xml\n\n  html=reports/aak report.html  \ngitlab-sast=gl-sast-report.json\n"
    proc, _, _ = _run(tmp_path, extra_reports=lines)
    assert proc.returncode == 0, proc.stderr
    args = _scan_args(tmp_path)
    values = [args[i + 1] for i, arg in enumerate(args) if arg == "--extra-report"]
    assert values == ["junit=aak-junit.xml", "html=reports/aak report.html", "gitlab-sast=gl-sast-report.json"]

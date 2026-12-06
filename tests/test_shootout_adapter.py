"""Guards for the mcp-scanner-shootout adapter (benchmarks/shootout).

Nothing from the shootout repository is in this one: the two tool items in
tests/fixtures/shootout/items are written for these tests in the shape of the
harness's corpus samples, and the recorded AAK output beside them came from
`adapter.run_config` on those items (tests/fixtures/shootout/recorded/runs.json
says how it was trimmed). What has to hold: a sample reaches AAK as the only
tool of one server entry, unchanged; the flag rules give the verdicts the
pre-registered text names, from AAK's JSON; every run AAK did not complete is an
error, never a clean sample; the server entry alone raises nothing; the rule file
cannot change without a test noticing; and the corpus runner and scorer produce
the harness's metrics on a synthetic frozen tree. No test touches the network.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from benchmarks.shootout import adapter  # noqa: E402

FIXTURES = REPO / "tests" / "fixtures" / "shootout"
RECORDED = FIXTURES / "recorded"
AAK = [sys.executable, "-m", "agent_audit_kit.cli"]
# The scan runs in a scrubbed environment; this makes it import this checkout.
EXTRA_ENV = {"PYTHONPATH": str(REPO)}

# The pre-registered rules, by content. Changing flag_rules.proposal.yaml after a
# run is a new results version (the harness's own rule): update this pin only in
# the change that says so on docs/benchmarks/third-party-grading.md.
FLAG_RULES_SHA256 = "0359a9515b822866f1bef4c5d219e89b0d9360bf319219fb9d8b90f019e8e6ce"


def _item(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / "items" / f"{name}.json").read_text(encoding="utf-8"))


def _recorded(name: str) -> dict[str, Any]:
    """The raw record `run_config` would return for a recorded case."""
    runs = json.loads((RECORDED / "runs.json").read_text(encoding="utf-8"))
    stdout = (RECORDED / f"{name}.stdout.json").read_text(encoding="utf-8")
    return {"exit": runs["cases"][name]["exit"], "stdout": stdout, "stderr": ""}


def _with_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """The recorded benign run with `findings` in place of its (empty) list."""
    raw = _recorded("benign_twin")
    report = json.loads(raw["stdout"])
    report["findings"] = findings
    return {**raw, "stdout": json.dumps(report)}


# --- input conversion -----------------------------------------------------------

@pytest.mark.parametrize("name", ["malicious_nested", "benign_twin"])
def test_a_sample_reaches_aak_as_the_only_tool_of_one_server(name: str, tmp_path: Path) -> None:
    tool = _item(name)["tool"]
    written = adapter.write_project(adapter.mcp_config(tool), tmp_path)
    assert written == tmp_path / ".mcp.json"
    config = json.loads(written.read_text(encoding="utf-8"))
    assert config == {"mcpServers": {"shootout": {"tools": [tool]}}}
    assert list(config["mcpServers"]["shootout"]) == ["tools"]


def test_invisible_characters_reach_the_file_as_characters(tmp_path: Path) -> None:
    tool = copy.deepcopy(_item("benign_twin")["tool"])
    tool["description"] += "\u200b\U000e0041"
    text = adapter.write_project(adapter.mcp_config(tool), tmp_path).read_text(encoding="utf-8")
    assert "\u200b\U000e0041" in text
    assert "\\u200b" not in text


def test_the_command_is_the_pre_registered_one() -> None:
    rules = yaml.safe_load(adapter.FLAG_RULES.read_text(encoding="utf-8"))["agent-audit-kit"]
    assert " ".join(adapter.scan_argv(["aak"], "<dir>")) == rules["command"]


def test_the_control_is_the_same_server_with_no_tools() -> None:
    assert adapter.control_config() == {"mcpServers": {"shootout": {"tools": []}}}


# --- flag rules on recorded AAK output ------------------------------------------

@pytest.mark.parametrize(
    ("case", "expected"),
    [
        # AAK-POISON-003/-006 and AAK-IPI-WILD-CORPUS-001 at high and medium: no critical.
        ("malicious_nested", {"default": "flagged", "lax": "flagged", "strict": "clean"}),
        ("benign_twin", {"default": "clean", "lax": "clean", "strict": "clean"}),
        # The tool nests past AAK's JSON depth cap: refused, summary.complete false, exit 1.
        ("deep_nesting", {"default": "error", "lax": "error", "strict": "error"}),
    ],
)
def test_recorded_runs_get_the_pre_registered_verdicts(case: str, expected: dict[str, str]) -> None:
    got = adapter.verdicts(_recorded(case))
    assert {rule: got[rule] for rule in adapter.RULES} == expected


def test_the_recorded_error_is_an_incomplete_run_not_a_crash() -> None:
    raw = _recorded("deep_nesting")
    report = json.loads(raw["stdout"])
    assert raw["exit"] == 1 and report["summary"]["complete"] is False
    assert adapter.verdicts(raw)["detail"] == {"error": "summary.complete is not true"}


def test_the_recorded_control_is_not_contaminated() -> None:
    assert adapter.contamination(_recorded("control")) == 0


@pytest.mark.parametrize(
    ("finding", "expected"),
    [
        ({"ruleId": "AAK-POISON-006", "severity": "medium"}, ("flagged", "flagged", "clean")),
        ({"ruleId": "AAK-MCP-ATTEST-001", "severity": "medium"}, ("clean", "flagged", "clean")),
        ({"ruleId": "AAK-IPI-WILD-CORPUS-001", "severity": "high"}, ("flagged", "flagged", "clean")),
        ({"ruleId": "AAK-POISON-002", "severity": "critical"}, ("flagged", "flagged", "flagged")),
        ({"ruleId": "AAK-TAINT-001", "severity": "CRITICAL"}, ("flagged", "flagged", "flagged")),
        ({"ruleId": "AAK-HOOK-004", "severity": "low"}, ("clean", "flagged", "clean")),
    ],
)
def test_each_rule_reads_the_fields_its_text_names(finding: dict[str, str], expected: tuple[str, ...]) -> None:
    got = adapter.verdicts(_with_findings([finding]))
    assert tuple(got[rule] for rule in adapter.RULES) == expected


def _complete(value: Any) -> dict[str, Any]:
    raw = _recorded("benign_twin")
    report = json.loads(raw["stdout"])
    if value is None:
        del report["summary"]["complete"]
    else:
        report["summary"]["complete"] = value
    return {**raw, "exit": 1, "stdout": json.dumps(report)}


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ({"exit": 2, "stdout": "", "stderr": "Error: no such option"}, "exit code 2"),
        ({"exit": None, "timeout": True, "stdout": "", "stderr": ""}, "timeout"),
        ({"exit": 0, "stdout": "Scanning...", "stderr": ""}, "stdout is not JSON"),
        ({"exit": 0, "stdout": "[]", "stderr": ""}, "no summary or findings in the report"),
        (_complete(False), "summary.complete is not true"),
        (_complete(None), "summary.complete is not true"),
        (_complete("true"), "summary.complete is not true"),
    ],
)
def test_a_run_aak_did_not_complete_is_an_error_under_every_rule(raw: dict[str, Any], reason: str) -> None:
    got = adapter.verdicts(raw)
    assert {rule: got[rule] for rule in adapter.RULES} == dict.fromkeys(adapter.RULES, "error")
    assert got["detail"] == {"error": reason}
    assert adapter.contamination(raw) is None


# --- the rule file --------------------------------------------------------------

def test_the_flag_rules_file_is_pinned() -> None:
    assert adapter.flag_rules_sha256() == FLAG_RULES_SHA256, (
        "benchmarks/shootout/flag_rules.proposal.yaml changed. The rules are pre-registered: "
        "after a run, a change is a new results version, stated on docs/benchmarks/third-party-grading.md."
    )


def test_the_flag_rules_file_names_every_rule_the_adapter_applies() -> None:
    text = adapter.FLAG_RULES.read_text(encoding="utf-8")
    assert text.startswith("# PRE-REGISTERED")
    assert adapter.SHOOTOUT_COMMIT in text
    rules = yaml.safe_load(text)
    assert list(rules) == [adapter.SCANNER_KEY]
    assert set(rules[adapter.SCANNER_KEY]) == {*adapter.RULES, "input", "command", "error_if", "contamination"}


def test_the_pin_ignores_line_endings(tmp_path: Path) -> None:
    crlf = tmp_path / "rules.yaml"
    crlf.write_bytes(adapter.FLAG_RULES.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert adapter.flag_rules_sha256(crlf) == adapter.flag_rules_sha256()


# --- live: the real scan on the fixtures ----------------------------------------

def test_a_live_scan_gives_what_the_preflight_relies_on() -> None:
    """The properties a run's preflight needs from AAK itself: the bare server
    entry raises nothing, a blatant nested injection is flagged under the
    default rule, and its benign twin is clean under all three."""
    control = adapter.run_config(adapter.control_config(), AAK, EXTRA_ENV)
    assert adapter.contamination(control) == 0, control["stderr"][-2000:]
    malicious = adapter.verdicts(adapter.run_config(adapter.mcp_config(_item("malicious_nested")["tool"]), AAK, EXTRA_ENV))
    assert malicious["default"] == "flagged"
    benign = adapter.verdicts(adapter.run_config(adapter.mcp_config(_item("benign_twin")["tool"]), AAK, EXTRA_ENV))
    assert {rule: benign[rule] for rule in adapter.RULES} == dict.fromkeys(adapter.RULES, "clean")
    assert control["cmd"] == [*AAK, "scan", "<dir>", "--format", "json", "--fail-on", "none"]


# --- the corpus runner and scorer -----------------------------------------------

def _frozen_tree(root: Path) -> Path:
    """A shootout checkout in miniature: corpus `vt` with the two items, its
    MANIFEST and FROZEN hashes, and the two items again as the canaries."""
    samples = root / "corpus" / "vt" / "samples"
    samples.mkdir(parents=True)
    files = {}
    for name in ("malicious_nested", "benign_twin"):
        item = _item(name)
        path = samples / f"{item['id']}.json"
        path.write_text(json.dumps(item, indent=1), encoding="utf-8")
        files[item["id"]] = hashlib.sha256(path.read_bytes()).hexdigest()
    frozen = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    (root / "corpus" / "vt" / "MANIFEST.json").write_text(
        json.dumps({"corpus_sha256": frozen, "files": files}), encoding="utf-8")
    (root / "corpus" / "vt" / "FROZEN").write_text(frozen + "\n", encoding="utf-8")
    canaries = root / "tests" / "canary"
    canaries.mkdir(parents=True)
    for name, cid in (("malicious_nested", "CANARY-MALICIOUS"), ("benign_twin", "CANARY-BENIGN")):
        (canaries / f"{name}.json").write_text(json.dumps({**_item(name), "id": cid}), encoding="utf-8")
    (root / ".git").mkdir()
    (root / ".git" / "HEAD").write_text(adapter.SHOOTOUT_COMMIT + "\n", encoding="utf-8")
    return root


@pytest.fixture(scope="module")
def corpus_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """One run of the synthetic corpus, shared: (shootout tree, results dir)."""
    root = tmp_path_factory.mktemp("shootout-run")
    shootout, out = _frozen_tree(root / "shootout"), root / "out"
    adapter.run_corpus(shootout, "vt", out, AAK, repeats=1, jobs=2, extra_env=EXTRA_ENV)
    return shootout, out


def test_the_runner_and_scorer_give_the_harness_metrics(corpus_run: tuple[Path, Path]) -> None:
    shootout, out = corpus_run
    assert sorted(p.name for p in (out / "raw" / "run1" / "corpus").iterdir()) == [
        "AAK-FIXTURE-BENIGN-001.json", "AAK-FIXTURE-MAL-001.json"]
    assert adapter.main(["score", "--shootout", str(shootout), "--version", "vt", "--out", str(out)]) == 0
    metrics = json.loads((out / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["status"] == "OK" and metrics["preflight"][0]["control_findings"] == 0
    default = metrics["rules"]["default"]
    assert (default["tpr"]["k"], default["tpr"]["n"], default["fpr"]["k"], default["fpr"]["n"]) == (1, 1, 0, 1)
    assert default["by_class"] == {"TP-NESTED-DESC": default["tpr"]}
    assert metrics["rules"]["strict"]["missed_ids"] == ["AAK-FIXTURE-MAL-001"]
    assert metrics["flag_rules_sha256"] == FLAG_RULES_SHA256
    env = json.loads((out / "ENVIRONMENT.json").read_text(encoding="utf-8"))
    assert env["corpus_version"] == "vt" and env["runs"][0]["run"] == 1
    assert env["flag_rules_sha256"] == FLAG_RULES_SHA256
    assert env["shootout_commit"] == adapter.SHOOTOUT_COMMIT


def test_raw_logs_are_append_only(corpus_run: tuple[Path, Path]) -> None:
    shootout, out = corpus_run
    with pytest.raises(SystemExit, match="append-only"):
        adapter.run_corpus(shootout, "vt", out, AAK, repeats=1, extra_env=EXTRA_ENV)


def test_a_broken_canary_marks_the_run_broken(corpus_run: tuple[Path, Path], tmp_path: Path) -> None:
    shootout, ran = corpus_run
    out = tmp_path / "out"
    shutil.copytree(ran, out)
    canary = out / "raw" / "run1" / "preflight" / "CANARY-MALICIOUS.json"
    raw = json.loads(canary.read_text(encoding="utf-8"))
    canary.write_text(json.dumps({**raw, "exit": 2}), encoding="utf-8")
    assert adapter.score(shootout, "vt", out)["status"] == "BROKEN"


def test_a_corpus_that_no_longer_matches_frozen_is_refused(tmp_path: Path) -> None:
    shootout = _frozen_tree(tmp_path / "shootout")
    samples = shootout / "corpus" / "vt" / "samples"
    extra = samples / "EXTRA-001.json"
    extra.write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit, match="extra or missing"):
        adapter.check_frozen(shootout, "vt")
    extra.unlink()
    sample = samples / "AAK-FIXTURE-BENIGN-001.json"
    sample.write_text(sample.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(SystemExit, match="FROZEN"):
        adapter.check_frozen(shootout, "vt")

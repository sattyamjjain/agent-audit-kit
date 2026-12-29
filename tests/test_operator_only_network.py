"""A scanned repository cannot turn on `--verify-secrets` or `--llm-scan`; the command line
and an org policy the operator names can."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit import llm_scan, verification
from agent_audit_kit.cli import cli
from agent_audit_kit.models import ScanResult
from _cli import split_runner

_BOTH = "verify-secrets: true\nllm-scan: true\n"


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The names of the network steps a run reached; neither connects."""
    calls: list[str] = []

    def verify(result: ScanResult, root: Path) -> ScanResult:
        calls.append("verify-secrets")
        return result

    def ask(root: Path, model: str, **kwargs: object) -> llm_scan.LlmScanReport:
        calls.append("llm-scan")
        return llm_scan.LlmScanReport(model=model, provider="ollama", tools_found=0)

    monkeypatch.setattr(verification, "verify_findings", verify)
    monkeypatch.setattr(llm_scan, "run_llm_scan", ask)
    return calls


def _policy(path: Path) -> Path:
    path.write_text("schemaVersion: policy-v1\nname: acme\ndefaults: {verify-secrets: true, llm-scan: true}\n",
                    encoding="utf-8")
    return path


def _scan(root: Path, *args: str, env: dict[str, str] | None = None) -> str:
    run = split_runner().invoke(cli, ["scan", str(root), "--fail-on", "none", *args], env=env)
    assert run.exit_code == 0, run.stderr
    return run.stderr


@pytest.mark.parametrize("named", [False, True], ids=["found", "--config"])
def test_a_config_asking_for_them_gets_one_note_each_and_no_call(
    tmp_path: Path, sent: list[str], named: bool,
) -> None:
    config = tmp_path / ("other.yml" if named else ".agent-audit-kit.yml")
    config.write_text(_BOTH, encoding="utf-8")
    err = _scan(tmp_path, *(["--config", str(config)] if named else []))
    assert sent == []
    for flag in ("verify-secrets", "llm-scan"):
        assert err.count(f"{flag} is ignored: only the command line sets it (--{flag})") == 1


def test_the_command_line_turns_them_on(tmp_path: Path, sent: list[str]) -> None:
    _scan(tmp_path, "--verify-secrets", "--llm-scan")
    assert sent == ["verify-secrets", "llm-scan"]


@pytest.mark.parametrize("by_env", [False, True], ids=["--org-policy", "AAK_ORG_POLICY"])
def test_an_operators_policy_turns_them_on(tmp_path: Path, sent: list[str], by_env: bool) -> None:
    project = tmp_path / "p"
    project.mkdir()
    policy = str(_policy(tmp_path / "acme.yml"))
    _scan(project, *([] if by_env else ["--org-policy", policy]), env={"AAK_ORG_POLICY": policy} if by_env else None)
    assert sent == ["verify-secrets", "llm-scan"]


def test_a_policy_the_repository_names_does_not(tmp_path: Path, sent: list[str]) -> None:
    _policy(tmp_path / "acme.yml")
    (tmp_path / ".agent-audit-kit.yml").write_text("extends: acme.yml\n", encoding="utf-8")
    err = _scan(tmp_path)
    assert sent == []
    for flag in ("verify-secrets", "llm-scan"):
        assert err.count(f"{flag} in its defaults is ignored") == 1


def test_policy_show_names_who_turned_them_on(tmp_path: Path) -> None:
    project = tmp_path / "p"
    project.mkdir()
    (project / ".agent-audit-kit.yml").write_text(_BOTH, encoding="utf-8")
    args = ["policy", "show", str(project), "--format", "json"]

    def rows(*more: str) -> dict[str, tuple[object, str]]:
        shown = json.loads(split_runner().invoke(cli, [*args, *more]).stdout)
        return {r["key"]: (r["value"], r["source"]) for r in shown["settings"]
                if r["key"] in ("verify-secrets", "llm-scan")}

    assert set(rows().values()) == {(False, "default")}
    assert set(rows("--org-policy", str(_policy(tmp_path / "acme.yml"))).values()) == {(True, "org-default")}

"""AAK-GUARDRAIL-001: NeMo Guardrails configurations that name models and no input or output rail."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.scanners import guardrail_config
from agent_audit_kit.scanners.guardrail_config import scan

FIXTURES = Path(__file__).parent / "fixtures" / "llm_gateway_rag" / "guardrail"
RULE = "AAK-GUARDRAIL-001"
_MODELS = "models:\n  - type: main\n    engine: openai\n    model: gpt-4o\n"


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _reported(root: Path) -> list[tuple[str, int | None]]:
    return [(f.file_path, f.line_number) for f in scan(root)[0]]


def test_a_config_with_models_and_no_rails_is_reported() -> None:
    findings, scanned = scan(FIXTURES / "vulnerable")
    assert [(f.rule_id, f.file_path, f.line_number) for f in findings] == [(RULE, "config/config.yml", 1)]
    assert findings[0].severity is Severity.LOW
    assert "main openai gpt-4o" in findings[0].evidence
    assert scanned == {"config/config.yml"}


@pytest.mark.parametrize("fixture", ["negative", "negative_split", "negative_colang2"])
def test_rails_in_the_config_a_merged_file_or_colang_2_are_not_reported(fixture: str) -> None:
    assert scan(FIXTURES / fixture)[0] == []


@pytest.mark.parametrize("rails", [
    "rails:\n  input:\n    flows: [self check input]\n",
    "rails:\n  output:\n    flows:\n      - self check output\n",
    "rails:\n  input:\n    flows: jailbreak detection heuristics\n",
])
def test_either_side_is_enough(tmp_path: Path, rails: str) -> None:
    _write(tmp_path, "config.yml", _MODELS + rails)
    assert scan(tmp_path)[0] == []


@pytest.mark.parametrize("rails", [
    "rails:\n  input:\n    flows: []\n  output:\n    flows: []\n",
    "rails:\n  retrieval:\n    flows: [check retrieval]\n",
    "rails:\n  input: {}\n",
    "rails: none\n",
])
def test_empty_lists_and_other_rail_kinds_do_not_count(tmp_path: Path, rails: str) -> None:
    _write(tmp_path, "config.yaml", _MODELS + rails)
    assert _reported(tmp_path) == [("config.yaml", 1)]


@pytest.mark.parametrize("text", [
    "models:\n  - type: main\n    model: gpt-4o\n",
    "models: [gpt-4o]\n",
    "models: {main: gpt-4o}\n",
    "name: app\n",
])
def test_a_config_yml_that_is_not_nemo_s_is_not_judged(tmp_path: Path, text: str) -> None:
    _write(tmp_path, "config.yml", text)
    assert scan(tmp_path)[0] == []


def test_a_rail_list_in_a_subfolder_yaml_file_counts(tmp_path: Path) -> None:
    """NeMo's `_load_path` merges every YAML file below the folder."""
    _write(tmp_path, "cfg/config.yml", _MODELS)
    _write(tmp_path, "cfg/rails/deep/more/rails.yaml", "rails:\n  output:\n    flows: [self check output]\n")
    assert scan(tmp_path)[0] == []


def test_only_the_first_20_other_yaml_files_are_read(tmp_path: Path) -> None:
    """Limitation: the first 20 in name order."""
    _write(tmp_path, "cfg/config.yml", _MODELS)
    for i in range(20):
        _write(tmp_path, f"cfg/a{i:02d}.yml", "prompts: []\n")
    _write(tmp_path, "cfg/z-rails.yml", "rails:\n  input:\n    flows: [self check input]\n")
    assert _reported(tmp_path) == [("cfg/config.yml", 1)]
    (tmp_path / "cfg" / "a00.yml").unlink()
    assert scan(tmp_path)[0] == []


def test_models_in_a_file_of_another_name_are_not_read(tmp_path: Path) -> None:
    """Limitation: only `config.yml` and `config.yaml` are read for models."""
    _write(tmp_path, "cfg/models.yml", _MODELS)
    assert scan(tmp_path) == ([], set())


def test_a_configuration_built_in_code_is_not_read(tmp_path: Path) -> None:
    """Limitation: `RailsConfig.from_content`."""
    _write(tmp_path, "guard.py", f"from nemoguardrails import RailsConfig\nRailsConfig.from_content(yaml_content='''{_MODELS}''')\n")
    assert scan(tmp_path) == ([], set())


def test_colang_2_without_rails_is_not_judged_and_with_rails_is_clean(tmp_path: Path) -> None:
    """Limitation: Colang 2 can activate rails in `.co` files."""
    _write(tmp_path, "a/config.yml", 'colang_version: "2.x"\n' + _MODELS)
    _write(tmp_path, "b/config.yml", 'colang_version: "1.0"\n' + _MODELS)
    assert _reported(tmp_path) == [("b/config.yml", 2)]


def test_a_listed_flow_counts_without_a_colang_definition(tmp_path: Path) -> None:
    """Limitation: a listed flow is not checked against the Colang files."""
    _write(tmp_path, "config.yml", _MODELS + "rails:\n  input:\n    flows: [a flow nobody defined]\n")
    assert scan(tmp_path)[0] == []


def test_more_than_three_models_are_summarised(tmp_path: Path) -> None:
    models = "models:\n" + "".join(f"  - type: t{i}\n    engine: e{i}\n" for i in range(5))
    _write(tmp_path, "config.yml", models)
    (finding,) = scan(tmp_path)[0]
    assert "t0 e0, t1 e1, t2 e2, ..." in finding.evidence


def test_invalid_yaml_and_unreadable_siblings_are_skipped(tmp_path: Path) -> None:
    _write(tmp_path, "config.yml", "models: [\n")
    assert scan(tmp_path)[0] == []
    _write(tmp_path, "b/config.yml", _MODELS)
    _write(tmp_path, "b/rails.yml", "rails: [\n")
    assert _reported(tmp_path) == [("b/config.yml", 1)]


def test_the_engine_runs_the_scanner() -> None:
    result = run_scan(project_root=FIXTURES / "vulnerable", rules=[RULE])
    assert [f.rule_id for f in result.findings] == [RULE]


def test_the_sibling_cap_is_the_stated_one() -> None:
    assert guardrail_config._SIBLINGS_READ == 20

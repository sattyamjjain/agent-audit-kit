"""Reading custom rule files: every check, each error's line, the id guards and where files may be."""

from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path

import pytest

from agent_audit_kit.custom_rules import loader
from agent_audit_kit.custom_rules.loader import RuleFileError, load_files, load_for_scan, load_rule_file
from agent_audit_kit.custom_rules.model import MAX_RULES, CustomRule
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules import builtin
from agent_audit_kit.rules.builtin import RETIRED_RULE_IDS, RULES

REPO = Path(__file__).resolve().parent.parent
EXAMPLES = REPO / "examples" / "custom-rules"
SCHEMA = REPO / "schema" / "custom-rules-v1.schema.json"

GOOD_RULE = """\
  - id: CUSTOM-T-001
    title: A test rule
    severity: high
    target: mcp-server
    remediation: Fix it.
    match: { path: command, equals: npx }
"""


def _file(tmp_path: Path, body: str, name: str = "rules.yml") -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def _rules(tmp_path: Path, rules: str, name: str = "rules.yml") -> Path:
    return _file(tmp_path, "schemaVersion: custom-rules-v1\nrules:\n" + textwrap.dedent(rules), name)


def _problems(path: Path) -> list[str]:
    with pytest.raises(RuleFileError) as caught:
        load_rule_file(path, path.name)
    return caught.value.lines()


def test_a_good_rule_loads_with_its_defaults(tmp_path: Path) -> None:
    rule = load_rule_file(_rules(tmp_path, GOOD_RULE), "rules.yml")[0]
    assert isinstance(rule, CustomRule)
    assert (rule.rule_id, rule.severity, rule.category, rule.description, rule.gating) == (
        "CUSTOM-T-001", Severity.HIGH, Category.MCP_CONFIG, "A test rule", True,
    )
    assert rule.where == "rules.yml:3"
    definition = rule.to_rule_definition()
    assert definition.origin == "custom" and definition.rule_file == "rules.yml"
    assert definition.atlas_references == [] and definition.owasp_llm_references == []


@pytest.mark.parametrize("rules, line, problem", [
    ("  - id: AAK-MCP-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: command, exists: true}\n", 3, "must be CUSTOM-"),
    ("  - id: CUSTOM-ab\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: command, exists: true}\n", 3, "must be CUSTOM-"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: urgent\n    target: hook\n    remediation: r\n"
     "    match: {path: command, exists: true}\n", 5, "severity is one of"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: server\n    remediation: r\n"
     "    match: {path: command, exists: true}\n", 6, "target is one of"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    category: composition\n    match: {path: command, exists: true}\n", 8, "category is one of"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    serverity: low\n    match: {path: command, exists: true}\n", 8, "unknown key 'serverity'"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n"
     "    match: {path: command, exists: true}\n", 3, "missing remediation"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: url, exists: true}\n", 8, "'url' is not a field of a hook document"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: command, regex: '(a)\\1'}\n", 8, "backreference"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: command, equals: npx, contains: x}\n", 8, "exactly one operator"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: command, matches: x}\n", 8, "unknown key 'matches'"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {all: []}\n", 8, "non-empty list"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {all: [{path: command, exists: true}], any: [{path: event, exists: true}]}\n", 8, "only key"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: command, quantifier: some, exists: true}\n", 8, "quantifier is any or all"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: command, in: []}\n", 8, "in takes a list"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: command, exists: yes please}\n", 8, "exists takes true or false"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: command, equals: [a]}\n", 8, "equals takes a scalar"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: command, regex: x, report: each-match}\n", 8, "report: each-match goes on a regex leaf whose"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    gating: maybe\n    match: {path: command, exists: true}\n", 8, "gating is true or false"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    help-uri: ftp://x\n    match: {path: command, exists: true}\n", 8, "help-uri is an http"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    owasp-mcp: [MCP04]\n    match: {path: command, exists: true}\n", 8, "only an mcp-server rule"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: mcp-server\n    remediation: r\n"
     "    owasp-agentic: [ASI99]\n    match: {path: command, exists: true}\n", 8, "not an id AAK maps"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: mcp-server\n    remediation: r\n"
     "    message: 'server {url'\n    match: {path: command, exists: true}\n", 8, "not closed"),
    ("  - id: CUSTOM-T-001\n    title: t\n    severity: high\n    target: hook\n    remediation: r\n"
     "    message: 'hook {url}'\n    match: {path: command, exists: true}\n", 8, "'url' is not a field"),
    ("  - id: CUSTOM-T-001\n    title: \"two\\nlines\"\n    severity: high\n    target: hook\n    remediation: r\n"
     "    match: {path: command, exists: true}\n", 4, "one line"),
    ("  - just a string\n", 3, "each rule is a map"),
])
def test_each_problem_names_its_line(tmp_path: Path, rules: str, line: int, problem: str) -> None:
    lines = _problems(_rules(tmp_path, rules))
    assert len(lines) == 1, lines
    assert lines[0].startswith(f"rules.yml:{line}: "), lines
    assert problem in lines[0], lines


def test_each_match_goes_only_where_it_reports(tmp_path: Path) -> None:
    nested = """\
      - id: CUSTOM-T-001
        title: t
        severity: low
        target: instruction
        remediation: r
        match: {any: [{path: text, regex: x, report: each-match}]}
    """
    assert "top-level all" in _problems(_rules(tmp_path, nested))[0]
    twice = nested.replace(
        "match: {any: [{path: text, regex: x, report: each-match}]}",
        "match: {all: [{path: text, regex: x, report: each-match}, {path: text, regex: y, report: each-match}]}",
    )
    assert "at most one report" in _problems(_rules(tmp_path, twice))[0]
    fine = nested.replace("{any: [", "{all: [")
    assert load_rule_file(_rules(tmp_path, fine), "rules.yml")[0].rule_id == "CUSTOM-T-001"


def test_every_bad_rule_of_a_file_is_listed(tmp_path: Path) -> None:
    body = GOOD_RULE.replace("severity: high", "severity: nope") + GOOD_RULE.replace("CUSTOM-T-001", "CUSTOM-T-002").replace(
        "target: mcp-server", "target: nope")
    lines = _problems(_rules(tmp_path, body))
    assert [line.split(": ", 1)[1].split(" ")[0] for line in lines] == ["severity", "target"]


@pytest.mark.parametrize("body, problem", [
    ("rules: []\n", "schemaVersion must be custom-rules-v1"),
    ("schemaVersion: custom-rules-v1\nversion: 1\nrules: []\n", "unknown key 'version'"),
    ("schemaVersion: custom-rules-v1\nrules: {}\n", "rules must be a list"),
    ("- a\n- b\n", "a rule file is a map"),
    ("schemaVersion: [unclosed\n", "not valid YAML"),
])
def test_file_level_problems(tmp_path: Path, body: str, problem: str) -> None:
    assert any(problem in line for line in _problems(_file(tmp_path, body)))


def test_an_id_defined_twice_in_a_file_is_an_error(tmp_path: Path) -> None:
    lines = _problems(_rules(tmp_path, GOOD_RULE + GOOD_RULE))
    assert lines == ["rules.yml:9: CUSTOM-T-001 is defined twice in this file"]


def test_a_file_over_the_cap_is_refused_unread(tmp_path: Path) -> None:
    path = _file(tmp_path, "schemaVersion: custom-rules-v1\n# " + "x" * 1_000_001 + "\nrules: []\n")
    assert "cannot be read" in _problems(path)[0]


def test_a_yaml_bomb_is_refused(tmp_path: Path) -> None:
    lines = ["a: &a [x, x, x, x, x, x, x, x, x]"]
    for i in range(1, 9):
        lines.append(f"a{i}: &a{i} [" + ", ".join([f"*a{i - 1}" if i > 1 else "*a"] * 9) + "]")
    path = _file(tmp_path, "\n".join(lines) + "\n")
    assert "not valid YAML" in _problems(path)[0]


def test_registry_refuses_a_custom_id() -> None:
    with pytest.raises(ValueError, match="CUSTOM- ids belong to custom rules"):
        builtin._r("CUSTOM-SNEAKY-001", "t", "d", Severity.LOW, Category.AGENT_CONFIG, "r")
    assert "CUSTOM-SNEAKY-001" not in RULES


def test_no_builtin_retired_or_reserved_id_can_be_a_custom_id() -> None:
    from agent_audit_kit.custom_rules.model import ID_RE
    from agent_audit_kit.output.coverage_map import _RESERVED_2026_07_28

    assert not any(ID_RE.fullmatch(rid) for rid in [*RULES, *RETIRED_RULE_IDS])
    assert not any(ID_RE.fullmatch(spec["rule_id_prefix"] + "-001") for spec in _RESERVED_2026_07_28)


def test_load_files_refuses_a_file_repeating_another_files_id(tmp_path: Path) -> None:
    first = _rules(tmp_path, GOOD_RULE, "a.yml")
    second = _rules(tmp_path, GOOD_RULE, "b.yml")
    loaded = load_files([(first, "a.yml"), (second, "b.yml")])
    assert [r.rule_id for r in loaded.rules] == ["CUSTOM-T-001"]
    assert loaded.refused == {"b.yml": "CUSTOM-T-001 is already defined in a.yml"}


def test_load_files_stops_at_the_rule_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loader, "MAX_RULES", 1)
    first = _rules(tmp_path, GOOD_RULE, "a.yml")
    second = _rules(tmp_path, GOOD_RULE.replace("T-001", "T-002"), "b.yml")
    loaded = load_files([(first, "a.yml"), (second, "b.yml")])
    assert [r.rule_id for r in loaded.rules] == ["CUSTOM-T-001"]
    assert "at most 1 custom rules" in loaded.refused["b.yml"]
    assert MAX_RULES == 500


def test_a_rule_holds_at_most_its_leaves(tmp_path: Path) -> None:
    leaves = ", ".join("{path: command, exists: true}" for _ in range(loader.MAX_LEAVES + 1))
    rule = GOOD_RULE.replace("match: { path: command, equals: npx }", f"match: {{all: [{leaves}]}}")
    assert f"at most {loader.MAX_LEAVES} leaves" in _problems(_rules(tmp_path, rule))[0]


def test_conditions_nest_at_most_their_depth(tmp_path: Path) -> None:
    deep = "{path: command, exists: true}"
    for _ in range(loader.MAX_CONDITION_DEPTH + 1):
        deep = "{not: " + deep + "}"
    rule = GOOD_RULE.replace("match: { path: command, equals: npx }", f"match: {deep}")
    assert "nest at most 16" in _problems(_rules(tmp_path, rule))[0]


# --- Which files a scan reads ----------------------------------------------------------


def test_the_config_names_files_folders_and_globs(tmp_path: Path) -> None:
    rules_dir = tmp_path / ".aak" / "rules"
    rules_dir.mkdir(parents=True)
    _rules(rules_dir, GOOD_RULE, "a.yml")
    _rules(rules_dir, GOOD_RULE.replace("T-001", "T-002"), "b.yaml")
    (rules_dir / "notes.txt").write_text("not a rule file", encoding="utf-8")
    loaded = load_for_scan({"custom-rules": [".aak/rules"]}, tmp_path)
    assert [r.rule_id for r in loaded.rules] == ["CUSTOM-T-001", "CUSTOM-T-002"]
    glob = load_for_scan({"custom-rules": ".aak/rules/*.yml"}, tmp_path)
    assert [r.rule_id for r in glob.rules] == ["CUSTOM-T-001"]
    assert glob.rules[0].source == ".aak/rules/a.yml"


def test_a_missing_config_entry_is_refused_and_an_empty_glob_warned(tmp_path: Path) -> None:
    loaded = load_for_scan({"custom-rules": ["missing.yml", "none/*.yml"]}, tmp_path)
    assert loaded.rules == []
    assert "does not exist" in loaded.refused["missing.yml"]
    assert loaded.warnings == [".agent-audit-kit.yml: custom-rules entry none/*.yml names no rule file"]


def test_a_repository_config_cannot_point_outside_the_project(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    outside = _rules(tmp_path, GOOD_RULE, "outside.yml")
    (project / "link.yml").symlink_to(outside)
    loaded = load_for_scan({"custom-rules": ["../outside.yml", str(outside), "link.yml"]}, project)
    assert loaded.rules == []
    assert len(loaded.refused) == 3
    assert all("outside the scanned project" in why for why in loaded.refused.values())


def test_a_config_named_with_config_may_point_inside_its_own_folder(tmp_path: Path) -> None:
    project, org = tmp_path / "project", tmp_path / "org"
    project.mkdir()
    (org / "rules").mkdir(parents=True)
    _rules(org / "rules", GOOD_RULE, "a.yml")
    config = org / "aak.yml"
    config.write_text("custom-rules: [rules/a.yml]\n", encoding="utf-8")
    loaded = load_for_scan({"custom-rules": ["rules/a.yml"]}, project, config_path=str(config))
    assert [r.rule_id for r in loaded.rules] == ["CUSTOM-T-001"]
    escape = load_for_scan({"custom-rules": ["../project"]}, project, config_path=str(config))
    assert escape.rules == []


def test_command_line_paths_are_read_wherever_they_are(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "project"
    project.mkdir()
    outside = _rules(tmp_path, GOOD_RULE, "outside.yml")
    monkeypatch.chdir(project)
    loaded = load_for_scan({}, project, cli_entries=[str(outside)])
    assert [r.rule_id for r in loaded.rules] == ["CUSTOM-T-001"]
    with pytest.raises(ValueError, match="no such file"):
        load_for_scan({}, project, cli_entries=["missing.yml"])


@pytest.mark.parametrize("value", [5, [1], {"a": "b"}, [""]])
def test_a_malformed_config_value_is_an_error(tmp_path: Path, value: object) -> None:
    with pytest.raises(ValueError, match="custom-rules in the config"):
        load_for_scan({"custom-rules": value}, tmp_path)


# --- The JSON schema -------------------------------------------------------------------


def _yaml(path: Path) -> object:
    import yaml

    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_the_examples_validate_against_the_schema() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    files = sorted(EXAMPLES.glob("*.yml"))
    assert len(files) == 5
    for path in files:
        jsonschema.Draft202012Validator(schema).validate(_yaml(path))
        assert load_rule_file(path, os.fspath(path))


def test_the_schema_rejects_what_the_loader_rejects() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    bad = {"schemaVersion": "custom-rules-v1", "rules": [{
        "id": "AAK-MCP-001", "title": "t", "severity": "high", "target": "mcp-server", "remediation": "r",
        "match": {"path": "command", "equals": "npx"},
    }]}
    assert list(jsonschema.Draft202012Validator(schema).iter_errors(bad))
    bad["rules"][0]["id"] = "CUSTOM-OK-001"  # type: ignore[index]
    bad["rules"][0]["match"] = {"path": "command", "equals": "npx", "regex": "x"}  # type: ignore[index]
    assert list(jsonschema.Draft202012Validator(schema).iter_errors(bad))

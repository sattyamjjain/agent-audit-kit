"""The public Python API docs/reference/python-api.md promises.

Names in `agent_audit_kit.__all__`, the parameters of `run_scan`, the fields of
`Finding` and `ScanResult` and the members of `Severity` and `Category` are
public: within a minor series nothing is removed or renamed, and a new parameter
or field arrives with a default. These pins fail on any change, so an addition is
made here on purpose and a removal or rename is seen before it ships.

A PR that adds a field or parameter adds it to the tuple below (with its default,
so existing positional and keyword construction keeps working).
"""

from __future__ import annotations

import dataclasses
import importlib.resources
import inspect
import subprocess
import sys
from pathlib import Path

import pytest

import agent_audit_kit
from agent_audit_kit import engine, models

REPO_ROOT = Path(__file__).resolve().parent.parent

RUN_SCAN_PARAMETERS = (
    ("project_root", inspect.Parameter.empty),
    ("include_user_config", False),
    ("ignore_paths", None),
    ("rules", None),
    ("exclude_rules", None),
    ("verbose_callback", None),
    ("strict_loading", False),
    ("max_feed_age_days", None),
    # Added last, with a default: the scanner modules to run, for `aak check-file`.
    ("only_modules", None),
    ("scope", "project"),
    # The custom rules a scan runs beside AAK's (`aak scan --custom-rules`).
    ("custom_rules", ()),
    # The org policy whose allow and deny lists AAK-ORGPOLICY-* judge (`aak scan --org-policy`).
    ("org_policy", None),
    # Rule ids each nested config excludes, applied before the stand-downs (monorepo configs).
    ("drop", None),
    # The seconds the scanners may run before the rest are reported INCOMPLETE (`aak scan --max-scan-time`).
    ("time_budget", None),
)

#: Fields without a default, in order: the positional part of `Finding(...)`.
FINDING_REQUIRED = ("rule_id", "title", "description", "severity", "category", "file_path")
FINDING_FIELDS = FINDING_REQUIRED + (
    "line_number",
    "evidence",
    "remediation",
    "cve_references",
    "owasp_mcp_references",
    "owasp_agentic_references",
    "adversa_references",
    "incident_references",
    "aicm_references",
    "owasp_ast_references",
    "related_locations",
    "suppression",
    "atlas_references",
    "owasp_llm_references",
    "cosai_mcp_references",
    "nist_ai_600_1_references",
    "maestro_references",
    "original_severity",
    # The nested config a finding falls under, and that config's owner and business unit.
    "config",
    "owner",
    "business_unit",
)
SCAN_RESULT_FIELDS = (
    "findings",
    "files_scanned",
    "rules_evaluated",
    "scan_duration_ms",
    "score",
    "grade",
    "data_feeds",
    "agent_surface_files",
    "suppressed",
    "notices",
    "baseline_file",
    "analysis",
    "scope",
    "advisory_hidden",
    "policy",
    "config_scopes",
    "rules_run",
    "modules_read",
)
SEVERITY_MEMBERS = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info"}
CATEGORY_MEMBERS = {
    "MCP_CONFIG": "mcp-config",
    "HOOK_INJECTION": "hook-injection",
    "TRUST_BOUNDARY": "trust-boundary",
    "SECRET_EXPOSURE": "secret-exposure",
    "SUPPLY_CHAIN": "supply-chain",
    "AGENT_CONFIG": "agent-config",
    "TOOL_POISONING": "tool-poisoning",
    "TAINT_ANALYSIS": "taint-analysis",
    "TRANSPORT_SECURITY": "transport-security",
    "A2A_PROTOCOL": "a2a-protocol",
    "LEGAL_COMPLIANCE": "legal-compliance",
    "MCP_SERVER_CARD": "mcp-server-card",
    "COMPOSITION": "composition",
    "AGENTIC_SKILL": "agentic-skill",
}


def test_every_name_in_all_resolves() -> None:
    assert agent_audit_kit.__all__ == [
        "__version__", "RULE_COUNT", "SCANNER_COUNT", "CORPUS_N", "run_scan", "ScanResult",
        "Finding", "Severity", "Category", "format_json", "format_sarif",
    ]
    for name in agent_audit_kit.__all__:
        assert getattr(agent_audit_kit, name) is not None, name
        assert name in dir(agent_audit_kit), name


def test_the_lazy_names_are_the_real_objects() -> None:
    from agent_audit_kit.output import json_report, sarif

    assert agent_audit_kit.run_scan is engine.run_scan
    assert agent_audit_kit.ScanResult is models.ScanResult
    assert agent_audit_kit.Finding is models.Finding
    assert agent_audit_kit.Severity is models.Severity
    assert agent_audit_kit.Category is models.Category
    assert agent_audit_kit.format_json is json_report.format_results
    assert agent_audit_kit.format_sarif is sarif.format_results


def test_an_unknown_attribute_is_still_an_attribute_error() -> None:
    with pytest.raises(AttributeError, match="no attribute 'not_a_name'"):
        getattr(agent_audit_kit, "not_a_name")


def test_importing_the_package_loads_no_engine_or_scanner() -> None:
    """`from agent_audit_kit import __version__` runs in dozens of modules; the API
    names must not make it import the engine and every scanner."""
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]); "
        "import agent_audit_kit; from agent_audit_kit import __version__, RULE_COUNT; "
        "assert agent_audit_kit.__file__.startswith(sys.argv[1]), agent_audit_kit.__file__; "
        "print(sorted(m for m in sys.modules if m.startswith('agent_audit_kit')))"
    )
    out = subprocess.run(
        [sys.executable, "-I", "-c", code, str(REPO_ROOT)],
        capture_output=True, text=True, check=True, timeout=60,
    )
    assert out.stdout.strip() == "['agent_audit_kit']", out.stdout + out.stderr


def test_run_scan_parameters_are_pinned() -> None:
    params = inspect.signature(agent_audit_kit.run_scan).parameters
    assert tuple((name, p.default) for name, p in params.items()) == RUN_SCAN_PARAMETERS


def test_finding_fields_are_pinned_and_new_ones_have_defaults() -> None:
    fields = dataclasses.fields(agent_audit_kit.Finding)
    assert tuple(f.name for f in fields) == FINDING_FIELDS
    required = tuple(
        f.name for f in fields
        if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING
    )
    assert required == FINDING_REQUIRED


def test_scan_result_fields_are_pinned_and_all_have_defaults() -> None:
    fields = dataclasses.fields(agent_audit_kit.ScanResult)
    assert tuple(f.name for f in fields) == SCAN_RESULT_FIELDS
    assert all(
        f.default is not dataclasses.MISSING or f.default_factory is not dataclasses.MISSING for f in fields
    )
    agent_audit_kit.ScanResult()


def test_enum_members_are_pinned() -> None:
    assert {m.name: m.value for m in agent_audit_kit.Severity} == SEVERITY_MEMBERS
    assert {m.name: m.value for m in agent_audit_kit.Category} == CATEGORY_MEMBERS


def test_the_package_ships_py_typed() -> None:
    assert importlib.resources.files("agent_audit_kit").joinpath("py.typed").is_file()


def test_module_all_lists_resolve() -> None:
    for module in (engine, models):
        for name in module.__all__:
            assert hasattr(module, name), f"{module.__name__}.__all__ names {name}, which it lacks"
    assert set(engine.__all__) == {"run_scan", "ScannerLoadError", "scanner_manifest", "reset_registry"}
    assert {"Finding", "ScanResult", "Severity", "Category"} <= set(models.__all__)


def test_the_documented_example_runs(tmp_path: Path) -> None:
    """The example in docs/reference/python-api.md, against an empty directory."""
    import json

    from agent_audit_kit import Severity, format_json, run_scan

    result = run_scan(tmp_path)
    assert result.findings_at_or_above(Severity.HIGH) == []
    doc = json.loads(format_json(result, Severity.LOW, project_root=tmp_path))
    assert doc["schemaVersion"] == "json-v1"
    page = (REPO_ROOT / "docs" / "reference" / "python-api.md").read_text(encoding="utf-8")
    assert "from agent_audit_kit import Severity, format_json, run_scan" in page

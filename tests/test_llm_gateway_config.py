"""AAK-LLMGW-001, -002 and -003: LiteLLM proxy and Kong ai-proxy configurations.

The committed fixtures (`tests/fixtures/llm_gateway_rag/`, README there for the
documents each key was read from) hold no credential-shaped value: the cases
that need one build it here, in `tmp_path`, from pieces.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.scanners import llm_gateway_config
from agent_audit_kit.scanners.llm_gateway_config import scan

FIXTURES = Path(__file__).parent / "fixtures" / "llm_gateway_rag"
LITERAL_RULE = "AAK-LLMGW-001"
WEAK_MASTER_RULE = "AAK-LLMGW-002"
FORWARDED_RULE = "AAK-LLMGW-003"

# Built from pieces so no committed line reads as a credential.
_PROVIDER_VALUE = "-".join(("prov", "ider", "value", "0123456789"))
_DB_URL = "postgresql://llmproxy:" + "pass" + "word9090" + "@db:5432/litellm"
_HEAD = "model_list:\n  - model_name: gpt-4o\n    litellm_params:\n      model: openai/gpt-4o\n"


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _rules(root: Path) -> list[tuple[str, str, int | None]]:
    findings, _ = scan(root)
    return [(f.rule_id, f.file_path, f.line_number) for f in findings]


# ---------------------------------------------------------------------------
# The committed fixtures
# ---------------------------------------------------------------------------


def test_the_vulnerable_litellm_config_reports_each_rule_on_its_line() -> None:
    assert _rules(FIXTURES / "litellm" / "vulnerable") == [
        (LITERAL_RULE, "config.yaml", 13),
        (WEAK_MASTER_RULE, "config.yaml", 14),
        (FORWARDED_RULE, "config.yaml", 15),
    ]


def test_the_fixed_litellm_config_reports_nothing() -> None:
    findings, scanned = scan(FIXTURES / "litellm" / "negative")
    assert findings == [] and scanned == {"config.yaml"}


def test_the_opt_out_switched_on_in_compose_and_kubernetes_is_reported() -> None:
    assert _rules(FIXTURES / "litellm" / "vulnerable_deploy") == [
        (WEAK_MASTER_RULE, "docker-compose.yml", 8),
        (WEAK_MASTER_RULE, "k8s/deployment.yaml", 12),
    ]


def test_the_opt_out_set_to_a_value_litellm_does_not_read_as_true_is_not_reported() -> None:
    assert scan(FIXTURES / "litellm" / "negative_deploy")[0] == []


def test_vault_and_deck_references_in_kong_are_not_literals() -> None:
    assert scan(FIXTURES / "kong" / "negative")[0] == []


def test_severities_come_from_the_registry() -> None:
    findings, _ = scan(FIXTURES / "litellm" / "vulnerable")
    assert {f.rule_id: f.severity for f in findings} == {
        LITERAL_RULE: Severity.HIGH, WEAK_MASTER_RULE: Severity.HIGH, FORWARDED_RULE: Severity.MEDIUM,
    }


def test_evidence_never_carries_a_value_and_survives_redaction(tmp_path: Path) -> None:
    _write(tmp_path, "config.yaml", _HEAD + f"      api_key: {_PROVIDER_VALUE}\ngeneral_settings:\n"
           f"  master_key: {_PROVIDER_VALUE}\n  database_url: {_DB_URL}\n"
           "  dangerously_permit_weak_or_unset_master_key: true\n")
    findings, _ = scan(tmp_path)
    assert len(findings) == 4
    for finding in findings:
        assert _PROVIDER_VALUE not in finding.evidence and "9090" not in finding.evidence
        assert redact_evidence(finding.evidence) == finding.evidence, finding.evidence


# ---------------------------------------------------------------------------
# AAK-LLMGW-001
# ---------------------------------------------------------------------------


def test_a_literal_model_key_and_aws_secret_are_reported(tmp_path: Path) -> None:
    _write(tmp_path, "proxy/config.yaml", _HEAD + f"      api_key: {_PROVIDER_VALUE}\n"
           "  - model_name: claude\n    litellm_params:\n      model: bedrock/claude\n"
           f"      aws_secret_access_key: {_PROVIDER_VALUE}\nlitellm_settings:\n  drop_params: true\n")
    findings, _ = scan(tmp_path)
    assert [(f.rule_id, f.line_number) for f in findings] == [(LITERAL_RULE, 5), (LITERAL_RULE, 9)]
    assert "`gpt-4o`" in findings[0].evidence and "`aws_secret_access_key`" in findings[1].evidence


def test_a_database_url_with_a_password_is_reported_and_one_without_is_not(tmp_path: Path) -> None:
    _write(tmp_path, "a/config.yaml", _HEAD + f"general_settings:\n  database_url: {_DB_URL}\n")
    _write(tmp_path, "b/config.yaml", _HEAD + "general_settings:\n  database_url: postgresql://llmproxy@db:5432/x\n")
    assert _rules(tmp_path) == [(LITERAL_RULE, "a/config.yaml", 6)]


@pytest.mark.parametrize("value", ["${LITELLM_MASTER_KEY}", "{{ .Values.masterKey }}", "os.environ/LITELLM_MASTER_KEY", '""'])
def test_a_reference_or_an_empty_value_is_no_literal(tmp_path: Path, value: str) -> None:
    _write(tmp_path, "config.yaml", _HEAD + f"general_settings:\n  master_key: {value}\n")
    assert scan(tmp_path)[0] == []


@pytest.mark.parametrize("value", ["none", "EMPTY", "dummy", "sk-no-key-required", "abc1234"])
def test_a_placeholder_model_key_is_taken_as_no_key(tmp_path: Path, value: str) -> None:
    """Limitation: shorter than 8 characters, or a placeholder word, is no key."""
    _write(tmp_path, "config.yaml", _HEAD + f"      api_key: {value}\ngeneral_settings: {{}}\n")
    assert scan(tmp_path)[0] == []


def test_any_literal_master_key_is_reported_however_short(tmp_path: Path) -> None:
    _write(tmp_path, "config.yaml", _HEAD + "general_settings:\n  master_key: sk-1234\n")
    assert _rules(tmp_path) == [(LITERAL_RULE, "config.yaml", 6)]


def test_a_model_list_alone_is_not_a_litellm_config(tmp_path: Path) -> None:
    """Limitation: a `model_list` with no `general_settings` or `litellm_settings` is not read."""
    _write(tmp_path, "config.yaml", _HEAD + f"      api_key: {_PROVIDER_VALUE}\n")
    findings, scanned = scan(tmp_path)
    assert findings == [] and scanned == set()


def test_other_provider_fields_and_environment_variables_are_not_read(tmp_path: Path) -> None:
    """Limitation: `vertex_credentials`, `azure_ad_token` and `environment_variables`."""
    _write(tmp_path, "config.yaml", _HEAD + f"      vertex_credentials: {_PROVIDER_VALUE}\n"
           f"      azure_ad_token: {_PROVIDER_VALUE}\ngeneral_settings: {{}}\n"
           f"environment_variables:\n  OPENAI_API_KEY: {_PROVIDER_VALUE}\n")
    assert scan(tmp_path)[0] == []


def test_a_literal_kong_credential_is_reported_in_each_place_the_plugins_keep_one(tmp_path: Path) -> None:
    doc = {
        "_format_version": "3.0",
        "services": [{"name": "llm", "routes": [{"name": "chat", "plugins": [{
            "name": "ai-proxy",
            "config": {"auth": {"header_name": "Authorization", "header_value": "Bearer " + _PROVIDER_VALUE}},
        }]}]}],
        "plugins": [{
            "name": "ai-proxy-advanced",
            "config": {
                "targets": [{"auth": {"param_name": "key", "param_value": _PROVIDER_VALUE}}],
                "embeddings": {"auth": {"header_name": "api-key", "header_value": _PROVIDER_VALUE}},
            },
        }],
    }
    _write(tmp_path, "kong.yml", json.dumps(doc, indent=2))
    findings, scanned = scan(tmp_path)
    assert scanned == {"kong.yml"}
    assert sorted(f.evidence.split("`")[1] for f in findings) == ["ai-proxy", "ai-proxy-advanced", "ai-proxy-advanced"]
    assert all(f.rule_id == LITERAL_RULE and f.line_number for f in findings)


def test_a_kong_plugin_resource_is_read_by_its_plugin_key(tmp_path: Path) -> None:
    _write(tmp_path, "k8s/plugin.yaml", "apiVersion: configuration.konghq.com/v1\nkind: KongPlugin\n"
           "metadata:\n  name: openai\nplugin: ai-proxy\nconfig:\n  auth:\n    header_name: Authorization\n"
           f"    header_value: Bearer {_PROVIDER_VALUE}\n")
    assert _rules(tmp_path) == [(LITERAL_RULE, "k8s/plugin.yaml", 9)]


def test_a_file_over_the_config_cap_is_not_read(tmp_path: Path) -> None:
    """Limitation: a file over 1,000,000 bytes is not read."""
    text = _HEAD + "general_settings:\n  master_key: sk-1234\n"
    _write(tmp_path, "config.yaml", text + "#" * (1_000_001 - len(text)) + "\n")
    assert scan(tmp_path) == ([], set())


# ---------------------------------------------------------------------------
# AAK-LLMGW-002
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("value", "reported"), [
    ("true", True), ("True", True), ("yes", True), ("on", True), ('"true"', False), ("false", False), ("1", False),
])
def test_only_a_yaml_boolean_true_turns_the_setting_on(tmp_path: Path, value: str, reported: bool) -> None:
    """LiteLLM checks the setting with `is True`, which a quoted string never is."""
    _write(tmp_path, "config.yaml", _HEAD + f"general_settings:\n  dangerously_permit_weak_or_unset_master_key: {value}\n")
    assert bool(scan(tmp_path)[0]) is reported


@pytest.mark.parametrize(("value", "reported"), [
    ("true", True), ('"TRUE"', True), ("' true '", True), ("1", False), ("yes", False), ("on", False),
])
def test_only_true_turns_the_variable_on(tmp_path: Path, value: str, reported: bool) -> None:
    """LiteLLM reads the variable through `get_secret_bool`, which takes only `true`."""
    _write(tmp_path, "docker-compose.yml", "services:\n  proxy:\n    image: ghcr.io/berriai/litellm\n"
           f"    environment:\n      LITELLM_DANGEROUSLY_PERMIT_WEAK_OR_UNSET_MASTER_KEY: {value}\n")
    assert bool(scan(tmp_path)[0]) is reported


def test_the_variable_in_a_dockerfile_or_script_is_not_read(tmp_path: Path) -> None:
    """Limitation: `.env` files, Dockerfile `ENV` and shell scripts."""
    _write(tmp_path, "Dockerfile", "FROM ghcr.io/berriai/litellm\nENV LITELLM_DANGEROUSLY_PERMIT_WEAK_OR_UNSET_MASTER_KEY=true\n")
    _write(tmp_path, "start.sh", "export LITELLM_DANGEROUSLY_PERMIT_WEAK_OR_UNSET_MASTER_KEY=true\n")
    _write(tmp_path, "proxy.env", "LITELLM_DANGEROUSLY_PERMIT_WEAK_OR_UNSET_MASTER_KEY=true\n")
    assert scan(tmp_path) == ([], set())


def test_a_weak_master_key_without_the_opt_out_is_left_to_the_literal_rule(tmp_path: Path) -> None:
    _write(tmp_path, "config.yaml", _HEAD + "general_settings:\n  master_key: sk-1234\n")
    assert [f.rule_id for f in scan(tmp_path)[0]] == [LITERAL_RULE]


# ---------------------------------------------------------------------------
# AAK-LLMGW-003
# ---------------------------------------------------------------------------


def test_the_forwarded_header_is_reported_only_beside_an_allow_list(tmp_path: Path) -> None:
    _write(tmp_path, "a/config.yaml", _HEAD + "general_settings:\n  use_x_forwarded_for: true\n  allowed_ips: [10.0.0.5]\n")
    _write(tmp_path, "b/config.yaml", _HEAD + "general_settings:\n  use_x_forwarded_for: true\n")
    _write(tmp_path, "c/config.yaml", _HEAD + "general_settings:\n  use_x_forwarded_for: false\n  allowed_ips: [10.0.0.5]\n")
    _write(tmp_path, "d/config.yaml", _HEAD + "general_settings:\n  use_x_forwarded_for: true\n  allowed_ips: []\n")
    assert _rules(tmp_path) == [(FORWARDED_RULE, "a/config.yaml", 6)]


def test_mcp_trusted_proxy_ranges_do_not_clear_the_forwarded_header_finding(tmp_path: Path) -> None:
    """Limitation: that range gates MCP access in LiteLLM's code, not `allowed_ips`."""
    _write(tmp_path, "config.yaml", _HEAD + "general_settings:\n  use_x_forwarded_for: true\n"
           "  allowed_ips: [10.0.0.5]\n  mcp_trusted_proxy_ranges: [10.0.0.0/8]\n")
    assert [f.rule_id for f in scan(tmp_path)[0]] == [FORWARDED_RULE]


# ---------------------------------------------------------------------------
# Robustness and the engine
# ---------------------------------------------------------------------------


def test_an_environment_block_many_services_share_is_read_and_reported_once(tmp_path: Path) -> None:
    env = "x-env: &env\n  LITELLM_DANGEROUSLY_PERMIT_WEAK_OR_UNSET_MASTER_KEY: \"true\"\nservices:\n"
    services = "".join(f"  s{i}:\n    environment: *env\n" for i in range(50))
    _write(tmp_path, "docker-compose.yml", env + services)
    assert [f.line_number for f in scan(tmp_path)[0]] == [2]


def test_a_self_referencing_document_ends(tmp_path: Path) -> None:
    _write(tmp_path, "loop.yaml", "a: &a\n  b: *a\n  env:\n    - name: LITELLM_DANGEROUSLY_PERMIT_WEAK_OR_UNSET_MASTER_KEY\n      value: \"true\"\n")
    assert [f.rule_id for f in scan(tmp_path)[0]] == [WEAK_MASTER_RULE]


def test_invalid_yaml_is_skipped(tmp_path: Path) -> None:
    _write(tmp_path, "config.yaml", "model_list: [\n")
    assert scan(tmp_path) == ([], set())


def test_the_engine_runs_the_scanner() -> None:
    result = run_scan(project_root=FIXTURES / "litellm" / "vulnerable", rules=[LITERAL_RULE, FORWARDED_RULE])
    assert sorted(f.rule_id for f in result.findings) == [LITERAL_RULE, FORWARDED_RULE]


def test_the_rule_constants_match_the_module() -> None:
    assert (llm_gateway_config.GATEWAY_LITERAL_RULE, llm_gateway_config.GATEWAY_WEAK_MASTER_RULE,
            llm_gateway_config.GATEWAY_FORWARDED_RULE) == (LITERAL_RULE, WEAK_MASTER_RULE, FORWARDED_RULE)

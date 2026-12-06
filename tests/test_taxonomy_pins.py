"""MITRE ATLAS, OWASP LLM 2025, CoSAI MCP, NIST AI 600-1, CSA MAESTRO and AICM, pinned.

`tests/test_owasp_taxonomy_pins.py` caught AAK's OWASP MCP table naming seven of
ten risks wrongly. This file does the same for the taxonomies rule schema 4 added
(`agent_audit_kit/output/taxonomies.py`) and for the mapping that gives rules their
ids (`agent_audit_kit/rules/taxonomy_map.py`). When a source renumbers or retitles,
a pin here fails and the edit has to be made on purpose: update the table, re-read
every rule mapped to the changed id, and update the pin with the new source.

Sources, as read on 2026-12-06:

* MITRE ATLAS 2026.11 (data format 6.2.0, released 2026-11-27):
  ``dist/v6/ATLAS-2026.11.yaml`` at commit 1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e
  of https://github.com/mitre-atlas/atlas-data (235 techniques and sub-techniques).
* OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
* CoSAI "Model Context Protocol (MCP) Security" v2.0, updated 2026-08-12, at commit
  62e75fd45c45c473db3b00b8d71615e04bb28cab of
  https://github.com/cosai-oasis/ws4-secure-design-agentic-systems ("Status: Draft").
* NIST AI 600-1 (July 2024), https://doi.org/10.6028/NIST.AI.600-1, section 2.1-2.12.
* CSA MAESTRO, https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro
* CSA AICM v1.1 (released 2026-06-22), machine-readable bundle AICMv1.1.1 generated
  2026-07-22: 247 controls in 18 domains.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agent_audit_kit.bundle import build_bundle, read_bundle, verify_bundle
from agent_audit_kit.models import SCHEMA_VERSION, Category, Severity
from agent_audit_kit.output import taxonomies as tax
from agent_audit_kit.output.sarif import SARIF_MAX_TAGS, _rule_to_sarif
from agent_audit_kit.rule_lint import _violations_for
from agent_audit_kit.rules import taxonomy_map as tm
from agent_audit_kit.rules.builtin import RULES, RuleDefinition
from agent_audit_kit.scanners._helpers import make_finding

REPO = Path(__file__).resolve().parent.parent

PINNED_ATLAS: dict[str, str] = {
    "AML.T0010": "Supply Chain Compromise",
    "AML.T0011.000": "User Execution: Unsafe AI Artifacts",
    "AML.T0011.001": "User Execution: Malicious Package",
    "AML.T0029": "Denial of AI Service",
    "AML.T0050": "Command and Scripting Interpreter",
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0055": "Unsecured Credentials",
    "AML.T0068": "LLM Prompt Obfuscation",
    "AML.T0073": "Impersonation",
    "AML.T0074": "Masquerading",
    "AML.T0080": "AI Agent Context Poisoning",
    "AML.T0081": "Modify AI Agent Configuration",
    "AML.T0083": "Credentials from AI Agent Configuration",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    "AML.T0105": "Escape to Host",
    "AML.T0109": "AI Supply Chain Rug Pull",
    "AML.T0110": "AI Agent Tool Poisoning",
    "AML.T0110.000": "AI Agent Tool Poisoning: Definition and Instructions",
    "AML.T0132": "Misconfigured or Publicly Exposed AI Services",
    "AML.T0142": "Event Triggered Execution",
    "AML.T0148": "Embed Malicious Code in AI Artifacts",
}

PINNED_LLM: dict[str, str] = {
    "LLM01:2025": "Prompt Injection",
    "LLM02:2025": "Sensitive Information Disclosure",
    "LLM03:2025": "Supply Chain",
    "LLM04:2025": "Data and Model Poisoning",
    "LLM05:2025": "Improper Output Handling",
    "LLM06:2025": "Excessive Agency",
    "LLM07:2025": "System Prompt Leakage",
    "LLM08:2025": "Vector and Embedding Weaknesses",
    "LLM09:2025": "Misinformation",
    "LLM10:2025": "Unbounded Consumption",
}

PINNED_COSAI: dict[str, str] = {
    "MCP-T1": "Improper Authentication and Identity Management",
    "MCP-T2": "Missing or Improper Access Control",
    "MCP-T3": "Input Validation/Sanitization Failures",
    "MCP-T4": "Data/Control Boundary Distinction Failure",
    "MCP-T5": "Inadequate Data Protection and Confidentiality Controls",
    "MCP-T6": "Missing Integrity/Verification Controls",
    "MCP-T7": "Session and Transport Security Failures",
    "MCP-T8": "Network Binding/Isolation Failures",
    "MCP-T9": "Trust Boundary and Privilege Design Failures",
    "MCP-T10": "Resource Management/Rate Limiting Absence",
    "MCP-T11": "Supply Chain and Lifecycle Security Failures",
    "MCP-T12": "Insufficient Logging, Monitoring, and Auditability",
}

PINNED_NIST: dict[str, str] = {
    "NIST-600-1-01": "CBRN Information or Capabilities",
    "NIST-600-1-02": "Confabulation",
    "NIST-600-1-03": "Dangerous, Violent, or Hateful Content",
    "NIST-600-1-04": "Data Privacy",
    "NIST-600-1-05": "Environmental Impacts",
    "NIST-600-1-06": "Harmful Bias and Homogenization",
    "NIST-600-1-07": "Human-AI Configuration",
    "NIST-600-1-08": "Information Integrity",
    "NIST-600-1-09": "Information Security",
    "NIST-600-1-10": "Intellectual Property",
    "NIST-600-1-11": "Obscene, Degrading, and/or Abusive Content",
    "NIST-600-1-12": "Value Chain and Component Integration",
}

PINNED_MAESTRO: dict[str, str] = {
    "MAESTRO-L1": "Foundation Models",
    "MAESTRO-L2": "Data Operations",
    "MAESTRO-L3": "Agent Frameworks",
    "MAESTRO-L4": "Deployment and Infrastructure",
    "MAESTRO-L5": "Evaluation and Observability",
    "MAESTRO-L6": "Security and Compliance (Vertical Layer)",
    "MAESTRO-L7": "Agent Ecosystem",
}

PINNED_AICM_DOMAINS: dict[str, tuple[str, int]] = {
    "A&A": ("Audit & Assurance", 6),
    "AIS": ("Application & Interface Security", 15),
    "BCR": ("Business Continuity Management and Operational Resilience", 11),
    "CCC": ("Change Control and Configuration Management", 9),
    "CEK": ("Cryptography, Encryption & Key Management", 21),
    "DCS": ("Datacenter Security", 18),
    "DSP": ("Data Security and Privacy Lifecycle Management", 24),
    "GRC": ("Governance, Risk and Compliance", 15),
    "HRS": ("Human Resources", 15),
    "IAM": ("Identity & Access Management", 18),
    "IPY": ("Interoperability & Portability", 4),
    "I&S": ("Infrastructure Security", 9),
    "LOG": ("Logging and Monitoring", 16),
    "MDS": ("Model Security", 13),
    "SEF": ("Security Incident Management, E-Discovery, & Cloud Forensics", 10),
    "STA": ("Supply Chain Management, Transparency, and Accountability", 16),
    "TVM": ("Threat & Vulnerability Management", 13),
    "UEM": ("Universal Endpoint Management", 14),
}

_TABLES = [
    (tm.ATLAS, tax.MITRE_ATLAS, PINNED_ATLAS),
    (tm.LLM, tax.OWASP_LLM_2025, PINNED_LLM),
    (tm.COSAI, tax.COSAI_MCP, PINNED_COSAI),
    (tm.NIST, tax.NIST_AI_600_1, PINNED_NIST),
    (tm.MAESTRO_FIELD, tax.MAESTRO, PINNED_MAESTRO),
]


# ---------------------------------------------------------------------------
# The tables themselves
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("field_name", "table", "pinned"), _TABLES, ids=[t[0] for t in _TABLES])
def test_each_table_is_the_pinned_list_in_official_order(
    field_name: str, table: dict[str, str], pinned: dict[str, str],
) -> None:
    assert table == pinned
    assert list(table) == list(pinned), "keep the official order"
    assert tm.FIELDS[field_name] is table


def test_versions_and_sources_are_recorded() -> None:
    assert tax.MITRE_ATLAS_VERSION == "2026.11"
    assert tax.MITRE_ATLAS_RELEASED == "2026-11-27"
    assert tax.MITRE_ATLAS_DATA_FORMAT == "6.2.0"
    assert tax.MITRE_ATLAS_SOURCE_COMMIT == "1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e"
    assert tax.MITRE_ATLAS_SOURCE.endswith(f"{tax.MITRE_ATLAS_SOURCE_COMMIT}/dist/v6/ATLAS-2026.11.yaml")
    assert tax.MITRE_ATLAS_TECHNIQUES_IN_RELEASE == 235
    assert tax.OWASP_LLM_VERSION == "2025"
    assert tax.OWASP_LLM_URL == "https://genai.owasp.org/llm-top-10/"
    assert tax.COSAI_MCP_VERSION == "2.0 (updated 2026-08-12)"
    assert tax.COSAI_MCP_STATUS == "Draft"
    assert tax.COSAI_MCP_SOURCE_COMMIT == "62e75fd45c45c473db3b00b8d71615e04bb28cab"
    assert tax.NIST_AI_600_1_VERSION == "July 2024"
    assert tax.NIST_AI_600_1_URL == "https://doi.org/10.6028/NIST.AI.600-1"
    assert tax.MAESTRO_VERSION == "2025-02-06"
    assert tax.CSA_AICM_VERSION == "1.1" and tax.CSA_AICM_RELEASED == "2026-06-22"


def test_id_formats() -> None:
    """ATLAS and OWASP ids are the sources' own; NIST's and MAESTRO's are AAK's
    labels for official positions, written so they cannot pass for an official id."""
    assert all(re.fullmatch(r"AML\.T\d{4}(\.\d{3})?", k) for k in tax.MITRE_ATLAS)
    assert all(re.fullmatch(r"LLM(0[1-9]|10):2025", k) for k in tax.OWASP_LLM_2025)
    assert all(re.fullmatch(r"MCP-T([1-9]|1[0-2])", k) for k in tax.COSAI_MCP)
    assert list(tax.NIST_AI_600_1) == [f"NIST-600-1-{n:02d}" for n in range(1, 13)]
    assert list(tax.MAESTRO) == [f"MAESTRO-L{n}" for n in range(1, 8)]


def test_a_sub_technique_is_titled_parent_colon_sub() -> None:
    for code, title in tax.MITRE_ATLAS.items():
        parent = code.rsplit(".", 1)[0]
        if code.count(".") == 2 and parent in tax.MITRE_ATLAS:
            assert title.startswith(tax.MITRE_ATLAS[parent] + ": "), code


def test_aicm_v1_1_has_247_controls_in_18_domains() -> None:
    assert tax.CSA_AICM_DOMAINS == PINNED_AICM_DOMAINS
    assert list(tax.CSA_AICM_DOMAINS) == list(PINNED_AICM_DOMAINS)
    assert sum(n for _, n in tax.CSA_AICM_DOMAINS.values()) == tax.CSA_AICM_TOTAL == 247


# ---------------------------------------------------------------------------
# Every reference is an id in its table
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("field_name", "table"), [(f, t) for f, t, _ in _TABLES], ids=[t[0] for t in _TABLES])
def test_every_reference_is_an_id_in_its_table(field_name: str, table: dict[str, str]) -> None:
    unknown = sorted({(rid, ref) for rid, rule in RULES.items() for ref in getattr(rule, field_name)
                      if ref not in table})
    assert not unknown, unknown


def test_no_rule_lists_the_same_reference_twice() -> None:
    dupes = [(rid, f) for rid, rule in RULES.items() for f in tm.FIELDS
             if len(set(getattr(rule, f))) != len(getattr(rule, f))]
    assert not dupes, dupes


def test_every_aicm_reference_is_a_v1_1_control_with_its_title() -> None:
    used = {c for rule in RULES.values() for c in rule.aicm_references}
    assert used == set(tax.CSA_AICM_TITLES), "titles for exactly the controls rules carry"
    assert all(tax.aicm_domain(c) in tax.CSA_AICM_DOMAINS for c in used)
    assert all(re.fullmatch(r"[A-Z&]{3}-\d{2}", c) for c in used)


@pytest.mark.parametrize("retired", sorted(tax.AICM_RETAGGED_FOR_V1_1))
def test_ids_retagged_for_v1_1_are_gone(retired: str) -> None:
    carriers = [rid for rid, rule in RULES.items() if retired in rule.aicm_references]
    assert not carriers, f"{retired} came back: {carriers}"


# ---------------------------------------------------------------------------
# Scope: what a rule may not claim
# ---------------------------------------------------------------------------


def test_statutory_rules_claim_no_threat_technique() -> None:
    """Licence, privacy-notice and AI-Act duties are compliance, not attacks."""
    offenders = [rid for rid, rule in RULES.items() if rule.category == Category.LEGAL_COMPLIANCE
                 and (rule.atlas_references or rule.owasp_llm_references or rule.cosai_mcp_references)]
    assert not offenders, offenders


def test_a2a_rules_carry_no_cosai_mcp_threat() -> None:
    offenders = [rid for rid, rule in RULES.items()
                 if rule.category == Category.A2A_PROTOCOL and rule.cosai_mcp_references]
    assert not offenders, offenders


def test_only_mcp_surfaces_carry_a_cosai_threat() -> None:
    """CoSAI's threats are MCP's: a rule carries one through an OWASP MCP id or a per-rule row."""
    offenders = [rid for rid, rule in RULES.items() if rule.cosai_mcp_references
                 and not rule.owasp_mcp_references and tm.COSAI not in tm.EXPLICIT.get(rid, {})]
    assert not offenders, offenders


def test_a_version_pin_gets_atlas_ids_only_from_a_per_rule_row() -> None:
    offenders = [rid for rid, rule in RULES.items() if rule.atlas_references
                 and (rule.cve_references or rid in tm.ADVISORY_MATCHES)
                 and tm.ATLAS not in tm.EXPLICIT.get(rid, {})]
    assert not offenders, offenders


def test_every_rule_sits_in_one_maestro_layer_unless_a_row_says_two() -> None:
    for rid, rule in RULES.items():
        if rid in tm.NOT_MAPPED:
            assert not any(getattr(rule, f) for f in tm.FIELDS), rid
            continue
        expected = len(tm.EXPLICIT.get(rid, {}).get(tm.MAESTRO_FIELD, ("one",)))
        assert len(rule.maestro_references) == expected, rid
        assert len(rule.maestro_references) in (1, 2), rid


def test_statutory_rules_sit_in_maestro_layer_6() -> None:
    for rid, rule in RULES.items():
        if rule.category == Category.LEGAL_COMPLIANCE:
            assert rule.maestro_references == ["MAESTRO-L6"], rid


# ---------------------------------------------------------------------------
# Sentinels: the mapping says what each rule detects
# ---------------------------------------------------------------------------

_SENTINELS: list[tuple[str, str, str]] = [
    ("AAK-POISON-002", tm.LLM, "LLM01:2025"),            # injection in a tool description
    ("AAK-POISON-002", tm.ATLAS, "AML.T0110.000"),       # poisoned tool definition
    ("AAK-SUPPLY-001", tm.LLM, "LLM03:2025"),
    ("AAK-SUPPLY-001", tm.COSAI, "MCP-T11"),
    ("AAK-SECRET-001", tm.LLM, "LLM02:2025"),
    ("AAK-SECRET-001", tm.ATLAS, "AML.T0055"),
    ("AAK-SECRET-007", tm.ATLAS, "AML.T0083"),           # a secret in an MCP env block
    ("AAK-MCP-001", tm.COSAI, "MCP-T1"),                 # remote server, no authentication
    ("AAK-MCP-001", tm.ATLAS, "AML.T0132"),
    ("AAK-TRANSPORT-001", tm.COSAI, "MCP-T7"),           # cleartext transport
    ("AAK-MCP-ATTEST-001", tm.COSAI, "MCP-T6"),          # no attestation: integrity
    ("AAK-TAINT-001", tm.LLM, "LLM05:2025"),             # model-chosen argument to a shell
    ("AAK-RUGPULL-001", tm.ATLAS, "AML.T0109"),
    ("AAK-HOOK-001", tm.ATLAS, "AML.T0142"),
    ("AAK-AGENT-004", tm.LLM, "LLM07:2025"),             # credential in an instruction file
    ("AAK-AIACT50-002", tm.NIST, "NIST-600-1-08"),       # synthetic media provenance
    ("AAK-SECRET-001", tm.NIST, "NIST-600-1-09"),
    ("AAK-SUPPLY-001", tm.NIST, "NIST-600-1-12"),
    ("AAK-POISON-002", tm.MAESTRO_FIELD, "MAESTRO-L7"),
    ("AAK-MCP-001", tm.MAESTRO_FIELD, "MAESTRO-L4"),
]


@pytest.mark.parametrize(("rule_id", "field_name", "code"), _SENTINELS)
def test_sentinel_rules_carry_the_id_their_risk_names(rule_id: str, field_name: str, code: str) -> None:
    assert code in getattr(RULES[rule_id], field_name), (rule_id, field_name)


def test_owasp_entries_with_no_llm_counterpart_give_none() -> None:
    """The LLM list has no authentication or shadow-server entry; inventing one is
    the mistake #971 undid for the MCP table."""
    for code in ("MCP07:2025", "MCP08:2025", "MCP09:2025"):
        assert code not in tm.OWASP_TO_LLM


# ---------------------------------------------------------------------------
# Every entry has a rule or a reason; every reference says how it was made
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("field_name", "table"), [(f, t) for f, t, _ in _TABLES], ids=[t[0] for t in _TABLES])
def test_every_entry_has_a_rule_or_a_reason(field_name: str, table: dict[str, str]) -> None:
    carried = {code for rule in RULES.values() for code in getattr(rule, field_name)}
    for code in table:
        assert (code in carried) != (code in tm.UNMAPPED), code
        if code in tm.UNMAPPED:
            assert tm.UNMAPPED[code].strip()
    assert set(tm.UNMAPPED) <= {c for _, t, _ in _TABLES for c in t}


def test_provenance_covers_every_reference_and_nothing_else() -> None:
    for rid, rule in RULES.items():
        non_empty = {f for f in tm.FIELDS if getattr(rule, f)}
        assert set(rule.reference_provenance) == non_empty, rid
        assert set(rule.reference_provenance.values()) <= set(tm.PROVENANCE_VALUES), rid


def test_reviewed_and_explicit_rows_name_real_rules_fields_and_ids() -> None:
    for rid, fld in tm.REVIEWED:
        assert rid in RULES and fld in tm.FIELDS and getattr(RULES[rid], fld), (rid, fld)
        assert RULES[rid].reference_provenance[fld] == "reviewed"
    for rid, row in tm.EXPLICIT.items():
        assert rid in RULES, rid
        for fld, ids in row.items():
            assert fld in tm.FIELDS, (rid, fld)
            assert all(code in tm.FIELDS[fld] for code in ids), (rid, ids)
            assert getattr(RULES[rid], fld) == [c for c in tm.FIELDS[fld] if c in ids], rid
    assert set(tm.NOT_MAPPED) <= set(RULES)


def test_an_unreviewed_row_is_derived() -> None:
    rule = RULES["AAK-RUGPULL-001"]
    assert ("AAK-RUGPULL-001", tm.ATLAS) not in tm.REVIEWED
    assert rule.reference_provenance[tm.ATLAS] == "derived"
    counts = tm.provenance_counts(RULES, tm.ATLAS)
    assert counts["derived"] + counts["reviewed"] == sum(len(r.atlas_references) for r in RULES.values())


def test_the_overlay_is_idempotent() -> None:
    before = {rid: (list(r.atlas_references), dict(r.reference_provenance)) for rid, r in RULES.items()}
    tm.apply_taxonomy_overlay(RULES)
    tm.apply_taxonomy_overlay(RULES)
    assert before == {rid: (list(r.atlas_references), dict(r.reference_provenance)) for rid, r in RULES.items()}


def test_findings_carry_the_rule_s_references() -> None:
    finding = make_finding("AAK-POISON-002", ".mcp.json", "e", 1)
    rule = RULES["AAK-POISON-002"]
    assert finding.atlas_references == rule.atlas_references
    assert finding.owasp_llm_references == rule.owasp_llm_references
    assert finding.cosai_mcp_references == rule.cosai_mcp_references
    assert finding.nist_ai_600_1_references == rule.nist_ai_600_1_references
    assert finding.maestro_references == rule.maestro_references


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------


def test_sarif_tags_carry_the_new_ids() -> None:
    tags = _rule_to_sarif("AAK-POISON-002", 0)["properties"]["tags"]
    assert "ATLAS-AML.T0110.000" in tags and "OWASP-LLM-LLM01:2025" in tags
    assert "OWASP-MCP-MCP03:2025" in tags and "CoSAI-MCP-T4" in tags
    assert "NIST-600-1-09" in tags and "MAESTRO-L7" in tags
    help_text = _rule_to_sarif("AAK-POISON-002", 0)["help"]["text"]
    assert "MITRE ATLAS (derived): AML.T0110.000" in help_text


def test_no_rule_exceeds_github_s_sarif_tag_limit() -> None:
    """GitHub rejects the whole SARIF file over 20 tags on one rule."""
    over = {rid: len(_rule_to_sarif(rid, 0)["properties"]["tags"]) for rid in RULES}
    assert max(over.values()) <= SARIF_MAX_TAGS == 20
    busiest = max(RULES, key=lambda rid: len(RULES[rid].cve_references))
    tags = _rule_to_sarif(busiest, 0)["properties"]["tags"]
    assert len(RULES[busiest].cve_references) > SARIF_MAX_TAGS
    assert len(tags) == SARIF_MAX_TAGS and tags[:2] == ["security", RULES[busiest].category.value]
    assert any(t.startswith("MAESTRO-") for t in tags), "framework tags outrank surplus CVEs"


def test_the_rule_bundle_is_schema_4() -> None:
    assert SCHEMA_VERSION == 4
    bundle = build_bundle()
    assert bundle["schema"] == "agent-audit-kit/rule-bundle/4"
    entry = next(e for e in bundle["rules"] if e["rule_id"] == "AAK-POISON-002")
    assert entry["atlas_references"] == RULES["AAK-POISON-002"].atlas_references
    assert entry["reference_provenance"]["atlas_references"] == "derived"
    committed = json.loads((REPO / "rules.json").read_text(encoding="utf-8"))
    assert committed["schema"] == bundle["schema"], "run scripts/sync_rule_count.py --regenerate"


def test_an_older_bundle_reads_with_the_new_fields_empty() -> None:
    old = {"schema": "agent-audit-kit/rule-bundle/3",
           "rules": [{"rule_id": "AAK-X-001", "owasp_ast_references": ["AST01"]}]}
    (rule,) = read_bundle(old)
    assert rule["owasp_ast_references"] == ["AST01"]
    assert rule["atlas_references"] == [] and rule["reference_provenance"] == {}
    (v1,) = read_bundle({"schema": "agent-audit-kit/rule-bundle/1", "rules": [{"rule_id": "AAK-X-001"}]})
    assert v1["incident_references"] == [] and v1["owasp_ast_references"] == []


def test_a_newer_bundle_keeps_fields_this_release_does_not_know() -> None:
    newer = {"schema": "agent-audit-kit/rule-bundle/9", "rules": [{"rule_id": "AAK-X-001", "future": [1]}]}
    assert read_bundle(newer)[0]["future"] == [1]


@pytest.mark.parametrize("doc", [{}, {"rules": []}, {"schema": "other/1", "rules": []}, [], "x"])
def test_anything_else_is_not_a_rule_bundle(doc: object) -> None:
    with pytest.raises(ValueError):
        read_bundle(doc)


def test_verify_bundle_names_the_schema(tmp_path: Path) -> None:
    old = tmp_path / "old.json"
    old.write_text(json.dumps({"schema": "agent-audit-kit/rule-bundle/3", "rules": []}), encoding="utf-8")
    ok, message = verify_bundle(old)
    assert ok and "rule bundle schema 3, older than this release's 4" in message
    other = tmp_path / "sbom.json"
    other.write_text("{}", encoding="utf-8")
    ok, message = verify_bundle(other)
    assert ok and "schema" not in message
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 200_000 + "]" * 200_000, encoding="utf-8")
    ok, message = verify_bundle(deep)
    assert ok and "schema" not in message, "a file nested past the parser's depth is only hashed"


def test_rule_lint_counts_only_reviewed_schema_4_references() -> None:
    rule = RuleDefinition(
        rule_id="AAK-TEST-LINT-001", title="t", description="d", severity=Severity.HIGH,
        category=Category.MCP_CONFIG, remediation="r",
        maestro_references=["MAESTRO-L4"], reference_provenance={tm.MAESTRO_FIELD: "derived"},
    )
    assert any("external-framework" in v["message"] for v in _violations_for(rule.rule_id, rule))
    rule.reference_provenance = {tm.MAESTRO_FIELD: "reviewed"}
    assert not any("external-framework" in v["message"] for v in _violations_for(rule.rule_id, rule))

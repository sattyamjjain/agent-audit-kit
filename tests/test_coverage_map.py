"""Coverage crosswalk emitter + count/staleness guards.

Guards `--emit-coverage`, `docs/coverage.json`, and the count-consistency rule:
the committed artifact is regenerated from the registry, so `total_rules` is
always `len(RULES)` and the committed file can never go stale silently.
"""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.output import coverage_map
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.gating import NOT_GATING

REPO = Path(__file__).resolve().parent.parent
COVERAGE_JSON = REPO / "docs" / "coverage.json"
# Reduced from a competing "report seed" to a coverage & crosswalk pointer
# page on 2026-09-06; it still carries the generated rule-count anchor.
COVERAGE_DOC = REPO / "docs" / "STATE-OF-MCP-SECURITY-2026.md"


# ---------------------------------------------------------------------------
# Builder + counts
# ---------------------------------------------------------------------------


def test_coverage_covers_every_rule() -> None:
    data = coverage_map.build_coverage()
    assert data["summary"]["total_rules"] == len(RULES)
    assert len(data["rules"]) == len(RULES)
    assert [r["rule_id"] for r in data["rules"]] == sorted(RULES)


def test_every_row_has_all_framework_fields() -> None:
    for row in coverage_map.build_coverage()["rules"]:
        assert set(row) >= {
            "rule_id", "title", "severity", "category",
            "cve_references", "owasp_mcp", "owasp_agentic", "nsa_mcp_csi", "eu_ai_act",
            "detection",
        }


def test_every_owasp_entry_has_its_boundaries() -> None:
    data = coverage_map.build_coverage()
    codes = set(data["frameworks"]["owasp_agentic_top10_2026"]) | set(
        data["frameworks"]["owasp_mcp_top10_2025"]
    )
    assert codes <= set(data["boundaries"])
    for facets in data["boundaries"].values():
        assert facets and all(f["mode"] for f in facets)


def test_framework_rollups_present() -> None:
    s = coverage_map.build_coverage()["summary"]
    for key in ("by_severity", "by_owasp_agentic", "by_owasp_mcp", "by_nsa_mcp_csi", "by_eu_ai_act"):
        assert s[key], key
    assert s["total_cves_covered"] > 0


def test_known_rule_mappings() -> None:
    rows = {r["rule_id"]: r for r in coverage_map.build_coverage()["rules"]}
    # A rule with a CVE surfaces it.
    assert any("CVE-" in c for c in rows["AAK-MCP-STATA-CVE-2026-47708-001"]["cve_references"])
    # NSA CSI + EU AI Act derive from the rule's ASI tokens.
    apps = rows["AAK-MCP-APPS-001"]
    assert any("Constrain and sandbox" in c for c in apps["nsa_mcp_csi"])
    assert any("Art. 15" in a for a in apps["eu_ai_act"])


# ---------------------------------------------------------------------------
# 2026-07-28 reserved surfaces (do not invent rules)
# ---------------------------------------------------------------------------


def test_reserved_surfaces_status() -> None:
    reserved = {r["surface"]: r for r in coverage_map.build_coverage()["reserved_surfaces_2026_07_28"]}
    # SEP-1865 / SEP-2663 already have rules -> covered.
    assert reserved["MCP Apps sandboxed iframes"]["status"] == "covered"
    assert "AAK-MCP-APPS-001" in reserved["MCP Apps sandboxed iframes"]["rule_ids"]
    assert reserved["Tasks handles"]["status"] == "covered"
    # Per-request _meta is filled by the clientInfo and serverInfo rules.
    assert reserved["Stateless _meta-per-request"]["status"] == "covered"
    assert reserved["Stateless _meta-per-request"]["rule_ids"] == ["AAK-MCP-META-001", "AAK-MCP-META-002"]
    # JSON Schema 2020-12 tool schemas: network $refs, x-mcp-header secrets, composition
    # bounds, and x-mcp-header names and placement.
    assert reserved["JSON-Schema-2020-12 tool schemas"]["status"] == "covered"
    assert reserved["JSON-Schema-2020-12 tool schemas"]["rule_ids"] == [
        "AAK-MCP-SCHEMA-001", "AAK-MCP-SCHEMA-002", "AAK-MCP-SCHEMA-003",
        "AAK-MCP-SCHEMA-004", "AAK-MCP-SCHEMA-005",
    ]


# ---------------------------------------------------------------------------
# MCP specification features (SPEC_FEATURES)
# ---------------------------------------------------------------------------


def test_every_spec_feature_names_real_rules_or_a_reason() -> None:
    features = [row.feature for row in coverage_map.SPEC_FEATURES]
    assert len(features) == len(set(features))
    for row in coverage_map.SPEC_FEATURES:
        assert all(rule_id in RULES for rule_id in row.rule_ids), row.feature
        assert row.url.startswith("https://modelcontextprotocol.io/"), row.feature
        status = coverage_map.spec_feature_status(row)
        if status == "covered":
            assert not row.boundary, row.feature
        else:
            assert (row.boundary if status == "boundary" else row.note).strip(), row.feature


def test_the_spec_features_list_the_design_table() -> None:
    by_feature = {row["feature"]: row for row in coverage_map.build_coverage()["spec_features"]}
    assert by_feature["Client ID Metadata Documents"]["rule_ids"] == [
        "AAK-OAUTH-CIMD-001", "AAK-OAUTH-CIMD-002", "AAK-OAUTH-CIMD-003"]
    assert by_feature["Enterprise-Managed Authorization (ID-JAG)"]["rule_ids"] == ["AAK-MCP-EMA-001", "AAK-MCP-EMA-002"]
    assert by_feature["Per-request `_meta` clientInfo and serverInfo"]["status"] == "covered"
    assert "AAK-MCP-PARAM-HEADER-AUTHZ-001" in by_feature["`x-mcp-header` and `Mcp-Param-*` headers"]["rule_ids"]
    assert by_feature["Cacheable results: `ttlMs` and `cacheScope`"]["rule_ids"] == ["AAK-MCP-CACHE-SCOPE-001"]
    # The P1-15 PR5 rules (tool schemas, icons in definitions, instructions, extensions).
    assert by_feature["`x-mcp-header` and `Mcp-Param-*` headers"]["rule_ids"] == [
        "AAK-MCP-SCHEMA-002", "AAK-MCP-SCHEMA-004", "AAK-MCP-SCHEMA-005", "AAK-MCP-PARAM-HEADER-AUTHZ-001"]
    assert by_feature["JSON Schema 2020-12 tool schemas: `$ref` resolution and composition bounds"]["rule_ids"] == [
        "AAK-MCP-SCHEMA-001", "AAK-MCP-SCHEMA-003", "AAK-MCP-TOOL-SCHEMA-REF-FETCH-001"]
    assert by_feature["Icons"]["rule_ids"] == ["AAK-MCP-ICON-001", "AAK-MCP-ICON-002"]
    assert by_feature["`extensions` capability"]["rule_ids"] == ["AAK-MCP-EXT-001"]
    instructions = by_feature["`server/discover` `instructions`"]
    instruction_rules = ["AAK-POISON-007", "AAK-POISON-008"]
    assert instructions["status"] == "covered" and instructions["rule_ids"] == instruction_rules
    # Held in rules/gating.py until measured, and the table says so.
    assert instructions["held_rule_ids"] == [rule for rule in instruction_rules if rule in NOT_GATING]
    assert all(row["status"] != "gap" for row in by_feature.values())
    for feature in ("`server/discover`", "`application_type` in Dynamic Client Registration (SEP-837)"):
        assert by_feature[feature]["status"] == "boundary" and by_feature[feature]["reason"], feature
    # SEP-2352: the SDK releases that broke the binding are pinned; a client's own
    # store and Gemini CLI's `oauth.clientSecret` are named as not judged.
    binding = by_feature["Client credentials keyed by issuer (SEP-2352)"]
    assert binding["rule_ids"] == ["AAK-MCP-TSSDK-CVE-2026-104850-001", "AAK-MCP-SDK-CVE-2026-115563-001"]
    assert "oauth.clientSecret" in binding["reason"]
    # The 2026-07-28 deprecated-features registry, row by row.
    assert by_feature["HTTP+SSE transport (deprecated, SEP-2596)"]["rule_ids"] == [
        "AAK-TRANSPORT-003", "AAK-MCP-DEPRECATED-004"]
    assert by_feature["Dynamic Client Registration (deprecated, PR #2858)"]["rule_ids"] == ["AAK-MCP-DEPRECATED-005"]
    assert by_feature["Authorization server `issuer` check and `iss` validation (SEP-2468)"]["rule_ids"] == [
        "AAK-OAUTH-006", "AAK-OAUTH-009", "AAK-OAUTH-010"]
    assert not any(r.startswith("AAK-MCP-ISSUER") for r in RULES)


def test_the_spec_features_page_lists_every_feature_and_is_fresh() -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("gen_coverage_spec", REPO / "scripts" / "gen_coverage.py")
    assert spec is not None and spec.loader is not None
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    page = gen.render_spec_features()
    for row in coverage_map.SPEC_FEATURES:
        assert f"[{row.feature}]({row.url})" in page
        for rule_id in row.rule_ids:
            assert f"`{rule_id}`" + (" (held)" if rule_id in NOT_GATING else "") in page
    committed = (REPO / "docs" / "coverage" / "mcp-spec-features.md").read_text(encoding="utf-8")
    assert committed == page.rstrip() + "\n", "run `python scripts/gen_coverage.py`"


# ---------------------------------------------------------------------------
# Determinism + staleness (the "counts can't drift" guard)
# ---------------------------------------------------------------------------


def test_render_json_is_deterministic() -> None:
    assert coverage_map.render_json() == coverage_map.render_json()


def test_committed_coverage_json_not_stale() -> None:
    """docs/coverage.json must equal a fresh render — CI fails if it drifted."""
    assert COVERAGE_JSON.read_text(encoding="utf-8") == coverage_map.render_json(), (
        "docs/coverage.json is stale — regenerate: "
        "python -c \"from agent_audit_kit.output.coverage_map import render_json; "
        "open('docs/coverage.json','w').write(render_json())\""
    )


def test_committed_coverage_json_count_matches_registry() -> None:
    data = json.loads(COVERAGE_JSON.read_text(encoding="utf-8"))
    assert data["summary"]["total_rules"] == len(RULES)
    assert len(data["rules"]) == len(RULES)


def test_report_seed_rule_count_anchor_matches_registry() -> None:
    import re

    text = COVERAGE_DOC.read_text(encoding="utf-8")
    anchors = re.findall(r"<!--\s*rule-count:total\s*-->(\d+)<!--\s*/rule-count\s*-->", text)
    assert anchors, "the coverage reference lost its rule-count anchor"
    assert all(int(a) == len(RULES) for a in anchors)


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------


def test_cli_emit_coverage_json_nonempty() -> None:
    res = CliRunner().invoke(cli, ["--emit-coverage", "--format", "json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["summary"]["total_rules"] == len(RULES)
    assert data["rules"]


def test_cli_emit_coverage_md_nonempty() -> None:
    res = CliRunner().invoke(cli, ["--emit-coverage", "--format", "md"])
    assert res.exit_code == 0, res.output
    assert "coverage, mapped to frameworks" in res.output.lower()
    assert "AAK-MCP-APPS-001" in res.output

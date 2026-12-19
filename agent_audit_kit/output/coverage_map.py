"""Per-rule framework coverage crosswalk — the source of truth for
``agent-audit-kit --emit-coverage``, ``docs/coverage.json`` and the coverage &
crosswalk reference at ``docs/STATE-OF-MCP-SECURITY-2026.md``.

For every rule in the built-in registry this emits: id, title, severity,
category, the CVE(s) it covers, its OWASP MCP Top-10 slot, its OWASP Agentic
Top-10 (2026) slot, the NSA MCP CSI control it evidences, the EU AI Act
article it maps to and its detection label (``static`` unless the rule needs an
opt-in mode, from ``coverage_boundaries.rule_mode``), its MITRE ATLAS, OWASP LLM
2025, CoSAI MCP, NIST AI 600-1 and CSA MAESTRO ids with whether each set was
reviewed or derived (``rules/taxonomy_map.py``) — then groups and counts by
framework. ``boundaries`` carries, for every OWASP entry, which part a static
scan can judge, which part needs an opt-in mode and which part is out of scope. Every mapping is
derived from the committed registry and the existing compliance / OWASP tables
(``frameworks.FRAMEWORKS``, ``owasp_report.OWASP_*``); nothing is hand-typed, so
the artifact cannot drift from the code, and ``total_rules`` is always
``len(RULES)``.

Deterministic: rules are sorted by id, keys are sorted, so two runs produce
byte-identical output (guarded by ``tests/test_coverage_map.py``).
"""

from __future__ import annotations

import json
from typing import Any, NamedTuple

from agent_audit_kit.output.frameworks import FRAMEWORKS
from agent_audit_kit.output.coverage_boundaries import boundaries_json, label, rule_mode
from agent_audit_kit.output import taxonomies as tax
from agent_audit_kit.output.owasp_report import OWASP_AGENTIC, OWASP_MCP
from agent_audit_kit.rules import gating, taxonomy_map
from agent_audit_kit.rules.builtin import RULES

_CSI = FRAMEWORKS["nsa-mcp-csi-2026"]
_EU = FRAMEWORKS["eu-ai-act"]

# 2026-07-28 MCP-final surfaces. The crosswalk reserves a slot for each so a
# future rule slots in without a schema change. SEP-1865 / SEP-2663 have rules
# from the spec-ahead pack, per-request `_meta` from AAK-MCP-META-001/002, and the
# JSON Schema slot from AAK-MCP-SCHEMA-001 to -003. A slot is filled by the rule
# ids under its prefix, never by hand. `SPEC_FEATURES` below is the per-feature
# table the spec-features page renders.
_RESERVED_2026_07_28: tuple[dict[str, Any], ...] = (
    {
        "surface": "Stateless _meta-per-request",
        "reference": "MCP final 2026-07-28 (per-request _meta; stateless servers)",
        "rule_id_prefix": "AAK-MCP-META",
    },
    {
        "surface": "MCP Apps sandboxed iframes",
        "reference": "SEP-1865",
        "rule_id_prefix": "AAK-MCP-APPS",
    },
    {
        "surface": "Tasks handles",
        "reference": "SEP-2663",
        "rule_id_prefix": "AAK-TASKS",
    },
    {
        "surface": "JSON-Schema-2020-12 tool schemas",
        "reference": "MCP final 2026-07-28 (JSON Schema 2020-12 tool input/output schemas)",
        "rule_id_prefix": "AAK-MCP-SCHEMA",
    },
)


_SPEC = "https://modelcontextprotocol.io/specification/2026-07-28"


class SpecFeature(NamedTuple):
    """One feature of the MCP specification and what AAK reads of it.

    A row with rule ids is `covered`; one with a `boundary` reason is a
    `boundary`, a feature no scan of files can judge; one with neither is a `gap`
    whose `note` says what no rule reads yet. A covered row's `note` says what
    its rules leave out.
    """

    feature: str
    revision: str  # the revision that introduced it
    url: str
    rule_ids: tuple[str, ...] = ()
    boundary: str = ""
    note: str = ""


#: The MCP 2025-11-25 and 2026-07-28 features, one row each, in the order of
#: the Phase 5 design's table. A rule for a row adds its id there.
SPEC_FEATURES: tuple[SpecFeature, ...] = (
    SpecFeature(
        "Client ID Metadata Documents", "2025-11-25",
        f"{_SPEC}/basic/authorization/client-registration#client-id-metadata-documents",
        ("AAK-OAUTH-CIMD-001", "AAK-OAUTH-CIMD-002", "AAK-OAUTH-CIMD-003"),
    ),
    SpecFeature(
        "Enterprise-Managed Authorization (ID-JAG)", "2026-07-28 (extension)",
        "https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization",
        ("AAK-MCP-EMA-001", "AAK-MCP-EMA-002"),
    ),
    SpecFeature(
        "Per-request `_meta` clientInfo and serverInfo", "2026-07-28", f"{_SPEC}/basic/index#_meta",
        ("AAK-MCP-META-001", "AAK-MCP-META-002"),
    ),
    SpecFeature(
        "`x-mcp-header` and `Mcp-Param-*` headers", "2026-07-28",
        f"{_SPEC}/basic/transports/streamable-http#custom-headers-from-tool-parameters",
        ("AAK-MCP-SCHEMA-002", "AAK-MCP-SCHEMA-004", "AAK-MCP-SCHEMA-005", "AAK-MCP-PARAM-HEADER-AUTHZ-001"),
        note="The integer safe range (up to 2^53 - 1) is not checked.",
    ),
    SpecFeature(
        "JSON Schema 2020-12 tool schemas: `$ref` resolution and composition bounds", "2026-07-28",
        f"{_SPEC}/basic/index#ref-resolution",
        ("AAK-MCP-SCHEMA-001", "AAK-MCP-SCHEMA-003", "AAK-MCP-TOOL-SCHEMA-REF-FETCH-001"),
    ),
    SpecFeature(
        "Cacheable results: `ttlMs` and `cacheScope`", "2026-07-28", f"{_SPEC}/server/utilities/caching",
        ("AAK-MCP-CACHE-SCOPE-001",),
    ),
    SpecFeature(
        "Elicitation, form and URL mode", "2025-11-25", f"{_SPEC}/client/elicitation",
        ("AAK-MCP-ELICIT-001", "AAK-MCP-ELICIT-002", "AAK-MCP-ELICIT-003"),
    ),
    SpecFeature(
        "Sampling `includeContext` `thisServer` and `allServers` (deprecated)", "2026-07-28",
        f"{_SPEC}/client/sampling",
        ("AAK-MCP-SAMPLING-CONTEXT-001",),
        note="`thisServer` is not reported.",
    ),
    SpecFeature(
        "Icons", "2025-11-25", f"{_SPEC}/basic/index#icons",
        ("AAK-MCP-ICON-001", "AAK-MCP-ICON-002"),
    ),
    SpecFeature(
        "Resource links", "2025-06-18", f"{_SPEC}/server/tools#resource-links",
        ("AAK-MCP-RESLINK-001",),
    ),
    SpecFeature(
        "`server/discover`", "2026-07-28", f"{_SPEC}/server/discover",
        boundary="Every server must implement it; implementing it is interoperability, not a security property.",
    ),
    SpecFeature(
        "`server/discover` `instructions`", "2026-07-28", f"{_SPEC}/server/discover",
        ("AAK-POISON-007", "AAK-POISON-008"),
    ),
    SpecFeature(
        "`extensions` capability", "2026-07-28", f"{_SPEC}/basic/versioning#extension-negotiation",
        ("AAK-MCP-EXT-001",),
    ),
    SpecFeature(
        "Authorization server `issuer` check and `iss` validation (SEP-2468)", "2026-07-28",
        f"{_SPEC}/basic/authorization#authorization-response-validation",
        ("AAK-OAUTH-006", "AAK-OAUTH-009", "AAK-OAUTH-010"),
        note="Whether an authorization server sends `iss` and advertises it is the server's run-time answer, "
             "not read.",
    ),
    SpecFeature(
        "Client credentials keyed by issuer (SEP-2352)", "2026-07-28",
        f"{_SPEC}/basic/authorization/client-registration#authorization-server-binding",
        ("AAK-MCP-TSSDK-CVE-2026-104850-001", "AAK-MCP-SDK-CVE-2026-115563-001"),
        note="The two rules report an official MCP SDK release whose OAuth client did not bind credentials to "
             "their authorization server. How any other client keys its credential store is decided at run time, "
             "and Gemini CLI's documentation does not say whether a configured `oauth.clientSecret` is bound to "
             "the discovered issuer, so neither is judged.",
    ),
    SpecFeature(
        "Protocol-level sessions removed (SEP-2567)", "2026-07-28",
        f"{_SPEC}/changelog",
        ("AAK-MCP-STATELESS-001", "AAK-MCP-STATELESS-003"),
        note="The server-minted handles that replace sessions are not judged: whether one is checked against "
             "its caller is decided at run time.",
    ),
    SpecFeature(
        "Roots, Sampling and Logging (deprecated, SEP-2577)", "2026-07-28", f"{_SPEC}/deprecated",
        ("AAK-MCP-DEPRECATED-001", "AAK-MCP-DEPRECATED-002", "AAK-MCP-DEPRECATED-003"),
    ),
    SpecFeature(
        "HTTP+SSE transport (deprecated, SEP-2596)", "2026-07-28", f"{_SPEC}/deprecated",
        ("AAK-TRANSPORT-003", "AAK-MCP-DEPRECATED-004"),
    ),
    SpecFeature(
        "Dynamic Client Registration (deprecated, PR #2858)", "2026-07-28",
        f"{_SPEC}/basic/authorization/client-registration#dynamic-client-registration",
        ("AAK-MCP-DEPRECATED-005",),
        note="A registration endpoint served by an authorization server other than the Python SDK's is not read.",
    ),
    SpecFeature(
        "`application_type` in Dynamic Client Registration (SEP-837)", "2026-07-28",
        f"{_SPEC}/basic/authorization/client-registration#application-type-and-redirect-uri-constraints",
        boundary="It avoids OpenID Connect redirect-URI conflicts, an interoperability matter, and Dynamic Client "
                 "Registration itself is deprecated.",
    ),
)


def spec_feature_status(row: SpecFeature) -> str:
    if row.rule_ids:
        return "covered"
    return "boundary" if row.boundary else "gap"


def spec_feature_held(row: SpecFeature) -> list[str]:
    """The row's rules that report but fail no build yet (`rules/gating.py`)."""
    return [rule_id for rule_id in row.rule_ids if rule_id in gating.NOT_GATING]


def spec_features() -> list[dict[str, Any]]:
    """`SPEC_FEATURES` as `docs/coverage.json` carries it."""
    return [
        {
            "feature": row.feature,
            "revision": row.revision,
            "url": row.url,
            "status": spec_feature_status(row),
            "rule_ids": list(row.rule_ids),
            "held_rule_ids": spec_feature_held(row),
            "reason": row.boundary or row.note,
        }
        for row in SPEC_FEATURES
    ]


def _csi_controls_for(rule_id: str, category: str, asi: set[str]) -> list[str]:
    return [name for name, spec in _CSI.controls.items() if spec.covers(rule_id, category, asi)]


def _eu_articles_for(rule_id: str, category: str, asi: set[str]) -> list[str]:
    return [art for art, spec in _EU.controls.items() if spec.covers(rule_id, category, asi)]


def _labelled(codes: list[str], titles: dict[str, str]) -> list[str]:
    return [f"{c} {titles[c]}" if c in titles else c for c in codes]


#: Schema-4 field -> the key its ids are listed under in each row, and counted
#: under (``by_<key>``) in the summary.
_SCHEMA4_KEYS: dict[str, str] = {
    taxonomy_map.ATLAS: "mitre_atlas",
    taxonomy_map.LLM: "owasp_llm_2025",
    taxonomy_map.COSAI: "cosai_mcp",
    taxonomy_map.NIST: "nist_ai_600_1",
    taxonomy_map.MAESTRO_FIELD: "maestro",
}


def _schema4_frameworks() -> dict[str, Any]:
    used_aicm = sorted({c for rule in RULES.values() for c in rule.aicm_references})
    return {
        "mitre_atlas": {
            "version": tax.MITRE_ATLAS_VERSION,
            "source": tax.MITRE_ATLAS_SOURCE,
            "techniques": tax.MITRE_ATLAS,
        },
        "owasp_llm_top10_2025": tax.OWASP_LLM_2025,
        "cosai_mcp_threats": {
            "version": tax.COSAI_MCP_VERSION,
            "status": tax.COSAI_MCP_STATUS,
            "source": tax.COSAI_MCP_SOURCE,
            "threats": tax.COSAI_MCP,
        },
        "nist_ai_600_1": {
            "version": tax.NIST_AI_600_1_VERSION,
            "source": tax.NIST_AI_600_1_URL,
            "note": "NIST gives the risks no ids; NIST-600-1-01 to -12 are AAK's labels for "
            "section 2.1 to 2.12",
            "risks": tax.NIST_AI_600_1,
        },
        "csa_maestro": {"source": tax.MAESTRO_URL, "layers": tax.MAESTRO},
        "csa_aicm": {
            "version": tax.CSA_AICM_VERSION,
            "total_controls": tax.CSA_AICM_TOTAL,
            "controls_touched": len(used_aicm),
        },
    }


def _provenance_summary() -> dict[str, dict[str, int]]:
    return {
        key: taxonomy_map.provenance_counts(RULES, field_name)
        for field_name, key in _SCHEMA4_KEYS.items()
    }


def build_coverage() -> dict[str, Any]:
    """The full crosswalk: per-rule rows + framework roll-ups + reserved slots."""
    rows: list[dict[str, Any]] = []
    by_schema4: dict[str, dict[str, int]] = {key: {} for key in _SCHEMA4_KEYS.values()}
    cve_set: set[str] = set()
    by_sev: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    by_agentic: dict[str, int] = {}
    by_mcp: dict[str, int] = {}
    by_csi: dict[str, int] = {}
    by_eu: dict[str, int] = {}

    for rid in sorted(RULES):
        rule = RULES[rid]
        asi = set(rule.owasp_agentic_references)
        csi = _csi_controls_for(rid, rule.category.value, asi)
        eu = _eu_articles_for(rid, rule.category.value, asi)
        row = {
            "rule_id": rid,
            "title": rule.title,
            "severity": rule.severity.value,
            "category": rule.category.value,
            "cve_references": sorted(rule.cve_references),
            "owasp_mcp": _labelled(sorted(rule.owasp_mcp_references), OWASP_MCP),
            "owasp_agentic": _labelled(sorted(rule.owasp_agentic_references), OWASP_AGENTIC),
            "nsa_mcp_csi": csi,
            "eu_ai_act": eu,
            "detection": rule_mode(rid),
            **{key: list(getattr(rule, field_name)) for field_name, key in _SCHEMA4_KEYS.items()},
            "reference_provenance": dict(sorted(rule.reference_provenance.items())),
        }
        rows.append(row)
        for field_name, key in _SCHEMA4_KEYS.items():
            for code in getattr(rule, field_name):
                by_schema4[key][code] = by_schema4[key].get(code, 0) + 1

        cve_set.update(rule.cve_references)
        by_sev[rule.severity.value] = by_sev.get(rule.severity.value, 0) + 1
        by_cat[rule.category.value] = by_cat.get(rule.category.value, 0) + 1
        for a in rule.owasp_agentic_references:
            by_agentic[a] = by_agentic.get(a, 0) + 1
        for m in rule.owasp_mcp_references:
            by_mcp[m] = by_mcp.get(m, 0) + 1
        for c in csi:
            by_csi[c] = by_csi.get(c, 0) + 1
        for e in eu:
            by_eu[e] = by_eu.get(e, 0) + 1

    reserved = []
    for spec in _RESERVED_2026_07_28:
        # A whole id segment, so AAK-MCP-METAMCP-* does not fill the AAK-MCP-META slot.
        prefix = spec["rule_id_prefix"] + "-"
        matched = sorted(r for r in RULES if r.startswith(prefix))
        reserved.append({
            "surface": spec["surface"],
            "reference": spec["reference"],
            "status": "covered" if matched else "reserved",
            "rule_ids": matched,
        })

    return {
        "tool": "agent-audit-kit",
        "schema_version": "1",
        "summary": {
            "total_rules": len(RULES),
            "total_cves_covered": len(cve_set),
            "by_severity": dict(sorted(by_sev.items())),
            "by_category": dict(sorted(by_cat.items())),
            "by_owasp_agentic": dict(sorted(by_agentic.items())),
            "by_owasp_mcp": dict(sorted(by_mcp.items())),
            "by_nsa_mcp_csi": dict(sorted(by_csi.items())),
            "by_eu_ai_act": dict(sorted(by_eu.items())),
            **{f"by_{key}": dict(sorted(counts.items())) for key, counts in by_schema4.items()},
            "reference_provenance": _provenance_summary(),
        },
        "frameworks": {
            "owasp_agentic_top10_2026": OWASP_AGENTIC,
            "owasp_mcp_top10_2025": OWASP_MCP,
            "nsa_mcp_csi_2026": _CSI.source,
            "eu_ai_act": {"name": _EU.title, "articles": sorted(_EU.controls)},
            **_schema4_frameworks(),
        },
        "reserved_surfaces_2026_07_28": reserved,
        "spec_features": spec_features(),
        "boundaries": boundaries_json(),
        "rules": rows,
    }


def render_json() -> str:
    """Byte-deterministic machine-readable coverage (docs/coverage.json)."""
    return json.dumps(build_coverage(), indent=2, sort_keys=True) + "\n"


def render_markdown() -> str:
    data = build_coverage()
    s = data["summary"]
    src = data["frameworks"]["nsa_mcp_csi_2026"]
    out: list[str] = [
        "# AgentAuditKit — coverage, mapped to frameworks",
        "",
        f"**{s['total_rules']} rules** covering **{s['total_cves_covered']} CVEs**, "
        "each mapped to its OWASP MCP Top-10 slot, OWASP Agentic Top-10 (2026) slot, "
        "NSA MCP Security CSI control, and EU AI Act article. Generated from the "
        "committed rule registry — the counts here are always `len(RULES)`.",
        "",
        "## Counts by framework",
        "",
        "| Framework | Slots covered |",
        "|-----------|---------------|",
        f"| Severity | {_fmt_counts(s['by_severity'])} |",
        f"| OWASP Agentic Top-10 (2026) | {_fmt_counts(s['by_owasp_agentic'])} |",
        f"| OWASP MCP Top-10 (2025) | {_fmt_counts(s['by_owasp_mcp'])} |",
        f"| NSA MCP CSI ({src['doc_id']}) | {len(s['by_nsa_mcp_csi'])} / 9 controls |",
        f"| EU AI Act | {len(s['by_eu_ai_act'])} / {len(data['frameworks']['eu_ai_act']['articles'])} articles |",
        f"| MITRE ATLAS {tax.MITRE_ATLAS_VERSION} (derived) | {_fmt_counts(s['by_mitre_atlas'])} |",
        f"| OWASP LLM Top 10 2025 (derived) | {_fmt_counts(s['by_owasp_llm_2025'])} |",
        f"| CoSAI MCP threats (derived) | {_fmt_counts(s['by_cosai_mcp'])} |",
        f"| NIST AI 600-1 (derived) | {_fmt_counts(s['by_nist_ai_600_1'])} |",
        f"| CSA MAESTRO (derived) | {_fmt_counts(s['by_maestro'])} |",
        f"| CSA AICM v{tax.CSA_AICM_VERSION} | "
        f"{data['frameworks']['csa_aicm']['controls_touched']} / {tax.CSA_AICM_TOTAL} controls |",
        "",
        "## 2026-07-28 MCP-final surfaces (crosswalk slots)",
        "",
        "| Surface | Reference | Status | Rules |",
        "|---------|-----------|--------|-------|",
    ]
    for r in data["reserved_surfaces_2026_07_28"]:
        rules = ", ".join(f"`{x}`" for x in r["rule_ids"]) or "—"
        out.append(f"| {r['surface']} | {r['reference']} | {r['status']} | {rules} |")
    out += [
        "",
        "## Detection per taxonomy entry",
        "",
        "A rule count is not a detection claim. Each label says which part of the entry "
        "a default scan judges (`static`), which part needs an opt-in mode and which "
        "part is out of scope.",
        "",
        "| Entry | Detection |",
        "|-------|-----------|",
    ]
    out += [f"| {code} | {label(code)} |" for code in sorted(data["boundaries"])]
    out += [
        "",
        "## Per-rule crosswalk",
        "",
        "| Rule | Sev | CVE(s) | OWASP MCP | OWASP Agentic | NSA MCP CSI | EU AI Act | Detection |",
        "|------|-----|--------|-----------|---------------|-------------|-----------|-----------|",
    ]
    for row in data["rules"]:
        cves = ", ".join(row["cve_references"]) or "—"
        mcp = "; ".join(m.split(" ")[0] for m in row["owasp_mcp"]) or "—"
        asi = "; ".join(a.split(" ")[0] for a in row["owasp_agentic"]) or "—"
        csi = "; ".join(c.split(" (p.")[0] for c in row["nsa_mcp_csi"]) or "—"
        eu = "; ".join(e.split(" - ")[0] for e in row["eu_ai_act"]) or "—"
        out.append(
            f"| `{row['rule_id']}` | {row['severity']} | {cves} | {mcp} | {asi} | {csi} | {eu} "
            f"| {row['detection']} |"
        )
    out.append("")
    return "\n".join(out)


def _fmt_counts(d: dict[str, int]) -> str:
    return ", ".join(f"{k}={v}" for k, v in d.items()) or "—"

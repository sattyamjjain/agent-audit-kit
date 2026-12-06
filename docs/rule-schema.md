# AgentAuditKit rule schema

The rule schema is versioned so consumers (SARIF, `rules.json`, PR
summaries, external dashboards) can stay compatible as new fields land.

Current version: **`SCHEMA_VERSION = 4`**. A bundle names its version as
`"schema": "agent-audit-kit/rule-bundle/4"`; `agent_audit_kit.bundle.read_bundle`
reads every version and gives a rule from an older one each later field's empty
default.

Each v0.3.0 release bumps `SCHEMA_VERSION` when — and only when —
`RuleDefinition` grows new structured fields. Unknown fields must be
tolerated by older readers.

## Stable fields (v1)

| Field | Type | Notes |
|---|---|---|
| `rule_id` | `str` | Primary key, `AAK-XXX-NNN`. |
| `title` | `str` | One-line human headline. |
| `description` | `str` | One-paragraph rationale. |
| `severity` | `"critical" \| "high" \| "medium" \| "low" \| "info"` | |
| `category` | `str` | Free-form category code, e.g. `mcp-config`. |
| `remediation` | `str` | Actionable fix text shown in SARIF help. |
| `sarif_name` | `str` | PascalCase name used by GH Code Scanning. |
| `cve_references` | `list[str]` | `CVE-YYYY-NNNNN` entries. |
| `owasp_mcp_references` | `list[str]` | OWASP MCP Top 10 v0.1 id, e.g. `MCP05:2025` (Command Injection & Execution). The `:2025` is OWASP's edition label. |
| `owasp_agentic_references` | `list[str]` | OWASP Top 10 for Agentic Applications (Version 2026) id, e.g. `ASI02` (Tool Misuse and Exploitation). The official ids carry no year suffix. |
| `adversa_references` | `list[str]` | Adversa AI MCP Top 25. |
| `auto_fixable` | `bool` | Whether `aak fix` has a recipe for the rule ([each recipe and its safety](fix.md)). |

## v2 additions (v0.3.2)

| Field | Type | Notes |
|---|---|---|
| `incident_references` | `list[str]` | Incident IDs of the form `<VENDOR>-<DATE>`. Covers disclosed incidents that never got a CVE. Today: `VERCEL-2026-04-19`, `OX-MCP-2026-04-15`. |
| `aicm_references` | `list[str]` | CSA AI Controls Matrix control IDs. Consumed by `agent-audit-kit report --compliance aicm`. |

## v3 additions (v0.3.85)

| Field | Type | Notes |
|---|---|---|
| `owasp_ast_references` | `list[str]` | OWASP Agentic Skills Top 10 (1.0, 2026) id, e.g. `AST01` (Malicious Skills). Separate from `owasp_agentic_references` because the skill layer is a different taxonomy. |

The OWASP ids and titles for all three fields are pinned in
`agent_audit_kit/output/owasp_report.py`. An id names the OWASP risk the rule
detects; it is not a number in an AAK-local ordering.

## v4 additions

| Field | Type | Notes |
|---|---|---|
| `atlas_references` | `list[str]` | MITRE ATLAS 2026.11 technique or sub-technique ids, e.g. `AML.T0110.000`. |
| `owasp_llm_references` | `list[str]` | OWASP Top 10 for LLM Applications 2025 ids, e.g. `LLM01:2025`. |
| `cosai_mcp_references` | `list[str]` | CoSAI MCP threat ids (v2.0, Draft), `MCP-T1` to `MCP-T12`. Only rules on an MCP surface carry one. |
| `nist_ai_600_1_references` | `list[str]` | NIST AI 600-1 risks. NIST gives them no ids: `NIST-600-1-01` to `-12` are AAK's labels for section 2.1 to 2.12. |
| `maestro_references` | `list[str]` | CSA MAESTRO layers. `MAESTRO-L1` to `-L7` are AAK's labels for CSA's layer numbers. |
| `reference_provenance` | `dict[str, str]` | For each non-empty field above, `reviewed` (a person confirmed the mapping) or `derived` (`agent_audit_kit/rules/taxonomy_map.py` gave it from the rule's category, its OWASP references or a per-rule row nobody has reviewed yet). |

The tables and their sources are pinned in `agent_audit_kit/output/taxonomies.py`
(`tests/test_taxonomy_pins.py`). `taxonomy_map.py` sets the five fields for every
rule after the registry loads, so no `_r()` call names them. The coverage pages
under `docs/coverage/` count reviewed and derived references for each taxonomy.
Schema 4 also checked every `aicm_references` id against AICM v1.1 and re-tagged
the ones that had moved or meant something else
(`taxonomies.AICM_RETAGGED_FOR_V1_1`, listed on the AICM coverage page).

## SARIF tag encoding

Each non-empty reference list projects into a SARIF `rules[].properties.tags`
entry:

| Reference field | Tag prefix |
|---|---|
| `cve_references` | `CVE-YYYY-NNNNN` (as-is) |
| `owasp_agentic_references` | `OWASP-Agentic-<id>` |
| `adversa_references` | `Adversa-<id>` |
| `incident_references` | `incident-<id>` |
| `aicm_references` | `AICM-<id>` |
| `owasp_mcp_references` | `OWASP-MCP-<id>` |
| `owasp_ast_references` | `OWASP-AST-<id>` |
| `owasp_llm_references` | `OWASP-LLM-<id>` |
| `atlas_references` | `ATLAS-<id>` |
| `cosai_mcp_references` | `CoSAI-<id>` |
| `nist_ai_600_1_references` | the id as-is (`NIST-600-1-09`) |
| `maestro_references` | the id as-is (`MAESTRO-L4`) |

A rule carries at most 20 tags, GitHub code scanning's limit; when its references
add up to more, CVE tags are dropped first, since every CVE stays in the help
text's references. The help text also lists each schema-4 framework with
`(derived)` or `(reviewed)` beside it.

## Compatibility guarantees

- **Older readers** — must ignore unknown fields on the bundle. The
  canonical `rules.json` writer (`agent_audit_kit.bundle`) uses
  `dataclasses.asdict` so every field lands in the bundle.
- **Rule deletion** — never. Retire via a deprecation shim that re-maps
  to the replacement rule ID; the old ID must keep firing until the
  next major version.
- **Reference-list renames** — forbidden; add a new field instead and
  set `SCHEMA_VERSION += 1` in a release that carries both.

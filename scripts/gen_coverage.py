#!/usr/bin/env python3
"""Generate the public OWASP coverage leaderboard (issue #67).

Emits three Markdown tables from the **live rule registry** so they cannot drift:

  docs/coverage/owasp-agentic-top10.md          (ASI01–ASI10)
  docs/coverage/owasp-mcp-top10.md              (MCP01:2025–MCP10:2025)
  docs/coverage/owasp-agentic-skills-top10.md   (AST01–AST10)

Each OWASP category maps to the AAK rule IDs that reference it, how many there
are, and a detection label from ``agent_audit_kit.output.coverage_boundaries``:
which part of the entry a default scan judges (``static``), which part needs an
opt-in mode (``opt-in: --llm-scan`` and the like) and which part is out of scope
(``dynamic`` or ``organisational``). The count used to be labelled Full at three
rules, which read as "fully detectable"; it is now only bucketed (3 or more,
1-2, none) and the label beside it says what a scan can judge. A fourth page,

  docs/coverage/out-of-scope.md                 (what AAK does not do)

renders the module's out-of-scope register, and six more cover the other
taxonomies rules are mapped to:

  docs/coverage/mitre-atlas.md            (the ATLAS techniques AAK references)
  docs/coverage/owasp-llm-top10-2025.md   (LLM01:2025-LLM10:2025)
  docs/coverage/cosai-mcp-threats.md      (MCP-T1-MCP-T12)
  docs/coverage/nist-ai-600-1.md          (NIST-600-1-01-12)
  docs/coverage/csa-maestro.md            (MAESTRO-L1-L7)
  docs/coverage/csa-aicm.md               (controls touched out of 247)

and one more lists the MCP specification's 2025-11-25 and 2026-07-28 features
with the rules that read each, or why none can:

  docs/coverage/mcp-spec-features.md      (agent_audit_kit.output.coverage_map.SPEC_FEATURES)

The first five also count how many references a person reviewed and how many
were derived (``agent_audit_kit/rules/taxonomy_map.py``). Run ``--check`` in CI
to fail if the committed pages are stale.

Deterministic + offline: pure functions of ``agent_audit_kit.rules.builtin.RULES``
plus the official taxonomy titles shipped in ``agent_audit_kit.output.owasp_report``
(the single source; ``tests/test_owasp_taxonomy_pins.py`` pins them) — no network,
no invented titles.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent_audit_kit.output.owasp_report import (  # noqa: E402
    OWASP_AGENTIC,
    OWASP_AGENTIC_URL,
    OWASP_AGENTIC_VERSION,
    OWASP_AST,
    OWASP_AST_URL,
    OWASP_AST_VERSION,
    OWASP_MCP,
    OWASP_MCP_SOURCE_COMMIT,
    OWASP_MCP_VERSION,
)
from agent_audit_kit.output import coverage_boundaries as boundaries  # noqa: E402
from agent_audit_kit.output import taxonomies as tax  # noqa: E402
from agent_audit_kit.rules import taxonomy_map as tax_map  # noqa: E402

# Kept as a name for callers and tests that read the generator's own table.
ASI_TITLES: dict[str, str] = dict(OWASP_AGENTIC)

REPO_ROOT = Path(__file__).resolve().parents[1]
COVERAGE_DIR = REPO_ROOT / "docs" / "coverage"

AGENTIC_PAGE = COVERAGE_DIR / "owasp-agentic-top10.md"
MCP_PAGE = COVERAGE_DIR / "owasp-mcp-top10.md"
AST_PAGE = COVERAGE_DIR / "owasp-agentic-skills-top10.md"
OUT_OF_SCOPE_PAGE = COVERAGE_DIR / "out-of-scope.md"
AICM_PAGE = COVERAGE_DIR / "csa-aicm.md"
SPEC_FEATURES_PAGE = COVERAGE_DIR / "mcp-spec-features.md"

# The rules-only measurement on malicious skills (programme order W5): the AST
# page quotes it from the committed results, so the page and the run cannot drift.
MSB_RESULTS = REPO_ROOT / "benchmarks" / "neutral" / "msb" / "results.json"
MSB_PAGE_URL = "https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/neutral/msb/RESULTS.md"
LLM_EVAL_PAGE_URL = "https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/llm_scan_eval/RESULTS.md"
# The one `--llm-scan` evaluation there is, as its RESULTS.md states it.
LLM_EVAL_RUN = ("2026-10-20", "0.6.23")

# How many rules map to an entry, bucketed. This says nothing about how much of
# the entry a scan can judge; the Detection column does (coverage_boundaries).
FULL_THRESHOLD = 3

OWASP_MCP_URL = "https://github.com/OWASP/www-project-mcp-top-10"

# Microsoft Agent Governance Toolkit (open-sourced 2026-04-02, MIT) — states
# 10/10 OWASP Agentic coverage. We report AAK's honest per-category rule counts
# next to it. Sources: the launch blog + the toolkit repo.
MS_TOOLKIT_URL = "https://opensource.microsoft.com/blog/2026/04/02/introducing-the-agent-governance-toolkit-open-source-runtime-security-for-ai-agents/"
MS_TOOLKIT_REPO = "https://github.com/microsoft/agent-governance-toolkit"
MS_TOOLKIT_SCAN = "https://github.com/microsoft/agent-governance-toolkit/blob/main/docs/tutorials/27-mcp-scan-cli.md"


def _coverage_by(field: str) -> dict[str, list[str]]:
    """Map each OWASP code -> sorted rule IDs that reference it (live registry)."""
    from agent_audit_kit.rules.builtin import RULES

    cov: dict[str, list[str]] = defaultdict(list)
    for rid, rule in sorted(RULES.items()):
        for code in getattr(rule, field) or []:
            cov[code].append(rid)
    return dict(cov)


def _bucket(n: int) -> str:
    """How many rules map to an entry, bucketed. Not a statement about detection."""
    if n == 0:
        return "none"
    if n < FULL_THRESHOLD:
        return f"1-{FULL_THRESHOLD - 1}"
    return f"{FULL_THRESHOLD} or more"


def _methodology(kind: str, project_url: str, total: int, covered: int) -> list[str]:
    return [
        f"# OWASP {kind} — AgentAuditKit coverage leaderboard",
        "",
        "> **Generated file — do not edit by hand.** Run "
        "`python scripts/gen_coverage.py` to regenerate; CI fails if it drifts "
        "(`scripts/gen_coverage.py --check`).",
        "",
        "What AAK does not do, and what it offers instead: "
        "[out-of-scope register](./out-of-scope.md).",
        "",
        "## Methodology",
        "",
        "Every row is derived from the live AAK rule registry "
        "(`agent_audit_kit/rules/builtin.py`): a rule lands in a category iff it "
        "declares that category in its OWASP references. **Rules mapped** buckets "
        f"that count (≥ {FULL_THRESHOLD}, 1-{FULL_THRESHOLD - 1} or none). The rule "
        "count says how many rules map to an entry, not that the entry is fully "
        "detectable; the **Detection** column says which part a static scan can "
        "judge, which part needs an opt-in mode and which part is out of scope, and "
        "[Detection labels](#detection-labels) below spell out each part. "
        "Deterministic and offline: same registry → same table, byte-for-byte.",
        "",
        *_label_legend(),
        f"**AAK covers {covered}/{total} categories** with ≥ 1 deterministic "
        "rule. Rule IDs are listed so the claim is auditable — click through to "
        f"`docs/rules/`. Source taxonomy: <{project_url}>.",
        "",
    ]


def _label_legend() -> list[str]:
    lines = ["What each label means:", ""]
    for name, meaning in boundaries.MODE_MEANINGS.items():
        lines.append(f"- `{name}`: {meaning}.")
    return lines + [""]


_TABLE_HEAD = [
    "| OWASP | Title | Rules mapped | # rules | Detection | Rule IDs |",
    "| --- | --- | :---: | :---: | --- | --- |",
]


def _table(codes: dict[str, str], cov: dict[str, list[str]]) -> list[str]:
    lines = list(_TABLE_HEAD)
    for code in sorted(codes):
        rules = cov.get(code, [])
        rule_text = ", ".join(f"`{r}`" for r in rules) or "—"
        lines.append(
            f"| **{code}** | {codes[code]} | {_bucket(len(rules))} | {len(rules)} "
            f"| {boundaries.markdown_label(code)} | {rule_text} |"
        )
    return lines + [""]


def _detection_section(codes: dict[str, str]) -> list[str]:
    lines = [
        "## Detection labels",
        "",
        "Each entry, split into the parts AAK can and cannot judge, with one label per "
        "part. An opt-in part names the rules that need the mode.",
        "",
    ]
    for code in sorted(codes):
        lines += boundaries.markdown_facets(code, codes[code])
    return lines


def render_agentic() -> str:
    cov = _coverage_by("owasp_agentic_references")
    covered = sum(1 for a in ASI_TITLES if cov.get(a))
    lines = _methodology(
        "Top 10 for Agentic Applications (2026)", OWASP_AGENTIC_URL, len(ASI_TITLES), covered
    )
    lines += [
        f"Taxonomy version: **{OWASP_AGENTIC_VERSION}**. Titles are the entry headings "
        "of the official document; the official ids (`ASI01`…`ASI10`) carry no year "
        "suffix, so AAK's references do not either.",
        "",
        "A rule is listed when it detects the risk, or the absence of a control the "
        "entry prescribes for it. ASI08 and ASI10 are mostly the second kind: a static "
        "scan sees the missing quota, scope or audit trail, not the cascade or the rogue "
        "agent itself.",
        "",
    ]
    lines += _table(ASI_TITLES, cov)
    lines += _detection_section(ASI_TITLES)
    lines += [_toolkit_note(covered, len(ASI_TITLES)), ""]
    return "\n".join(lines)


def render_mcp() -> str:
    cov = _coverage_by("owasp_mcp_references")
    covered = sum(1 for c in OWASP_MCP if cov.get(c))
    lines = _methodology(
        "MCP Top 10 (2025)", OWASP_MCP_URL, len(OWASP_MCP), covered
    )
    lines += [
        f"Taxonomy version: **{OWASP_MCP_VERSION}**, titles as the project's Top 10 "
        f"list states them at commit `{OWASP_MCP_SOURCE_COMMIT[:8]}`. The `:2025` "
        "in each id is OWASP's own edition label. MCP06 was retitled from *Prompt "
        "Injection via Contextual Payloads* to *Intent Flow Subversion* "
        f"([OWASP pull 21]({OWASP_MCP_URL}/pull/21)); some OWASP pages still show the "
        "old title for the same risk.",
        "",
        "Two placements are AAK's reading rather than OWASP's: SSRF rules sit under "
        "MCP05 because its text covers API requests built from untrusted input, while "
        f"the project's own SSRF question ([OWASP issue 20]({OWASP_MCP_URL}/issues/20)) "
        "is still open; and surfaces that "
        "are not MCP (lifecycle hooks, routines, IDE tasks, CI workflows, instruction "
        "files, skills, plugins, A2A, and agent packages that are not MCP servers) "
        "carry Agentic references only.",
        "",
    ]
    thin = [c for c in sorted(OWASP_MCP) if 0 < len(cov.get(c, [])) < FULL_THRESHOLD]
    if thin:
        lines += [
            "Thin entries: "
            + "; ".join(
                f"{c} ({', '.join(f'`{r}`' for r in cov[c])})" for c in thin
            )
            + ". Read the entry's detection labels below for which part of it those "
            "rules judge.",
            "",
        ]
    if "MCP08:2025" in thin and cov.get("MCP08:2025") == ["AAK-LOGINJ-001"]:
        lines += [
            "MCP08's only rule detects forged log entries in MCP tool logs. No AAK rule "
            "detects a missing audit trail on an MCP server.",
            "",
        ]
    lines += _table(OWASP_MCP, cov)
    lines += _detection_section(OWASP_MCP)
    return "\n".join(lines)


def render_ast() -> str:
    cov = _coverage_by("owasp_ast_references")
    covered = sum(1 for c in OWASP_AST if cov.get(c))
    lines = _methodology(
        "Agentic Skills Top 10", OWASP_AST_URL, len(OWASP_AST), covered
    )
    lines += [
        f"Taxonomy version: **{OWASP_AST_VERSION}** (an OWASP incubator project). "
        "Coverage is partial on purpose: a rule ships only where a static check over a "
        "skill bundle gives a deterministic answer. The Detection column says whether "
        "an uncovered category is outside what a static scan can see or simply "
        "unwritten (`static: gap`).",
        "",
    ]
    lines += _table(OWASP_AST, cov)
    lines += _rules_only_section()
    lines += _detection_section(OWASP_AST)
    return "\n".join(lines)


def _pct_interval(row: dict) -> str:
    low, high = row["wilson95"]
    return f"{row['rate'] * 100:.1f}%, 95% interval {low * 100:.1f}% to {high * 100:.1f}%"


def _rules_only_section() -> list[str]:
    """What AAK's rules alone flag on held-out malicious skills, from results.json."""
    data = json.loads(MSB_RESULTS.read_text(encoding="utf-8"))
    head = data["headline"]
    rec_h, ben_h = head["recall_high_or_above"], head["benign_flag_rate_high_or_above"]
    rec_m, ben_m = head["recall_medium_or_above"], head["benign_flag_rate_medium_or_above"]
    day = rec_h["run_date"]
    version = data["aak"]["version"]
    llm_day, llm_version = LLM_EVAL_RUN
    return [
        "## What the rules alone catch",
        "",
        "On the held-out split "
        f"of MaliciousSkillBench, AAK's rules with no model flagged {rec_h['k']:,} of "
        f"{rec_h['n']:,} malicious skills at HIGH or above ({_pct_interval(rec_h)}), and "
        f"{ben_h['k']:,} of {ben_h['n']:,} benign ones ({_pct_interval(ben_h)}). At MEDIUM or "
        f"above they flagged {rec_m['k']:,} of {rec_m['n']:,} malicious and {ben_m['k']:,} of "
        f"{ben_m['n']:,} benign, so that floor does not tell the two apart. One run on {day}, "
        f"of AAK {version}, untuned: no rule was changed for this split. The figures describe "
        "the split's three sources, not malicious skills in general "
        f"([method and per-source figures]({MSB_PAGE_URL})).",
        "",
        "`--llm-scan` is the opt-in for this class: it sends each `SKILL.md`'s description "
        "and instructions to a model you choose, and a skill it could not analyze is reported "
        "as not analyzed (AAK-LLM-002), never as clean. Its one evaluation so far is on MCP "
        f"tool descriptions, not skills: MCPTox, run on {llm_day} against AAK {llm_version} "
        f"([results]({LLM_EVAL_PAGE_URL})). No figure for it on skills exists yet.",
        "",
    ]


def render_out_of_scope() -> str:
    lines = [
        "# What AgentAuditKit does not do",
        "",
        "> **Generated file — do not edit by hand.** It is rendered from "
        "`OUT_OF_SCOPE` in `agent_audit_kit/output/coverage_boundaries.py`; run "
        "`python scripts/gen_coverage.py` to regenerate.",
        "",
        "A scanner that claims to be complete has to say what it will not do. Each "
        "item below was considered and recorded rather than built. The OWASP coverage "
        "pages ([Agentic Top 10](./owasp-agentic-top10.md), "
        "[MCP Top 10](./owasp-mcp-top10.md), "
        "[Agentic Skills Top 10](./owasp-agentic-skills-top10.md)) and the pages for "
        "[MITRE ATLAS](./mitre-atlas.md), the [OWASP LLM Top 10](./owasp-llm-top10-2025.md), "
        "[CoSAI's MCP threats](./cosai-mcp-threats.md), [NIST AI 600-1](./nist-ai-600-1.md) "
        "and [CSA MAESTRO](./csa-maestro.md) label the matching "
        "part of each entry `dynamic: out of scope` or `organisational: out of scope`. "
        "What AAK offers instead is listed as it ships today; an item marked "
        "*Planned* is on the [roadmap](../roadmap.md), not in a release yet.",
        "",
    ]
    for kind, heading in boundaries.OUT_OF_SCOPE_KINDS.items():
        lines += [
            f"## {heading}",
            "",
            "| Item | Why it is not built | What AAK offers instead | Revisit when |",
            "| --- | --- | --- | --- |",
        ]
        for row in boundaries.OUT_OF_SCOPE:
            if row.kind == kind:
                instead = row.instead.replace("Planned:", "*Planned:*")
                lines.append(
                    f"| {row.item} | {row.why} | {instead} | {row.revisit or '—'} |"
                )
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# MITRE ATLAS, OWASP LLM Top 10 2025, CoSAI MCP, NIST AI 600-1, CSA MAESTRO
# ---------------------------------------------------------------------------


class TaxonomyPage(NamedTuple):
    """One taxonomy page: where it is written and what its header says.

    A NamedTuple, not a dataclass: tests load this script by path without adding
    it to ``sys.modules``, and ``@dataclass`` needs its module there.
    """

    path: Path
    key: str  # a key of coverage_boundaries.TAXONOMIES
    field: str  # the RuleDefinition field it reads
    heading: str
    version_line: str
    notes: tuple[str, ...] = ()


def _taxonomy_pages() -> tuple[TaxonomyPage, ...]:
    return (
        TaxonomyPage(
            COVERAGE_DIR / "mitre-atlas.md", "mitre_atlas", tax_map.ATLAS, "MITRE ATLAS",
            f"MITRE ATLAS **{tax.MITRE_ATLAS_VERSION}** (released {tax.MITRE_ATLAS_RELEASED}, "
            f"data format {tax.MITRE_ATLAS_DATA_FORMAT}), titles from "
            f"[`ATLAS-{tax.MITRE_ATLAS_VERSION}.yaml`]({tax.MITRE_ATLAS_SOURCE}) at commit "
            f"`{tax.MITRE_ATLAS_SOURCE_COMMIT[:8]}`. A sub-technique is titled `Parent: Sub`, "
            f"as [the ATLAS site]({tax.MITRE_ATLAS_URL}) shows it.",
            (
                f"Only the {len(tax.MITRE_ATLAS)} techniques AAK references are listed, out of "
                f"the {tax.MITRE_ATLAS_TECHNIQUES_IN_RELEASE} techniques and sub-techniques in "
                "the release. The rest describe what an adversary does to a model or a running "
                "system (reconnaissance, model access and evasion, training-data poisoning, "
                "model extraction, exfiltration through inference), which a scan of files does "
                "not see; the [out-of-scope register](./out-of-scope.md) says what AAK offers "
                "instead.",
                "ATLAS describes what an adversary does. A version pin for a published "
                "vulnerability names a flaw, not a technique, so rules with CVE references and "
                "the rules that match an advisory feed carry an ATLAS id only where a per-rule "
                "row gives one.",
            ),
        ),
        TaxonomyPage(
            COVERAGE_DIR / "owasp-llm-top10-2025.md", "owasp_llm", tax_map.LLM,
            "OWASP Top 10 for LLM Applications 2025",
            f"OWASP Top 10 for LLM Applications **{tax.OWASP_LLM_VERSION}**, ids and titles as "
            f"[the project's list]({tax.OWASP_LLM_URL}) writes them.",
            (
                "This list is about applications built on a model. AAK scans the agent "
                "configuration and code around one, so the model's own behaviour has no "
                "rule: LLM09 none, and LLM04 only for malicious code in a committed "
                "pickle-based model file, not for poisoned training data.",
            ),
        ),
        TaxonomyPage(
            COVERAGE_DIR / "cosai-mcp-threats.md", "cosai_mcp", tax_map.COSAI,
            "CoSAI MCP threat categories",
            f"CoSAI, *Model Context Protocol (MCP) Security*, version **{tax.COSAI_MCP_VERSION}**, "
            f"threats MCP-T1 to MCP-T12 as [the whitepaper]({tax.COSAI_MCP_SOURCE}) titles them "
            f"at commit `{tax.COSAI_MCP_SOURCE_COMMIT[:8]}`. The document carries a "
            f"\"Status: {tax.COSAI_MCP_STATUS}\" heading.",
            (
                "CoSAI's threats are MCP's, so only rules with an OWASP MCP reference carry "
                "one; hooks, skills, instruction files and A2A rules do not. The id comes from "
                "the row of CoSAI's own crosswalk to the OWASP MCP Top 10 (section 3.3.3) whose "
                "threat names the same risk.",
            ),
        ),
        TaxonomyPage(
            COVERAGE_DIR / "nist-ai-600-1.md", "nist_ai_600_1", tax_map.NIST,
            "NIST AI 600-1 (Generative AI Profile)",
            f"NIST AI 600-1, *Artificial Intelligence Risk Management Framework: Generative "
            f"Artificial Intelligence Profile*, **{tax.NIST_AI_600_1_VERSION}** "
            f"([{tax.NIST_AI_600_1_URL}]({tax.NIST_AI_600_1_URL})), section 2.",
            (
                "NIST numbers its twelve risks 2.1 to 2.12 and gives them no ids. "
                "`NIST-600-1-01` to `NIST-600-1-12` are AAK's labels for those positions, not "
                "identifiers NIST publishes.",
            ),
        ),
        TaxonomyPage(
            COVERAGE_DIR / "csa-maestro.md", "maestro", tax_map.MAESTRO_FIELD,
            "CSA MAESTRO layers",
            f"CSA MAESTRO (Multi-Agent Environment, Security, Threat, Risk, and Outcome), "
            f"[published {tax.MAESTRO_VERSION}]({tax.MAESTRO_URL}). The layer numbers are "
            "CSA's; `MAESTRO-L1` to `MAESTRO-L7` are AAK's labels for them.",
            (
                "Each rule sits in one layer, the one its category's surface belongs to; a "
                "per-rule row adds a second where the rule also reads a model endpoint (L1), "
                "a data store (L2) or a log (L5). Layer 6 is MAESTRO's vertical layer for "
                "security and compliance, which holds AAK's statutory rules.",
            ),
        ),
    )


def _rules_by(field_name: str) -> dict[str, list[str]]:
    from agent_audit_kit.rules.builtin import RULES

    by: dict[str, list[str]] = defaultdict(list)
    for rid in sorted(RULES):
        for code in getattr(RULES[rid], field_name):
            by[code].append(rid)
    return dict(by)


def _provenance_by(field_name: str) -> dict[str, dict[str, int]]:
    """Per id: how many of the rules carrying it were reviewed and how many derived."""
    from agent_audit_kit.rules.builtin import RULES

    by: dict[str, dict[str, int]] = defaultdict(lambda: {"reviewed": 0, "derived": 0})
    for rule in RULES.values():
        how = rule.reference_provenance.get(field_name, "derived")
        for code in getattr(rule, field_name):
            by[code][how] += 1
    return dict(by)


def _taxonomy_table(page: TaxonomyPage) -> list[str]:
    table = boundaries.TAXONOMIES[page.key]
    cov = _rules_by(page.field)
    prov = _provenance_by(page.field)
    lines = [
        "| Id | Title | Rules mapped | # rules | Reviewed / derived | Detection | Rule IDs |",
        "| --- | --- | :---: | :---: | :---: | --- | --- |",
    ]
    for code in table:
        rules = cov.get(code, [])
        counts = prov.get(code, {"reviewed": 0, "derived": 0})
        rule_text = ", ".join(f"`{r}`" for r in rules) or "—"
        lines.append(
            f"| **{code}** | {table[code]} | {_bucket(len(rules))} | {len(rules)} "
            f"| {counts['reviewed']} / {counts['derived']} "
            f"| {boundaries.markdown_label(code)} | {rule_text} |"
        )
    return lines + [""]


def _provenance_summary(field_name: str) -> list[str]:
    from agent_audit_kit.rules.builtin import RULES

    counts = tax_map.provenance_counts(RULES, field_name)
    rules = sum(1 for rule in RULES.values() if getattr(rule, field_name))
    return [
        "## Reviewed and derived",
        "",
        f"**{counts['reviewed'] + counts['derived']} references on {rules} of the {len(RULES)} rules: "
        f"{counts['reviewed']} reviewed by a person, {counts['derived']} derived.**",
        "",
        "A derived reference was not judged rule by rule. `agent_audit_kit/rules/"
        "taxonomy_map.py` gives it from the rule's category, from the rule's OWASP "
        "references (which a person reviewed), or from a per-rule row nobody has reviewed "
        "yet. A reference becomes reviewed when a person confirms it there (`REVIEWED`). "
        "Each rule's page says which kind its references are, and `rules.json` carries "
        "the same answer as `reference_provenance`.",
        "",
    ]


def _unmapped_section(table: dict[str, str]) -> list[str]:
    rows = [code for code in table if code in tax_map.UNMAPPED]
    if not rows:
        return []
    lines = ["## Entries no rule carries", ""]
    lines += [f"- **{code}** ({table[code]}): {tax_map.UNMAPPED[code]}" for code in rows]
    return lines + [""]


def render_taxonomy(page: TaxonomyPage) -> str:
    table = boundaries.TAXONOMIES[page.key]
    cov = _rules_by(page.field)
    covered = sum(1 for code in table if cov.get(code))
    lines = [
        f"# {page.heading} — AgentAuditKit coverage",
        "",
        "> **Generated file — do not edit by hand.** Run "
        "`python scripts/gen_coverage.py` to regenerate; CI fails if it drifts "
        "(`scripts/gen_coverage.py --check`).",
        "",
        "What AAK does not do, and what it offers instead: "
        "[out-of-scope register](./out-of-scope.md).",
        "",
        page.version_line,
        "",
        "## Methodology",
        "",
        "Every row is read from the live rule registry: a rule lands on an entry when it "
        f"carries that id in `{page.field}`. **Rules mapped** buckets the count "
        f"(≥ {FULL_THRESHOLD}, 1-{FULL_THRESHOLD - 1} or none); it says how many rules name "
        "an entry, not that the entry is fully detectable. The **Detection** column says which "
        "part a static scan can judge, which part needs an opt-in mode and which part is out "
        "of scope, and [Detection labels](#detection-labels) below spell out each part. "
        "**Reviewed / derived** counts the rules on the entry whose mapping a person reviewed "
        "and those whose mapping was derived.",
        "",
        *_label_legend(),
        f"**{covered} of {len(table)} entries** carry at least one rule.",
        "",
    ]
    for note in page.notes:
        lines += [note, ""]
    lines += _provenance_summary(page.field)
    lines += ["## Entries", ""]
    lines += _taxonomy_table(page)
    lines += _unmapped_section(table)
    lines += _detection_section_ordered(table)
    return "\n".join(lines)


def _detection_section_ordered(codes: dict[str, str]) -> list[str]:
    lines = [
        "## Detection labels",
        "",
        "Each entry, split into the parts AAK can and cannot judge, with one label per "
        "part. An opt-in part names the rules that need the mode.",
        "",
    ]
    for code in codes:
        lines += boundaries.markdown_facets(code, codes[code])
    return lines


def render_aicm() -> str:
    """The CSA AICM page: controls touched out of the v1.1 total, per domain."""
    from agent_audit_kit.rules.builtin import RULES

    cov = _rules_by("aicm_references")
    touched = sorted(cov, key=lambda c: (list(tax.CSA_AICM_DOMAINS).index(tax.aicm_domain(c)), c))
    lines = [
        "# CSA AI Controls Matrix (AICM) — AgentAuditKit coverage",
        "",
        "> **Generated file — do not edit by hand.** Run "
        "`python scripts/gen_coverage.py` to regenerate; CI fails if it drifts "
        "(`scripts/gen_coverage.py --check`).",
        "",
        f"CSA AI Controls Matrix **v{tax.CSA_AICM_VERSION}** (released {tax.CSA_AICM_RELEASED}; "
        f"control titles from CSA's machine-readable bundle {tax.CSA_AICM_BUNDLE}), "
        f"[{tax.CSA_AICM_URL}]({tax.CSA_AICM_URL}).",
        "",
        f"**Controls touched: {len(touched)} of {tax.CSA_AICM_TOTAL} (v{tax.CSA_AICM_VERSION}).** "
        f"{sum(1 for r in RULES.values() if r.aicm_references)} of {len(RULES)} rules carry at "
        "least one AICM control.",
        "",
        "AICM is a control framework, not a list of risks: most of its controls are "
        "processes (policies, audits, training, business continuity) that no file in a "
        "repository shows. A control is touched when a rule reports a file that falls short "
        "of it; that is evidence for an assessor, not a claim that the control is met or "
        "assessed. Each tag is written per rule in the registry "
        "(`agent_audit_kit/rules/builtin.py`); none is derived from a category. "
        "`aak scan --compliance aicm` writes the findings as CSV, one row per control.",
        "",
        "## Per domain",
        "",
        "| Domain | Title | Controls touched |",
        "| --- | --- | :---: |",
    ]
    for prefix, (title, total) in tax.CSA_AICM_DOMAINS.items():
        k = sum(1 for c in touched if tax.aicm_domain(c) == prefix)
        lines.append(f"| {prefix} | {title} | {k} of {total} |")
    lines += [
        "",
        "## Controls touched",
        "",
        "| Control | Title (v1.1) | # rules | Rule IDs |",
        "| --- | --- | :---: | --- |",
    ]
    for control in touched:
        rules = cov[control]
        rule_text = ", ".join(f"`{r}`" for r in rules)
        lines.append(
            f"| {control} | {tax.CSA_AICM_TITLES[control]} | {len(rules)} | {rule_text} |"
        )
    lines += [
        "",
        "## Re-tagged for v1.1",
        "",
        "The registry's AICM tags were checked against v1.1's control titles. These ids "
        "were replaced:",
        "",
        "| Former id | Now, and why |",
        "| --- | --- |",
    ]
    lines += [f"| {old} | {why} |" for old, why in tax.AICM_RETAGGED_FOR_V1_1.items()]
    return "\n".join(lines + [""])


_SPEC_STATUS_WORDS = {
    "covered": "covered",
    "boundary": "boundary: no scan of files can judge it",
    "gap": "gap: no rule yet",
}


def render_spec_features() -> str:
    """The MCP spec-features page: one row per feature, its rules or why none."""
    from agent_audit_kit.output.coverage_map import SPEC_FEATURES, spec_feature_held, spec_feature_status

    counts = {status: 0 for status in _SPEC_STATUS_WORDS}
    for row in SPEC_FEATURES:
        counts[spec_feature_status(row)] += 1
    lines = [
        "# MCP specification features — AgentAuditKit coverage",
        "",
        "> **Generated file — do not edit by hand.** Run "
        "`python scripts/gen_coverage.py` to regenerate; CI fails if it drifts "
        "(`scripts/gen_coverage.py --check`).",
        "",
        "The features the MCP specification added in revisions 2025-11-25 and 2026-07-28 "
        "(and the Enterprise-Managed Authorization extension), each with the rules that read "
        "it. A **boundary** is a feature no scan of files can judge, with the reason; a **gap** "
        "is one no rule reads yet. The table is `SPEC_FEATURES` in "
        "`agent_audit_kit/output/coverage_map.py`, and `docs/coverage.json` carries it under "
        "`spec_features`. A rule marked held reports its findings but fails no build until its "
        "precision is published (`agent_audit_kit/rules/gating.py`). What AAK does not do at all is in the "
        "[out-of-scope register](./out-of-scope.md).",
        "",
        f"**{len(SPEC_FEATURES)} features: {counts['covered']} covered, {counts['boundary']} "
        f"boundary, {counts['gap']} gap.**",
        "",
        "| Feature | Since | Status | Rules | Not read, or why not |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in SPEC_FEATURES:
        held = set(spec_feature_held(row))
        rules = ", ".join(f"`{r}`" + (" (held)" if r in held else "") for r in row.rule_ids) or "none"
        reason = (row.boundary or row.note or "").replace("|", "\\|")
        lines.append(
            f"| [{row.feature}]({row.url}) | {row.revision} | {_SPEC_STATUS_WORDS[spec_feature_status(row)]} "
            f"| {rules} | {reason} |"
        )
    return "\n".join(lines + [""])


def _toolkit_note(covered: int, total: int) -> str:
    return "\n".join([
        "## Coverage vs. named toolkits",
        "",
        f"The Microsoft Agent Governance Toolkit "
        f"([blog]({MS_TOOLKIT_URL}) · [repo]({MS_TOOLKIT_REPO}), open-sourced "
        "2026-04-02, MIT) states 10/10 OWASP Agentic coverage. AgentAuditKit "
        "does not claim a headline number here — it reports the per-category rule "
        f"counts above, which are **reproducible from the registry** ({covered}/"
        f"{total} categories carry ≥ 1 rule, each with named, clickable rule "
        "IDs). No account, no cloud call, no self-scored grade: the table is the "
        "evidence. The two do different jobs: the Microsoft toolkit is mainly "
        "**runtime** policy enforcement, with an "
        f"[`mcp-scan` command]({MS_TOOLKIT_SCAN}) for MCP configs and servers "
        "(checked 2026-12-28); AAK is a **static, offline** scanner "
        "that flags the same risk classes before deploy. So this is a coverage "
        "cross-reference, not a head-to-head benchmark. Source OWASP projects: "
        f"[Agentic Top 10]({OWASP_AGENTIC_URL}) · [MCP Top 10]({OWASP_MCP_URL}).",
    ])


def _targets() -> list[tuple[Path, str]]:
    return [
        (AGENTIC_PAGE, render_agentic()),
        (MCP_PAGE, render_mcp()),
        (AST_PAGE, render_ast()),
        (OUT_OF_SCOPE_PAGE, render_out_of_scope()),
        *((page.path, render_taxonomy(page)) for page in _taxonomy_pages()),
        (AICM_PAGE, render_aicm()),
        (SPEC_FEATURES_PAGE, render_spec_features()),
    ]


def write() -> None:
    COVERAGE_DIR.mkdir(parents=True, exist_ok=True)
    for path, content in _targets():
        path.write_text(content.rstrip() + "\n", encoding="utf-8")
        print(f"wrote {path.relative_to(REPO_ROOT)}")


def check() -> int:
    stale: list[str] = []
    for path, content in _targets():
        want = content.rstrip() + "\n"
        have = path.read_text(encoding="utf-8") if path.is_file() else ""
        if have != want:
            stale.append(str(path.relative_to(REPO_ROOT)))
    if stale:
        sys.stderr.write(
            "Stale coverage pages: " + ", ".join(stale)
            + "\nRun `python scripts/gen_coverage.py` and commit.\n"
        )
        return 1
    print("Coverage pages are up to date.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="Fail if committed tables are stale.")
    args = ap.parse_args()
    if args.check:
        return check()
    write()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

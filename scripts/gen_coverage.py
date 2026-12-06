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

renders the module's out-of-scope register. Run ``--check`` in CI to fail if
the committed pages are stale.

Deterministic + offline: pure functions of ``agent_audit_kit.rules.builtin.RULES``
plus the official taxonomy titles shipped in ``agent_audit_kit.output.owasp_report``
(the single source; ``tests/test_owasp_taxonomy_pins.py`` pins them) — no network,
no invented titles.
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path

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

# Kept as a name for callers and tests that read the generator's own table.
ASI_TITLES: dict[str, str] = dict(OWASP_AGENTIC)

REPO_ROOT = Path(__file__).resolve().parents[1]
COVERAGE_DIR = REPO_ROOT / "docs" / "coverage"

AGENTIC_PAGE = COVERAGE_DIR / "owasp-agentic-top10.md"
MCP_PAGE = COVERAGE_DIR / "owasp-mcp-top10.md"
AST_PAGE = COVERAGE_DIR / "owasp-agentic-skills-top10.md"
OUT_OF_SCOPE_PAGE = COVERAGE_DIR / "out-of-scope.md"

# How many rules map to an entry, bucketed. This says nothing about how much of
# the entry a scan can judge; the Detection column does (coverage_boundaries).
FULL_THRESHOLD = 3

OWASP_MCP_URL = "https://github.com/OWASP/www-project-mcp-top-10"

# Microsoft Agent Governance Toolkit (open-sourced 2026-04-02, MIT) — states
# 10/10 OWASP Agentic coverage. We report AAK's honest per-category rule counts
# next to it. Sources: the launch blog + the toolkit repo.
MS_TOOLKIT_URL = "https://opensource.microsoft.com/blog/2026/04/02/introducing-the-agent-governance-toolkit-open-source-runtime-security-for-ai-agents/"
MS_TOOLKIT_REPO = "https://github.com/microsoft/agent-governance-toolkit"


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
    lines += _detection_section(OWASP_AST)
    return "\n".join(lines)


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
        "[Agentic Skills Top 10](./owasp-agentic-skills-top10.md)) label the matching "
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
        "evidence. Note the two are different layers — the Microsoft toolkit is "
        "**runtime** policy enforcement; AAK is a **static, offline** scanner "
        "that flags the same risk classes before deploy — so this is a coverage "
        "cross-reference, not a head-to-head benchmark. Source OWASP projects: "
        f"[Agentic Top 10]({OWASP_AGENTIC_URL}) · [MCP Top 10]({OWASP_MCP_URL}).",
    ])


def _targets() -> list[tuple[Path, str]]:
    return [
        (AGENTIC_PAGE, render_agentic()),
        (MCP_PAGE, render_mcp()),
        (AST_PAGE, render_ast()),
        (OUT_OF_SCOPE_PAGE, render_out_of_scope()),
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
            "Stale OWASP coverage pages: " + ", ".join(stale)
            + "\nRun `python scripts/gen_coverage.py` and commit.\n"
        )
        return 1
    print("OWASP coverage tables are up to date.")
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

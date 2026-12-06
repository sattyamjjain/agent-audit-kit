"""Regression fence for the OWASP coverage leaderboard (issue #67).

`scripts/gen_coverage.py` emits `docs/coverage/owasp-agentic-top10.md` and
`docs/coverage/owasp-mcp-top10.md` from the live rule registry. These tests
fail CI if the committed tables drift from what the generator would emit, and
assert the leaderboard's honesty invariants (every category has ≥1 rule; the
toolkit-comparison note is present and sourced).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("gen_coverage", _ROOT / "scripts" / "gen_coverage.py")
assert _SPEC and _SPEC.loader
gen_coverage = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gen_coverage)


def test_committed_tables_match_generator() -> None:
    """The committed tables must equal fresh generator output (stale guard)."""
    assert gen_coverage.check() == 0, (
        "docs/coverage/*.md is stale — run `python scripts/gen_coverage.py`"
    )


def test_agentic_table_covers_all_ten() -> None:
    text = gen_coverage.render_agentic()
    for asi in gen_coverage.ASI_TITLES:
        assert asi in text
    # honesty: no ASI row maps no rule (every category has a rule)
    assert "| none |" not in text
    # A rule count is not a detection claim: "Full" read as "fully detectable".
    assert "Full" not in text and "Partial" not in text


def test_no_coverage_page_calls_an_entry_full() -> None:
    for page in sorted((_ROOT / "docs" / "coverage").glob("*.md")):
        text = page.read_text(encoding="utf-8")
        assert "| Full |" not in text and "| Partial |" not in text, page.name


def test_mcp_table_covers_all_ten() -> None:
    text = gen_coverage.render_mcp()
    for code in gen_coverage.OWASP_MCP:
        assert code in text


def test_a_retired_rule_leaves_the_leaderboard() -> None:
    """The tables are rendered from the registry, so a retired id must be gone from them.

    AAK-MCP-KONG-CVE-2026-13341-001 used to be this file's sample of a rule landing in
    the MCP table; it was retired with the others in `RETIRED_RULE_IDS`.
    """
    from agent_audit_kit.rules.builtin import RETIRED_RULE_IDS

    tables = gen_coverage.render_mcp() + gen_coverage.render_agentic()
    assert RETIRED_RULE_IDS
    assert not [rule_id for rule_id in RETIRED_RULE_IDS if rule_id in tables]
    assert "AAK-MCP-AGENTICMAIL-CVE-2026-57495-001" in gen_coverage.render_mcp()  # MCP06


def test_toolkit_note_is_sourced_and_honest() -> None:
    text = gen_coverage.render_agentic()
    assert "Microsoft Agent Governance Toolkit" in text
    assert "https://github.com/microsoft/agent-governance-toolkit" in text
    # Full path-qualified URLs (not bare hostnames) so the check can't be
    # satisfied by a look-alike domain.
    assert "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications" in text
    # honest framing — static scanner vs runtime enforcement, not a head-to-head
    assert "static" in text.lower() and "runtime" in text.lower()


_TAXONOMY_PAGES = (
    "mitre-atlas.md",
    "owasp-llm-top10-2025.md",
    "cosai-mcp-threats.md",
    "nist-ai-600-1.md",
    "csa-maestro.md",
    "csa-aicm.md",
)


def test_the_six_taxonomy_pages_are_generated_checked_and_in_the_nav() -> None:
    targets = {path.name for path, _ in gen_coverage._targets()}
    nav = (_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    for name in _TAXONOMY_PAGES:
        assert name in targets, name
        assert (_ROOT / "docs" / "coverage" / name).is_file(), name
        assert f"coverage/{name}" in nav, name


def test_each_taxonomy_page_states_reviewed_and_derived_counts() -> None:
    from agent_audit_kit.rules import taxonomy_map
    from agent_audit_kit.rules.builtin import RULES

    for page in gen_coverage._taxonomy_pages():
        counts = taxonomy_map.provenance_counts(RULES, page.field)
        text = gen_coverage.render_taxonomy(page)
        assert (
            f"{counts['reviewed']} reviewed by a person, {counts['derived']} derived." in text
        ), page.path.name
        assert "| Reviewed / derived |" in text, page.path.name


def test_the_aicm_page_counts_controls_out_of_247() -> None:
    from agent_audit_kit.output import taxonomies
    from agent_audit_kit.rules.builtin import RULES

    touched = {c for rule in RULES.values() for c in rule.aicm_references}
    text = gen_coverage.render_aicm()
    assert f"**Controls touched: {len(touched)} of 247 (v1.1).**" in text
    for prefix, (_title, total) in taxonomies.CSA_AICM_DOMAINS.items():
        k = sum(1 for c in touched if taxonomies.aicm_domain(c) == prefix)
        assert f"| {prefix} | " in text and f" | {k} of {total} |" in text, prefix

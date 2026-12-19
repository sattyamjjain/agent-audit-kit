"""Claims on AAK's outward surfaces that the 19 Dec 2026 truth pass (W1) found wrong.

Each test holds one fixed claim to the code or to a phrasing rule, so the wrong
version cannot come back unnoticed: the feed ecosystems the scanner page lists, the
README's pointer to the held rules, the OWASP coverage wording on the About text and
in funding.json, and the unbacked superlatives the pass removed. No test here reads
today's date.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from agent_audit_kit.advisory_feed import ADVISORY_ECOSYSTEMS
from agent_audit_kit.malicious_feed import ECOSYSTEMS

REPO = Path(__file__).resolve().parent.parent
README = REPO / "README.md"
# The README sends readers here for what the install-state scanners read.
SCANNER_PAGE = REPO / "docs" / "launch-and-runtime-scanners.md"

# OSV's ecosystem names as the README spells them.
_SHOWN = {"SwiftURL": "Swift"}

# Surfaces a reader sees before the docs: the README, the About template, the
# funding manifest, the Action's metadata, the plugin manifest, the docs landing page.
_OUTWARD = (
    "README.md",
    ".github/repo-metadata.yml",
    "funding.json",
    "action.yml",
    "integrations/plugin/plugin.json",
    "docs/index.md",
)

# Phrasings the pass removed because nothing backs them: a claim about every other
# tool, a coverage claim the coverage pages contradict, an audit-opinion claim.
_UNBACKED = (
    re.compile(r"\bnothing else (?:catches|detects|does)\b", re.I),
    re.compile(r"\bnobody else\b", re.I),
    re.compile(r"\bmost scanners do not\b", re.I),
    re.compile(r"\b(?:Agentic|MCP)\s+(?:Top 10\s+)?10/10\b", re.I),
    re.compile(r"\bin full\b", re.I),
    re.compile(r"\bauditor-ready\b", re.I),
    re.compile(r"\bevidence an auditor (?:asks for|accepts)\b", re.I),
)


def _ecosystems_named_after(text: str, lead: str) -> list[str]:
    """The comma-and-'and' list that follows `lead` in `text`."""
    start = text.index(lead) + len(lead)
    clause = re.split(r"[)\]]| packages", text[start:], maxsplit=1)[0]
    return [name.strip() for name in re.split(r",\s*|\s+and\s+", clause) if name.strip()]


def test_the_scanner_page_lists_every_malicious_feed_ecosystem() -> None:
    text = SCANNER_PAGE.read_text(encoding="utf-8")
    shown = _ecosystems_named_after(text, "OSV `MAL-` records for ")
    assert shown == [_SHOWN.get(e, e) for e in ECOSYSTEMS]


def test_the_scanner_page_lists_every_advisory_feed_ecosystem() -> None:
    text = SCANNER_PAGE.read_text(encoding="utf-8")
    shown = _ecosystems_named_after(text, "installed releases of ")
    assert shown == [_SHOWN.get(e, e) for e in ADVISORY_ECOSYSTEMS]


def test_the_readme_links_the_scanner_page() -> None:
    assert "/docs/launch-and-runtime-scanners.md)" in README.read_text(encoding="utf-8")


def test_the_readme_points_at_the_held_rules_list() -> None:
    # The kinds of held rule change as rules are measured; the README links the module
    # that lists them instead of naming them.
    text = README.read_text(encoding="utf-8")
    assert "/agent_audit_kit/rules/gating.py)" in text
    assert "`fail-on` (and `--ci`) doesn't count the rules held in" in text


def test_no_outward_surface_makes_an_unbacked_claim() -> None:
    hits = []
    for rel in _OUTWARD:
        text = (REPO / rel).read_text(encoding="utf-8")
        hits += [f"{rel}: {m.group(0)!r}" for rx in _UNBACKED for m in rx.finditer(text)]
    assert hits == []


def test_the_unbacked_patterns_catch_what_the_pass_removed() -> None:
    # Mutation check: each removed sentence, as it stood on 19 Dec 2026, still trips a pattern.
    removed = (
        "Nothing else catches a server which behaves until it does not",
        "OWASP Agentic 10/10 + MCP 10/10",
        "Covers the OWASP Agentic Top 10 and MCP Top 10 in full",
        "Auditor-ready evidence, not just findings.",
        "two already in force that most scanners do not carry",
        "emits the compliance evidence an auditor asks for afterwards",
    )
    for sentence in removed:
        assert any(rx.search(sentence) for rx in _UNBACKED), sentence


def test_funding_json_still_parses() -> None:
    json.loads((REPO / "funding.json").read_text(encoding="utf-8"))

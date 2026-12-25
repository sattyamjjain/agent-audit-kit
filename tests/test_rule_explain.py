"""`aak rule show` and `aak rule list`: a rule explained and found offline.

`aak rule` had only `lint`, so the only way to learn what a finding's rule
checks, how to fix it and how to suppress it was its web page. `show` prints the
same facts from the registry, with no file read and no connection, and `list`
filters the registry. The suppression and detection text is the rule page's own
(`rules.explain`), so the page and the terminal cannot disagree.
"""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.output.coverage_boundaries import RULE_DETECTION
from agent_audit_kit.output.owasp_report import OWASP_MCP
from agent_audit_kit.rules import explain
from agent_audit_kit.rules.builtin import RETIRED_RULE_IDS, RULES
from agent_audit_kit.rules.gating import NOT_GATING, NOT_GATING_REASON
from agent_audit_kit.rules.links import help_uri

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import rule_pages as rp  # noqa: E402

#: Rules only an opt-in reports: no static arm in `coverage_boundaries.RULE_DETECTION`.
OPT_IN_ONLY = {rid for rid, d in RULE_DETECTION.items() if not d.static}

LIVE = "AAK-MCP-001"
HELD = "AAK-AGENT-003"
RETIRED = next(iter(RETIRED_RULE_IDS))

SECTIONS = (
    "What it detects", "How to fix", "Limitations", "Detection", "References",
    "Suppress", "Verify", "Docs",
)


def _run(*args: str) -> Any:
    return CliRunner().invoke(cli, ["rule", *args])


def _flat(text: str) -> str:
    """`text` with its line breaks and indents folded, so a phrase reads the same at any width."""
    return " ".join(text.split())


@pytest.fixture(autouse=True)
def _wide_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """The width `aak rule` fills to depends on where it runs (an xdist worker
    reports 80 columns, a pipe 100), so the tests fix it; one test changes it."""
    from agent_audit_kit.commands import rule as rule_mod

    monkeypatch.setattr(rule_mod, "_width", lambda: 100)


@pytest.fixture
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Any attempt to open a socket fails the test."""

    def refuse(*_: Any, **__: Any) -> Any:
        raise AssertionError("aak rule opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


# ---------------------------------------------------------------------------
# rule show
# ---------------------------------------------------------------------------


def test_show_prints_every_section_offline(offline: None) -> None:
    result = _run("show", LIVE)
    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    rule = RULES[LIVE]
    assert lines[0] == f"{LIVE}  INFO  {rule.category.value}"
    assert lines[1] == rule.title
    headings = [line for line in lines if line in SECTIONS]
    assert headings == list(SECTIONS)
    assert f"  {help_uri(LIVE)}" in lines
    assert help_uri(LIVE) == f"https://sattyamjjain.github.io/agent-audit-kit/docs/rules/{LIVE}/"
    assert f"  aak scan . --rules {LIVE}" in lines
    assert "MCP07:2025 (" + OWASP_MCP["MCP07:2025"] + ")" in _flat(result.output)
    assert f"# aak-ignore: {LIVE} the reason this finding is accepted" in result.output
    assert explain.HOW_TO_URL in result.output
    assert "Gating" not in lines, "a gating rule printed the not-gating sentence"


def test_show_takes_an_id_in_any_case() -> None:
    assert _run("show", LIVE.lower()).output == _run("show", LIVE).output


def test_a_held_rule_says_it_does_not_gate() -> None:
    assert HELD in NOT_GATING
    result = _run("show", HELD)
    assert result.exit_code == 0
    assert "\nGating\n" in result.output
    gating = result.output.split("\nGating\n", 1)[1].split("\n\n", 1)[0]
    assert _flat(NOT_GATING_REASON) in _flat(gating)


def test_a_content_rule_offers_only_a_waiver() -> None:
    """The scan refuses an `aak-ignore` for a rule that reads agent text; so does the explanation."""
    out = _run("show", "AAK-IPI-WILD-CORPUS-001").output
    suppress = out.split("\nSuppress\n", 1)[1].split("\nVerify\n", 1)[0]
    assert "does not suppress it" in _flat(suppress)
    assert "# aak-ignore:" not in suppress
    assert "- rule: AAK-IPI-WILD-CORPUS-001" in suppress


def test_an_incompleteness_rule_says_nothing_suppresses_it() -> None:
    for rule_id in ("AAK-INTERNAL-SCANNER-FAIL", "AAK-LLM-002"):
        text = explain.suppress_text(rule_id)
        assert text.startswith("Nothing suppresses this finding"), rule_id
        assert "waivers:" not in text and "judges text" not in text


def test_a_retired_rule_prints_what_replaced_it() -> None:
    retired = RETIRED_RULE_IDS[RETIRED]
    result = _run("show", RETIRED.lower())
    assert result.exit_code == 0, result.output
    assert result.output.startswith(f"{RETIRED}  RETIRED  last shipped in {retired.last_release}\n")
    assert "What covers it now" in result.output
    for covering in retired.covered_by:
        assert f"  {covering}\n" in result.output
    data = json.loads(_run("show", RETIRED, "--format", "json").output)
    assert data["retired"] is True and data["helpUri"] == help_uri(RETIRED)
    assert data["covered_by"] == list(retired.covered_by)


def test_an_unknown_id_exits_2_with_suggestions() -> None:
    result = _run("show", "aak-mcp-01")
    assert result.exit_code == 2
    assert "Did you mean: AAK-MCP-001" in result.output
    assert explain.close_matches("AAK-MCP-01", RULES)[0] == "AAK-MCP-001"
    nothing = _run("show", "NOT-A-RULE-AT-ALL-XYZ")
    assert nothing.exit_code == 2
    assert "Did you mean" not in nothing.output


def test_json_is_the_bundle_entry_plus_what_show_adds() -> None:
    from agent_audit_kit.bundle import build_bundle

    data = json.loads(_run("show", LIVE, "--format", "json").output)
    entry = next(r for r in build_bundle()["rules"] if r["rule_id"] == LIVE)
    extra = {"helpUri", "detection", "gating", "inlineSuppressible", "retired"}
    assert {k: v for k, v in data.items() if k not in extra} == entry
    assert data["helpUri"] == help_uri(LIVE)
    assert data["detection"] == "static" and data["gating"] is True
    assert data["inlineSuppressible"] is True and data["retired"] is False
    held = json.loads(_run("show", HELD, "--format", "json").output)
    assert held["gating"] is False and held["inlineSuppressible"] is False


def test_markdown_has_the_same_sections_and_links_the_live_how_to() -> None:
    out = _run("show", LIVE, "--format", "markdown").output
    assert out.startswith(f"# {LIVE}: {RULES[LIVE].title}\n")
    for heading in ("What it detects", "How to fix", "Limitations", "References", "Suppress a finding", "Verify"):
        assert f"\n## {heading}\n" in out
    assert f"]({explain.HOW_TO_URL})" in out
    assert ".md)" not in out, "a docs-relative link would not resolve outside the site"


def test_an_opt_in_rule_says_what_it_needs() -> None:
    out = _run("show", "AAK-LLM-001").output
    detection = out.split("\nDetection\n", 1)[1].split("\n\n", 1)[0]
    assert "--llm-scan" in _flat(detection)


def test_the_page_and_the_terminal_print_the_same_detection_and_suppression() -> None:
    for rule_id in (LIVE, HELD, "AAK-LLM-001", "AAK-RUGPULL-001"):
        assert rp.render_detection(rule_id) == explain.detection_text(rule_id)
    assert explain.REFERENCE_LABELS == rp.REFERENCE_LABELS


def test_text_wraps_to_the_width_it_is_given() -> None:
    """Prose fills 60 columns; a code line (four spaces in) and a lone URL keep their length."""
    text = explain.render_text(RULES[LIVE], 60)
    long_lines = [
        line for line in text.splitlines()
        if len(line) > 60 and not line.startswith("    ") and " " in line.strip()
    ]
    assert long_lines == []


def test_every_rule_renders() -> None:
    for rule in RULES.values():
        assert explain.render_text(rule, 100)
        assert explain.render_markdown(rule)
        json.dumps(explain.rule_to_dict(rule))


# ---------------------------------------------------------------------------
# rule list
# ---------------------------------------------------------------------------


def _ids(*args: str) -> list[str]:
    result = _run("list", "--format", "ids", *args)
    assert result.exit_code == 0, result.output
    return result.output.split()


def test_list_without_a_filter_is_every_rule(offline: None) -> None:
    result = _run("list")
    assert result.exit_code == 0
    assert f"{len(RULES)} of {len(RULES)} rules. aak rule show <ID> explains one." in result.output
    assert sorted(_ids()) == sorted(RULES)


def test_list_sorts_most_severe_first_then_by_id() -> None:
    ids = _ids()
    ranks = [RULES[i].severity.numeric() for i in ids]
    assert ranks == sorted(ranks, reverse=True)
    for rank in set(ranks):
        group = [i for i in ids if RULES[i].severity.numeric() == rank]
        assert group == sorted(group)


@pytest.mark.parametrize(("args", "keep"), [
    (("--category", "agentic-skill"), lambda r: r.category.value == "agentic-skill"),
    (("--severity", "CRITICAL"), lambda r: r.severity.value == "critical"),
    (("--owasp", "asi03"), lambda r: "ASI03" in r.owasp_agentic_references),
    (("--owasp", "ast01"), lambda r: "AST01" in r.owasp_ast_references),
    (("--fixable",), lambda r: r.auto_fixable),
    (("--mode", "opt-in"), lambda r: r.rule_id in OPT_IN_ONLY),
    (("--search", "DNS REBINDING"), lambda r: "dns rebinding" in f"{r.rule_id} {r.title} {r.description}".lower()),
])
def test_each_filter_alone(args: tuple[str, ...], keep: Any) -> None:
    expected = sorted(r.rule_id for r in RULES.values() if keep(r))
    assert expected, f"{args} matches nothing; the test would prove nothing"
    assert sorted(_ids(*args)) == expected


def test_cve_filter() -> None:
    rule = next(r for r in RULES.values() if r.cve_references)
    cve = rule.cve_references[0]
    assert rule.rule_id in _ids("--cve", cve.lower())
    assert all(cve in RULES[i].cve_references for i in _ids("--cve", cve))


def test_static_and_opt_in_split_the_registry() -> None:
    assert {"AAK-LLM-001", "AAK-RUGPULL-001", "AAK-PQC-PROBE-001"} <= OPT_IN_ONLY
    static, opt_in = set(_ids("--mode", "static")), set(_ids("--mode", "opt-in"))
    assert not static & opt_in
    assert static | opt_in == set(RULES)
    # A feed rule is static: a default scan reads the bundled feed.
    assert "AAK-KNOWN-VULN-001" in static


def test_repeated_options_or_and_different_options_and() -> None:
    either = set(_ids("--severity", "critical", "--severity", "high"))
    assert either == {i for i, r in RULES.items() if r.severity.value in {"critical", "high"}}
    both = set(_ids("--severity", "critical", "--owasp", "MCP07"))
    assert both == {i for i in either if RULES[i].severity.value == "critical"
                    and "MCP07:2025" in RULES[i].owasp_mcp_references}
    assert both


def test_mcp_short_id_equals_the_full_id() -> None:
    assert _ids("--owasp", "MCP07") == _ids("--owasp", "MCP07:2025") == _ids("--owasp", "mcp07:2025")


def test_an_unknown_owasp_id_exits_2_and_lists_the_valid_ones() -> None:
    result = _run("list", "--owasp", "MCP99")
    assert result.exit_code == 2
    assert "MCP07:2025" in result.output and "ASI10" in result.output and "AST01" in result.output


def test_no_match_exits_0() -> None:
    result = _run("list", "--search", "zzz-no-rule-says-this-zzz")
    assert result.exit_code == 0
    assert f"0 of {len(RULES)} rules." in result.output


def test_json_is_a_list_of_show_objects() -> None:
    data = json.loads(_run("list", "--format", "json", "--owasp", "MCP07", "--severity", "critical").output)
    assert data and all(item["severity"] == "critical" for item in data)
    first = data[0]
    assert first == json.loads(_run("show", first["rule_id"], "--format", "json").output)


def test_ids_feed_scan_rules(tmp_path: Path) -> None:
    """`--format ids` joined with commas is a `--rules` value the scan runs.

    The server is cleartext, so AAK-TRANSPORT-001 (CRITICAL, MCP07) fires; its
    AAK-MCP-001 is INFO from the config alone and not in the CRITICAL list.
    """
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"api": {"url": "http://mcp.example.com/api"}}}), encoding="utf-8",
    )
    rules = ",".join(_ids("--owasp", "MCP07", "--severity", "critical"))
    result = CliRunner().invoke(cli, ["scan", str(tmp_path), "--format", "json", "--rules", rules,
                                      "--fail-on", "none"])
    assert result.exit_code == 0, result.output
    found = {f["ruleId"] for f in json.loads(result.output)["findings"]}
    assert "AAK-TRANSPORT-001" in found and found <= set(rules.split(","))
    assert LIVE not in rules.split(",")


def test_table_cuts_titles_to_the_terminal_width(monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit.commands import rule as rule_mod

    monkeypatch.setattr(rule_mod, "_width", lambda: 100)
    result = _run("list", "--severity", "critical")
    lines = result.output.splitlines()
    assert lines[0].split() == ["ID", "SEV", "CATEGORY", "TITLE"]
    rows = [line for line in lines if line.startswith("AAK-")]
    assert len(rows) == sum(1 for r in RULES.values() if r.severity.value == "critical")
    # A row fits unless its id is past the 40-character column and pushes it over.
    assert all(len(row) <= 100 or len(row.split(" ")[0]) > 40 for row in rows)
    assert any(row.endswith("...") for row in rows)

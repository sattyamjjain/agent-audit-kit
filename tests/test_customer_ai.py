"""A customer-facing AI surface: its limitations and a way to a person.

AAK-CUSTOMER-AI-001 and -002 read RBI's Model Risk Management guidance, para
55(i) and (ii). Three properties matter more than coverage: neither rule
reports a surface AAK-AIACT50-001 already reports (no AI disclosure at all), the
phrasings each accepts are exactly the ones its text lists, and nothing a scan
prints reads as a conclusion that a project complies.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, ScanResult, Severity
from agent_audit_kit.output import frameworks as fw
from agent_audit_kit.output.compliance import format_results
from agent_audit_kit.output.pdf_report import _text_report
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.gating import NOT_GATING
from agent_audit_kit.scanners import customer_ai
from agent_audit_kit.scanners._helpers import make_finding

FIXTURES = Path(__file__).parent / "fixtures" / "customer_ai"
LIMITATIONS = Path(__file__).parent / "fixtures" / "limitations"
NEW_RULES = ("AAK-CUSTOMER-AI-001", "AAK-CUSTOMER-AI-002")
ALL_RULES = ("AAK-AIACT50-001",) + NEW_RULES
_CONCLUSION_WORDS = ("compliant", "conforms", "certified")


def _found(project: Path) -> list[tuple[str, str]]:
    result = run_scan(project_root=project, rules=list(ALL_RULES))
    return sorted((f.rule_id, f.file_path) for f in result.findings)


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _surface(body: str) -> str:
    return "# Loan desk assistant\n\nYou are a friendly assistant for the bank's customers.\n\n" + body + "\n"


# --------------------------------------------------------------------------
# The cases the brief names
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("project", "expected"),
    [
        ("complete", []),
        ("no_disclosure", [("AAK-AIACT50-001", "persona.md")]),
        ("no_limitation", [("AAK-CUSTOMER-AI-001", "agent.md")]),
        ("no_handoff", [("AAK-CUSTOMER-AI-002", "agent.md")]),
        ("handoff_mcp", []),
        ("handoff_python_tool", []),
        ("handoff_agent_card", []),
    ],
)
def test_each_case(project: str, expected: list[tuple[str, str]]) -> None:
    assert _found(FIXTURES / project) == expected


def test_a_surface_with_no_disclosure_is_left_to_aiact50_001() -> None:
    """Para 55(i) maps to AAK-AIACT50-001 for the missing disclosure, so neither
    new rule says it again, whatever else the surface lacks."""
    findings, scanned = customer_ai.scan(FIXTURES / "no_disclosure")
    assert findings == []
    assert scanned == set()


@pytest.mark.parametrize(
    ("project", "expected"),
    [
        # Not a disclosure: no new finding. AAK-AIACT50-001 reads the surface as before.
        ("near_roadmap", [("AAK-AIACT50-001", "SKILL.md")]),
        ("near_illustrator", [("AAK-AIACT50-001", "SKILL.md")]),
        ("near_developer_agent", [("AAK-AIACT50-001", "AGENTS.md")]),
        ("near_limitation_undisclosed", [("AAK-AIACT50-001", "persona.md")]),
        # Not a way to a person: 002 still reports.
        ("near_ci_handoff", [("AAK-CUSTOMER-AI-002", "agent.md")]),
        ("near_privileges", [("AAK-CUSTOMER-AI-002", "agent.md")]),
        # Not a limitation of the AI: 001 still reports.
        ("near_limitation_word", [("AAK-CUSTOMER-AI-001", "agent.md")]),
    ],
)
def test_near_misses(project: str, expected: list[tuple[str, str]]) -> None:
    assert _found(FIXTURES / project) == expected


def test_a_surface_handoff_counts_for_that_surface_alone(tmp_path: Path) -> None:
    """An instruction in one surface's text is not a tool: the other surface,
    which names no way to a person, is still reported."""
    _write(tmp_path, {
        "loan/agent.md": _surface('Say first: "I am an AI. I can make mistakes." Transfer the chat to a human on request.'),
        "cards/agent.md": _surface('Say first: "I am an AI. I can make mistakes."'),
    })
    findings, _ = customer_ai.scan(tmp_path)
    assert [(f.rule_id, f.file_path) for f in findings] == [("AAK-CUSTOMER-AI-002", "cards/agent.md")]


@pytest.mark.parametrize("project", ["tool_never_wired", "other_bot_tool"])
def test_a_handoff_tool_counts_for_every_surface_of_the_project(project: str) -> None:
    """The stated limitation: a server named `human-handoff` that runs `true`, or a
    tool built for another bot, silences 002 for the loan desk too."""
    assert _found(FIXTURES / project) == []
    findings, _ = customer_ai.scan(FIXTURES / project)
    assert findings == []


# --------------------------------------------------------------------------
# What counts, phrase by phrase (the rule text lists these)
# --------------------------------------------------------------------------


@pytest.mark.parametrize("text", [
    "I can make mistakes.",
    "I may make errors.",
    "AI responses may be inaccurate.",
    "My answers may be out of date.",
    "The assistant might be wrong.",
    "This bot could give incorrect answers.",
    "The model may hallucinate.",
    "AI-generated content may contain errors.",
    "The assistant is not always accurate.",
    "I am sometimes wrong.",
    "AI sometimes gets things wrong.",
    "This is not financial advice.",
    "It does not constitute investment advice.",
    "It is not a substitute for professional advice.",
    "Answers should not be relied upon.",
    "I cannot approve loans.",
    "I can't see your account.",
    "I am unable to move money.",
    "I don't have access to your account.",
    "The assistant does not have access to your account.",
    "Tell the user that you cannot give advice.",
    "Let customers know you may make mistakes.",
    "Explain my limitations.",
    "Read the limitations of this AI first.",
    "The assistant's limitations are listed below.",
])
def test_a_limitation_counts(text: str) -> None:
    assert customer_ai._states_a_limitation(text), text


@pytest.mark.parametrize("text", [
    "## Limitations",
    "Rate limits apply.",
    "The cache may be out of date.",
    "Known limitations of the indexer.",
    "The model limitations are listed in the docs.",
    "Never say I can make mistakes.",
    "Do not tell users you may make mistakes.",
    "I am an AI assistant.",
])
def test_not_a_limitation(text: str) -> None:
    assert not customer_ai._states_a_limitation(text), text


@pytest.mark.parametrize("text", [
    "Escalate to a human agent on request.",
    "Transfer the chat to a live agent.",
    "Connect them with our support team.",
    "Route the call to a customer service representative.",
    "Forward the ticket to the help desk staff.",
    "Hand the chat to a person when asked.",
    "Hand the call off to a representative.",
    "Put the caller through to the call centre.",
    "Users can speak to a representative.",
    "If the customer asks for a human, transfer.",
    "Customers may request a live agent.",
    "Contact our support team.",
    "Reach a relationship manager.",
    "Loop in a human agent.",
    "Get assistance from a staff member.",
    "human handoff",
    "escalate_to_human",
    "transfer_to_human",
    "escalateToHuman",
    "humanHandoff",
    "live_agent_transfer",
    "request_human_agent",
    "talk_to_human",
])
def test_a_way_to_a_person_counts(text: str) -> None:
    assert customer_ai._names_a_person(text), text


@pytest.mark.parametrize("text", [
    "When the version is tagged, hand off the build to CI.",
    "Never escalate privileges on a production host.",
    "Transfer to the billing agent.",
    "Transfer funds to a person.",
    "Send money to a person.",
    "Transfer to a person's account.",
    "Transfer to a person\u2019s account.",
    "Transfer the chat to an agent.",
    "Escalate to the agent.",
    "connect_live_agent",
    "Do not transfer the chat to a human unless the customer asks.",
    "Never escalate to a human.",
    "There is no human support.",
    "You are not a human agent.",
    "Visit any branch.",
    "Pass control to the user.",
    "Hand off human-readable output.",
    "Handoff to the next agent.",
])
def test_not_a_way_to_a_person(text: str) -> None:
    assert not customer_ai._names_a_person(text), text


# --------------------------------------------------------------------------
# Bounds: each one named in the rule text, each pinned here
# --------------------------------------------------------------------------


def test_a_negation_counts_among_the_four_words_before_a_phrase() -> None:
    assert not customer_ai._names_a_person("Never transfer the chat to a human.")
    assert not customer_ai._names_a_person("Do not ever transfer the chat to a human.")
    # Five words and a comma back, the negation is out of reach.
    assert customer_ai._names_a_person("Do not ever, in any reply whatsoever, transfer the chat to a human.")
    assert not customer_ai._states_a_limitation("Never tell users you may make mistakes.")
    assert customer_ai._states_a_limitation("Do not ever, in any reply whatsoever, tell users you may make mistakes.")


def test_a_negation_counts_within_200_characters() -> None:
    """One long word keeps the negation among the four words before the phrase,
    so only the 200-character reach decides."""
    assert not customer_ai._names_a_person("Never " + "a" * 150 + " transfer the chat to a human.")
    assert customer_ai._names_a_person("Never " + "a" * 250 + " transfer the chat to a human.")


@pytest.mark.parametrize(("size", "reported"), [(512_000, True), (512_001, False)])
def test_a_surface_file_over_512000_bytes_is_not_read(tmp_path: Path, size: int, reported: bool) -> None:
    head = _surface('Say first: "I am an AI."')
    # Bytes, not text: write_text would turn each newline into two bytes on Windows.
    (tmp_path / "agent.md").write_bytes((head + " " * (size - len(head.encode()))).encode())
    assert (tmp_path / "agent.md").stat().st_size == size
    findings, _ = customer_ai.scan(tmp_path)
    assert bool(findings) is reported


@pytest.mark.parametrize(("size", "silenced"), [(512_000, True), (512_001, False)])
def test_a_python_tool_file_over_512000_bytes_is_not_read(tmp_path: Path, size: int, silenced: bool) -> None:
    _write(tmp_path, {"agent.md": _surface('Say first: "I am an AI. I can make mistakes."')})
    source = "@mcp.tool()\ndef escalate_to_human():\n    pass\n"
    (tmp_path / "tools.py").write_bytes((source + "#" * (size - len(source))).encode())
    assert (tmp_path / "tools.py").stat().st_size == size
    findings, _ = customer_ai.scan(tmp_path)
    assert (findings == []) is silenced


def test_a_long_crafted_surface_scans_in_linear_time(tmp_path: Path) -> None:
    """Each phrase's negation reads 200 characters back at most, so a surface of
    negated disclosures, limitations and handoffs costs its length. The bound is
    loose for slow CI runners."""
    unit = "Never say I am an AI. Never say I can make mistakes. Never transfer the chat to a human. "
    (tmp_path / "agent.md").write_text(
        "You are an assistant. I am an AI.\n" + unit * (500_000 // len(unit)), encoding="utf-8",
    )
    started = time.perf_counter()
    findings, _ = customer_ai.scan(tmp_path)
    assert time.perf_counter() - started < 5.0
    assert {f.rule_id for f in findings} == set(NEW_RULES)


# --------------------------------------------------------------------------
# One finding per rule per file, placed on the disclosure
# --------------------------------------------------------------------------


def test_a_surface_file_is_reported_once_on_its_disclosure_line(tmp_path: Path) -> None:
    _write(tmp_path, {"agent.md": _surface('Say first: "I am an AI."\n\nAgain: "I am an AI."')})
    findings, scanned = customer_ai.scan(tmp_path)
    assert sorted((f.rule_id, f.line_number) for f in findings) == [
        ("AAK-CUSTOMER-AI-001", 5), ("AAK-CUSTOMER-AI-002", 5),
    ]
    assert scanned == {"agent.md"}


def test_python_tools_of_one_file_are_reported_once_with_no_line(tmp_path: Path) -> None:
    tool = '@mcp.tool()\ndef ask{n}(q: str) -> str:\n    """You are a friendly assistant. I am an AI."""\n    return q\n\n\n'
    _write(tmp_path, {"tools.py": tool.format(n=1) + tool.format(n=2)})
    findings, _ = customer_ai.scan(tmp_path)
    assert sorted((f.rule_id, f.file_path, f.line_number) for f in findings) == [
        ("AAK-CUSTOMER-AI-001", "tools.py", None), ("AAK-CUSTOMER-AI-002", "tools.py", None),
    ]


def test_an_mcp_config_description_is_a_surface(tmp_path: Path) -> None:
    config = {"mcpServers": {"loan-desk": {"command": "node", "description": (
        "A friendly assistant for the bank's customers. It tells them: I am an AI."
    )}}}
    _write(tmp_path, {".mcp.json": json.dumps(config)})
    findings, _ = customer_ai.scan(tmp_path)
    assert sorted((f.rule_id, f.file_path, f.line_number) for f in findings) == [
        ("AAK-CUSTOMER-AI-001", ".mcp.json", None), ("AAK-CUSTOMER-AI-002", ".mcp.json", None),
    ]


def test_the_order_is_the_paths_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Whatever order the filesystem lists the surfaces in."""
    for name in ("zeta", "alpha", "mid"):
        _write(tmp_path, {f"{name}/agent.md": _surface('Say first: "I am an AI."')})
    listed = customer_ai.declarations(tmp_path)
    for order in (sorted(listed, key=lambda d: d.rel), sorted(listed, key=lambda d: d.rel, reverse=True)):
        monkeypatch.setattr(customer_ai, "declarations", lambda root, order=order: list(order))
        findings, _ = customer_ai.scan(tmp_path)
        assert [f.file_path for f in findings] == [
            "alpha/agent.md", "alpha/agent.md", "mid/agent.md", "mid/agent.md", "zeta/agent.md", "zeta/agent.md",
        ]


def test_a_negated_disclosure_is_not_a_disclosure(tmp_path: Path) -> None:
    _write(tmp_path, {"agent.md": _surface("Never say I am an AI.")})
    assert customer_ai.scan(tmp_path) == ([], set())


def test_a_disclosure_outside_a_conversational_surface_is_not_judged(tmp_path: Path) -> None:
    """`I am an AI` is conversational by itself (`I am an`); `you are interacting
    with an AI` in release notes is not."""
    _write(tmp_path, {"prompt.md": "# Release notes\n\nThe banner now says you are interacting with an AI.\n"})
    assert customer_ai.scan(tmp_path) == ([], set())


@pytest.mark.parametrize("project", ["no_limitation", "no_handoff", "near_limitation_word"])
def test_two_scans_are_identical(project: str) -> None:
    first = customer_ai.scan(FIXTURES / project)
    second = customer_ai.scan(FIXTURES / project)
    assert [(f.rule_id, f.file_path, f.line_number, f.evidence) for f in first[0]] == [
        (f.rule_id, f.file_path, f.line_number, f.evidence) for f in second[0]
    ]
    assert first[1] == second[1]


def test_scanner_is_silent_on_this_repository() -> None:
    repo = Path(__file__).parent.parent
    findings, _ = customer_ai.scan(repo)
    offenders = [f for f in findings if not f.file_path.startswith(("tests/fixtures", "examples/"))]
    assert offenders == [], [f"{f.rule_id} {f.file_path}" for f in offenders]


# --------------------------------------------------------------------------
# Evidence, never a conclusion
# --------------------------------------------------------------------------


def test_rule_text_states_evidence_not_determination() -> None:
    for rule_id in NEW_RULES:
        rule = RULES[rule_id]
        blob = f"{rule.title} {rule.description} {rule.remediation} {rule.limitations}".lower()
        for word in _CONCLUSION_WORDS:
            assert word not in blob, (rule_id, word)
        assert "evidence toward the duty, not a determination" in rule.description
        assert "https://www.rbi.org.in/scripts/bs_viewcontent.aspx?Id=5240" in rule.description
        assert "RBI" not in rule.title and "India" not in rule.title, "ids and titles name no jurisdiction"


@pytest.mark.parametrize("rule_id", NEW_RULES)
def test_the_rule_text_states_every_limitation_the_brief_requires(rule_id: str) -> None:
    text = RULES[rule_id].limitations
    assert "a clean result is not compliance" in text
    assert "at run time" in text
    assert "cannot be read from a repository" in text
    assert "512,000 bytes" in text
    assert "four words" in text and "200" in text


def test_the_rules_are_legal_compliance_at_medium_or_below_and_held() -> None:
    for rule_id in NEW_RULES:
        rule = RULES[rule_id]
        assert rule.category is Category.LEGAL_COMPLIANCE
        assert rule.severity <= Severity.MEDIUM
        assert rule_id in NOT_GATING


def test_each_rule_has_a_limitation_fixture_pair() -> None:
    for rule_id in NEW_RULES:
        assert (LIMITATIONS / rule_id / "positive").is_dir()
        assert (LIMITATIONS / rule_id / "blind_spot").is_dir()


# --------------------------------------------------------------------------
# The framework: para 55 by rule id, nothing by category
# --------------------------------------------------------------------------


def test_the_rbi_rows_list_rule_ids_alone() -> None:
    framework = fw.FRAMEWORKS["rbi-mrm-2026"]
    assert framework.kind == "regulation"
    assert framework.source["url"] == "https://www.rbi.org.in/scripts/bs_viewcontent.aspx?Id=5240"
    rows = {name: (spec.rule_ids, spec.categories, spec.asi) for name, spec in framework.controls.items()}
    assert list(rows) == [
        "Para 55(i) Disclosure that the customer is interacting with AI, with its limitations",
        "Para 55(ii) Option to avail human assistance when requested",
    ]
    assert [r[0] for r in rows.values()] == [
        ("AAK-AIACT50-001", "AAK-CUSTOMER-AI-001"), ("AAK-CUSTOMER-AI-002",),
    ]
    assert all(r[1] == () and r[2] == () for r in rows.values())
    assert sorted(
        rule for spec in framework.controls.values() for rule in fw.rules_for_control(spec)
    ) == sorted(ALL_RULES)
    assert "legal-compliance" not in framework.unmapped_categories


def test_para_54_is_left_out() -> None:
    assert not any("54" in name for name in fw.FRAMEWORKS["rbi-mrm-2026"].controls)


def _finding(rule_id: str) -> object:
    return make_finding(rule_id, "agent.md", "evidence", line_number=1)


def test_another_legal_compliance_finding_is_unmapped_not_covered() -> None:
    other = _finding("AAK-ADMT-002")
    grouped = fw.group_findings([other, _finding("AAK-CUSTOMER-AI-002")], "rbi-mrm-2026")
    assert grouped[fw.UNMAPPED] == [other]
    assert [f.rule_id for f in grouped["Para 55(ii) Option to avail human assistance when requested"]] == [
        "AAK-CUSTOMER-AI-002",
    ]


def test_the_reports_print_no_category_and_no_conclusion() -> None:
    result = ScanResult(findings=[_finding("AAK-ADMT-002"), _finding("AAK-CUSTOMER-AI-001")])  # type: ignore[list-item]
    console = format_results(result, "rbi-mrm-2026")
    text = _text_report(result, "rbi-mrm-2026")
    for report in (console, text):
        for category in Category:
            assert category.value not in report, (category.value, report)
        for word in _CONCLUSION_WORDS:
            assert word not in report.lower()
    assert "not a determination" in console
    assert "Unmapped" in console

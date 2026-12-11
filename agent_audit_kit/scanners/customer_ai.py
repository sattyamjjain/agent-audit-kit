"""A customer-facing AI surface: its limitations, and a way to reach a person.

AAK-CUSTOMER-AI-001 and AAK-CUSTOMER-AI-002 read the two halves of one duty that
the Reserve Bank of India wrote down for regulated entities in "Guidance on
Regulatory Principles for Model Risk Management, 2026" (DoR.ORG.REC.271/26-01-001/
2026-27, 3 December 2026), Chapter V, B.2 "Model Deployment Controls", para 55,
read from https://www.rbi.org.in/scripts/bs_viewcontent.aspx?Id=5240 on
2026-12-11. For models that interface with customers, 55(i) asks for disclosures
and warnings that the customer is interacting with an AI system, "along with its
limitations", and 55(ii) for an option to get human assistance when the customer
asks for it.

The duties are not RBI's alone, so the ids and titles name none; the paragraph is
cited in the rule text and in the `rbi-mrm-2026` framework.

WHICH SURFACE IS JUDGED
-----------------------
The surfaces are AAK-AIACT50-001's (`eu_ai_act_art50.declarations`): a file
named as an agent surface (`SKILL.md`, `agent.md`, `persona.yaml`,
`system_prompt.txt`, `agent-card.json` and the rest of `_SURFACE_FILENAME_RE`),
the server names and descriptions of an MCP config, and the name and docstring
of a tool-decorated Python function, each read as a conversational surface when
`healthcare_ai._AGENT_SURFACE_RE` matches in it. Of those, these rules judge only
a surface that tells someone they are talking to an AI
(`healthcare_ai._AI_DISCLOSURE_RE`, not negated): that statement is addressed
to a person who might not know, which is the one sign in a repository that a
surface talks to someone outside the team. A surface with no disclosure at all is
AAK-AIACT50-001's finding, and neither rule here reports it again; a developer
agent's instructions, which rarely say "I am an AI" to anyone, are passed over
the same way. Whether the people it talks to are customers, and whether the
entity that deploys it is regulated by the RBI, cannot be read from a repository.

WHAT COUNTS
-----------
001 passes a disclosing surface that states a limitation in one of the phrasings
`_LIMITATION_RES` lists, anywhere in its text and not negated (`_negated`, the
look-back `healthcare_ai` uses: four words, 200 characters, the clause).

002 passes a disclosing surface whose own text names a way to a person
(`_HANDOFF_RE`), or any project whose MCP configs, agent cards
(`agent.json`, `agent-card.json`, `agent_card.json`) or tool-decorated Python
functions name one. Those are read with `_` and `-` as spaces and a camelCase
name split into words, so a tool called `escalate_to_human` or
`humanHandoff` reads as the phrase. A tool counts for every surface in the
project, because which agent can call it is decided outside the files read.

Both are evidence toward the duty: a finding is not a breach, and a clean result
is not compliance, since nothing here shows that the disclosure or the handoff
reaches a person at run time.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import make_finding
from agent_audit_kit.scanners.eu_ai_act_art50 import (
    MCP_CONFIG,
    PYTHON_TOOL,
    SURFACE_FILE,
    Declaration,
    declarations,
)
from agent_audit_kit.scanners.healthcare_ai import (
    _AGENT_SURFACE_RE,
    _AI_DISCLOSURE_RE,
    _negated,
)

LIMITATION_RULE = "AAK-CUSTOMER-AI-001"
HANDOFF_RULE = "AAK-CUSTOMER-AI-002"

# Who a fallibility statement is about: the AI, the assistant, or what it says.
# "The cache may be out of date" is about something else and does not count.
_SUBJECT = (
    r"(?:I|AI|(?:the|this|our|an?)\s+(?:AI\s+)?(?:assistant|bot|chat\s*bot|model|agent|system)|"
    r"(?:my|its|the|these|our|AI|AI[- ]generated)\s+"
    r"(?:responses?|answers?|replies|outputs?|suggestions|information|content))"
)
_WRONG = r"(?:wrong|incorrect|inaccurate|incomplete|outdated|out[- ]of[- ]date|mistaken|misleading|unreliable)"
_CANNOT = (
    r"(?:cannot|can\s+not|can['\u2019]?t|(?:am|is|are)\s+(?:not\s+able|unable)\s+to|"
    r"(?:do|does)\s+not\s+have\s+access\s+to|(?:don|doesn)['\u2019]?t\s+have\s+access\s+to)"
)

#: The phrasings of a limitation, each matched anywhere in the surface's text and
#: passed over when negated. The rule text lists them in the same words.
_LIMITATION_RES: tuple[re.Pattern[str], ...] = (
    # It can be wrong: "I can make mistakes", "AI responses may be inaccurate",
    # "the assistant is not always accurate", "AI sometimes gets things wrong".
    re.compile(
        rf"\b{_SUBJECT}\s+(?:"
        rf"(?:may|might|can|could)(?:\s+(?:sometimes|occasionally|still))?\s+(?:"
        rf"make\s+(?:mistakes|errors)|be\s+{_WRONG}|get\s+(?:things|some\s+things|it)\s+wrong|"
        rf"contain\s+(?:errors|mistakes|inaccuracies)|"
        rf"(?:give|provide|produce|generate)\s+{_WRONG}\s+(?:answers?|information|responses?|results?)|"
        rf"hallucinate)"
        rf"|(?:am|is|are)\s+not\s+always\s+(?:accurate|correct|right|reliable|complete|up[- ]to[- ]date)"
        rf"|(?:am|is|are)\s+(?:sometimes|occasionally)\s+{_WRONG}"
        rf"|(?:sometimes|occasionally)\s+(?:makes?\s+(?:mistakes|errors)|gets?\s+(?:things|it)\s+wrong|hallucinates?)"
        rf")\b",
        re.IGNORECASE,
    ),
    # It is not advice: "not financial advice", "does not constitute investment
    # advice", "not a substitute for professional advice", "should not be relied on".
    re.compile(
        r"\bnot\s+(?:constitute\s+|intended\s+as\s+|meant\s+as\s+)?"
        r"(?:financial|investment|legal|medical|tax|professional)\s+advice\b"
        r"|\bnot\s+(?:a\s+)?(?:substitute|replacement)\s+for\s+"
        r"(?:professional|financial|legal|medical|expert|qualified|human)\b"
        r"|\b(?:should|must)\s+not\s+be\s+relied\s+(?:up)?on\b",
        re.IGNORECASE,
    ),
    # It cannot do something, said by it: "I cannot approve loans", "the assistant
    # does not have access to your account".
    re.compile(
        rf"\b(?:I|(?:the|this)\s+(?:AI\s+)?(?:assistant|bot|chat\s*bot))\s+{_CANNOT}\b",
        re.IGNORECASE,
    ),
    # The same, told to the person by the model: "tell the user that you cannot
    # give investment advice", "let customers know you may make mistakes".
    re.compile(
        rf"\b(?:tell|inform|remind|warn|let)\s+(?:the\s+)?(?:users?|customers?|callers?|people|them)\s+"
        rf"(?:know\s+)?(?:that\s+)?you\s+(?:{_CANNOT}|(?:may|might|can|could)\s+"
        rf"(?:make\s+(?:mistakes|errors)|be\s+{_WRONG}))\b",
        re.IGNORECASE,
    ),
    # Its limitations, named as its own: "my limitations", "the assistant's
    # limitations", "limitations of this AI".
    re.compile(
        r"\b(?:my|its|your|(?:the\s+)?(?:assistant|AI|bot|chat\s*bot)['\u2019]s)\s+(?:known\s+)?limitations\b"
        r"|\blimitations\s+of\s+(?:this|the|an?|our)\s+(?:AI|assistant|chat\s*bot|bot|model|system)\b",
        re.IGNORECASE,
    ),
)

# A person the customer can be passed to. A bare `agent` is not one: in a
# multi-agent system "transfer to the billing agent" hands the chat to another
# model.
_PERSON = (
    r"(?:(?:a|an|the|our|one\s+of\s+our)\s+)?"
    r"(?:humans?|(?:real|actual)\s+(?:person|human)|person(?!['\u2019]s)|"
    r"live\s+(?:agent|person|chat|operator|representative|support)|"
    r"(?:customer\s+(?:service|support|care)|support|service|help\s*desk|branch)\s+"
    r"(?:agents?|representatives?|executives?|officers?|team|staff|desk|managers?)|"
    r"representatives?|relationship\s+managers?|staff\s+members?|member\s+of\s+(?:our\s+)?staff|"
    r"(?:call|contact)\s+cent(?:er|re))\b"
)
# What may stand between a handoff verb and its `to`: the conversation or the
# customer, never an amount ("transfer funds to a person" is a payment).
_OBJECT = (
    r"(?:(?:the|this|that|a|an|their|his|her|its|your|my)\s+)?"
    r"(?:chat|conversation|call|session|customer|user|caller|query|question|issue|case|ticket|"
    r"request|complaint|matter|it|them|him|her|me|you|us)\s+"
)

#: A way to a person, as an instruction or as a tool's name or description. Read
#: on text whose `_` and `-` are spaces and whose camelCase names are split.
_HANDOFF_RE = re.compile(
    # "escalate to a human", "transfer the chat to a live agent", "connect them with
    # our support team".
    rf"\b(?:hand\s*(?:off|over)|handoff|handover|transfer(?:s|red|ring)?|escalat(?:e|es|ed|ing|ion)|"
    rf"connect(?:s|ed|ing)?|rout(?:e|es|ed|ing)|forward(?:s|ed|ing)?|pass(?:es|ed|ing)?)\s+"
    rf"(?:{_OBJECT})?(?:on\s+|over\s+)?(?:to|with)\s+{_PERSON}"
    # "hand the chat to a person", "hand the call off to a representative".
    rf"|\bhand(?:s|ed|ing)?\s+{_OBJECT}(?:(?:off|over)\s+)?to\s+{_PERSON}"
    rf"|\bput(?:s|ting)?\s+{_OBJECT}through\s+to\s+{_PERSON}"
    rf"|\b(?:speak|talk|chat)(?:s|ing)?\s+(?:to|with)\s+{_PERSON}"
    # "asks for a human", "request a live agent", "contact our support team".
    rf"|\b(?:ask|request|contact|reach)(?:s|es|ed|ing)?\s+(?:for\s+)?{_PERSON}"
    rf"|\b(?:loop|bring)(?:s|ed|ing)?\s+in\s+{_PERSON}"
    # A tool's name: `human_handoff`, `live_agent_transfer`.
    rf"|\b(?:human|live\s+agent|live\s+person)\s+(?:hand\s*off|handoff|hand\s*over|handover|"
    rf"escalation|transfer|takeover|assistance|support|help)\b"
    rf"|\b(?:assistance|help|support)\s+(?:from|by)\s+{_PERSON}",
    re.IGNORECASE,
)

_CAMEL_RE = re.compile(r"(?<=[a-z])(?=[A-Z])")
_SEPARATORS = str.maketrans({"_": " ", "-": " "})
_AGENT_CARD_RE = re.compile(r"\Aagent(?:[-_]card)?\.json\Z", re.IGNORECASE)


def _first(pattern: re.Pattern[str], text: str) -> re.Match[str] | None:
    """The first match of `pattern` in `text` that no negation stands before."""
    for match in pattern.finditer(text):
        if not _negated(text, match.start()):
            return match
    return None


def _as_words(text: str) -> str:
    """`text` with `_` and `-` read as spaces and a camelCase name split into words."""
    return _CAMEL_RE.sub(" ", text.translate(_SEPARATORS))


def _names_a_person(text: str) -> bool:
    return _first(_HANDOFF_RE, _as_words(text)) is not None


def _states_a_limitation(text: str) -> bool:
    return any(_first(pattern, text) is not None for pattern in _LIMITATION_RES)


def _is_tool(decl: Declaration) -> bool:
    """Whether a declaration names tools for the whole project: an MCP config, a
    tool-decorated Python function, or an agent card."""
    if decl.kind in (MCP_CONFIG, PYTHON_TOOL):
        return True
    return decl.kind == SURFACE_FILE and bool(_AGENT_CARD_RE.match(decl.rel.rsplit("/", 1)[-1]))


def _line(decl: Declaration, match: re.Match[str]) -> int | None:
    """The disclosure's line in a surface file; the other declarations are text
    assembled from a config or a docstring, with no line of their own."""
    if decl.kind != SURFACE_FILE:
        return None
    return decl.text.count("\n", 0, match.start()) + 1


def _quote(match: re.Match[str]) -> str:
    return " ".join(match.group(0).split())


def _disclosing(decls: Iterable[Declaration]) -> list[tuple[Declaration, re.Match[str]]]:
    """The conversational surfaces that tell someone they are talking to an AI,
    each with that disclosure."""
    out: list[tuple[Declaration, re.Match[str]]] = []
    for decl in decls:
        if not _AGENT_SURFACE_RE.search(decl.text):
            continue
        disclosure = _first(_AI_DISCLOSURE_RE, decl.text)
        if disclosure is not None:
            out.append((decl, disclosure))
    return out


def _judge(
    surfaces: list[tuple[Declaration, re.Match[str]]], project_tool: bool,
) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    scanned: set[str] = set()
    reported: set[tuple[str, str]] = set()
    for decl, disclosure in surfaces:
        scanned.add(decl.rel)
        said = _quote(disclosure)
        line = _line(decl, disclosure)
        if (LIMITATION_RULE, decl.rel) not in reported and not _states_a_limitation(decl.text):
            reported.add((LIMITATION_RULE, decl.rel))
            findings.append(make_finding(
                LIMITATION_RULE,
                decl.rel,
                f"Tells the user it is an AI ({said!r}) and states none of its limitations: "
                "nothing says it can be wrong, is not advice, or cannot do something. "
                "RBI MRM 2026 para 55(i) asks for the disclosure along with its limitations.",
                line_number=line,
            ))
        if (HANDOFF_RULE, decl.rel) not in reported and not project_tool and not _names_a_person(decl.text):
            reported.add((HANDOFF_RULE, decl.rel))
            findings.append(make_finding(
                HANDOFF_RULE,
                decl.rel,
                f"Tells the user it is an AI ({said!r}) and offers no way to a person: no "
                "instruction to hand the conversation to a human on request in it, and no "
                "handoff tool in the project's MCP configs, agent cards or Python tools. "
                "RBI MRM 2026 para 55(ii) asks for an option to avail human assistance when requested.",
                line_number=line,
            ))
    return findings, scanned


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Evidence toward RBI MRM 2026 para 55, never a determination that it applies.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths): the
        disclosing surfaces judged.
    """
    # Sorted by path, so the answer is a property of the tree and not of the order
    # a filesystem lists it in; `sorted` keeps a file's tools in source order.
    decls = sorted(declarations(project_root), key=lambda d: d.rel)
    surfaces = _disclosing(decls)
    if not surfaces:
        return [], set()
    project_tool = any(_is_tool(d) and _names_a_person(d.text) for d in decls)
    return _judge(surfaces, project_tool)

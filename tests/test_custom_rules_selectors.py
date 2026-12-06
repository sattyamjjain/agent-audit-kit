"""The custom rules' match language: selectors, operators, quantifiers, combinators, messages."""

from __future__ import annotations

from typing import Any

import pytest

from agent_audit_kit.custom_rules import selectors as sel
from agent_audit_kit.custom_rules.model import LINE_CHARS
from agent_audit_kit.custom_rules.regex import Budget, compile_pattern

DOC: dict[str, Any] = {
    "name": "search",
    "command": "npx",
    "args": ["-y", "@acme/search", "--port", 8080],
    "env": {"ACME_REGION": "eu", "CACHE_DIR": "/tmp"},
    "frontmatter": {"allowed-tools": "Bash, Read", "name": "s"},
    "raw": {"nested": [{"deep": True}]},
    "text": "line one\nrun legacy-deploy.sh\r\nline three",
}


def _leaf(path: str, op: str, operand: Any, quantifier: str = "any") -> sel.Leaf:
    matcher = compile_pattern(operand) if op in ("regex", "not-regex") else None
    return sel.Leaf(sel.parse_selector(path), op, operand, quantifier, False, matcher)


def _test(condition: sel.Condition) -> bool:
    return condition.test(DOC, Budget(10**6))


@pytest.mark.parametrize("path, expected", [
    ("command", ["npx"]),
    ("args[0]", ["-y"]),
    ("args[-1]", [8080]),
    ("args[9]", []),
    ("args[*]", ["-y", "@acme/search", "--port", 8080]),
    ("env.*", ["eu", "/tmp"]),
    ("env.@keys", ["ACME_REGION", "CACHE_DIR"]),
    ("env.ACME_REGION", ["eu"]),
    ('frontmatter["allowed-tools"]', ["Bash, Read"]),
    ("frontmatter['allowed-tools']", ["Bash, Read"]),
    ("raw.nested[*].deep", [True]),
    ("missing", []),
    ("command.deeper", []),
    ("env[0]", []),
])
def test_selectors_name_what_they_say(path: str, expected: list[Any]) -> None:
    assert sel.parse_selector(path).values(DOC) == expected


@pytest.mark.parametrize("path, problem", [
    ("", "non-empty"),
    ("9x", "starts with a field"),
    ("a.", "followed by a name"),
    ("a[", "must hold"),
    ("a[x]", "must hold"),
    ('a["x]', "not closed"),
    ("a b", "unexpected"),
    ("a" + ".b" * 40, "at most 32 steps"),
    ("x" * 300, "at most 256"),
])
def test_a_bad_selector_says_what_is_wrong(path: str, problem: str) -> None:
    with pytest.raises(sel.SelectorError, match=problem):
        sel.parse_selector(path)


def test_wildcards_are_counted_as_wildcards() -> None:
    assert sel.parse_selector("args[*]").wildcard
    assert sel.parse_selector("env.@keys").wildcard
    assert not sel.parse_selector("args[0]").wildcard


@pytest.mark.parametrize("path, op, operand, expected", [
    ("command", "equals", "npx", True),
    ("command", "not-equals", "npx", False),
    ("args[-1]", "equals", 8080, True),
    ("args[-1]", "equals", "8080", True),
    ("raw.nested[0].deep", "equals", True, True),
    ("raw.nested[0].deep", "equals", "true", False),
    ("command", "in", ("uvx", "npx"), True),
    ("args[*]", "regex", "^@acme/", True),
    ("args[*]", "not-regex", "^@acme/", True),
    ("args", "regex", "acme", False),
    ("command", "startswith", "np", True),
    ("command", "endswith", "px", True),
    ("command", "contains", "p", True),
    ("args", "contains", "--port", True),
    ("env", "contains", "ACME_REGION", True),
    ("env", "contains", "HOME", False),
    ("command", "exists", True, True),
    ("missing", "exists", False, True),
    ("missing", "equals", None, False),
    ("missing", "not-equals", "x", False),
    ("missing", "not-regex", "x", False),
    ("text", "regex", "^run legacy", True),
    ("text", "regex", "sh$", True),
    ("text", "not-regex", "absent", True),
])
def test_operators(path: str, op: str, operand: Any, expected: bool) -> None:
    assert _test(_leaf(path, op, operand)) is expected


def test_quantifier_all_needs_every_value() -> None:
    assert _test(_leaf("args[*]", "regex", "^-", "any"))
    assert not _test(_leaf("args[*]", "regex", "^-", "all"))
    assert _test(_leaf("env.@keys", "regex", "^[A-Z_]+$", "all"))


def test_combinators() -> None:
    npx = _leaf("command", "equals", "npx")
    uvx = _leaf("command", "equals", "uvx")
    assert _test(sel.AllOf((npx, _leaf("args[*]", "regex", "^@acme/"))))
    assert not _test(sel.AllOf((npx, uvx)))
    assert _test(sel.AnyOf((uvx, npx)))
    assert _test(sel.NotOf(uvx))
    assert [leaf.op for leaf in sel.leaves(sel.AllOf((npx, sel.NotOf(sel.AnyOf((uvx,))))))] == ["equals", "equals"]


def test_regex_reads_each_line_cut_at_the_line_cap() -> None:
    doc = {"text": "a" * LINE_CHARS + "TAIL\nshort"}
    assert not sel.Leaf(sel.parse_selector("text"), "regex", "TAIL", matcher=compile_pattern("TAIL")).test(doc, Budget(10**6))
    assert sel.Leaf(sel.parse_selector("text"), "regex", "short", matcher=compile_pattern("short")).test(doc, Budget(10**6))


def test_matching_lines_names_each_line() -> None:
    leaf = sel.Leaf(sel.parse_selector("text"), "regex", "line", each_match=True, matcher=compile_pattern("line"))
    assert leaf.matching_lines(DOC, Budget(10**6)) == [0, 2]


def test_a_selector_reads_at_most_its_cap() -> None:
    doc = {"args": list(range(sel.MAX_VALUES + 50))}
    assert len(sel.parse_selector("args[*]").values(doc)) == sel.MAX_VALUES


def test_messages_fill_placeholders_and_cut_values() -> None:
    message = sel.parse_message("server {name} runs {args[1]} with {env} {{literal}} and {missing}.")
    shown = message.render(DOC)
    assert shown == ('server search runs @acme/search with {"ACME_REGION": "eu", "CACHE_DIR": "/tmp"} '
                     "{literal} and .")
    long_doc = {"name": "x" * 500}
    assert len(sel.parse_message("{name}").render(long_doc)) == 200


@pytest.mark.parametrize("text, problem", [
    ("{name", "not closed"),
    ("a } b", "closes nothing"),
    ("{9bad}", "starts with a field"),
])
def test_a_bad_message_says_what_is_wrong(text: str, problem: str) -> None:
    with pytest.raises(sel.SelectorError, match=problem):
        sel.parse_message(text)

"""The custom rules' pattern matcher: the answers of `re.search`, in time linear in the text.

A custom rule's pattern can come with the repository being scanned, so it never
reaches `re`'s backtracking matcher (`custom_rules/regex.py`). These tests hold the
automaton to `re.search` on random patterns and texts, time the classic
catastrophic patterns on long input, and check what is refused and why.
"""

from __future__ import annotations

import random
import re
import time

import pytest

from agent_audit_kit.custom_rules.regex import (
    MAX_NESTING,
    MAX_NODES,
    MAX_PATTERN_CHARS,
    Budget,
    BudgetExceeded,
    Matcher,
    UnsupportedPattern,
)

_ATOMS = ["a", "b", "_", " ", ".", "[ab]", "[^a]", r"\d", r"\w", r"\s", r"\W", "[a-c_]", "A", "é", "-"]
_QUANTIFIERS = ["*", "+", "?", "*?", "+?", "{2}", "{1,3}", "{2,}", "{,2}"]
_ANCHORS = ["^", "$", r"\b", r"\B", r"\A", r"\Z"]


def _pattern(rng: random.Random, depth: int = 0) -> str:
    roll = rng.random()
    if depth > 3 or roll < 0.35:
        return rng.choice(_ATOMS)
    if roll < 0.5:
        return _pattern(rng, depth + 1) + _pattern(rng, depth + 1)
    if roll < 0.6:
        return "(" + _pattern(rng, depth + 1) + "|" + _pattern(rng, depth + 1) + ")"
    if roll < 0.8:
        return "(?:" + _pattern(rng, depth + 1) + ")" + rng.choice(_QUANTIFIERS)
    return rng.choice(_ANCHORS) + _pattern(rng, depth + 1)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_the_matcher_answers_as_re_search(seed: int) -> None:
    rng = random.Random(seed)
    mismatches = []
    for _ in range(1_500):
        pattern = _pattern(rng)
        if rng.random() < 0.2:
            pattern = "(?i)" + pattern
        elif rng.random() < 0.05:
            pattern = "(?a)" + pattern
        matcher = Matcher(pattern)
        for _ in range(5):
            text = "".join(rng.choice("ab_ 1Aé.-") for _ in range(rng.randint(0, 9)))
            got = matcher.search(text, Budget(10**7))
            if got != (re.search(pattern, text) is not None):
                mismatches.append((pattern, text, got))
    assert mismatches == []


@pytest.mark.parametrize("pattern, text, expected", [
    ("^@acme/", "@acme/search", True),
    ("^@acme/", "x@acme/search", False),
    (r"@\d", "@acme/search@2.4.1", True),
    (r"(?i)legacy-DEPLOY\.sh", "run ./legacy-deploy.sh", True),
    (r"\bnpx\b", "npxx", False),
    (r"\bnpx\b", "run npx now", True),
    ("x$", "", False),
    ("", "", True),
    (r"\b", "", False),
    ("a{2,3}b", "aab", True),
    ("a{2,3}b", "ab", False),
    ("[^a-c]", "abc", False),
    ("café", "CAFÉ", False),
    ("(?i)café", "CAFÉ", True),
])
def test_spot_answers(pattern: str, text: str, expected: bool) -> None:
    assert Matcher(pattern).search(text, Budget(10**6)) is expected
    assert (re.search(pattern, text) is not None) is expected


@pytest.mark.parametrize("pattern, text, expected", [
    ("(a+)+$", "a" * 200_000 + "!", False),
    ("(a|aa)+$", "a" * 200_000 + "!", False),
    ("(a|a)*b", "a" * 200_000, False),
    (r"(\s*)*\s*\s*\s*x", " " * 200_000, False),
    (r"(.*a){20}!", "a" * 200_000, False),
    (r"^(\w+\s?)*$", "word " * 40_000 + "!", False),
    (r"(x+x+)+y", "x" * 200_000, False),
    (r"(.*a){20}", "a" * 200_000 + "!", True),
])
def test_catastrophic_patterns_run_in_linear_time(pattern: str, text: str, expected: bool) -> None:
    """`re` backtracks for longer than anyone would wait on each of these inputs."""
    started = time.process_time()
    assert Matcher(pattern).search(text, Budget(10**8)) is expected
    assert time.process_time() - started < 2.0


def test_ten_times_the_text_costs_about_ten_times_the_time() -> None:
    matcher = Matcher(r"(\w+\s?)*$x")

    def seconds(n: int) -> float:
        best = float("inf")
        for _ in range(3):
            fresh = Matcher(matcher.pattern)
            started = time.process_time()
            fresh.search("word " * n, Budget(10**9))
            best = min(best, time.process_time() - started)
        return best

    small, large = seconds(4_000), seconds(40_000)
    assert large < 40 * small + 0.25, (small, large)


def test_a_pattern_whose_states_cost_more_than_its_budget_stops() -> None:
    rng = random.Random(7)
    text = "".join(rng.choice("ab") for _ in range(4_096))
    with pytest.raises(BudgetExceeded):
        Matcher("(a|b)*a(a|b){60}c").search(text, Budget(20_000))


def test_a_parent_budget_is_charged_too() -> None:
    parent = Budget(5_000)
    rng = random.Random(8)
    text = "".join(rng.choice("ab") for _ in range(4_096))
    with pytest.raises(BudgetExceeded):
        Matcher("(a|b)*a(a|b){30}c").search(text, Budget(10**9, parent))
    assert parent.left < 0


@pytest.mark.parametrize("pattern, reason", [
    (r"(a)\1", "backreference"),
    (r"(?P<x>a)(?P=x)", "backreference"),
    ("(?=a)b", "lookahead"),
    ("(?!a)b", "lookahead"),
    ("(?<=a)b", "lookahead or lookbehind"),
    ("(?<!a)b", "lookahead or lookbehind"),
    ("(a)(?(1)b|c)", "conditional"),
    ("a{5000}", "automaton nodes"),
    ("(?:a{100}){100}", "automaton nodes"),
    ("(" * (MAX_NESTING + 1) + "a" + ")" * (MAX_NESTING + 1), "nested deeper"),
    ("a" * (MAX_PATTERN_CHARS + 1), "longer than"),
    ("(unclosed", "not a valid regular expression"),
])
def test_what_an_automaton_cannot_run_is_refused(pattern: str, reason: str) -> None:
    with pytest.raises(UnsupportedPattern, match=reason):
        Matcher(pattern)


@pytest.mark.skipif(not hasattr(re, "NOFLAG"), reason="atomic groups and possessive repeats parse from 3.11")
@pytest.mark.parametrize("pattern", ["(?>a+)b", "a*+b", "a++b"])
def test_atomic_groups_and_possessive_repeats_are_refused(pattern: str) -> None:
    with pytest.raises(UnsupportedPattern, match="atomic|possessive"):
        Matcher(pattern)


def test_the_node_cap_is_stated() -> None:
    assert MAX_NODES == 4_000
    assert Matcher("a{1000}").size <= MAX_NODES


def test_a_non_boundary_in_an_empty_string_follows_this_pythons_re() -> None:
    """`re` matches `\\B` in an empty string from 3.14 and not before."""
    assert Matcher(r"\B").search("", Budget(10**6)) is (re.search(r"\B", "") is not None)

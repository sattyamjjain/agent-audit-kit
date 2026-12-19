"""The rule total and its split into detection rules and per-CVE version pins (R3).

`agent_audit_kit.rules.pins` defines a version pin: every rule a pin-table row emits,
plus the hand-coded version checks it lists. These tests hold the two numbers to the
registry and make a new hand-coded pin impossible to count as a detection rule by
default: a rule that cites a CVE, sits outside the tables and reads like a version check
must be classified, one way or the other, before the suite passes.
"""

from __future__ import annotations

import re

import agent_audit_kit
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.pins import (
    DETECTION_DESPITE_VERSION_WORDS,
    HAND_CODED_PINS,
    pin_rule_ids,
    rule_split,
    table_pin_rule_ids,
)

# What a rule's own text says when one of its arms reads a version: a bound in the
# title, or the phrases the registry's limitations use for a version arm.
_TITLE_BOUND_RE = re.compile(r"\bbelow v?\d|\d+(?:\.\d+)+\s+or\s+earlier|\bfrom v?\d+\.\d+", re.I)
_ARM_RE = re.compile(
    r"\bversion (?:arm|half|check)\b|lowest version a range allows|whose range admits|"
    r"reports a version|states no version|release (?:it|they) can parse|\bthe pin reads\b|"
    r"installed on this machine",
    re.I,
)


def _reads_like_a_version_check(rule_id: str) -> bool:
    rule = RULES[rule_id]
    if not (rule.cve_references or "CVE-" in rule_id):
        return False
    return (
        "-PIN-" in rule_id
        or bool(_TITLE_BOUND_RE.search(rule.title))
        or bool(_ARM_RE.search(rule.limitations or ""))
        or bool(_ARM_RE.search(rule.description))
    )


def test_detection_rules_plus_pins_is_the_rule_count() -> None:
    detection, pins = rule_split()
    assert detection + pins == agent_audit_kit.RULE_COUNT == len(RULES)


def test_the_generated_constants_are_the_live_split() -> None:
    assert (agent_audit_kit.DETECTION_RULE_COUNT, agent_audit_kit.PIN_RULE_COUNT) == rule_split()


def test_every_pin_is_a_registered_rule() -> None:
    assert sorted(pin_rule_ids() - set(RULES)) == []


def test_hand_coded_pins_sit_outside_the_tables_and_cite_a_cve() -> None:
    tables = table_pin_rule_ids()
    assert sorted(set(HAND_CODED_PINS) & tables) == []
    assert sorted(r for r in HAND_CODED_PINS if not RULES[r].cve_references) == []


def test_the_two_lists_are_disjoint_and_registered() -> None:
    assert sorted(set(HAND_CODED_PINS) & set(DETECTION_DESPITE_VERSION_WORDS)) == []
    assert sorted((set(HAND_CODED_PINS) | set(DETECTION_DESPITE_VERSION_WORDS)) - set(RULES)) == []


def test_every_rule_that_reads_like_a_version_check_is_classified() -> None:
    tables = table_pin_rule_ids()
    unclassified = sorted(
        rule_id
        for rule_id in RULES
        if rule_id not in tables
        and _reads_like_a_version_check(rule_id)
        and rule_id not in HAND_CODED_PINS
        and rule_id not in DETECTION_DESPITE_VERSION_WORDS
    )
    assert unclassified == [], (
        "Each of these cites a CVE and its text reads like a version check. Add it to "
        "HAND_CODED_PINS if an arm fires on a version alone, else to "
        "DETECTION_DESPITE_VERSION_WORDS with the reason (agent_audit_kit/rules/pins.py)."
    )


def test_the_guard_catches_a_new_hand_coded_pin() -> None:
    # Mutation check of the guard: a version-pin rule taken out of the list is caught.
    for rule_id in ("AAK-DORIS-001", "AAK-LITELLM-CVE-2026-30623-PIN-001", "AAK-MCP-SERENA-CVE-2026-49471-001"):
        assert _reads_like_a_version_check(rule_id), rule_id


def test_a_pin_named_rule_outside_the_tables_is_listed() -> None:
    tables = table_pin_rule_ids()
    assert sorted(r for r in RULES if "-PIN-" in r and r not in tables and r not in HAND_CODED_PINS) == []

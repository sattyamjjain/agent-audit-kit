"""examples/README.md's headline counts come from the examples themselves.

It said "11 intentionally vulnerable configurations covering 10 of the 13
security categories" when there were 13 examples and 14 categories. Both
numbers are derived here: an example is a directory with an
`expected-findings.json`, and the categories it covers are those of the rules
its `expectedRules` names.
"""

from __future__ import annotations

import json
from pathlib import Path

from agent_audit_kit.models import Category
from agent_audit_kit.rules.builtin import RULES

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = REPO_ROOT / "examples" / "vulnerable-configs"
README = REPO_ROOT / "examples" / "README.md"


def _examples() -> list[Path]:
    return sorted(d for d in EXAMPLES.iterdir() if (d / "expected-findings.json").is_file())


def test_headline_sentence_matches_the_examples() -> None:
    examples = _examples()
    covered = {
        RULES[rule_id].category
        for d in examples
        for rule_id in json.loads((d / "expected-findings.json").read_text(encoding="utf-8"))["expectedRules"]
    }
    sentence = (
        f"{len(examples)} intentionally vulnerable configurations covering "
        f"{len(covered)} of the {len(Category)} security categories."
    )
    assert sentence in README.read_text(encoding="utf-8"), f"examples/README.md should say: {sentence}"


def test_every_example_has_a_row() -> None:
    text = README.read_text(encoding="utf-8")
    missing = [d.name for d in _examples() if f"(vulnerable-configs/{d.name}/)" not in text]
    assert not missing, f"examples with no row in examples/README.md: {missing}"

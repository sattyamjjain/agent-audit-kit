"""Every stated rule limitation is proven by a fixture.

``RuleDefinition.limitations`` is defined as what a rule provably does not
catch. This test is where "provably" is enforced. Each directory
``tests/fixtures/limitations/<RULE_ID>/`` holds two minimal projects:

- ``positive/``, which the rule flags, so the fixture shows the rule working;
- ``blind_spot/``, kept as close to ``positive/`` as possible, which carries the
  same risk in a form the rule misses.

The test fails when the rule stops firing on ``positive/`` (the pair no longer
shows a working rule, so the blind spot proves nothing), when it starts firing
on ``blind_spot/`` (the limitation is no longer true: rewrite or delete it), or
when the registry states no limitation for a rule that has a fixture.

A rule decided by the tree-sitter data-flow engine where its grammar is
installed, and by patterns where it is not, states both: ``positive/`` and
``blind_spot/`` are judged with the grammar (the ``[dev]`` install has it), and
``positive_fallback/`` and ``blind_spot_fallback/`` with it switched off, for
the sentences that begin "Without the `taint` extra". A file in
``blind_spot_fallback/`` that the data-flow arm reports shows what the extra
adds; one both arms miss sits in both blind-spot directories.

A rule that reads this machine rather than a project (``MACHINE_SCOPED``) is
judged with each directory as the home it reads, under ``aak scan --machine``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import _taint, _ts_stdio_taint
from agent_audit_kit.scanners._taint import _csharp, _go, _jvm, _php, _ruby, _rust, _ts

FIXTURES = Path(__file__).parent / "fixtures" / "limitations"
RULE_DIRS = sorted(p for p in FIXTURES.iterdir() if p.is_dir()) if FIXTURES.is_dir() else []
FALLBACK_DIRS = [p for p in RULE_DIRS if (p / "blind_spot_fallback").is_dir()]

# A rule that is off by default is measured with its opt-in set: its limitation
# says what it misses once it runs, and without the switch positive/ proves nothing.
OPT_IN_ENV = {"AAK-TOXICFLOW-001": {"AAK_TOXIC_FLOW": "1"}}

# Rules that read the installed host, never a project: positive/ and blind_spot/
# are each made the home directory, and the scan is `aak scan --machine`.
MACHINE_SCOPED = frozenset({
    "AAK-LMSTUDIO-CVE-2026-133995-001", "AAK-LMSTUDIO-CVE-2026-119979-001", "AAK-MCP-HOST-VERSION-001",
})


def _fires(rule_id: str, project: Path, monkeypatch: pytest.MonkeyPatch | None = None) -> bool:
    if rule_id in MACHINE_SCOPED:
        assert monkeypatch is not None, f"{rule_id} reads the home directory, which this call cannot set"
        monkeypatch.setenv("HOME", str(project))
        monkeypatch.setenv("USERPROFILE", str(project))
        result = run_scan(project_root=project, rules=[rule_id], scope="machine")
    else:
        result = run_scan(project_root=project, rules=[rule_id])
    return any(f.rule_id == rule_id for f in result.findings)


def _languages(rule_id: str) -> tuple[str, ...]:
    """The grammars a rule's data-flow arm reads."""
    if rule_id.startswith(("AAK-TAINT-JVM-", "AAK-SPRING-AI-")):
        return ("java", "kotlin")
    if rule_id.startswith("AAK-TAINT-CSHARP-"):
        return ("csharp",)
    if rule_id.startswith("AAK-TAINT-GO-"):
        return ("go",)
    if rule_id in ("AAK-TAINT-001", "AAK-TAINT-003", "AAK-TAINT-004", "AAK-TAINT-005"):
        return ("typescript", "rust")
    if rule_id.startswith("AAK-TAINT-RUBY-"):
        return ("ruby",)
    if rule_id.startswith("AAK-TAINT-PHP-"):
        return ("php",)
    if rule_id.startswith("AAK-TAINT-SWIFT-"):
        return ()  # patterns alone: nothing to install
    return ("typescript",)


def _needs_grammar(rule_dir: Path) -> None:
    languages = _languages(rule_dir.name)
    data_flow = (rule_dir / "blind_spot_fallback").is_dir() or not set(languages) <= {"typescript", "rust"}
    if data_flow and not all(_taint.available(lang) for lang in languages):
        pytest.skip("the [taint] extra is not installed, so the data-flow pair cannot be judged")


def _no_grammar(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_ts, "parser", lambda dialect: None)
    monkeypatch.setattr(_jvm, "parser", lambda lang: None)
    monkeypatch.setattr(_csharp, "parser", lambda lang="csharp": None)
    monkeypatch.setattr(_go, "parser", lambda lang="go": None)
    monkeypatch.setattr(_rust, "parser", lambda lang="rust": None)
    monkeypatch.setattr(_ruby, "parser", lambda lang="ruby": None)
    monkeypatch.setattr(_php, "parser", lambda lang="php": None)
    # AAK-MCP-STDIO-CMD-INJ-002's helper builds and caches its own parser.
    monkeypatch.setattr(_ts_stdio_taint, "_load", lambda: None)
    assert not any(_taint.available(lang) for lang in _taint.LANGUAGES)
    assert not _ts_stdio_taint.available()


def test_fixture_tree_is_not_empty() -> None:
    assert RULE_DIRS, f"no limitation fixtures under {FIXTURES}"


@pytest.mark.parametrize("rule_dir", RULE_DIRS, ids=lambda p: p.name)
def test_limitation_is_proven(rule_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rule_id = rule_dir.name
    for name, value in OPT_IN_ENV.get(rule_id, {}).items():
        monkeypatch.setenv(name, value)
    assert rule_id in RULES, f"{rule_id}: fixture directory names no registered rule"
    assert RULES[rule_id].limitations.strip(), (
        f"{rule_id}: has a fixture but the registry states no limitation"
    )
    _needs_grammar(rule_dir)
    assert _fires(rule_id, rule_dir / "positive", monkeypatch), (
        f"{rule_id}: the rule does not fire on positive/, so the pair proves nothing"
    )
    assert not _fires(rule_id, rule_dir / "blind_spot", monkeypatch), (
        f"{rule_id}: the rule fires on blind_spot/, so the stated limitation is no longer true"
    )


@pytest.mark.parametrize("rule_dir", FALLBACK_DIRS, ids=lambda p: p.name)
def test_fallback_limitation_is_proven(rule_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rule_id = rule_dir.name
    _no_grammar(monkeypatch)
    assert _fires(rule_id, rule_dir / "positive_fallback"), (
        f"{rule_id}: without the grammar the rule does not fire on positive_fallback/"
    )
    assert not _fires(rule_id, rule_dir / "blind_spot_fallback"), (
        f"{rule_id}: without the grammar the rule fires on blind_spot_fallback/, "
        "so the stated fallback limitation is no longer true"
    )


@pytest.mark.parametrize("rule_dir", FALLBACK_DIRS, ids=lambda p: p.name)
def test_every_fallback_blind_spot_is_one_the_data_flow_arm_reports_or_states(rule_dir: Path) -> None:
    """A file only the pattern arm misses is reported by the data-flow arm; one
    both miss is also in blind_spot/, where the data-flow limitation covers it."""
    _needs_grammar(rule_dir)
    rule_id = rule_dir.name
    both = {p.name for p in (rule_dir / "blind_spot").iterdir()}
    for path in sorted((rule_dir / "blind_spot_fallback").iterdir()):
        if path.name in both or not path.suffix:
            continue
        project = rule_dir / "blind_spot_fallback"
        result = run_scan(project_root=project, rules=[rule_id])
        hits = {f.file_path for f in result.findings if f.rule_id == rule_id}
        assert path.name in hits, (
            f"{rule_id}: {path.name} is missed by both arms; move a copy to blind_spot/ "
            "and state it in the data-flow sentences"
        )

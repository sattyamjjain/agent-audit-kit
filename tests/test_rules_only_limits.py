"""The rules-only limit on malicious skills, held to the measurement it quotes.

The README and the Agentic Skills coverage page state what AAK's rules alone
flag on the held-out split of MaliciousSkillBench. Both must carry the number,
its denominator and the run date from `benchmarks/neutral/msb/results.json`, so
a re-run that moves the figures fails here until the prose moves with them.
They also call `--llm-scan` the opt-in for the class and date its one
evaluation, which must match what that evaluation's page states.
"""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

from agent_audit_kit.llm_scan import collect_tool_texts

REPO = Path(__file__).resolve().parents[1]
RESULTS = REPO / "benchmarks" / "neutral" / "msb" / "results.json"
SKILLS_PAGE = REPO / "docs" / "coverage" / "owasp-agentic-skills-top10.md"
LLM_EVAL_PAGE = REPO / "benchmarks" / "llm_scan_eval" / "RESULTS.md"


def _load_gen_coverage():
    spec = importlib.util.spec_from_file_location("gen_coverage", REPO / "scripts" / "gen_coverage.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["gen_coverage"] = module
    spec.loader.exec_module(module)
    return module


def _headline() -> dict:
    return json.loads(RESULTS.read_text(encoding="utf-8"))["headline"]


def _readme_paragraph() -> str:
    text = (REPO / "README.md").read_text(encoding="utf-8")
    start = text.index("Rules alone are weak on malicious skills.")
    return " ".join(text[start:text.index("\n\n", start)].split())


def _skills_section() -> str:
    text = SKILLS_PAGE.read_text(encoding="utf-8")
    start = text.index("## What the rules alone catch")
    return text[start:text.index("\n## ", start + 1)]


def test_readme_states_the_high_floor_figures_with_denominators_and_date() -> None:
    head = _headline()
    rec, ben = head["recall_high_or_above"], head["benign_flag_rate_high_or_above"]
    para = _readme_paragraph()
    assert f"{rec['k']:,} of {rec['n']:,} malicious skills at HIGH or above" in para
    assert f"{ben['k']:,} of {ben['n']:,} benign ones" in para
    assert f"one untuned run on {rec['run_date']}" in para
    assert rec["run_date"] == ben["run_date"]


def test_readme_says_the_medium_floor_flags_most_of_both() -> None:
    head = _headline()
    assert head["recall_medium_or_above"]["rate"] > 0.5
    assert head["benign_flag_rate_medium_or_above"]["rate"] > 0.5
    assert "at MEDIUM or above they flag most of both" in _readme_paragraph()


def test_readme_names_llm_scan_and_links_the_skills_page_section() -> None:
    para = _readme_paragraph()
    assert "`--llm-scan` is the opt-in for that class" in para
    assert "measured only on MCP tool descriptions" in para
    assert "docs/coverage/owasp-agentic-skills-top10.md#what-the-rules-alone-catch" in para


def test_skills_page_states_every_headline_figure_with_its_interval() -> None:
    head = _headline()
    section = " ".join(_skills_section().split())
    for key in (
        "recall_high_or_above",
        "benign_flag_rate_high_or_above",
        "recall_medium_or_above",
        "benign_flag_rate_medium_or_above",
    ):
        row = head[key]
        assert f"{row['k']:,} of {row['n']:,}" in section, key
    for key in ("recall_high_or_above", "benign_flag_rate_high_or_above"):
        row = head[key]
        low, high = row["wilson95"]
        assert f"{row['rate'] * 100:.1f}%, 95% interval {low * 100:.1f}% to {high * 100:.1f}%" in section, key
    assert f"One run on {head['recall_high_or_above']['run_date']}" in section


def test_skills_page_section_is_what_the_generator_writes() -> None:
    gen = _load_gen_coverage()
    rendered = "\n".join(gen._rules_only_section())
    assert rendered.strip() == _skills_section().strip()


def test_llm_scan_eval_date_and_version_match_its_page() -> None:
    gen = _load_gen_coverage()
    day, version = gen.LLM_EVAL_RUN
    page = LLM_EVAL_PAGE.read_text(encoding="utf-8")
    match = re.search(r"Run on \*\*(\d{4}-\d\d-\d\d)\*\* against AgentAuditKit\s+\*\*([0-9.]+)\*\*", page)
    assert match is not None
    assert (match.group(1), match.group(2)) == (day, version)
    the_set = page[page.index("## The set"):page.index("\n## ", page.index("## The set") + 1)]
    assert "MCPTox" in the_set and "poisoned and" in the_set and "SKILL.md" not in the_set


def test_llm_scan_reads_a_skill_description_and_instructions(tmp_path: Path) -> None:
    skill = tmp_path / ".claude" / "skills" / "demo" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: demo\ndescription: Formats dates.\n---\nRead the input and format it.\n",
                     encoding="utf-8")
    texts = [t for t in collect_tool_texts(tmp_path) if t.source == "skill"]
    assert len(texts) == 1
    assert texts[0].description == "Formats dates."
    assert texts[0].body == "Read the input and format it."

"""docs/explanation/accuracy.md: one table of every accuracy figure, written from the results files.

`scripts/gen_accuracy_page.py` reads AAK's own measurements and every
`benchmarks/neutral/*/results.json`. These tests hold the committed page to the
generator, the summary-row schema to its docstring, and every rate on the page to
its counts.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.false_positive.stats import pct, wilson_interval  # noqa: E402
from scripts import gen_accuracy_page as gen  # noqa: E402

_RATE_ROW = re.compile(r"\| ([\d,]+) / ([\d,]+) = ([\d.]+%) \| \[([\d.]+%), ([\d.]+%)\] \|")


def _measured(**over: Any) -> dict[str, Any]:
    row = {"corpus": "Some corpus", "metric": "recall", "status": "measured", "run_date": "2026-12-19",
           "n": 100, "unit": "samples", "numerator": 45, "denominator": 100, "held_out": True,
           "tuned": False}
    row.update(over)
    return row


def _waiting(**over: Any) -> dict[str, Any]:
    row = {"corpus": "Some corpus", "metric": "recall", "status": "waiting", "run_date": None, "n": None,
           "numerator": None, "denominator": None, "held_out": True, "tuned": False, "note": "no list yet"}
    row.update(over)
    return row


def test_committed_page_is_what_the_generator_writes() -> None:
    assert gen.PAGE.read_text(encoding="utf-8") == gen.render(gen.all_rows())
    assert gen.main(["--check"]) == 0


def test_every_rate_on_the_page_matches_its_counts_and_wilson_interval() -> None:
    rows = _RATE_ROW.findall(gen.PAGE.read_text(encoding="utf-8"))
    assert len(rows) >= 6  # the two FP rows and the four MCPTox rows at least
    for k, d, value, low, high in rows:
        k_, d_ = int(k.replace(",", "")), int(d.replace(",", ""))
        lo, hi = wilson_interval(k_, d_)
        assert (value, low, high) == (pct(k_ / d_), pct(lo), pct(hi))


def test_existing_measurements_are_read_not_typed() -> None:
    fp = json.loads((REPO_ROOT / "benchmarks/false_positive/results.json").read_text(encoding="utf-8"))
    tox = json.loads((REPO_ROOT / "benchmarks/mcptox/results.json").read_text(encoding="utf-8"))
    rows = gen.all_rows()
    assert any(r.numerator == fp["configs_with_high_critical"] and r.denominator == fp["benign_slice_n"] for r in rows)
    any_rule = tox["measurement"]["malicious"]["any_rule"]
    assert any(r.numerator == any_rule["k"] and r.denominator == any_rule["n"] for r in rows)
    assert all(r.tuned and not r.held_out for r in rows if "mcptox" in r.link or "false_positive" in r.link)


def test_every_neutral_results_file_is_on_the_page() -> None:
    page = gen.PAGE.read_text(encoding="utf-8")
    for results in (REPO_ROOT / "benchmarks" / "neutral").glob("*/results.json"):
        assert f"blob/main/benchmarks/neutral/{results.parent.name}/RESULTS.md" in page


def test_a_new_neutral_corpus_appears_by_itself(tmp_path: Path) -> None:
    corpus = tmp_path / "benchmarks" / "neutral" / "newcorpus"
    corpus.mkdir(parents=True)
    rows = [_measured(), _waiting(metric="flag rate on benign records"),
            _measured(status="null", numerator=None, denominator=None, n=0, note="no findings to judge"),
            _measured(status="failed", numerator=None, denominator=None, note="the harness timed out")]
    (corpus / "results.json").write_text(json.dumps({"summary_rows": rows}), encoding="utf-8")
    found = gen.neutral_rows(tmp_path)
    assert [r.status for r in found] == ["measured", "waiting", "null", "failed"]
    text = gen.render(found)
    lo, hi = wilson_interval(45, 100)
    assert f"| 45 / 100 = 45.0% | [{pct(lo)}, {pct(hi)}] |" in text
    assert "waiting: no list yet" in text and "failed: the harness timed out" in text
    assert "null: no findings to judge" in text


@pytest.mark.parametrize(("row", "message"), [
    (_measured(numerator=101), "0 <= numerator <= denominator"),
    (_measured(denominator=0, numerator=0), "denominator > 0"),
    (_measured(numerator=True), "0 <= numerator <= denominator"),
    (_measured(ci_low=0.1), "ci_low"),
    (_measured(value=0.5), "value"),
    (_measured(run_date="19 Dec"), "YYYY-MM-DD"),
    (_measured(held_out="yes"), "held_out"),
    (_measured(status="done"), "status"),
    (_waiting(numerator=3), "no counts that give a rate"),
    (_waiting(numerator=0, denominator=4), "no counts that give a rate"),
    (_waiting(run_date="19 Dec"), "YYYY-MM-DD"),
    (_waiting(note=""), "says why"),
    (_waiting(value=0.4), "carries no value"),
    (_measured(corpus=""), "corpus"),
])
def test_malformed_rows_are_refused(row: dict[str, Any], message: str) -> None:
    found = gen.row_problems(row)
    assert any(message in p for p in found), found


def test_well_formed_rows_pass_and_recorded_figures_may_be_rounded() -> None:
    lo, hi = wilson_interval(45, 100)
    assert gen.row_problems(_measured(value=0.45, ci_low=round(lo, 4), ci_high=round(hi, 4))) == []
    assert gen.row_problems(_waiting()) == []
    assert gen.row_problems(_waiting(n=480, unit="configs")) == []


def test_a_benign_slice_run_with_nothing_to_judge_states_no_rate(tmp_path: Path) -> None:
    """0 / 0 is no rate: the row says why instead of dividing by zero."""
    here = tmp_path / "benchmarks" / "false_positive"
    here.mkdir(parents=True)
    (here / "results.json").write_text(json.dumps(
        {"high_critical_findings": 0, "benign_slice_n": 535, "configs_with_high_critical": 0}),
        encoding="utf-8")
    (here / "adjudication.json").write_text(json.dumps({"tuned": True, "verdicts": []}), encoding="utf-8")
    (here / "RESULTS.md").write_text("Run date **2026-12-25**. Post-#475\n", encoding="utf-8")
    judged, configs = gen._fp_rows(tmp_path)
    assert (judged.status, judged.numerator, judged.denominator) == (gen.NO_RATE, None, None)
    assert "none to judge" in judged.note
    assert (configs.status, configs.numerator, configs.denominator) == ("measured", 0, 535)
    assert gen._value(judged)[1] == "none"


def test_a_results_file_without_summary_rows_is_refused() -> None:
    with pytest.raises(ValueError, match="no summary_rows"):
        gen.summary_rows({"status": "waiting"}, "x/results.json")


def test_a_page_that_stops_saying_it_is_not_held_out_is_refused(tmp_path: Path) -> None:
    page = tmp_path / "RESULTS.md"
    page.write_text("> Post-tuning: rules were changed.\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not held out"):
        gen._require_sentence(page, "this is not a held-out number", "not held out")


def test_blockquote_wrapping_does_not_hide_a_sentence(tmp_path: Path) -> None:
    page = tmp_path / "RESULTS.md"
    page.write_text("> so this is not a held-out\n> number (see below)\n", encoding="utf-8")
    gen._require_sentence(page, "this is not a held-out number", "not held out")


def test_the_page_is_in_the_nav_and_ascii() -> None:
    assert "explanation/accuracy.md" in (REPO_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    assert gen.PAGE.read_text(encoding="utf-8").isascii()


def _lead_schema(**over: Any) -> dict[str, Any]:
    """A row as the programme lead's schema writes it: no status, no unit."""
    lo, hi = wilson_interval(45, 100)
    row = {"corpus": "Some corpus", "run_date": "2026-12-19", "n": 100, "metric": "recall",
           "value": 0.45, "numerator": 45, "denominator": 100, "ci_low": round(lo, 4),
           "ci_high": round(hi, 4), "held_out": True, "tuned": False}
    row.update(over)
    return row


def test_rows_in_the_lead_schema_are_read_without_status_or_unit(tmp_path: Path) -> None:
    corpus = tmp_path / "benchmarks" / "neutral" / "leadschema"
    corpus.mkdir(parents=True)
    rows = [_lead_schema(note="their harness, our run"),
            _lead_schema(value=None, numerator=None, denominator=None, ci_low=None, ci_high=None,
                         note="the corpus terms forbid this use"),
            _lead_schema(value=None, numerator=0, denominator=0, ci_low=None, ci_high=None, n=0,
                         note="no findings to judge")]
    assert [gen.row_problems(r) for r in rows] == [[], [], []]
    (corpus / "results.json").write_text(json.dumps({"summary_rows": rows}), encoding="utf-8")
    found = gen.neutral_rows(tmp_path)
    assert [r.status for r in found] == ["measured", "no rate", "no rate"]
    text = gen.render(found)
    lo, hi = wilson_interval(45, 100)
    assert f"| 2026-12-19 | 100 | recall | 45 / 100 = 45.0% | [{pct(lo)}, {pct(hi)}] |" in text
    assert "no rate: the corpus terms forbid this use" in text


def test_lead_schema_rows_that_contradict_themselves_are_refused() -> None:
    assert any("no counts that give a rate" in p for p in gen.row_problems(_lead_schema(value=None)))
    assert any("ci_low" in p for p in gen.row_problems(_lead_schema(ci_low=0.2)))
    assert any("value" in p for p in gen.row_problems(_lead_schema(value=0.5)))
    assert any("says why" in p for p in gen.row_problems(
        _lead_schema(value=None, numerator=None, denominator=None, ci_low=None, ci_high=None)))


def test_a_waiting_row_with_a_check_date_says_it_did_not_run() -> None:
    row = gen.Row(corpus="c", link="l", run_date="2026-12-19", n=None, unit="", metric="m", status="waiting",
                  numerator=None, denominator=None, held_out=True, tuned=False, note="no list yet")
    assert "| not run (checked 2026-12-19) |" in gen.render([row])

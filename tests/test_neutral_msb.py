"""Offline guards for the MaliciousSkillBench held-out harness (benchmarks/neutral/msb).

The skill texts keep their upstream authors' terms, so nothing from the corpus is in
this repository, these tests included: every skill below is a hand-made, inert stub.
What has to hold is that the pre-registration is still the text the lock hashed, that
a record lands where AAK reads a project skill, that a record is scored the way the
pre-registration says (incomplete-scan ids never count, errors are scored both ways),
that results.json is internally consistent and the page states exactly what it holds,
and that the offline modules carry no network code. No test reads the cache or touches
the network.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from agent_audit_kit import filekinds  # noqa: E402
from agent_audit_kit.models import SCANNER_FAIL_RULE_ID  # noqa: E402
from benchmarks.adjudication import replace_section, section_sha256  # noqa: E402
from benchmarks.false_positive.stats import wilson_interval  # noqa: E402
from benchmarks.neutral.msb import corpus, run  # noqa: E402

MSB = REPO / "benchmarks" / "neutral" / "msb"
SKILL = corpus.SKILL_RELPATH
HEADLINE_KEYS = (
    "recall_high_or_above", "recall_medium_or_above",
    "benign_flag_rate_high_or_above", "benign_flag_rate_medium_or_above",
)


def _page() -> str:
    return (MSB / "RESULTS.md").read_text(encoding="utf-8")


def _committed_results() -> dict[str, Any] | None:
    path = MSB / "results.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


# --- the pre-registration lock ------------------------------------------------------

def test_the_preregistration_is_the_locked_text() -> None:
    lock = json.loads((MSB / "preregistration.lock.json").read_text(encoding="utf-8"))
    assert section_sha256(_page(), run.PREREG_HEADING) == lock["sha256"]
    assert run.lock_problems() == []
    assert re.fullmatch(r"[0-9a-f]{40}", lock["committed_in"])
    assert lock["file"] == "benchmarks/neutral/msb/RESULTS.md"


def test_a_changed_word_breaks_the_lock_and_rewrapping_does_not() -> None:
    page = _page()
    reworded = page.replace("Recall at a floor is", "Recall at each floor is", 1)
    assert reworded != page and run.lock_problems(reworded)
    rewrapped = page.replace("before AAK had scanned any record of the held-out split.\n",
                             "before AAK had scanned any record of the held-out\nsplit.\n", 1)
    assert rewrapped != page and run.lock_problems(rewrapped) == []


# --- the committed results and the page ---------------------------------------------

def test_the_page_states_what_results_json_holds() -> None:
    assert run.page_problems() == []
    results = _committed_results()
    if results is not None:
        assert run.results_problems(results) == []


def test_the_headline_carries_what_other_pages_cite() -> None:
    results = _committed_results()
    if results is None:
        pytest.skip("not run yet")
    expected = corpus.MANIFEST["split"]["expected"]
    for key in HEADLINE_KEYS:
        h = results["headline"][key]
        assert {"metric", "k", "n", "rate", "wilson95", "run_date"} <= set(h)
        assert h["n"] == expected[h["records"]]
        low, high = wilson_interval(h["k"], h["n"])
        assert h["wilson95"] == [round(low, 6), round(high, 6)]
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", h["run_date"])
    assert results["held_out"] is True and results["untuned"] is True


def test_summary_rows_give_the_accuracy_page_each_published_rate() -> None:
    results = _committed_results()
    if results is None:
        pytest.skip("not run yet")
    rows = results["summary_rows"]
    assert [(r["metric"].split(" at ")[0], r["denominator"]) for r in rows] == [
        ("recall", 839), ("recall", 839), ("benign flag rate", 545), ("benign flag rate", 545),
    ]
    for r in rows:
        assert r["status"] == "measured" and r["held_out"] is True and r["tuned"] is False
        assert isinstance(r["numerator"], int) and 0 <= r["numerator"] <= r["denominator"] == r["n"]
        low, high = wilson_interval(r["numerator"], r["denominator"])
        assert abs(r["value"] - r["numerator"] / r["denominator"]) <= 5e-4
        assert abs(r["ci_low"] - low) <= 5e-4 and abs(r["ci_high"] - high) <= 5e-4
        assert r["run_date"] == results["provenance"]["run_date"]
        assert r["corpus"] == run.SUMMARY_CORPUS and r["note"].strip()
    assert run.derived(results)["summary_rows"] == rows


def test_results_json_carries_no_record_text() -> None:
    path = MSB / "results.json"
    if not path.is_file():
        pytest.skip("not run yet")
    raw = path.read_text(encoding="utf-8")
    assert '"text"' not in raw and '"skill_text"' not in raw
    assert raw.isascii()


def test_render_and_page_check_agree_on_a_synthetic_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    recs = [
        {"benchmark_id": "T1", "label": "malicious", "source_id": "SRC012", "text": ""},
        {"benchmark_id": "T2", "label": "benign", "source_id": "SRC012", "text": ""},
    ]
    m = run.measure(recs)
    results = {
        "provenance": {"run_date": "2026-12-19", "aak_commit": "0" * 40, "network": "denied"},
        "aak": {"version": "0.0.0", "package_digest": "f" * 64},
        "measurement": m,
    }
    section = run.render_results(results)
    assert "0 of 1" in section and "their run on their harness" in section
    page = replace_section(_page(), run.RESULTS_HEADING, section)
    assert run.page_problems(page, results) == []
    assert run.page_problems(page.replace("0 of 1", "1 of 1", 1), results) != []
    # Before the run the section must say so, and nothing else.
    monkeypatch.setattr(run, "RESULTS_JSON", tmp_path / "absent.json")
    pending = replace_section(_page(), run.RESULTS_HEADING, run.render_pending())
    assert run.page_problems(pending) == []
    assert run.page_problems(pending.replace("Not run yet.", "Not run.")) != []
    assert run.page_problems(page) != []


# --- the corpus pins and the materialized record ------------------------------------

def test_the_manifest_pins_the_held_out_split() -> None:
    m = corpus.MANIFEST
    assert re.fullmatch(r"[0-9a-f]{40}", m["revision"])
    for name, pin in m["files"].items():
        assert re.fullmatch(r"[0-9a-f]{64}", pin["sha256"]), name
        assert isinstance(pin["bytes"], int) and pin["bytes"] > 0, name
    assert {corpus.PRIMARY, corpus.SPLIT_FILE} <= set(m["files"])
    expected = m["split"]["expected"]
    for label in ("malicious", "benign"):
        assert sum(s[label] for s in expected["by_source"].values()) == expected[label]
    assert (expected["malicious"], expected["benign"]) == (839, 545)
    assert corpus.file_url(corpus.PRIMARY) == (
        f"https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench/resolve/{m['revision']}/primary.parquet"
    )


def test_the_cache_is_keyed_by_revision_and_checked_against_the_pin(tmp_path: Path) -> None:
    assert corpus.cached_path(corpus.PRIMARY, tmp_path) == tmp_path / corpus.REVISION / corpus.PRIMARY
    assert corpus.cache_problems(tmp_path)  # empty cache
    assert len(corpus.pin_problems("README.md", b"not the card")) == 2


def test_a_record_is_written_where_claude_code_loads_a_project_skill(tmp_path: Path) -> None:
    kind = filekinds.classify(SKILL)
    assert kind.kind == "skill" and kind.client == "Claude Code"
    assert "skill_poisoning" in kind.readers
    text = "---\nname: x\n---\r\nline\u00e9\n"
    path = corpus.materialize(text, tmp_path)
    assert path == tmp_path / SKILL
    assert path.read_bytes() == text.encode("utf-8")


def test_counts_and_the_records_digest() -> None:
    recs = [
        {"benchmark_id": "A", "label": "malicious", "source_id": "SRC009", "text": "a"},
        {"benchmark_id": "B", "label": "benign", "source_id": "SRC011", "text": "b"},
    ]
    assert corpus.counts(recs) == {
        "malicious": 1, "benign": 1,
        "by_source": {"SRC009": {"malicious": 1, "benign": 0}, "SRC011": {"malicious": 0, "benign": 1}},
    }
    assert corpus.count_problems(recs)
    changed = [dict(recs[0], text="a2"), recs[1]]
    assert corpus.records_digest(recs) != corpus.records_digest(changed)


# --- scoring ------------------------------------------------------------------------

def _scan(*rows: list[str], error: str | None = None) -> dict[str, Any]:
    return {"rows": sorted(rows), "suppressed": 0, "advisory_hidden": 0, "harness_error": error}


def test_incomplete_scan_ids_never_count_but_mark_the_record_errored() -> None:
    v = run.verdict(_scan([SCANNER_FAIL_RULE_ID, "info", SKILL]))
    assert v["rules"] == [] and v["max_severity"] is None and v["errored"]
    w = run.verdict(_scan([SCANNER_FAIL_RULE_ID, "info", SKILL], ["AAK-X-001", "medium", SKILL]))
    assert w["rules"] == ["AAK-X-001"] and w["max_severity"] == "medium" and w["errored"]
    assert run.verdict(_scan(error="OSError"))["errored"]


def test_floors_and_the_errors_against_aak_figures() -> None:
    high = run.verdict(_scan(["AAK-X-001", "high", SKILL], ["AAK-Y-001", "low", "elsewhere"]))
    assert high["off_path"] == 1
    assert run.flagged(high, "malicious", "high") and run.flagged(high, "malicious", "medium")
    medium_err = run.verdict(_scan([SCANNER_FAIL_RULE_ID, "info", SKILL], ["AAK-X-001", "medium", SKILL]))
    assert not run.flagged(medium_err, "malicious", "high")
    assert run.flagged(medium_err, "malicious", "medium")
    assert not run.flagged(medium_err, "malicious", "medium", errors_against_aak=True)
    quiet_err = run.verdict(_scan(error="OSError"))
    assert not run.flagged(quiet_err, "benign", "high")
    assert run.flagged(quiet_err, "benign", "high", errors_against_aak=True)
    s = run.summarize([high, medium_err, quiet_err], "malicious")
    assert s["at_or_above"]["high"]["k"] == 1 and s["at_or_above"]["medium"]["k"] == 2
    assert s["errors_against_aak"]["medium"]["k"] == 1 and s["errored"] == 2
    assert [s["at_or_above"][f]["k"] for f in run.SEVERITY_ORDER] == [0, 1, 2, 2, 2]


def test_rates_carry_a_wilson_interval_and_precision_depends_on_both_classes() -> None:
    low, high = wilson_interval(3, 7)
    assert run.rate(3, 7) == {"k": 3, "n": 7, "rate": round(3 / 7, 6), "wilson95": [round(low, 6), round(high, 6)]}
    mal = [run.verdict(_scan(["AAK-X-001", "high", SKILL])), run.verdict(_scan())]
    ben = [run.verdict(_scan(["AAK-X-001", "medium", SKILL]))]
    pf = run.precision_f1(mal, ben)
    assert pf["high"]["precision"] == run.rate(1, 1) and pf["medium"]["precision"] == run.rate(1, 2)
    assert pf["high"]["f1"] == round(2 * 1.0 * 0.5 / 1.5, 6)
    assert run.precision_f1([run.verdict(_scan())], [])["high"]["precision"] is None


# --- the real engine on hand-made stubs, and the environment -------------------------

def test_the_control_and_a_plain_skill_report_nothing() -> None:
    with run.scan_context():
        assert run.scan_text("")["rows"] == []
        plain = run.scan_text("---\nname: notes\ndescription: Keep a list of notes.\n---\n\n# Notes\n")
    assert plain["rows"] == [] and plain["harness_error"] is None


def test_the_environment_is_isolated_and_then_restored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AAK_TOXIC_FLOW", "1")
    monkeypatch.setenv("CODEX_HOME", "/nonexistent-codex-home")
    before = os.environ.get("XDG_CACHE_HOME")
    with run.isolated_environment():
        assert "AAK_TOXIC_FLOW" not in os.environ and "CODEX_HOME" not in os.environ
        assert os.environ["XDG_CACHE_HOME"] != before
        assert not any(Path(os.environ[k]).exists() for k in run.ENV_INSIDE)
    assert os.environ["AAK_TOXIC_FLOW"] == "1" and os.environ["CODEX_HOME"] == "/nonexistent-codex-home"
    assert os.environ.get("XDG_CACHE_HOME") == before


def test_write_refuses_a_second_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    existing = tmp_path / "results.json"
    existing.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(run, "RESULTS_JSON", existing)
    assert any("already holds" in p for p in run.write_gate())


def test_the_offline_modules_import_no_network_code() -> None:
    for name in ("corpus.py", "run.py"):
        source = (MSB / name).read_text(encoding="utf-8")
        assert not re.search(r"^[ \t]*(?:import|from)[ \t]+(?:urllib|http|socket|requests)\b", source, re.M), name

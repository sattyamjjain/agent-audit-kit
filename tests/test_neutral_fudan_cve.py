"""The Fudan CVE corpus waits for its server list: its record must stay consistent.

`benchmarks/neutral/fudan_cve/check.py` holds RESULTS.md and results.json to each
other while no run exists. These tests run it on the committed files, then on
doctored copies, one per kind of drift it must catch.
"""

from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.neutral.fudan_cve import check  # noqa: E402

PAGE = check.PAGE.read_text(encoding="utf-8")
RESULTS = json.loads(check.RESULTS.read_text(encoding="utf-8"))


def test_committed_record_agrees() -> None:
    assert check.problems(PAGE, RESULTS) == []
    assert check.main() == 0


def test_the_record_names_ten_cves_from_table_10_and_no_rate() -> None:
    assert RESULTS["status"] == "waiting"
    assert [c["cve"] for c in RESULTS["cves"]] == sorted(c["cve"] for c in RESULTS["cves"])
    assert len(RESULTS["cves"]) == 10
    assert sum(c["affected_servers"] for c in RESULTS["cves"]) == 67
    assert RESULTS["source"]["affected_servers"] == 38
    assert not (check.HERE / "run.py").exists()


def test_status_drift_is_caught() -> None:
    doc = copy.deepcopy(RESULTS)
    doc["checked_date"] = "2026-12-20"
    assert any("results.json says" in p for p in check.problems(PAGE, doc))


def test_a_changed_cve_row_is_caught() -> None:
    page = PAGE.replace("| CVE-2026-25650 | 12 |", "| CVE-2026-25650 | 13 |")
    assert any("CVE table" in p for p in check.problems(page, RESULTS))


def test_a_reworded_plan_is_caught() -> None:
    page = PAGE.replace("at MEDIUM or above", "at LOW or above")
    assert page != PAGE
    assert any("analysis plan changed" in p for p in check.problems(page, RESULTS))


def test_rewrapping_the_plan_keeps_its_hash() -> None:
    plan = check.plan_heading(RESULTS)
    section = check.shared.section_text(PAGE, plan)
    assert section is not None
    rewrapped = PAGE.replace(section, re.sub(r"\n   ", " ", section))
    assert check.problems(rewrapped, RESULTS) == []


def test_a_rate_on_a_waiting_page_is_caught() -> None:
    page = PAGE.replace("No run has been made", "Recall was 40% and no run has been made")
    assert any("percentage" in p for p in check.problems(page, RESULTS))


def test_a_run_py_while_waiting_is_caught(tmp_path: Path) -> None:
    (tmp_path / "run.py").write_text("", encoding="utf-8")
    assert any("run.py exists" in p for p in check.problems(PAGE, RESULTS, folder=tmp_path))


def test_a_summary_row_with_a_rate_while_waiting_is_caught() -> None:
    doc = copy.deepcopy(RESULTS)
    doc["summary_rows"][0].update(numerator=3, denominator=10)
    assert any("waiting row has no numerator" in p for p in check.problems(PAGE, doc))


def test_the_page_names_no_affected_package() -> None:
    """Public pages name no server: the CVE ids only, never the product they affect."""
    for word in ("kubernetes", "godot", "salesforce", "atlassian", "kanban", "5ire", "Dive"):
        assert word.lower() not in PAGE.lower(), word

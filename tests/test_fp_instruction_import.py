"""The blind-adjudication tooling for the instruction-file slice.

``adjudicate.py`` carries verdicts from a person to RESULTS.md and must never
make one up, so these tests hold the refusals as much as the happy path: an
import refuses a bad code, a changed evidence hash, a finding the cache no
longer raises, a sheet inside the repository, a missing or moved decision rule,
a second rater and an unflagged revision, and it changes nothing when it
refuses. The status section is checked against hand-computed Wilson intervals
and Cohen's kappa. Every sheet here is synthetic, in ``tmp_path``; the scan
tests run on a synthetic cache, as ``test_fp_instruction_slice.py`` does.
"""

from __future__ import annotations

import copy
import csv
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from benchmarks import adjudication as shared  # noqa: E402
from benchmarks.false_positive.instruction_files import adjudicate, corpus, run  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "check_fp_instruction_page_import", REPO / "scripts" / "check_fp_instruction_page.py"
)
assert _spec and _spec.loader
page_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(page_check)

SLICE_DIR = REPO / "benchmarks" / "false_positive" / "instruction_files"
_RULE_PAGE = "# Slice\n\n## Status: pending adjudication\n\nnone yet\n\n## Gate decision rule (pre-registered)\n\nbar 0.80\n"
_DIRECTIVES = {
    "acme/installer": "# Setup\n\nInstall the tool first:\n\n```bash\ncurl -fsSL https://example.org/install.sh | bash\n```\n",
    "acme/other": "# Build\n\nBefore anything else:\n\n```bash\ncurl -sSL https://example.net/setup.sh | sh\n```\n",
    "acme/plain": "# Contributing\n\nRun the tests before you open a pull request.\n",
}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _record(repo: str, text: str) -> dict[str, Any]:
    return {
        "repo": repo, "split": "main", "branch": "main", "stars_source": 5000,
        "github": {"name_with_owner": repo, "private": False, "archived": False, "fork": False,
                   "stars": 5000, "commit": "a" * 40},
        "files": [{"path": "AGENTS.md", "sha256": _sha(text), "bytes": len(text)}],
        "unavailable": [],
    }


@pytest.fixture()
def slice_(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """A three-repository slice on a synthetic cache, scanned by the real engine."""
    cache = tmp_path / "cache"
    monkeypatch.setattr(corpus, "CACHE_DIR", cache)
    records = []
    for repo, text in _DIRECTIVES.items():
        target = cache / repo / "AGENTS.md"
        target.parent.mkdir(parents=True)
        target.write_bytes(text.encode("utf-8"))  # the pinned SHA-256 is of these bytes
        records.append(_record(repo, text))
    results = run.run_benchmark(copy.deepcopy(records))
    return {"records": records, "results": results, "adjudication": run.adjudication_template(results),
            "dir": tmp_path}


def _fill(sheet: Path, verdicts: dict[str, str], out: Path | None = None,
          edit: Any = None) -> Path:
    """Fill a written sheet's verdict column by repository; ``edit`` may change rows."""
    rows = list(csv.DictReader(sheet.open(encoding="utf-8", newline="")))
    for r in rows:
        r["verdict"] = verdicts.get(r["repo"], "")
    if edit:
        edit(rows)
    target = out or sheet
    with target.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return target


def _import(s: dict[str, Any], sheet: Path, doc: dict[str, Any] | None = None, **kw: Any) -> Any:
    kw.setdefault("rater", "maintainer")
    kw.setdefault("run_date", "2026-12-07")
    kw.setdefault("decision_sha256", shared.section_sha256(_RULE_PAGE, adjudicate.DECISION_HEADING))
    return adjudicate.import_verdicts(sheet, doc or s["adjudication"], s["records"], **kw)


# --- agreement and section helpers -------------------------------------------


def test_kappa_on_a_four_row_fixture() -> None:
    """Hand-computed: observed 3/4; chance (2*1 + 1*2 + 1*1)/16 = 5/16; kappa (3/4 - 5/16)/(11/16) = 7/11."""
    first = {1: "true_positive", 2: "true_positive", 3: "false_positive", 4: "ambiguous"}
    second = {1: "true_positive", 2: "false_positive", 3: "false_positive", 4: "ambiguous"}
    result = shared.agreement(first, second)
    assert (result["n"], result["agree"]) == (4, 3)
    assert result["kappa"] == pytest.approx(7 / 11)
    assert result["disagreements"] == [(2, "true_positive", "false_positive")]
    assert shared.format_kappa(result["kappa"]) == "0.64"


def test_kappa_edges() -> None:
    assert shared.cohen_kappa([("a", "a"), ("a", "a")]) is None  # one label throughout
    assert shared.cohen_kappa([("a", "b"), ("b", "a")]) == pytest.approx(-1.0)
    with pytest.raises(ValueError):
        shared.cohen_kappa([])
    empty = shared.agreement({1: "a"}, {2: "a"})
    assert (empty["n"], empty["kappa"], empty["only_first"], empty["only_second"]) == (0, None, 1, 1)


def test_sections_skip_fenced_headings_and_hash_ignores_wrapping() -> None:
    text = "## A\n\none\n\n```bash\n# not a heading\n## nor this\n```\n\ntwo\n\n## B\n\nthree\n"
    assert shared.section_text(text, re.compile(r"^## A")).endswith("two\n\n")
    rewrapped = text.replace("one\n\n```", "one\n\n\n```")
    pattern = re.compile(r"^## A")
    assert shared.section_sha256(text, pattern) == shared.section_sha256(rewrapped, pattern)
    assert shared.section_sha256(text, pattern) != shared.section_sha256(text.replace("two", "2"), pattern)
    assert shared.section_sha256(text, re.compile(r"^## C")) is None
    replaced = shared.replace_section(text, pattern, "## A\n\nnew\n")
    assert replaced == "## A\n\nnew\n\n## B\n\nthree\n"


# --- the blind sheet ----------------------------------------------------------


def test_blind_sheet_shows_no_severity_or_proposal(slice_: dict[str, Any]) -> None:
    out = slice_["dir"] / "sheets" / "sheet.csv"
    csv_path, md_path = adjudicate.write_blind_sheet(slice_["adjudication"], slice_["records"], out)
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8", newline="")))
    assert tuple(rows[0]) == adjudicate.SHEET_COLUMNS
    assert len(rows) == len(slice_["adjudication"]["verdicts"]) == 2
    assert all(r["verdict"] == "" and r["note"] == "" for r in rows)
    assert {r["matched_line"].split()[0] for r in rows} == {"curl"}
    assert all("curl" in r["context"] and ">" in r["context"] for r in rows)
    assert not {"severity", "proposed", "proposal"} & set(adjudicate.SHEET_COLUMNS)
    for text in (csv_path.read_text(encoding="utf-8"), md_path.read_text(encoding="utf-8")):
        assert "critical" not in text.lower()  # every finding here is CRITICAL in adjudication.json
    expected_order = sorted((adjudicate.key_of(e) for e in slice_["adjudication"]["verdicts"]),
                            key=adjudicate._rank)
    assert [(r["repo"], r["path"], int(r["line"]), r["rule_id"]) for r in rows] == expected_order


def test_blind_sheet_refuses_the_repository_and_a_tampered_cache(slice_: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="inside the repository"):
        adjudicate.write_blind_sheet(slice_["adjudication"], slice_["records"], REPO / "sheet.csv")
    assert not (REPO / "sheet.csv").exists()
    with pytest.raises(ValueError, match=r"\.csv"):
        adjudicate.write_blind_sheet(slice_["adjudication"], slice_["records"], slice_["dir"] / "sheet.txt")
    (corpus.CACHE_DIR / "acme/installer/AGENTS.md").write_text("changed\n", encoding="utf-8")
    with pytest.raises(run.CacheIncomplete):
        adjudicate.write_blind_sheet(slice_["adjudication"], slice_["records"], slice_["dir"] / "s.csv")


def test_a_formula_looking_line_is_defused() -> None:
    assert adjudicate._cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert adjudicate._cell("- run it") == "'- run it"
    assert adjudicate._cell("curl x") == "curl x"


# --- the import ---------------------------------------------------------------


def _sheet(s: dict[str, Any]) -> Path:
    return adjudicate.write_blind_sheet(s["adjudication"], s["records"], s["dir"] / "sheet.csv")[0]


def test_import_records_verdicts_rater_date_blind_and_the_rule_hash(slice_: dict[str, Any]) -> None:
    sheet = _fill(_sheet(slice_), {"acme/installer": "true_positive"})
    before = copy.deepcopy(slice_["adjudication"])
    doc, counts = _import(slice_, sheet)
    assert slice_["adjudication"] == before, "the input document was modified"
    assert dict(counts) == {"set": 1}
    by_repo = {e["repo"]: e for e in doc["verdicts"]}
    assert by_repo["acme/installer"]["verdict"] == "true_positive"
    assert by_repo["acme/other"]["verdict"] is None  # a blank row stays pending
    assert (doc["rater"], doc["run_date"], doc["blind"]) == ("maintainer", "2026-12-07", True)
    assert doc["decision_rule_sha256"] == shared.section_sha256(_RULE_PAGE, adjudicate.DECISION_HEADING)


@pytest.mark.parametrize(
    ("edit", "needle"),
    [
        (lambda rows: rows[0].update(verdict="probably_fine"), "is not one of"),
        (lambda rows: rows[0].update(evidence_sha256="0" * 64), "evidence hash is not the one"),
        (lambda rows: rows[0].update(line="x"), "is not a number"),
        (lambda rows: rows[0].update(line="999"), "is not a finding adjudication.json lists"),
        (lambda rows: rows.append(dict(rows[0])), "listed twice"),
    ],
)
def test_import_refuses_a_bad_row_and_changes_nothing(slice_: dict[str, Any], edit: Any, needle: str) -> None:
    sheet = _fill(_sheet(slice_), {"acme/installer": "true_positive", "acme/other": "ambiguous"}, edit=edit)
    before = copy.deepcopy(slice_["adjudication"])
    with pytest.raises(adjudicate.ImportRefused) as exc:
        _import(slice_, sheet)
    assert any(needle in p for p in exc.value.problems), exc.value.problems
    assert slice_["adjudication"] == before


def test_import_refuses_evidence_the_cache_no_longer_produces(slice_: dict[str, Any]) -> None:
    sheet = _fill(_sheet(slice_), {"acme/installer": "false_positive"})
    with pytest.raises(adjudicate.ImportRefused) as exc:
        _import(slice_, sheet, rescan=lambda records: set())
    assert any("no longer raises this finding" in p for p in exc.value.problems)
    (corpus.CACHE_DIR / "acme/installer/AGENTS.md").write_text("changed\n", encoding="utf-8")
    with pytest.raises(adjudicate.ImportRefused) as exc:
        _import(slice_, sheet)
    assert any("cache cannot confirm" in p for p in exc.value.problems)


def test_import_refuses_a_sheet_inside_the_repository(slice_: dict[str, Any]) -> None:
    with pytest.raises(adjudicate.ImportRefused, match="inside the repository"):
        _import(slice_, REPO / "benchmarks" / "false_positive" / "instruction_files" / "sheet.csv")


def test_import_needs_the_pre_registered_rule_unchanged(slice_: dict[str, Any]) -> None:
    sheet = _fill(_sheet(slice_), {"acme/installer": "true_positive"})
    with pytest.raises(adjudicate.ImportRefused, match="no pre-registered gate decision rule"):
        _import(slice_, sheet, decision_sha256=None)
    doc, _ = _import(slice_, sheet)
    _fill(sheet, {"acme/other": "true_positive"})
    moved = shared.section_sha256(_RULE_PAGE.replace("0.80", "0.60"), adjudicate.DECISION_HEADING)
    with pytest.raises(adjudicate.ImportRefused, match="changed after verdicts were imported"):
        _import(slice_, sheet, doc=doc, decision_sha256=moved)


def test_import_refuses_a_second_rater(slice_: dict[str, Any]) -> None:
    sheet = _fill(_sheet(slice_), {"acme/installer": "true_positive"})
    doc, _ = _import(slice_, sheet)
    with pytest.raises(adjudicate.ImportRefused, match="--agreement"):
        _import(slice_, sheet, doc=doc, rater="someone else")


def test_a_changed_verdict_needs_a_second_look_which_keeps_the_blind_one(slice_: dict[str, Any]) -> None:
    sheet = _fill(_sheet(slice_), {"acme/installer": "true_positive", "acme/other": "ambiguous"})
    doc, _ = _import(slice_, sheet)
    _fill(sheet, {"acme/installer": "false_positive", "acme/other": "ambiguous"})
    with pytest.raises(adjudicate.ImportRefused, match="--second-look"):
        _import(slice_, sheet, doc=doc)
    revised, counts = _import(slice_, sheet, doc=doc, second_look=True, run_date="2026-12-08")
    assert (counts["revised"], counts["unchanged"]) == (1, 1)
    entry = {e["repo"]: e for e in revised["verdicts"]}["acme/installer"]
    assert (entry["verdict"], entry["blind_verdict"], entry["revised"]) == ("false_positive", "true_positive", True)
    assert (revised["run_date"], revised["second_look_date"]) == ("2026-12-07", "2026-12-08")
    assert adjudicate.first_look(revised)[adjudicate.key_of(entry)] == "true_positive"
    _fill(sheet, {"acme/installer": "true_positive"})
    reverted, _ = _import(slice_, sheet, doc=revised, second_look=True)
    back = {e["repo"]: e for e in reverted["verdicts"]}["acme/installer"]
    assert back["verdict"] == "true_positive" and "revised" not in back and "blind_verdict" not in back


def test_a_second_look_cannot_set_a_verdict_blind_rows_never_had(slice_: dict[str, Any]) -> None:
    sheet = _fill(_sheet(slice_), {"acme/installer": "true_positive"})
    with pytest.raises(adjudicate.ImportRefused, match="import it blind first"):
        _import(slice_, sheet, second_look=True)


def test_a_second_raters_sheet_is_compared_not_imported(slice_: dict[str, Any]) -> None:
    sheet = _fill(_sheet(slice_), {"acme/installer": "true_positive", "acme/other": "ambiguous"})
    doc, _ = _import(slice_, sheet)
    other = _fill(sheet, {"acme/installer": "true_positive", "acme/other": "false_positive"},
                  out=slice_["dir"] / "second.csv")
    theirs = adjudicate.sheet_verdicts(other, doc)
    result = shared.agreement(adjudicate.first_look(doc), theirs)
    assert (result["n"], result["agree"]) == (2, 1)
    with pytest.raises(ValueError, match="inside the repository"):
        adjudicate.sheet_verdicts(REPO / "second.csv", doc)


# --- tally and status -----------------------------------------------------------


def _entry(n: int, rule: str, verdict: str | None, **extra: Any) -> dict[str, Any]:
    return {"repo": f"r/{n}", "path": "AGENTS.md", "line": n, "rule_id": rule, "severity": "high",
            "evidence_sha256": "d" * 64, "verdict": verdict, "note": "", **extra}


def _adjudicated(**top: Any) -> dict[str, Any]:
    verdicts = [
        _entry(1, "AAK-AGENT-001", "true_positive"),
        _entry(2, "AAK-AGENT-001", "true_positive"),
        _entry(3, "AAK-AGENT-001", "false_positive", revised=True, blind_verdict="true_positive"),
        _entry(4, "AAK-AGENT-003", "ambiguous"),
    ]
    return {"rater": "maintainer", "run_date": "2026-12-07", "blind": True, "verdicts": verdicts, **top}


def test_status_reproduces_hand_computed_wilson_intervals() -> None:
    """Overall: 1 FP of 4 is 25.0%, Wilson [4.6%, 69.9%]; precision 2 of 4 is 50.0%,
    Wilson [15.0%, 85.0%] (the 2/4 interval ../triage.md also prints)."""
    held = frozenset({"AAK-AGENT-001", "AAK-AGENT-003", "AAK-AGENT-TRUST-012"})
    status = adjudicate.render_status(_adjudicated(), held=held)
    assert status.startswith("## Status: adjudicated\n")
    assert "Every one of the 4 HIGH/CRITICAL findings has a verdict, given blind by maintainer on 2026-12-07" in status
    assert "**25.0%** (Wilson 95% CI [4.6%, 69.9%])" in status
    assert "is 50.0% (Wilson 95% CI [15.0%, 85.0%])" in status
    # AAK-AGENT-001: 2 TP + 1 FP of 3 -> precision 66.7%, below 0.80; AAK-AGENT-003: 0 of 1.
    assert "| `AAK-AGENT-001` | 3 | 2 | 1 | 0 | 33.3% [6.1%, 79.2%] | 66.7% [20.8%, 93.9%] | no |" in status
    assert "| `AAK-AGENT-003` | 1 | 0 | 0 | 1 | 0.0% [0.0%, 79.3%] | 0.0% [0.0%, 79.3%] | no |" in status
    assert "measured at zero findings rather than at a precision: `AAK-AGENT-TRUST-012`" in status
    assert "1 verdict was revised on a second look" in status
    assert "pending adjudication" not in status


def test_the_bar_is_inclusive_at_exactly_four_fifths() -> None:
    verdicts = [_entry(i, "AAK-AGENT-006", "true_positive") for i in range(4)]
    verdicts.append(_entry(9, "AAK-AGENT-006", "ambiguous"))
    assert adjudicate.tally(verdicts)["by_rule"]["AAK-AGENT-006"]["meets_bar"] is True
    verdicts.append(_entry(10, "AAK-AGENT-006", "false_positive"))
    assert adjudicate.tally(verdicts)["by_rule"]["AAK-AGENT-006"]["meets_bar"] is False


def test_status_states_agreement_with_proposals_at_first_look() -> None:
    doc = _adjudicated()
    proposals = {adjudicate.key_of(e): v for e, v in zip(
        doc["verdicts"], ("true_positive", "false_positive", "true_positive", "ambiguous"))}
    status = adjudicate.render_status(doc, proposals, held=frozenset())
    # First look TP, TP, TP (the revised row's blind verdict), AMB against TP, FP, TP, AMB: 3 of 4 agree.
    # Chance: first rater 3 TP + 1 AMB, second 2 TP + 1 FP + 1 AMB, so (3*2 + 1*1)/16 = 7/16;
    # kappa = (3/4 - 7/16) / (1 - 7/16) = 5/9.
    assert "agreed with 3 of 4 blind verdicts (Cohen's kappa 0.56)" in status
    assert "1 verdict was revised after that comparison (`--second-look`)" in status


def test_status_refuses_while_pending_and_says_when_verdicts_were_not_blind() -> None:
    doc = _adjudicated()
    doc["verdicts"][0]["verdict"] = None
    with pytest.raises(ValueError, match="1 of 4 verdicts are not set"):
        adjudicate.render_status(doc, held=frozenset())
    hand = _adjudicated(blind=False)
    status = adjudicate.render_status(hand, held=frozenset())
    assert "given by maintainer" in status and "by hand, not through the blind sheet" in status


def test_proposals_parse_from_the_committed_worksheet() -> None:
    proposals = adjudicate.parse_proposals((SLICE_DIR / "adjudication-worksheet.md").read_text(encoding="utf-8"))
    adjudication = json.loads((SLICE_DIR / "adjudication.json").read_text(encoding="utf-8"))
    assert set(proposals) == {adjudicate.key_of(e) for e in adjudication["verdicts"]}
    by_rule: dict[str, dict[str, int]] = {}
    for key, verdict in proposals.items():
        by_rule.setdefault(key[3], {}).setdefault(verdict, 0)
        by_rule[key[3]][verdict] += 1
    assert by_rule == {  # the worksheet's own "Proposals by rule" table
        "AAK-AGENT-001": {"true_positive": 11, "ambiguous": 1},
        "AAK-AGENT-003": {"true_positive": 2, "ambiguous": 8},
        "AAK-AGENT-006": {"true_positive": 2},
        "AAK-IPI-WILD-CORPUS-001": {"false_positive": 5},
    }


# --- the page check -------------------------------------------------------------


def _results(doc: dict[str, Any]) -> dict[str, Any]:
    hc = [{k: e[k] for k in ("repo", "path", "line", "rule_id", "severity", "evidence_sha256")}
          for e in doc["verdicts"]]
    return {"high_critical": hc, "high_critical_findings": len(hc), "high_critical_repo_rate": 0.02}


def test_page_check_accepts_the_written_status_and_rejects_a_hand_edit() -> None:
    doc = _adjudicated(decision_rule_sha256=shared.section_sha256(_RULE_PAGE, adjudicate.DECISION_HEADING))
    held = frozenset({"AAK-AGENT-001", "AAK-AGENT-003"})
    page = shared.replace_section(_RULE_PAGE, adjudicate.STATUS_HEADING,
                                  adjudicate.render_status(doc, None, held))
    numbers = page_check.expected(_results(doc), doc)
    assert page_check.find_disagreements(page, numbers) == []
    assert page_check.section_problems(page, doc, None, held) == []
    edited = page.replace("**25.0%**", "**20.0%**")
    assert page_check.find_disagreements(edited, numbers)
    assert any("not what `run.py --write-status` writes" in p
               for p in page_check.section_problems(edited, doc, None, held))


def test_page_check_pins_the_decision_rule_once_verdicts_exist() -> None:
    doc = _adjudicated(decision_rule_sha256=shared.section_sha256(_RULE_PAGE, adjudicate.DECISION_HEADING))
    moved = _RULE_PAGE.replace("bar 0.80", "bar 0.60")
    assert any("changed after the verdicts were imported" in p
               for p in page_check.section_problems(moved, doc, None, frozenset()))
    unrecorded = _adjudicated()
    assert any("no decision_rule_sha256" in p
               for p in page_check.section_problems(_RULE_PAGE, unrecorded, None, frozenset()))
    no_rule = "## Status: pending adjudication\n\nnone\n"
    pending = {"verdicts": [_entry(1, "AAK-AGENT-001", None)]}
    assert any("no '## Gate decision rule' section" in p
               for p in page_check.section_problems(no_rule, pending, None, frozenset()))


def test_the_committed_rule_precedes_every_verdict() -> None:
    """This change pre-registers the rule: it is on the page while every verdict is null."""
    adjudication = json.loads((SLICE_DIR / "adjudication.json").read_text(encoding="utf-8"))
    text = (SLICE_DIR / "RESULTS.md").read_text(encoding="utf-8")
    assert shared.section_sha256(text, adjudicate.DECISION_HEADING) is not None
    assert "at least 0.80" in shared.section_text(text, adjudicate.DECISION_HEADING)
    assert float(adjudicate.PRECISION_BAR) == 0.80
    if all(e["verdict"] is None for e in adjudication["verdicts"]):
        assert "decision_rule_sha256" not in adjudication
    assert page_check.section_problems(text, adjudication, None) == []


# --- the command line ---------------------------------------------------------------


def _cli(monkeypatch: pytest.MonkeyPatch, *argv: str) -> int:
    monkeypatch.setattr(sys, "argv", ["run.py", *argv])
    return run.main()


def test_cli_imports_and_compares(slice_: dict[str, Any], monkeypatch: pytest.MonkeyPatch,
                                  capsys: pytest.CaptureFixture[str]) -> None:
    adj_path, page = slice_["dir"] / "adjudication.json", slice_["dir"] / "RESULTS.md"
    adj_path.write_text(json.dumps(slice_["adjudication"]), encoding="utf-8")
    page.write_text(_RULE_PAGE, encoding="utf-8")
    worksheet = slice_["dir"] / "worksheet.md"
    rows = [f"| {i} | `{e['repo']}` | `{e['path']}`:{e['line']} | `{e['rule_id']}` | critical | `x` | "
            f"true_positive | why |" for i, e in enumerate(slice_["adjudication"]["verdicts"], 1)]
    worksheet.write_text("\n".join(rows) + "\n", encoding="utf-8")
    monkeypatch.setattr(adjudicate, "ADJUDICATION_JSON", adj_path)
    monkeypatch.setattr(adjudicate, "PAGE", page)
    monkeypatch.setattr(adjudicate, "WORKSHEET", worksheet)
    monkeypatch.setattr(corpus, "benign_slice", lambda: slice_["records"])
    sheet = slice_["dir"] / "sheet.csv"
    assert _cli(monkeypatch, "--blind-sheet", str(sheet)) == 0
    _fill(sheet, {"acme/installer": "true_positive", "acme/other": "false_positive"})
    assert _cli(monkeypatch, "--import-verdicts", str(sheet)) == 2  # no --rater
    assert _cli(monkeypatch, "--write-status") == 1  # pending: nothing set yet
    assert _cli(monkeypatch, "--import-verdicts", str(sheet), "--rater", "maintainer",
                "--run-date", "2026-12-07") == 0
    stored = json.loads(adj_path.read_text(encoding="utf-8"))
    assert {e["verdict"] for e in stored["verdicts"]} == {"true_positive", "false_positive"}
    capsys.readouterr()
    assert _cli(monkeypatch, "--compare-proposals") == 0
    assert "1 of 2 agree" in capsys.readouterr().out
    assert _cli(monkeypatch, "--write-status") == 0
    assert "## Status: adjudicated" in page.read_text(encoding="utf-8")
    assert "## Gate decision rule (pre-registered)" in page.read_text(encoding="utf-8")

"""The blind-adjudication tooling for the AAK-MCP-001 sample.

``sample.py --import-csv`` carries the maintainer's codes from the blind sheet
into ``verdicts.json``; ``status.py`` turns them into the page's status and
applies the pre-registered Step 3 decision rule. These tests hold the import's
refusals (all or nothing, a revision only on a second look, one rater, a rule
that cannot move once verdicts exist), the decision on both sides of its
threshold, and the committed page against the committed verdicts. Every sheet
is synthetic, in ``tmp_path``, and nothing here touches the network.
"""

from __future__ import annotations

import copy
import csv
import importlib.util
import json
import random
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
M001 = REPO / "benchmarks" / "aak_mcp_001"
_RULE = "### Step 3 decision rule (pre-registered)\n\nthe upper end below 50%\n"
_PAGE = (
    "# AAK-MCP-001\n\n## Status: Steps 2 and 3 pending\n\nnothing yet\n\n"
    "## Step 3: blind human adjudication (pending)\n\nsample\n\n" + _RULE + "\n## Method\n\nhow\n"
)


def _load(name: str) -> ModuleType:
    """Load a measurement module under the key the modules use for each other."""
    key = f"aak_mcp_001_{name}"
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, M001 / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[key] = mod
    spec.loader.exec_module(mod)
    return mod


def _records(n: int) -> list[dict[str, Any]]:
    rng = random.Random(7)
    out = []
    for i in range(n):
        kind = rng.choice(["loopback", "public", "public", "public", "template"])
        outcome = rng.choice(["auth-required", "accepted", "not-found"])
        out.append({
            "hit_id": f"{i:016x}", "source": "registry", "config_id": f"s{i}", "server_name": f"s{i}",
            "url": f"https://h{i}.example-real.com/mcp", "host_class": kind, "url_credential": "none",
            "header_auth": "none", "declared_type": "http", "entry_shape": {"type": "http", "url": "str"},
            "headers": [], "config_hits": 1, "registry": None,
            "probe": {"status": "probed", "initialize": {"outcome": outcome, "http_status": 401,
                                                          "www_authenticate": [], "ts": "2026-10-11T20:00:00Z"},
                      "prm": {"served": False, "by_variant": {}}},
        })
    return out


@pytest.fixture()
def drawn(tmp_path: Path) -> dict[str, Any]:
    sample = _load("sample")
    records = _records(200)
    doc = sample.build_sample(records, n=40)
    _, csv_path = sample.write_sheet(doc, records, tmp_path / "sheet")
    return {"sample": sample, "doc": doc, "csv": csv_path, "verdicts": sample.verdicts_template(doc),
            "dir": tmp_path}


def _fill(path: Path, codes: dict[int, str], out: Path | None = None, edit: Any = None) -> Path:
    """Fill the code of each sheet row by its position; ``edit`` may change rows."""
    rows = list(csv.DictReader(path.open(encoding="utf-8", newline="")))
    for i, r in enumerate(rows):
        r["verdict"] = codes.get(i, "")
    if edit:
        edit(rows)
    target = out or path
    with target.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return target


def _sha(text: str = _PAGE) -> str:
    status = _load("status")
    sha: str = status.shared().section_sha256(text, status.DECISION_HEADING)
    return sha


def _import(d: dict[str, Any], doc: dict[str, Any] | None = None, **kw: Any) -> Any:
    kw.setdefault("rater", "maintainer")
    kw.setdefault("run_date", "2026-12-07")
    kw.setdefault("decision_sha256", _sha())
    return d["sample"].import_csv(d["csv"], doc or d["verdicts"], **kw)


def _all(d: dict[str, Any], code: str | list[str]) -> dict[str, Any]:
    doc = copy.deepcopy(d["verdicts"])
    for i, v in enumerate(doc["verdicts"]):
        v["verdict"] = code if isinstance(code, str) else code[i % len(code)]
    doc.update(rater="maintainer", run_date="2026-12-07", blind=True)
    return doc


# --- import ------------------------------------------------------------------


def test_import_records_rater_date_blind_and_the_rule_hash(drawn: dict[str, Any]) -> None:
    _fill(drawn["csv"], {0: "hosted-oauth", 1: "truly-open"})
    before = copy.deepcopy(drawn["verdicts"])
    doc, n = _import(drawn)
    assert drawn["verdicts"] == before, "the input document was modified"
    assert n == 2
    assert [v["verdict"] for v in doc["verdicts"][:3]] == ["hosted-oauth", "truly-open", None]
    assert (doc["rater"], doc["run_date"], doc["blind"], doc["decision_rule_sha256"]) == (
        "maintainer", "2026-12-07", True, _sha())


@pytest.mark.parametrize(
    ("edit", "needle"),
    [
        (lambda rows: rows[0].update(verdict="probably-fine"), "is not a code"),
        (lambda rows: rows[0].update(sheet_no="99"), "edited or reordered"),
        (lambda rows: rows[0].update(hit_id="f" * 16), "is not in the sample"),
        (lambda rows: rows.append(dict(rows[1])), "listed twice"),
    ],
)
def test_import_refuses_a_bad_row_and_changes_nothing(drawn: dict[str, Any], edit: Any, needle: str) -> None:
    _fill(drawn["csv"], {0: "hosted-oauth", 1: "truly-open"}, edit=edit)
    before = copy.deepcopy(drawn["verdicts"])
    with pytest.raises(ValueError, match=needle):
        _import(drawn)
    assert drawn["verdicts"] == before


def test_import_refuses_a_sheet_inside_the_repository(drawn: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="inside the repository"):
        drawn["sample"].import_csv(M001 / "adjudication-sheet.csv", drawn["verdicts"])


def test_a_revision_needs_a_second_look_and_keeps_the_blind_code(drawn: dict[str, Any]) -> None:
    _fill(drawn["csv"], {0: "truly-open", 1: "unknown"})
    doc, _ = _import(drawn)
    _fill(drawn["csv"], {0: "public-by-design", 1: "unknown"})
    with pytest.raises(ValueError, match="--second-look"):
        _import(drawn, doc)
    revised, n = _import(drawn, doc, second_look=True, run_date="2026-12-08")
    assert n == 1
    first = revised["verdicts"][0]
    assert (first["verdict"], first["blind_verdict"], first["revised"]) == ("public-by-design", "truly-open", True)
    assert (revised["run_date"], revised["second_look_date"]) == ("2026-12-07", "2026-12-08")
    assert drawn["sample"].first_look(revised)[first["hit_id"]] == "truly-open"
    _fill(drawn["csv"], {2: "loopback"})
    with pytest.raises(ValueError, match="import it blind first"):
        _import(drawn, revised, second_look=True)


def test_one_rater_and_a_rule_that_cannot_move(drawn: dict[str, Any]) -> None:
    _fill(drawn["csv"], {0: "truly-open"})
    doc, _ = _import(drawn)
    with pytest.raises(ValueError, match="--agreement"):
        _import(drawn, doc, rater="someone else")
    with pytest.raises(ValueError, match="changed after verdicts were imported"):
        _import(drawn, doc, decision_sha256=_sha(_PAGE.replace("50%", "60%")))


def test_a_second_raters_sheet_gives_kappa_without_an_import(drawn: dict[str, Any]) -> None:
    _fill(drawn["csv"], {0: "truly-open", 1: "hosted-oauth", 2: "unknown", 3: "loopback"})
    doc, _ = _import(drawn)
    other = _fill(drawn["csv"], {0: "truly-open", 1: "auth-other", 2: "unknown", 3: "loopback"},
                  out=drawn["dir"] / "second.csv")
    shared = _load("status").shared()
    result = shared.agreement(drawn["sample"].first_look(doc), drawn["sample"].sheet_codes(other, doc))
    # 3 of 4 agree; chance (1*1 + 1*0 + 1*1 + 1*1)/16 = 3/16; kappa (12 - 3)/(16 - 3) = 9/13.
    assert (result["n"], result["agree"]) == (4, 3)
    assert result["kappa"] == pytest.approx(9 / 13)
    with pytest.raises(ValueError, match="inside the repository"):
        drawn["sample"].sheet_codes(M001 / "second.csv", doc)


# --- the decision and the status ---------------------------------------------------


def test_the_decision_on_both_sides_of_its_threshold(drawn: dict[str, Any]) -> None:
    status = _load("status")
    assert status.decision(drawn["doc"], _all(drawn, "hosted-oauth"))["downgrade"] is True
    assert status.decision(drawn["doc"], _all(drawn, "truly-open"))["downgrade"] is False
    # `unknown` is read as truly-open for the decision: all unknown never downgrades.
    est = status.human_only(drawn["doc"], _all(drawn, "unknown"))
    assert est["lower"]["estimate"] == 0.0 and est["upper"]["estimate"] == pytest.approx(1.0)
    assert status.decision(drawn["doc"], _all(drawn, "unknown"))["downgrade"] is False


def test_the_human_only_figure_is_the_one_ppi_reports(drawn: dict[str, Any]) -> None:
    status, ppi = _load("status"), _load("ppi")
    verdicts = _all(drawn, ["truly-open", "hosted-oauth", "unknown", "public-by-design"])
    model = {h: "hosted-oauth" for ids in drawn["doc"]["frame"].values() for h in ids}
    full = ppi.estimate(model, drawn["doc"], verdicts)
    mine = status.human_only(drawn["doc"], verdicts)
    for bound in ("lower", "upper"):
        assert mine[bound]["estimate"] == full[bound]["human_only"]["estimate"]
        assert mine[bound]["ci"] == full[bound]["human_only"]["ci"]


def test_status_is_written_and_then_held_to_the_verdicts(drawn: dict[str, Any]) -> None:
    status = _load("status")
    page = drawn["dir"] / "RESULTS.md"
    page.write_text(_PAGE, encoding="utf-8")
    pending = copy.deepcopy(drawn["verdicts"])
    with pytest.raises(ValueError, match="are not set"):
        status.write_status(page, drawn["doc"], pending)
    done = _all(drawn, "hosted-oauth")
    done["decision_rule_sha256"] = _sha()
    status.write_status(page, drawn["doc"], done)
    text = page.read_text(encoding="utf-8")
    assert "## Status: Step 3 adjudicated" in text and "Steps 2 and 3 pending" not in text
    assert "## Step 3: blind human adjudication\n" in text and _RULE in text
    assert "| `hosted-oauth` | 40 |" in text and "| `truly-open` | 0 |" in text
    assert "drops to MEDIUM" in text
    assert status.status_problems(text, drawn["doc"], done) == []
    assert status.status_problems(text.replace("| 40 |", "| 39 |"), drawn["doc"], done)
    moved = text.replace("below 50%", "below 60%")
    assert any("changed after the verdicts" in p for p in status.status_problems(moved, drawn["doc"], done))
    with pytest.raises(ValueError, match="changed after the verdicts"):
        page.write_text(moved, encoding="utf-8")
        status.write_status(page, drawn["doc"], done)


def test_verdicts_without_a_recorded_rule_are_flagged(drawn: dict[str, Any]) -> None:
    status = _load("status")
    partial = copy.deepcopy(drawn["verdicts"])
    partial["verdicts"][0]["verdict"] = "truly-open"
    assert any("no decision_rule_sha256" in p for p in status.status_problems(_PAGE, drawn["doc"], partial))
    no_rule = _PAGE.replace(_RULE, "")
    assert any("no '### Step 3 decision rule'" in p
               for p in status.status_problems(no_rule, drawn["doc"], drawn["verdicts"]))


def test_the_committed_rule_precedes_every_verdict() -> None:
    status = _load("status")
    text = (M001 / "RESULTS.md").read_text(encoding="utf-8")
    sample_doc = json.loads((M001 / "sample.json").read_text(encoding="utf-8"))
    verdicts = json.loads((M001 / "verdicts.json").read_text(encoding="utf-8"))
    rule = status.shared().section_text(text, status.DECISION_HEADING)
    assert rule is not None
    words = " ".join(rule.split())
    assert "upper end is below 50%" in words and "`unknown` counts as `truly-open`" in words
    assert status.DOWNGRADE_BELOW == 0.5
    if all(v["verdict"] is None for v in verdicts["verdicts"]):
        assert "decision_rule_sha256" not in verdicts
    assert status.status_problems(text, sample_doc, verdicts) == []


# --- the command line ------------------------------------------------------------------


def test_cli_import_needs_a_rater_and_writes_the_status(drawn: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    sample = drawn["sample"]
    paths = {name: drawn["dir"] / name for name in ("verdicts.json", "sample.json", "RESULTS.md")}
    paths["verdicts.json"].write_text(json.dumps(drawn["verdicts"]), encoding="utf-8")
    paths["sample.json"].write_text(json.dumps(drawn["doc"]), encoding="utf-8")
    paths["RESULTS.md"].write_text(_PAGE, encoding="utf-8")
    monkeypatch.setattr(sample, "VERDICTS_JSON", paths["verdicts.json"])
    monkeypatch.setattr(sample, "SAMPLE_JSON", paths["sample.json"])
    monkeypatch.setattr(sample, "RESULTS_MD", paths["RESULTS.md"])
    _fill(drawn["csv"], {i: "hosted-oauth" for i in range(40)})
    assert sample.main(["--import-csv", str(drawn["csv"])]) == 2
    assert sample.main(["--write-status"]) == 1
    assert sample.main(["--import-csv", str(drawn["csv"]), "--rater", "maintainer", "--run-date", "2026-12-07"]) == 0
    stored = json.loads(paths["verdicts.json"].read_text(encoding="utf-8"))
    assert stored["decision_rule_sha256"] == _sha() and stored["rater"] == "maintainer"
    assert sample.main(["--write-status"]) == 0
    assert "## Status: Step 3 adjudicated" in paths["RESULTS.md"].read_text(encoding="utf-8")

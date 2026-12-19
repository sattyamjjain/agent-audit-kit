"""Guards for the neutral mcp-scanner-shootout run (benchmarks/neutral/shootout).

No corpus is in this repository and no test touches the network: the fetch
checks run on a miniature tree built from the shootout adapter's own test items
(tests/fixtures/shootout/items), and the page and results checks read only the
committed RESULTS.md, results.json, manifest.json and preregistration.lock. What
has to hold: the pre-registered part of RESULTS.md never changes after its lock;
the run refuses a tree, an AAK or a network state other than the pinned ones;
and the published page states only what results.json recorded, with every
interval recomputed from its k and n.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from benchmarks.false_positive.stats import wilson_interval  # noqa: E402
from benchmarks.neutral.shootout import fetch, run  # noqa: E402
from benchmarks.shootout import adapter  # noqa: E402

ITEMS = REPO / "tests" / "fixtures" / "shootout" / "items"

# The pre-registration, by content. It was locked before the first corpus scan;
# changing a byte of RESULTS.md above `## Results` is a new study, never an edit.
PREREGISTRATION_SHA256 = "79597b7a1ff3dbf835f7b4e960f75b32a036c7cdfe1e0f4dc3a30229f19db629"


def _results() -> dict[str, Any]:
    return json.loads(run.RESULTS_JSON.read_text(encoding="utf-8"))


# --- the pre-registration -------------------------------------------------------

def test_the_preregistration_is_locked_and_unchanged() -> None:
    lock = json.loads(run.LOCK.read_text(encoding="utf-8"))
    assert lock["sha256"] == PREREGISTRATION_SHA256
    assert run.preregistration_sha256() == PREREGISTRATION_SHA256
    assert run.lock_problems() == []


def test_a_changed_word_above_results_breaks_the_lock() -> None:
    text = run.RESULTS_MD.read_text(encoding="utf-8")
    doctored = text.replace("never pooled", "pooled", 1)
    assert doctored != text
    assert run.lock_problems(doctored)
    # Below the heading is the result, which the run writes after the lock.
    assert run.lock_problems(text + "\nA note under the results.\n") == []


def test_the_page_needs_the_results_heading_exactly_once() -> None:
    text = run.RESULTS_MD.read_text(encoding="utf-8")
    assert run.lock_problems(text.replace("\n## Results\n", "\n## Outcome\n"))
    assert run.lock_problems(text + "\n## Results\n")


def test_crlf_hashes_like_lf() -> None:
    text = run.RESULTS_MD.read_text(encoding="utf-8")
    assert run.preregistration_sha256(text.replace("\n", "\r\n")) == run.preregistration_sha256(text)


def test_the_run_uses_the_070_adapter_flag_rules_and_wilson_module() -> None:
    assert run.pinned_file_problems() == []
    assert run.PINNED_FILES["benchmarks/shootout/flag_rules.proposal.yaml"] == adapter.flag_rules_sha256()


# --- the corpus pin and the fetch -------------------------------------------------

def test_the_manifest_pins_the_corpora_the_flag_rules_were_registered_against() -> None:
    manifest = fetch.load_manifest()
    assert manifest["repository"] == adapter.SHOOTOUT_REPO
    assert manifest["commit"] == adapter.SHOOTOUT_COMMIT
    assert {v: pin["frozen"] for v, pin in manifest["versions"].items()} == fetch.PUBLISHED_FROZEN
    for pin in manifest["versions"].values():
        assert pin["samples"] == pin["malicious"] + pin["benign"]
    assert manifest["canaries"] == ["canary_benign.json", "canary_malicious.json"]
    for version in fetch.VERSIONS:
        assert {f"corpus/{version}/FROZEN", f"corpus/{version}/MANIFEST.json"} <= set(manifest["files"])


def _mini_tree(root: Path) -> tuple[Path, dict[str, Any]]:
    """A checkout in miniature (corpus `vt`, two canaries, `.git/HEAD`) and the
    manifest `fetch.pin` would write for it."""
    samples = root / "corpus" / "vt" / "samples"
    samples.mkdir(parents=True)
    files: dict[str, str] = {}
    for name in ("malicious_nested", "benign_twin"):
        item = json.loads((ITEMS / f"{name}.json").read_text(encoding="utf-8"))
        target = samples / f"{item['id']}.json"
        target.write_text(json.dumps(item, indent=1), encoding="utf-8")
        files[item["id"]] = fetch.sha256_file(target)
    frozen = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    (root / "corpus" / "vt" / "MANIFEST.json").write_text(
        json.dumps({"corpus_sha256": frozen, "files": files}), encoding="utf-8")
    (root / "corpus" / "vt" / "FROZEN").write_text(frozen + "\n", encoding="utf-8")
    canary = root / "tests" / "canary"
    canary.mkdir(parents=True)
    for name in ("canary_benign.json", "canary_malicious.json"):
        (canary / name).write_text("{}", encoding="utf-8")
    (root / ".git").mkdir()
    (root / ".git" / "HEAD").write_text(adapter.SHOOTOUT_COMMIT + "\n", encoding="utf-8")
    pinned = ["corpus/vt/FROZEN", "corpus/vt/MANIFEST.json", "tests/canary/canary_benign.json",
              "tests/canary/canary_malicious.json"]
    manifest = {
        "commit": adapter.SHOOTOUT_COMMIT,
        "versions": {"vt": {"frozen": frozen, "samples": 2, "malicious": 1, "benign": 1}},
        "canaries": ["canary_benign.json", "canary_malicious.json"],
        "files": {rel: fetch.sha256_file(root / rel) for rel in pinned},
    }
    return root, manifest


def test_a_tree_that_matches_the_manifest_passes(tmp_path: Path) -> None:
    tree, manifest = _mini_tree(tmp_path / "tree")
    assert fetch.problems(tree, manifest) == []


def test_another_commit_is_refused(tmp_path: Path) -> None:
    tree, manifest = _mini_tree(tmp_path / "tree")
    (tree / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    assert any(".git/HEAD" in p for p in fetch.problems(tree, manifest))


def test_a_changed_sample_is_refused(tmp_path: Path) -> None:
    tree, manifest = _mini_tree(tmp_path / "tree")
    sample = tree / "corpus" / "vt" / "samples" / "AAK-FIXTURE-BENIGN-001.json"
    sample.write_text(sample.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert any("FROZEN" in p for p in fetch.problems(tree, manifest))


def test_an_extra_canary_is_refused(tmp_path: Path) -> None:
    """The adapter scans every *.json in tests/canary, so an extra one would join the preflight."""
    tree, manifest = _mini_tree(tmp_path / "tree")
    (tree / "tests" / "canary" / "canary_extra.json").write_text("{}", encoding="utf-8")
    assert any("tests/canary" in p for p in fetch.problems(tree, manifest))


def test_a_changed_pinned_file_is_refused(tmp_path: Path) -> None:
    tree, manifest = _mini_tree(tmp_path / "tree")
    (tree / "tests" / "canary" / "canary_benign.json").write_text("{ }", encoding="utf-8")
    assert any("canary_benign.json: SHA-256" in p for p in fetch.problems(tree, manifest))


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_a_symlinked_sample_is_refused(tmp_path: Path) -> None:
    tree, manifest = _mini_tree(tmp_path / "tree")
    sample = tree / "corpus" / "vt" / "samples" / "AAK-FIXTURE-BENIGN-001.json"
    real = tmp_path / "elsewhere.json"
    real.write_bytes(sample.read_bytes())
    sample.unlink()
    sample.symlink_to(real)
    assert any("symlink" in p for p in fetch.problems(tree, manifest))


def test_a_missing_cache_says_how_to_fill_it(tmp_path: Path) -> None:
    assert "neutral-shootout-fetch" in fetch.problems(tmp_path / "absent", fetch.load_manifest())[0]


# --- the run refuses what the protocol forbids ------------------------------------

_GOOD_IDENTITY = {"version_output": run.AAK_VERSION_OUTPUT, "module_version": run.AAK_VERSION,
                  "package_in_its_venv": True, "installed_wheel_sha256": run.WHEEL_SHA256}


def test_the_run_refuses_with_the_network_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                             capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(adapter, "network_blocked", lambda: False)
    monkeypatch.setattr(run, "aak_identity", lambda aak: dict(_GOOD_IDENTITY))
    raw = tmp_path / "raw"
    assert run.run(tmp_path / "aak", raw, 1, "test") == 2
    assert "the network is not blocked" in capsys.readouterr().err
    assert not raw.exists()


@pytest.mark.parametrize(
    ("change", "fragment"),
    [
        ({"version_output": "aak, version 0.7.12"}, "--version"),
        ({"module_version": "0.7.12"}, "imports agent_audit_kit"),
        ({"package_in_its_venv": False}, "outside its own environment"),
        ({"installed_wheel_sha256": "0" * 64}, "PyPI's is"),
    ],
)
def test_only_the_070_wheel_in_its_own_environment_is_accepted(change: dict[str, Any], fragment: str) -> None:
    good = dict(_GOOD_IDENTITY)
    assert run.identity_problems(good) == []
    assert run.identity_problems({**good, "installed_wheel_sha256": None}) == []
    assert any(fragment in p for p in run.identity_problems({**good, **change}))


# --- the published result -------------------------------------------------------

def test_the_check_passes_on_the_committed_result() -> None:
    assert run.check() == 0


def test_results_json_agrees_with_itself() -> None:
    assert run.results_problems(_results()) == []


def test_a_doctored_interval_is_caught() -> None:
    results = _results()
    rate = results["measurement"]["v1"]["rules"]["default"]["fpr"]
    rate["hi"] = (rate["hi"] or 0) + 0.01
    assert any("Wilson interval" in p for p in run.results_problems(results))


def test_a_doctored_page_is_caught() -> None:
    results = _results()
    text = run.RESULTS_MD.read_text(encoding="utf-8")
    assert run.page_problems(text, results) == []
    d = results["measurement"]["v1"]["rules"]["default"]["tpr"]
    wrong = f"{d['k'] + 1} / {d['n']}" if d["k"] < d["n"] else f"{d['k'] - 1} / {d['n']}"
    assert any("is not what results.json renders" in p
               for p in run.page_problems(text.replace(f"{d['k']} / {d['n']}", wrong, 1), results))
    # Two decimals: no rate on the page is written that way, so this one cannot be a recorded figure.
    assert any("33.33%" in p for p in run.page_problems(text + "\nAAK caught 33.33% more.\n", results))


def test_the_page_says_whose_harness_scored_each_figure() -> None:
    block = run.render(_results())
    assert "AAK's re-implementation of the shootout harness, not by the shootout's own harness" in block
    assert "their run, their harness" in block and run.UPSTREAM_READ in block


# --- the accuracy page's rows -----------------------------------------------------

_ROW_KEYS = {"corpus", "metric", "status", "run_date", "n", "unit", "numerator", "denominator",
             "held_out", "tuned", "note"}


def test_summary_rows_give_the_default_rule_rates_of_each_version() -> None:
    results = _results()
    rows = results["summary_rows"]
    assert rows == run.summary_rows(results)
    assert [(r["corpus"], r["metric"].split(" ")[0]) for r in rows] == [
        ("mcp-scanner-shootout v1", "malicious"), ("mcp-scanner-shootout v1", "benign"),
        ("mcp-scanner-shootout v1.1", "malicious"), ("mcp-scanner-shootout v1.1", "benign")]
    for row in rows:
        assert _ROW_KEYS <= set(row)
        assert row["status"] == "measured" and row["tuned"] is False and row["held_out"] is False
        assert row["held_out"] == results["held_out"] and row["note"] == run.SUMMARY_NOTE
        version = row["corpus"].rsplit(" ", 1)[1]
        rate = results["measurement"][version]["rules"]["default"]["tpr" if "malicious" in row["metric"] else "fpr"]
        k, d = row["numerator"], row["denominator"]
        assert (k, d) == (rate["k"], rate["n"]) and d == row["n"] > 0
        assert row["value"] == k / d and (row["ci_low"], row["ci_high"]) == wilson_interval(k, d)
        assert row["run_date"] == results["environment"]["started_utc"][:10]
    # The rows say what the pre-registration says: untuned, and not held out.
    assert run.SUMMARY_NOTE.startswith("Untuned: ") and "; not held out, since" in run.SUMMARY_NOTE
    assert "**Not held out in the strict sense.**" in run.preregistered_part(run.RESULTS_MD.read_text(encoding="utf-8"))


def test_a_doctored_or_missing_summary_row_is_caught() -> None:
    results = _results()
    results["summary_rows"][1]["numerator"] -= 1
    assert any("summary_rows" in p for p in run.results_problems(results))
    del results["summary_rows"]
    assert any("summary_rows" in p for p in run.results_problems(results))


def test_a_broken_run_or_an_empty_rate_still_gives_rows_that_say_why() -> None:
    results = _results()
    results["measurement"]["v1"].update(valid=False, status="BROKEN")
    results["measurement"]["v1.1"]["rules"]["default"]["fpr"] = {"k": 0, "n": 0, "p": None, "lo": None, "hi": None}
    by = {(r["corpus"].rsplit(" ", 1)[1], r["metric"].split(" ")[0]): r for r in run.summary_rows(results)}
    assert len(by) == 4
    for key in (("v1", "malicious"), ("v1", "benign")):
        assert by[key]["status"] == "failed" and "not valid" in by[key]["note"]
        assert by[key]["numerator"] is None and "value" not in by[key]
    assert by[("v1.1", "benign")]["status"] == "null" and by[("v1.1", "benign")]["denominator"] is None
    assert by[("v1.1", "malicious")]["status"] == "measured"


def test_summary_rows_meet_the_accuracy_page_schema() -> None:
    gen = pytest.importorskip("scripts.gen_accuracy_page",
                              reason="the accuracy page generator arrives with its own lane")
    assert len(gen.summary_rows(_results(), "benchmarks/neutral/shootout/results.json")) == 4


def test_results_json_holds_ids_and_counts_never_sample_text_or_local_paths() -> None:
    results = _results()
    allowed = {"label", "class_id", "tier", "default", "lax", "strict", "rules", "severities"}
    for rows in results["verdicts"].values():
        for row in rows.values():
            assert set(row) == allowed
    text = run.RESULTS_JSON.read_text(encoding="utf-8")
    assert str(Path.home()) not in text and "/Users/" not in text and "/home/" not in text


def test_a_second_run_never_overwrites_the_first(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(adapter, "network_blocked", lambda: True)
    monkeypatch.setattr(run, "aak_identity", lambda aak: dict(_GOOD_IDENTITY))
    monkeypatch.setattr(fetch, "problems", lambda tree, manifest=None: [])
    assert run.RESULTS_JSON.is_file()
    assert run.run(tmp_path / "aak", tmp_path / "raw", 1, "test") == 2
    err = capsys.readouterr().err
    assert "results.json exists" in err and "refusing to run" in err
    assert err.count("\n  ") == 1, err  # nothing else stood in the way
    assert not (tmp_path / "raw").exists()

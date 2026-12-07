"""Guards for the post-quantum readiness precision receipts in ``benchmarks/pq_readiness/``.

The benchmark is committed as data (manifest.json, verdicts.json, results.json)
and a hand-written RESULTS.md. What has to hold is that the four agree: the
manifest pins files and nothing else, results.json is exactly what measure.py
derives from the verdicts, and the page states only figures results.json holds.
The scan half runs on a synthetic cache in ``tmp_path``; every test is offline,
and an autouse fixture makes any socket connect raise.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import socket
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
BENCH = REPO / "benchmarks" / "pq_readiness"


def _load_measure() -> ModuleType:
    key = "pq_readiness_measure"
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, BENCH / "measure.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[key] = mod
    spec.loader.exec_module(mod)
    return mod


measure = _load_measure()


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("the pq-readiness tests must not touch the network")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def _json(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((BENCH / name).read_text(encoding="utf-8"))
    return data


# --- the committed artifacts -------------------------------------------------


def test_committed_manifest_is_valid() -> None:
    assert measure.validate_manifest(_json("manifest.json")) == []


def test_committed_manifest_pins_files_and_carries_no_contents() -> None:
    manifest = _json("manifest.json")
    assert manifest["retrieved"] == "2026-12-05"
    for rec in manifest["repos"]:
        for f in rec["files"]:
            assert set(f) <= {"path", "blob_sha", "bytes", "role", "rules"}, f
            if f["role"] == "sample":
                assert f["rules"] and set(f["rules"]) <= set(measure.RULES), f


def test_committed_results_are_derived_from_the_verdicts() -> None:
    derived = measure.render(measure.derive(_json("manifest.json"), _json("verdicts.json")))
    assert (BENCH / "results.json").read_text(encoding="utf-8") == derived, (
        "results.json is not what measure.py derives from verdicts.json; run `measure.py --write`"
    )


def test_committed_verdicts_are_complete() -> None:
    verdicts = _json("verdicts.json")
    findings = [
        {k: v[k] for k in (*measure.KEY_FIELDS, "evidence_sha256")} for v in verdicts["verdicts"]
    ]
    assert measure.join_problems(findings, verdicts) == []
    assert verdicts["rater"] and verdicts["run_date"]
    for v in verdicts["verdicts"]:
        assert v["rule_id"] in measure.RULES
        assert len(v["evidence_sha256"]) == 64
        assert v["arm"], v
    repos = {r["repo"]: {f["path"] for f in r["files"]} for r in _json("manifest.json")["repos"]}
    for v in verdicts["verdicts"] + verdicts["fn_observations"]:
        assert v["path"] in repos[v["repo"]], f"{v['repo']}/{v['path']} is not a pinned file"


def test_committed_page_agrees_with_results() -> None:
    text = (BENCH / "RESULTS.md").read_text(encoding="utf-8")
    assert measure.page_problems(text, _json("results.json")) == []


def test_page_check_catches_a_figure_results_do_not_hold() -> None:
    results = _json("results.json")
    text = (BENCH / "RESULTS.md").read_text(encoding="utf-8")
    head, sep, history = text.partition("\n## History")
    assert sep, "RESULTS.md keeps old runs under a ## History section"
    rule = next(r for r in measure.RULES if results["rules"][r]["hits"])
    wrong = copy.deepcopy(results)
    wrong["rules"][rule]["true_positive"] += 1
    assert any(rule in p for p in measure.page_problems(text, wrong))
    assert measure.page_problems(head + "\nPrecision was 12.3% overall.\n" + sep + history, results)
    assert measure.page_problems(head + "\nAn interval [1.0%, 2.0%].\n" + sep + history, results)
    assert measure.page_problems(text + "\nAn old run said 12.3% [1.0%, 2.0%].\n", results) == []
    row = f"| `{rule}` |"
    assert measure.page_problems(text.replace(row, "| `AAK-PQC-NOPE` |", 1), results)


def test_before_and_after_table_is_held_to_the_earlier_run() -> None:
    results = _json("results.json")
    text = (BENCH / "RESULTS.md").read_text(encoding="utf-8")
    runs = results["earlier_runs"]
    assert runs and runs[-1]["head"] == "3e61845e"
    for rule, fig in runs[-1]["rules"].items():
        assert fig == measure.count_figures(fig["hits"], fig["true_positive"], fig["false_positive"]), rule
    wrong = copy.deepcopy(results)
    wrong["earlier_runs"][-1]["rules"]["AAK-PQC-KEX-003"]["false_positive"] += 1
    assert any("Before and after" in p for p in measure.page_problems(text, wrong))
    no_table = text.replace("## Before and after the fixes", "## Before and after", 1)
    assert any("no `## Before and after the fixes` section" in p for p in measure.page_problems(no_table, results))


def test_earlier_runs_are_carried_from_the_verdicts() -> None:
    verdicts = _json("verdicts.json")
    run = verdicts["earlier_runs"][-1]
    derived = measure.derive(_json("manifest.json"), verdicts)["earlier_runs"][-1]
    assert {r: [f["hits"], f["true_positive"], f["false_positive"]] for r, f in derived["rules"].items()} == run["rules"]
    assert set(run["rules"]) == set(measure.RULES)


# --- the scan, on a synthetic cache ------------------------------------------


_PYPROJECT = '[project]\nname = "demo"\ndependencies = ["mcp>=1.2"]\n'
_SERVER = 'import ssl\n\nctx = ssl.create_default_context()\nctx.set_ecdh_curve("prime256v1")\n'


def _synthetic(tmp_path: Path) -> tuple[dict[str, Any], Path]:
    cache = tmp_path / "cache"
    files = {"pyproject.toml": _PYPROJECT, "server.py": _SERVER}
    root = cache / "octo__demo-mcp"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(text.encode("utf-8"))  # the pinned blob SHA is of these bytes
    manifest = {
        "schema": 1,
        "retrieved": "2026-12-05",
        "raw_url_template": "https://raw.githubusercontent.com/{repo}/{commit}/{path}",
        "repos": [{
            "repo": "octo/demo-mcp",
            "commit": "a" * 40,
            "mcp_basis": ["name", "sdk-manifest"],
            "files": [
                {"path": "pyproject.toml", "blob_sha": measure.git_blob_sha(_PYPROJECT.encode()),
                 "bytes": len(_PYPROJECT), "role": "context"},
                {"path": "server.py", "blob_sha": measure.git_blob_sha(_SERVER.encode()),
                 "bytes": len(_SERVER), "role": "sample", "rules": ["AAK-PQC-KEX-001"]},
            ],
        }],
    }
    return manifest, cache


def test_git_blob_sha_is_gits() -> None:
    assert measure.git_blob_sha(b"") == "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    assert measure.git_blob_sha(b"hello\n") == "ce013625030ba8dba906f756967f9e9ca394464a"


def test_scan_and_derive_on_a_synthetic_cache(tmp_path: Path) -> None:
    manifest, cache = _synthetic(tmp_path)
    assert measure.validate_manifest(manifest) == []
    assert measure.cache_problems(manifest, cache) == []
    findings = measure.scan_all(manifest, cache)
    assert [(f["rule_id"], f["path"], f["line"]) for f in findings] == [("AAK-PQC-KEX-001", "server.py", 4)]
    verdicts = {
        "rater": "test", "run_date": "2026-12-05",
        "verdicts": [{**findings[0], "verdict": "true_positive", "arm": "python set_ecdh_curve",
                      "where": "app", "note": "one classical curve"}],
        "fn_observations": [],
    }
    assert measure.join_problems(findings, verdicts) == []
    fig = measure.derive(manifest, verdicts)["rules"]["AAK-PQC-KEX-001"]
    assert (fig["hits"], fig["true_positive"], fig["precision_pct"], fig["sample_files"]) == (1, 1, "100.0%", 1)
    assert fig["wilson95_pct"] == ["20.7%", "100.0%"]


def test_join_refuses_a_missing_stale_or_unreasoned_verdict(tmp_path: Path) -> None:
    manifest, cache = _synthetic(tmp_path)
    findings = measure.scan_all(manifest, cache)
    ok = {**findings[0], "verdict": "true_positive", "arm": "a", "where": "app", "note": "n"}
    assert measure.join_problems(findings, {"verdicts": []})
    assert measure.join_problems(findings, {"verdicts": [{**ok, "evidence_sha256": "0" * 64}]})
    assert measure.join_problems(findings, {"verdicts": [{**ok, "note": ""}]})
    assert measure.join_problems(findings, {"verdicts": [{**ok, "verdict": "maybe"}]})
    assert measure.join_problems(findings, {"verdicts": [{**ok, "where": "prod"}]})
    assert measure.join_problems(findings, {"verdicts": [ok, ok]})
    assert measure.join_problems(findings, {"verdicts": [ok]}) == []
    assert measure.join_problems([], {"verdicts": [ok]})


def test_cache_problems_catch_a_changed_and_a_stray_file(tmp_path: Path) -> None:
    manifest, cache = _synthetic(tmp_path)
    (cache / "octo__demo-mcp" / "server.py").write_text(_SERVER + "# edited\n", encoding="utf-8")
    (cache / "octo__demo-mcp" / "extra.py").write_text("x = 1\n", encoding="utf-8")
    problems = measure.cache_problems(manifest, cache)
    assert any("server.py: blob SHA" in p for p in problems)
    assert any("extra.py: in the cache but not pinned" in p for p in problems)


def test_manifest_validator_refuses_unsafe_paths() -> None:
    bad = {"repos": [{
        "repo": "octo/demo", "commit": "a" * 40, "mcp_basis": ["name"],
        "files": [{"path": "../escape", "blob_sha": "b" * 40, "role": "sample"},
                  {"path": "/abs", "blob_sha": "b" * 40, "role": "sample"}],
    }]}
    problems = measure.validate_manifest(bad)
    assert sum("unsafe path" in p for p in problems) == 2


def test_main_never_fetches_without_the_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.request

    def refuse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("measure.py fetched without --fetch")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    empty = tmp_path / "empty-cache"
    assert measure.main(["--cache", str(empty), "--check"]) == 0  # NOT CHECKED: a skip
    assert measure.main(["--cache", str(empty)]) == 1


def test_fetch_writes_only_a_file_whose_blob_matches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import urllib.request

    manifest, _ = _synthetic(tmp_path)
    cache = tmp_path / "fresh"
    served = {"pyproject.toml": _PYPROJECT.encode(), "server.py": b"tampered\n"}

    class _Resp(io.BytesIO):
        def __enter__(self) -> "_Resp":
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

    def fake(req: Any, timeout: float = 0) -> _Resp:
        return _Resp(served[req.full_url.rsplit("/", 1)[1]])

    monkeypatch.setattr(urllib.request, "urlopen", fake)
    assert measure.fetch(manifest, cache) == 1
    assert (cache / "octo__demo-mcp" / "pyproject.toml").is_file()
    assert not (cache / "octo__demo-mcp" / "server.py").exists()

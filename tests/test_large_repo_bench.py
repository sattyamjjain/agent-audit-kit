"""The published large-repo timing (`benchmarks/large_repo/`) has its receipt.

The generator writes the same corpus every time, `results.json` measured that
corpus, and RESULTS.md states only what `results.json` holds, so the page cannot
quote a figure no run produced.
"""

from __future__ import annotations

import hashlib
import json
import statistics
from pathlib import Path

from benchmarks.large_repo import run as bench
from benchmarks.large_repo.generate import corpus_files, generate, manifest


def test_the_generator_is_deterministic(tmp_path: Path) -> None:
    assert manifest(3) == manifest(3)
    assert list(corpus_files(2)) == list(corpus_files(2))
    generate(tmp_path, 3)
    written = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file())
    assert written == sorted(path for path, _text in corpus_files(3))
    digest = hashlib.sha256()
    for path, _text in corpus_files(3):
        digest.update(path.encode("utf-8") + b"\0" + (tmp_path / path).read_bytes() + b"\0")
    assert digest.hexdigest() == manifest(3)["sha256"]


def test_each_package_holds_what_the_page_says() -> None:
    files = [path for path, _text in corpus_files(1)]
    package = [p for p in files if p.startswith("packages/pkg-000/")]
    assert sum(p.endswith(".ts") for p in package) == 50
    assert sum(p.endswith(".py") for p in package) == 20
    assert {"package.json", ".mcp.json", ".agent-audit-kit.yml"} <= {p.rsplit("/", 1)[-1] for p in package}
    assert any(p.endswith("/SKILL.md") for p in package)


def test_results_json_measured_this_generators_corpus() -> None:
    results = json.loads(bench.RESULTS_JSON.read_text(encoding="utf-8"))
    assert results["schema"] == bench.SCHEMA
    assert results["corpus"] == manifest()


def test_the_page_states_only_what_results_json_holds() -> None:
    results = json.loads(bench.RESULTS_JSON.read_text(encoding="utf-8"))
    assert bench.RESULTS_MD.read_text(encoding="utf-8") == bench.render(results)
    assert bench.check() == 0


def test_every_published_figure_follows_from_its_runs() -> None:
    results = json.loads(bench.RESULTS_JSON.read_text(encoding="utf-8"))
    assert set(results["modes"]) == set(bench.MODES)
    assert results["uptime_before"] and results["uptime_after"]
    for name, mode in results["modes"].items():
        walls = [run["wall_s"] for run in mode["runs"]]
        cpus = [run["cpu_s"] for run in mode["runs"]]
        assert len(walls) >= 3, name  # re-run, so the spread means something
        assert mode["median_wall_s"] == round(statistics.median(walls), 2)
        assert mode["median_cpu_s"] == round(statistics.median(cpus), 2)
        assert mode["spread_wall_s"] == [min(walls), max(walls)]
        assert mode["files_per_s"] == round(mode["files_scanned"] / mode["median_wall_s"], 1)
        assert mode["peak_mib"] > 0
        assert all(len(run["load_before"]) == 3 and len(run["load_after"]) == 3 for run in mode["runs"])
    assert results["modes"]["data-flow"]["grammar"] is True
    assert results["modes"]["pattern"]["grammar"] is False

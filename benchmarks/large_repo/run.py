#!/usr/bin/env python3
"""Large-repo timing: `aak scan` over a 200-package synthetic monorepo.

The corpus is `generate.py`'s (deterministic, written here, nothing downloaded or
run from a third party), regenerated in a temporary directory for each
measurement. Each run is `aak scan CORPUS --format json -o FILE` in a child
process, timed there from just before the scan to just after it (the imports are
not counted): CPU time with `time.process_time`, wall time with
`time.perf_counter`. The scan reads the committed feed snapshot
(`benchmarks.feed_snapshot.pinned_feeds`), so a feed refresh does not move the
findings, with an empty HOME, so no cached feed or user config is read.

Two modes: `data-flow` with the `[taint]` extra's tree-sitter grammars, and
`pattern` with tree-sitter made unimportable in the child, the fallback a plain
`pip install agent-audit-kit` runs. Peak memory is measured in a separate run per
mode with `tracemalloc` started before the scan (Python allocations, not the
process's RSS; tracemalloc slows the run, so it is never timed). The load average
is read before and after every run.

    python benchmarks/large_repo/run.py                # measure and print
    python benchmarks/large_repo/run.py --write        # measure, write results.json and RESULTS.md
    python benchmarks/large_repo/run.py --check        # RESULTS.md says what results.json holds (offline)
    python benchmarks/large_repo/run.py --render       # rewrite RESULTS.md from results.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
_REPO = _HERE.parents[1]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

from benchmarks.large_repo.generate import generate, manifest  # noqa: E402

RESULTS_JSON = _HERE / "results.json"
RESULTS_MD = _HERE / "RESULTS.md"
SCHEMA = "large-repo-bench-v1"
MODES = ("data-flow", "pattern")
DEFAULT_RUNS = 3

#: The child: block tree-sitter for `pattern`, import the CLI, then time one scan.
_CHILD = r"""
import json, sys, time
mode, corpus, out, traced = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
if mode == "pattern":
    for name in ("tree_sitter", "tree_sitter_typescript", "tree_sitter_java", "tree_sitter_kotlin",
                 "tree_sitter_c_sharp", "tree_sitter_go", "tree_sitter_rust", "tree_sitter_ruby", "tree_sitter_php"):
        sys.modules[name] = None
sys.path.insert(0, sys.argv[5])
from benchmarks.feed_snapshot import pinned_feeds
from agent_audit_kit.cli import cli
from agent_audit_kit.scanners import _taint
grammar = _taint.available("typescript")
args = ["scan", corpus, "--format", "json", "-o", out, "--fail-on", "none"]
with pinned_feeds():
    if traced:
        import tracemalloc
        tracemalloc.start()
    cpu, wall = time.process_time(), time.perf_counter()
    try:
        cli.main(args, standalone_mode=False)
    except SystemExit:
        pass
    cpu, wall = time.process_time() - cpu, time.perf_counter() - wall
    peak = tracemalloc.get_traced_memory()[1] if traced else 0
print(json.dumps({"cpu_s": cpu, "wall_s": wall, "peak_bytes": peak, "grammar": grammar}))
"""


def _load() -> list[float]:
    return [round(x, 2) for x in os.getloadavg()] if hasattr(os, "getloadavg") else []


def _uptime() -> str:
    try:
        return subprocess.run(["uptime"], capture_output=True, text=True, check=False, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _cpu_name() -> str:
    """The CPU's marketing name where the OS says it (macOS sysctl, Linux /proc/cpuinfo)."""
    try:
        if sys.platform == "darwin":
            done = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True,
                                  check=False, timeout=10)
            if done.stdout.strip():
                return done.stdout.strip()
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return platform.processor() or platform.machine()


def _machine() -> dict[str, Any]:
    from agent_audit_kit import __version__

    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": _cpu_name(),
        "cpus": os.cpu_count(),
        "python": platform.python_version(),
        "aak": __version__,
    }


def _child(mode: str, corpus: Path, out: Path, traced: bool) -> dict[str, Any]:
    env = {**os.environ, "PYTHONPATH": str(_REPO), "PYTHONHASHSEED": "0"}
    done = subprocess.run(
        [sys.executable, "-c", _CHILD, mode, str(corpus), str(out), "1" if traced else "0", str(_REPO)],
        capture_output=True, text=True, check=False, env=env, cwd=str(_REPO),
    )
    if done.returncode != 0:
        raise RuntimeError(f"the {mode} run failed:\n{done.stderr[-4000:]}")
    measured = json.loads(done.stdout.strip().splitlines()[-1])
    report = json.loads(out.read_text(encoding="utf-8"))
    summary = report["summary"]
    measured["files_scanned"] = summary["filesScanned"]
    measured["findings"] = summary["total"]
    return measured


def _mode(mode: str, runs: int, work: Path) -> dict[str, Any]:
    timed: list[dict[str, Any]] = []
    first: dict[str, Any] = {}
    for index in range(runs + 1):
        corpus = work / f"{mode}-{index}"
        generate(corpus)
        before = _load()
        measured = _child(mode, corpus, work / f"{mode}-{index}.json", traced=index == runs)
        after = _load()
        shutil.rmtree(corpus)
        if index == runs:
            first["peak_mib"] = round(measured["peak_bytes"] / 2**20, 1)
            continue
        first = first or measured
        timed.append({"cpu_s": round(measured["cpu_s"], 2), "wall_s": round(measured["wall_s"], 2),
                      "load_before": before, "load_after": after})
        print(f"{mode} run {index + 1}/{runs}: cpu {measured['cpu_s']:.1f} s, wall {measured['wall_s']:.1f} s, "
              f"load {before} -> {after}", file=sys.stderr)
    walls = [r["wall_s"] for r in timed]
    cpus = [r["cpu_s"] for r in timed]
    wall = statistics.median(walls)
    return {
        "grammar": bool(first["grammar"]),
        "runs": timed,
        "median_cpu_s": round(statistics.median(cpus), 2),
        "median_wall_s": round(wall, 2),
        "spread_wall_s": [min(walls), max(walls)],
        "spread_cpu_s": [min(cpus), max(cpus)],
        "files_scanned": first["files_scanned"],
        "findings": first["findings"],
        "files_per_s": round(first["files_scanned"] / wall, 1) if wall else 0.0,
        "peak_mib": first.get("peak_mib", 0.0),
    }


def measure(runs: int, work: Path) -> dict[str, Any]:
    """Every mode's runs, with the machine and its load."""
    started = _uptime()
    modes = {mode: _mode(mode, runs, work) for mode in MODES}
    return {
        "schema": SCHEMA,
        "measured": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "corpus": manifest(),
        "machine": _machine(),
        "uptime_before": started,
        "uptime_after": _uptime(),
        "modes": modes,
    }


def _spread(pair: list[float]) -> str:
    return f"{pair[0]:.1f} to {pair[1]:.1f} s"


def render(results: dict[str, Any]) -> str:
    """RESULTS.md, every figure read from `results`."""
    corpus = results["corpus"]
    machine = results["machine"]
    lines = [
        "# Large-repo timing",
        "",
        f"> Written by `benchmarks/large_repo/run.py --write` from `results.json` on {results['measured']}, "
        f"AAK {machine['aak']}. `make large-repo-bench-check` (and `tests/test_large_repo_bench.py`) fail when "
        "this page says anything `results.json` does not.",
        "",
        "## Result",
        "",
        "| Mode | Files scanned | Wall time, median | Wall time, spread | CPU time, median | Files per second "
        "| Peak traced memory | Findings |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for mode in MODES:
        row = results["modes"][mode]
        lines.append(
            f"| `{mode}` | {row['files_scanned']:,} | {row['median_wall_s']:.1f} s | {_spread(row['spread_wall_s'])} "
            f"| {row['median_cpu_s']:.1f} s | {row['files_per_s']:,.1f} | {row['peak_mib']:,.1f} MiB "
            f"| {row['findings']:,} |"
        )
    runs = len(results["modes"][MODES[0]]["runs"])
    lines += [
        "",
        f"Each mode ran {runs} times; the spread is the fastest and the slowest run. `data-flow` had "
        "the `[taint]` extra's tree-sitter grammars "
        f"({'loaded' if results['modes']['data-flow']['grammar'] else 'NOT loaded: this row is not data flow'}); "
        "`pattern` had tree-sitter made unimportable in the child, the fallback a plain install runs "
        f"({'NOT the fallback: a grammar loaded' if results['modes']['pattern']['grammar'] else 'confirmed'}).",
        "",
        "## Corpus",
        "",
        f"`benchmarks/large_repo/generate.py`: {corpus['packages']} packages, {corpus['files']:,} files, "
        f"{corpus['bytes']:,} bytes, SHA-256 `{corpus['sha256']}` over every path and text. Each package holds a "
        "`package.json`, an `.mcp.json` with two servers, a skill, a nested `.agent-audit-kit.yml` "
        f"({corpus['nestedConfigs']} in all, so config discovery is in the time), 50 TypeScript files (one in "
        "ten registering an MCP tool) and 20 Python MCP tools. It is synthetic: written by the generator, nothing "
        "downloaded, nothing third-party run. A real monorepo's mix of files differs, so read the figures as this "
        "corpus's, not as a promise for another tree.",
        "",
        "## Machine and load",
        "",
        "| | |",
        "| --- | --- |",
        f"| Platform | {machine['platform']} |",
        f"| CPU | {machine['processor']}, {machine['cpus']} logical CPUs |",
        f"| Python | {machine['python']} |",
        f"| `uptime` before | `{results['uptime_before']}` |",
        f"| `uptime` after | `{results['uptime_after']}` |",
        "",
        "Load average (1, 5 and 15 minutes) before and after each timed run:",
        "",
        "| Mode | Run | Wall | CPU | Load before | Load after |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for mode in MODES:
        for index, run in enumerate(results["modes"][mode]["runs"], 1):
            before = ", ".join(f"{x:.2f}" for x in run["load_before"])
            after = ", ".join(f"{x:.2f}" for x in run["load_after"])
            lines.append(f"| `{mode}` | {index} | {run['wall_s']:.1f} s | {run['cpu_s']:.1f} s | {before} | {after} |")
    lines += [
        "",
        "## Method",
        "",
        "Each run writes the corpus to a fresh temporary directory and runs `aak scan CORPUS --format json -o FILE "
        "--fail-on none` in a child process, timed inside the child from just before the scan to just after it, so "
        "the interpreter's start and the imports are not counted. The scan reads the committed feed snapshot "
        "(`benchmarks/feed_snapshot/`) with an empty HOME. CPU time is the child's `time.process_time`; wall time "
        "is `time.perf_counter`, which other work on the machine lengthens, hence the load columns. Peak memory "
        "comes from one more run per mode with `tracemalloc` on (the peak of Python's own allocations, not the "
        "process's resident size), which is not timed because tracing slows it.",
        "",
        "Reproduce: `make large-repo-bench` (it rewrites this page and `results.json`), then compare.",
        "",
    ]
    return "\n".join(lines)


def check() -> int:
    if not RESULTS_JSON.is_file() or not RESULTS_MD.is_file():
        print("large-repo-bench-check: results.json or RESULTS.md is missing", file=sys.stderr)
        return 1
    results = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
    if RESULTS_MD.read_text(encoding="utf-8") != render(results):
        print("large-repo-bench-check: RESULTS.md is not what results.json renders; run "
              "`python benchmarks/large_repo/run.py --render`", file=sys.stderr)
        return 1
    if results["corpus"] != manifest():
        print("large-repo-bench-check: results.json measured another corpus than generate.py writes; re-run "
              "`make large-repo-bench`", file=sys.stderr)
        return 1
    print("large-repo-bench-check: RESULTS.md matches results.json, and results.json the generator.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--write", action="store_true", help="measure, then write results.json and RESULTS.md")
    group.add_argument("--check", action="store_true", help="RESULTS.md matches results.json (offline)")
    group.add_argument("--render", action="store_true", help="rewrite RESULTS.md from results.json")
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS)
    parser.add_argument("--work", type=Path, default=None, help="where to write the corpus (default: a temp dir)")
    args = parser.parse_args(argv)
    if args.check:
        return check()
    if args.render:
        RESULTS_MD.write_text(render(json.loads(RESULTS_JSON.read_text(encoding="utf-8"))), encoding="utf-8")
        return 0
    if args.runs < 1:
        parser.error("--runs must be 1 or more")
    work = args.work or Path(tempfile.mkdtemp(prefix="aak-large-repo-"))
    work.mkdir(parents=True, exist_ok=True)
    try:
        results = measure(args.runs, work)
    finally:
        if args.work is None:
            shutil.rmtree(work, ignore_errors=True)
    text = json.dumps(results, indent=2) + "\n"
    if args.write:
        RESULTS_JSON.write_text(text, encoding="utf-8")
        RESULTS_MD.write_text(render(results), encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

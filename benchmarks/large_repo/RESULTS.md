# Large-repo timing

> Written by `benchmarks/large_repo/run.py --write` from `results.json` on 2026-12-25, AAK 0.7.16. `make large-repo-bench-check` (and `tests/test_large_repo_bench.py`) fail when this page says anything `results.json` does not.

## Result

| Mode | Files scanned | Wall time, median | Wall time, spread | CPU time, median | Files per second | Peak traced memory | Findings |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `data-flow` | 14,804 | 56.3 s | 54.9 to 56.7 s | 56.0 s | 263.0 | 110.6 MiB | 1,808 |
| `pattern` | 14,804 | 55.4 s | 54.5 to 56.0 s | 55.2 s | 267.2 | 110.5 MiB | 1,808 |

Each mode ran 3 times; the spread is the fastest and the slowest run. `data-flow` had the `[taint]` extra's tree-sitter grammars (loaded); `pattern` had tree-sitter made unimportable in the child, the fallback a plain install runs (confirmed).

## Corpus

`benchmarks/large_repo/generate.py`: 200 packages, 14,804 files, 8,341,794 bytes, SHA-256 `3d6abc245e5f3cd516a5bf8185a7baf63d92ac80341ba92917e0fee6e8792e26` over every path and text. Each package holds a `package.json`, an `.mcp.json` with two servers, a skill, a nested `.agent-audit-kit.yml` (200 in all, so config discovery is in the time), 50 TypeScript files (one in ten registering an MCP tool) and 20 Python MCP tools. It is synthetic: written by the generator, nothing downloaded, nothing third-party run. A real monorepo's mix of files differs, so read the figures as this corpus's, not as a promise for another tree.

## Machine and load

| | |
| --- | --- |
| Platform | macOS-27.3-arm64-arm-64bit |
| CPU | Apple M4, 10 logical CPUs |
| Python | 3.12.7 |
| `uptime` before | `20:18  up 6 days,  6:32, 5 users, load averages: 2.42 2.16 2.38` |
| `uptime` after | `20:28  up 6 days,  6:42, 5 users, load averages: 3.39 2.96 2.68` |

Load average (1, 5 and 15 minutes) before and after each timed run:

| Mode | Run | Wall | CPU | Load before | Load after |
| --- | --- | --- | --- | --- | --- |
| `data-flow` | 1 | 56.7 s | 56.2 s | 2.42, 2.16, 2.38 | 2.91, 2.34, 2.43 |
| `data-flow` | 2 | 56.3 s | 56.0 s | 2.91, 2.34, 2.43 | 2.79, 2.40, 2.44 |
| `data-flow` | 3 | 54.9 s | 54.6 s | 2.81, 2.41, 2.45 | 2.80, 2.48, 2.47 |
| `pattern` | 1 | 54.5 s | 54.2 s | 2.69, 2.57, 2.51 | 2.40, 2.51, 2.49 |
| `pattern` | 2 | 56.0 s | 55.7 s | 2.37, 2.51, 2.48 | 2.84, 2.58, 2.51 |
| `pattern` | 3 | 55.4 s | 55.2 s | 2.84, 2.58, 2.51 | 3.01, 2.68, 2.55 |

## Method

Each run writes the corpus to a fresh temporary directory and runs `aak scan CORPUS --format json -o FILE --fail-on none` in a child process, timed inside the child from just before the scan to just after it, so the interpreter's start and the imports are not counted. The scan reads the committed feed snapshot (`benchmarks/feed_snapshot/`) with an empty HOME. CPU time is the child's `time.process_time`; wall time is `time.perf_counter`, which other work on the machine lengthens, hence the load columns. Peak memory comes from one more run per mode with `tracemalloc` on (the peak of Python's own allocations, not the process's resident size), which is not timed because tracing slows it.

Reproduce: `make large-repo-bench` (it rewrites this page and `results.json`), then compare.

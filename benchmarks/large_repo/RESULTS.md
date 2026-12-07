# Large-repo timing

> Written by `benchmarks/large_repo/run.py --write` from `results.json` on 2026-12-07, AAK 0.6.39. `make large-repo-bench-check` (and `tests/test_large_repo_bench.py`) fail when this page says anything `results.json` does not.

## Result

| Mode | Files scanned | Wall time, median | Wall time, spread | CPU time, median | Files per second | Peak traced memory | Findings |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `data-flow` | 14,804 | 82.0 s | 82.0 to 82.8 s | 81.9 s | 180.5 | 49.1 MiB | 1,808 |
| `pattern` | 14,804 | 82.3 s | 82.1 to 82.5 s | 82.1 s | 179.9 | 49.0 MiB | 1,808 |

Each mode ran 3 times; the spread is the fastest and the slowest run. `data-flow` had the `[taint]` extra's tree-sitter grammars (loaded); `pattern` had tree-sitter made unimportable in the child, the fallback a plain install runs (confirmed).

## Corpus

`benchmarks/large_repo/generate.py`: 200 packages, 14,804 files, 8,341,794 bytes, SHA-256 `3d6abc245e5f3cd516a5bf8185a7baf63d92ac80341ba92917e0fee6e8792e26` over every path and text. Each package holds a `package.json`, an `.mcp.json` with two servers, a skill, a nested `.agent-audit-kit.yml` (200 in all, so config discovery is in the time), 50 TypeScript files (one in ten registering an MCP tool) and 20 Python MCP tools. It is synthetic: written by the generator, nothing downloaded, nothing third-party run. A real monorepo's mix of files differs, so read the figures as this corpus's, not as a promise for another tree.

## Machine and load

| | |
| --- | --- |
| Platform | macOS-27.2.1-arm64-arm-64bit |
| CPU | Apple M4, 10 logical CPUs |
| Python | 3.12.7 |
| `uptime` before | `8:26  up 13:39, 7 users, load averages: 1.39 2.44 3.04` |
| `uptime` after | `8:42  up 13:56, 7 users, load averages: 1.81 1.91 2.26` |

Load average (1, 5 and 15 minutes) before and after each timed run:

| Mode | Run | Wall | CPU | Load before | Load after |
| --- | --- | --- | --- | --- | --- |
| `data-flow` | 1 | 82.8 s | 82.3 s | 1.39, 2.44, 3.04 | 2.03, 2.42, 2.98 |
| `data-flow` | 2 | 82.0 s | 81.8 s | 2.03, 2.42, 2.98 | 2.11, 2.33, 2.89 |
| `data-flow` | 3 | 82.0 s | 81.9 s | 2.11, 2.33, 2.89 | 1.77, 2.16, 2.77 |
| `pattern` | 1 | 82.5 s | 82.3 s | 2.16, 2.07, 2.56 | 1.86, 1.99, 2.49 |
| `pattern` | 2 | 82.1 s | 81.8 s | 1.86, 1.99, 2.49 | 1.93, 2.02, 2.45 |
| `pattern` | 3 | 82.3 s | 82.1 s | 1.93, 2.02, 2.45 | 1.99, 2.02, 2.41 |

## Method

Each run writes the corpus to a fresh temporary directory and runs `aak scan CORPUS --format json -o FILE --fail-on none` in a child process, timed inside the child from just before the scan to just after it, so the interpreter's start and the imports are not counted. The scan reads the committed feed snapshot (`benchmarks/feed_snapshot/`) with an empty HOME. CPU time is the child's `time.process_time`; wall time is `time.perf_counter`, which other work on the machine lengthens, hence the load columns. Peak memory comes from one more run per mode with `tracemalloc` on (the peak of Python's own allocations, not the process's resident size), which is not timed because tracing slows it.

Reproduce: `make large-repo-bench` (it rewrites this page and `results.json`), then compare.

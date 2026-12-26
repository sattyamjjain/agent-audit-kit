# AgentAuditKit Benchmark Dataset

This directory contains tooling to benchmark AgentAuditKit against real-world
MCP configuration files found on public GitHub repositories.

## Purpose

1. **Prove the scanner works at scale** by running it against hundreds of
   publicly available `.mcp.json` files.
2. **Generate aggregate statistics** on the security posture of the MCP
   ecosystem: how many configs contain hardcoded secrets, missing auth,
   shell injection vectors, and other common misconfigurations.
3. **Provide sample configs** that exercise every major rule category so
   developers can verify scanner behaviour without network access.

## Published measurements

Each folder below measures one thing and keeps its receipt: a harness, a
`results.json` (or a generated page) and a RESULTS.md. Quote a figure from its
RESULTS.md. This page repeats only the headlines, and
`tests/test_benchmarks_readme.py` fails when a number in one of them is not a
figure its own results file holds.

<!-- benchmark-headlines:start -->
- [Benign-slice false positives](false_positive/RESULTS.md): on a 534-config
  benign slice of public MCP servers, run 2026-12-26, AAK raises 0 HIGH/CRITICAL
  findings, so there is nothing to judge and no false-positive rate. Its one
  finding until then, hand-judged a true positive, is INFO now that the no-credential
  rule reports at INFO from the config alone.
- [Instruction-file slice](false_positive/instruction_files/RESULTS.md): 887
  repositories and 1,413 instruction files, 29 HIGH/CRITICAL findings on 15 of
  the repositories. There is no false-positive rate yet: the verdicts are
  pending, and the page states none until they are in.
- [MCPTox recall, post-tuning](mcptox/RESULTS.md): AAK's rules raise a finding
  on 926 / 1,348 poisoned MCP tools, 68.7% [66.2%, 71.1%], and on 63 / 353
  clean tools of the same servers, 17.8% [14.2%, 22.2%]. Rules were changed
  after their authors had looked at MCPTox, so this is not a held-out number.
  The first, untuned run (2026-10-12) stays in the page's History.
- [Determinism](determinism/RESULTS.md): 20 of 20 runs over a 7-file corpus
  give 1 finding-set digest.
<!-- benchmark-headlines:end -->

Other measurements, each with its own page:
[AAK-MCP-001's wire probe](aak_mcp_001/RESULTS.md),
[post-quantum readiness precision](pq_readiness/RESULTS.md),
[large-repo timing](large_repo/RESULTS.md), the held rules' samples that
wait on hand verdicts, [other clients' hook files](hook_files/RESULTS.md) and
[code-flow arms for new languages](taint_polyglot/RESULTS.md), and
[settings helpers](settings_helpers/RESULTS.md), whose verdicts are AI-rated.

Two measurements have a model in the loop and are published separately: the
[`--llm-scan` evaluation](llm_scan_eval/RESULTS.md), and the
[CVE pre-screen backtest](cve_prescreen/RESULTS.md), which scores a candidate
disposition for each `cve-response` issue (`claude -p` on the subscription,
retrieval from NVD, GHSA and OSV) against what the maintainer decided in
`CHANGELOG.cves.md`. Neither is offline or deterministic.

## Quick Start

```bash
# Run against the bundled sample configs (no network required)
bash benchmarks/run_benchmark.sh

# Crawl GitHub for public .mcp.json files and benchmark them
python benchmarks/crawler.py --limit 50 --output benchmarks/results.json
```

## Directory Layout

```
benchmarks/
  crawler.py            # GitHub Search API crawler + benchmark runner
  run_benchmark.sh      # Shell script for local sample benchmarks
  sample_configs/       # Hand-crafted configs covering all rule categories
    sample_01_clean.json
    sample_02_secrets.json
    sample_03_no_auth.json
    sample_04_shell_injection.json
    sample_05_mixed.json
  false_positive/       # Benign-slice FP benchmark; instruction_files/ inside it
  mcptox/               # MCPTox recall harness (corpus fetched, never committed)
  determinism/          # Determinism benchmark
  feed_snapshot/        # Frozen advisory feeds every harness reads
  shootout/             # mcp-scanner-shootout adapter and pre-registered flag rules
  cve_prescreen/        # CVE pre-screen and its backtest (model in the loop)
  data/                 # Downloaded configs from GitHub (git-ignored)
  results.json          # Aggregate benchmark output (git-ignored)
```

## Notes

- The crawler reads GitHub's code search API, which refuses unauthenticated
  calls: set the `GITHUB_TOKEN` environment variable. Code search allows 10
  authenticated requests a minute; when GitHub answers with a rate limit, the
  crawler waits, at most 90 seconds at a time.
- Downloaded configs are stored in `benchmarks/data/` which is git-ignored.
- No external Python dependencies are required; the crawler uses only the
  standard library (`urllib`, `json`, `argparse`).

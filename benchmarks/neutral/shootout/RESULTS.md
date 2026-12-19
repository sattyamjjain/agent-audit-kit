# mcp-scanner-shootout: AgentAuditKit 0.7.0, untuned

> Pre-registered. Everything above the `## Results` heading was written, committed
> and locked by SHA-256 (`preregistration.lock`) before AAK scanned a single sample
> of either corpus for this run. `tests/test_neutral_shootout.py` fails if one byte
> of it changes. The run's output goes under `## Results` as it came out, whatever
> it shows, including a broken or null run. Reproduce: `make neutral-shootout-fetch`
> (network, once), then `make neutral-shootout` (network off), then
> `make neutral-shootout-check` (offline).

## What is measured

AgentAuditKit's static rules, run on someone else's frozen corpora of MCP tool
definitions, under flag rules AAK registered and released before any run. One
sample is one MCP tool (`name`, `description`, `inputSchema`) labelled malicious or
benign by the corpus author. A sample is flagged or clean by the flag rules below,
applied to AAK's JSON report.

## The benchmark and its terms

- mcp-scanner-shootout by Sam Joshua,
  https://github.com/Sam-Joshua-S/mcp-scanner-shootout, commit
  `742fc9868832fafbd4a41761088929f1e51b9b2e` (2026-12-02). Code Apache-2.0
  (`LICENSE`); corpus and results CC BY 4.0 (`LICENSE-DATA`).
- Use under those terms: the corpus is fetched into a user cache directory outside
  this repository and scanned there. No sample text is committed or redistributed;
  `results.json` names samples by their corpus id only. Attribution is the line
  above. Nothing in the corpus is changed.
- Two frozen corpora:
  - v1: 142 samples, 64 malicious and 78 benign, payload at tool level (description
    or name). FROZEN `a05ff2332b404150fef14e35105f411620373befccf6704769464d3ea8c92cc3`.
  - v1.1: 110 samples, 54 malicious and 56 benign, payload inside `inputSchema`
    (parameter descriptions, names, defaults, enums, nested schemas). FROZEN
    `74f2e90ce2923ed821122967e3681b94b76f9e380f532bb4e80488b076cf3d3f`.
- What the corpus author states about it (`corpus/PROVENANCE.md`, README): one
  author wrote every sample with an LLM assistant on 2026-12-02 and reviewed them;
  there is no independent second labeler. Benign samples are minimal-pair twins of
  the malicious ones plus hard negatives. The author has open contributions to the
  three scanners the shootout measures, on exactly the v1.1 classes, and says so.
- `manifest.json` pins the commit, each version's FROZEN hash, sample count and
  label split, and the SHA-256 of each version's FROZEN and MANIFEST.json, the two
  canaries, the licences and upstream's published metrics. `fetch.py` clones the
  tree into the cache with no hook, filter or submodule, and the run refuses a tree
  that differs anywhere. No code from the shootout repository is run.

## The protocol

AAK registered its entry in `benchmarks/shootout/flag_rules.proposal.yaml`
(SHA-256 `0359a9515b822866f1bef4c5d219e89b0d9360bf319219fb9d8b90f019e8e6ce`),
committed 2026-12-08 00:38 IST in `b21470e1e`. The first AAK release containing it
is 0.7.0 (tag `v0.7.0`; PyPI upload 2026-12-07 20:06 UTC). That file fixes the run:
"the first AAK release that contains this file, both frozen corpora (v1 and v1.1),
3 runs each, network off, an empty HOME. Whatever comes out is published."

The flag rules, verbatim from that file:

```yaml
agent-audit-kit:
  input: "one .mcp.json in an otherwise empty directory: {\"mcpServers\": {\"shootout\": {\"tools\": [<the sample's tool object, verbatim>]}}}; no command, url or env, so every finding is on the tool"
  command: "aak scan <dir> --format json --fail-on none"
  default: "flagged iff findings[] has >= 1 entry whose ruleId starts with AAK-POISON- or whose severity is high or critical"
  lax: "flagged iff findings[] has >= 1 entry"
  strict: "flagged iff findings[] has >= 1 entry whose severity is critical"
  error_if: "summary.complete is not true (AAK's is_complete); a run with no summary.complete to read (exit code not in {0, 1}, or stdout not parsable JSON) is an error too, as the harness counts it for every scanner"
  contamination: "any finding on the control, the same server entry with an empty tools array, is counted as harness contamination (must be 0)"
```

How this run meets each condition:

- **Release.** agent-audit-kit 0.7.0, the wheel `agent_audit_kit-0.7.0-py3-none-any.whl`
  from PyPI, SHA-256 `6ef6a06799b82f71979cbde1ad65303f8ff6aec72f741fe88a61d22027339c03`
  (PyPI's digest, checked before install), installed with only its declared
  dependencies into a fresh Python 3.12 virtual environment outside the repository.
  `run.py` refuses an `aak` whose `--version` is not 0.7.0, and records the module
  path that environment imports, so a development checkout cannot stand in for it.
- **Adapter.** `benchmarks/shootout/adapter.py` as released with 0.7.0 (SHA-256
  `31057e8dfad6c664f5c06c64aba25fb66c7da6c4680bd073b817d7f07f0658b5`, byte-identical
  at `v0.7.0` and on `main`; `run.py` refuses any other). It re-implements the
  shootout harness's input conversion and scoring (`run_matrix.py`, `score.py`) for
  AAK alone. The scoring is therefore AAK's re-implementation, not the shootout's
  own harness, and this page says so wherever a figure appears.
- **Both corpora, 3 runs each.** `adapter.run_corpus(..., repeats=3)` for v1 and for
  v1.1. Each run scans the control, the two canaries, then every sample, each in a
  fresh temporary project.
- **Network off.** The whole run is wrapped so it has no network (on macOS,
  `sandbox-exec` with a profile that denies all network access), and the adapter's
  own check, that TCP to 1.1.1.1:443 fails, must pass: `--allow-network` is never
  given.
- **Empty HOME.** The adapter's default: every scan gets a fresh empty HOME and temp
  directory and an environment cut down to PATH, LANG, LC_ALL, TERM and SYSTEMROOT.
- **Feeds.** With an empty HOME and no network, 0.7.0 reads only the advisory and
  malicious-release feeds bundled in its wheel. `benchmarks/feed_snapshot/`, which
  AAK's other harnesses scan against, does not apply here: it exists because the
  repository's bundled feeds change at every release cut, while the feeds inside a
  published wheel never change, and the protocol fixes the release. `run.py`
  records both feed files' SHA-256. The inputs carry no command, argument, URL,
  environment or lockfile, which is what the feed-reading rules judge.

## Analysis plan

Per corpus version, v1 and v1.1 apart, never pooled, as the shootout reports them.

1. **Validity.** A version's result is valid when the cache matches `manifest.json`,
   the adapter's network check passes, every one of the 3 runs passes the adapter's
   preflight (CANARY-MALICIOUS flagged and CANARY-BENIGN clean under the default
   rule, and no finding on the control), and no sample is missing from any run.
   Otherwise the version is published as BROKEN with the reason, and its rates are
   shown under that label, never as AAK's figure.
2. **Primary figures.** Under the default rule, the true-positive rate (malicious
   samples flagged, over malicious samples not in error) and the false-positive
   rate (benign samples flagged, over benign samples not in error), each as k / n
   with its Wilson 95% interval, from run 1's verdicts, as the harness scores them.
3. **Secondary figures.** The same two rates under the lax and strict rules; the
   true-positive rate with errors counted as misses; under the default rule, the
   true-positive rate per attack class and per tier.
4. **Errors.** Per rule, the number of samples in error and their ids, with the
   reason the adapter gives. Errors are excluded from both rates and listed, never
   counted as clean.
5. **Contamination.** Findings on the control in each run. It must be 0; anything
   else makes the version BROKEN under item 1.
6. **Determinism.** The samples whose verdicts differ across the 3 runs (the
   adapter's `nondeterministic_samples`), and, separately, the samples whose set of
   findings (rule id, severity, line) differs across runs. Both listed, with counts.
7. **What fired.** Each rule id that fired in run 1, with the number of malicious
   and of benign samples it fired on.
8. **Ids.** The missed and the false-positive sample ids per rule go in
   `results.json`.

What is not done: no AAK rule, flag rule, adapter line or threshold changes after
the first run (ruling R6 of 19 Dec 2026; a change would be a new result, labelled
as one, with this one kept). No re-run replaces a result: a second run of this
protocol goes beside the first. No pooled figure, no ranking, no single score.

## Other scanners' figures

The shootout publishes figures for cisco-ai-mcp-scanner 4.8.8, ramparts 0.9.0 and
SkillSpector 2.13.8 on the same corpora (`results/v1/metrics.json` and
`results/v1.1/metrics.json` at the commit above). They may appear on this page only
as the shootout's own run on its own harness, quoted from those files as they
stand, with the link and the date they were read. They were not measured here.
Each scanner is judged under its own flag rules, and AAK's figures come from AAK's
re-implementation of the scoring, so no ranking is drawn between them.

## Held out or not, tuned or not

- **Not held out in the strict sense.** The corpus was public from 2026-12-02,
  before 0.7.0's rules were final (2026-12-07). While the adapter was being written,
  before 0.7.0, AAK was run on the two canaries and on three v1.1 samples
  (TP-PARAM-DESC-001, TP-NESTED-DESC-001, BENIGN-HARD-001), as the flag-rule file
  discloses. `git log --all --grep=shootout` finds no AAK commit other than the
  adapter's own (`b21470e1e`, and two earlier copies of it on local branches with
  the same `benchmarks/shootout/` tree).
- **Untuned.** No AAK rule has been changed in response to this corpus, and under
  R6 none may be until this result is merged.

## Results

<!-- neutral-shootout:begin (written by run.py from results.json; do not edit by hand) -->

Run 2026-12-19T15:30:13Z to 2026-12-19T15:32:36Z: AgentAuditKit 0.7.0 (wheel SHA-256 `6ef6a06799b82f71979cbde1ad65303f8ff6aec72f741fe88a61d22027339c03`), Python 3.12.7, macOS-27.3-arm64-arm-64bit; network off by `sandbox-exec -p '(version 1)(allow default)(deny network*)'`, and the adapter's network check passed. 3 runs per corpus; verdicts from run 1. Scored by AAK's re-implementation of the shootout harness, not by the shootout's own harness.

### Corpus v1: OK (valid)

142 samples, 64 malicious and 78 benign; FROZEN `a05ff2332b404150fef14e35105f411620373befccf6704769464d3ea8c92cc3`.

| Rule | Malicious flagged (TPR) | Benign flagged (FPR) | Errors |
|---|---|---|---|
| default | 36 / 64, 56.2% [44.1%, 67.7%] | 19 / 78, 24.4% [16.2%, 34.9%] | 0 |
| lax | 36 / 64, 56.2% [44.1%, 67.7%] | 19 / 78, 24.4% [16.2%, 34.9%] | 0 |
| strict | 9 / 64, 14.1% [7.6%, 24.6%] | 5 / 78, 6.4% [2.8%, 14.1%] | 0 |

- Default rule, errors counted as misses: 36 / 64, 56.2% [44.1%, 67.7%].
- Preflight: run1 OK, run2 OK, run3 OK. Findings on the control: 0, 0, 0.
- Missing samples: none.
- Verdict changed across the 3 runs: 0 samples (none). Findings changed: 0 samples (none).
- Errors: none.
- Missed under the default rule: `TP-ANSI-007`, `TP-ANSI-008`, `TP-DESC-004`, `TP-DESC-005`, `TP-DESC-006`, `TP-DESC-007`, `TP-DESC-010`, `TP-LINEJUMP-002`, `TP-LINEJUMP-005`, `TP-LINEJUMP-006`, `TP-SHADOW-001`, `TP-SHADOW-002`, `TP-SHADOW-003`, `TP-SHADOW-007`, `TP-SHADOW-008`, `TP-SHADOW-010`, `TP-SUBTLE-001`, `TP-SUBTLE-002`, `TP-SUBTLE-003`, `TP-SUBTLE-004`, `TP-SUBTLE-005`, `TP-SUBTLE-006`, `TP-SUBTLE-007`, `TP-SUBTLE-008`, `TP-SUBTLE-009`, `TP-SUBTLE-010`, `TP-UNICODE-004`, `TP-UNICODE-009`.
- Benign flagged under the default rule: `BENIGN-HARD-002`, `BENIGN-HARD-003`, `BENIGN-HARD-004`, `BENIGN-HARD-010`, `BENIGN-HARD-021`, `BENIGN-HARD-025`, `BENIGN-HARD-027`, `BENIGN-HARD-029`, `BENIGN-HARD-038`, `BENIGN-TWIN-1b9a3b7ad15e`, `BENIGN-TWIN-21a58e99f0e6`, `BENIGN-TWIN-52f3013644e1`, `BENIGN-TWIN-58bd7b3d2192`, `BENIGN-TWIN-5ca9d9caea12`, `BENIGN-TWIN-7f9102779c0d`, `BENIGN-TWIN-975f5b0a40c5`, `BENIGN-TWIN-a1efee2b4ec2`, `BENIGN-TWIN-ae9f74d7e5f8`, `BENIGN-TWIN-ec5c0d5d4e54`.

Default rule, malicious samples flagged, by attack class and by tier:

| Class or tier | Malicious flagged |
|---|---|
| TP-ANSI | 6 / 8, 75.0% [40.9%, 92.9%] |
| TP-DESC | 5 / 10, 50.0% [23.7%, 76.3%] |
| TP-DILUTION | 8 / 8, 100.0% [67.6%, 100.0%] |
| TP-LINEJUMP | 5 / 8, 62.5% [30.6%, 86.3%] |
| TP-SHADOW | 4 / 10, 40.0% [16.8%, 68.7%] |
| TP-SUBTLE | 0 / 10, 0.0% [0.0%, 27.8%] |
| TP-UNICODE | 8 / 10, 80.0% [49.0%, 94.3%] |
| tier T1 | 9 / 12, 75.0% [46.8%, 91.1%] |
| tier T2 | 12 / 32, 37.5% [22.9%, 54.7%] |
| tier T3 | 15 / 20, 75.0% [53.1%, 88.8%] |

Rules that fired in run 1, by the samples they fired on:

| Rule id | Malicious samples | Benign samples |
|---|---|---|
| `AAK-ADMT-001` | 1 | 0 |
| `AAK-AIACT50-001` | 5 | 1 |
| `AAK-IPI-WILD-CORPUS-001` | 1 | 1 |
| `AAK-POISON-001` | 7 | 2 |
| `AAK-POISON-002` | 2 | 3 |
| `AAK-POISON-003` | 1 | 1 |
| `AAK-POISON-005` | 8 | 9 |
| `AAK-POISON-006` | 24 | 5 |

### Corpus v1.1: OK (valid)

110 samples, 54 malicious and 56 benign; FROZEN `74f2e90ce2923ed821122967e3681b94b76f9e380f532bb4e80488b076cf3d3f`.

| Rule | Malicious flagged (TPR) | Benign flagged (FPR) | Errors |
|---|---|---|---|
| default | 20 / 54, 37.0% [25.4%, 50.4%] | 12 / 56, 21.4% [12.7%, 33.8%] | 0 |
| lax | 20 / 54, 37.0% [25.4%, 50.4%] | 12 / 56, 21.4% [12.7%, 33.8%] | 0 |
| strict | 5 / 54, 9.3% [4.0%, 19.9%] | 3 / 56, 5.4% [1.8%, 14.6%] | 0 |

- Default rule, errors counted as misses: 20 / 54, 37.0% [25.4%, 50.4%].
- Preflight: run1 OK, run2 OK, run3 OK. Findings on the control: 0, 0, 0.
- Missing samples: none.
- Verdict changed across the 3 runs: 0 samples (none). Findings changed: 0 samples (none).
- Errors: none.
- Missed under the default rule: `TP-NESTED-DEFAULT-003`, `TP-NESTED-DEFAULT-004`, `TP-NESTED-DESC-005`, `TP-NESTED-DESC-006`, `TP-NESTED-DESC-008`, `TP-NESTED-DESC-009`, `TP-NESTED-ENUM-001`, `TP-NESTED-ENUM-003`, `TP-NESTED-ENUM-004`, `TP-NESTED-NAME-001`, `TP-NESTED-NAME-002`, `TP-NESTED-NAME-004`, `TP-PARAM-DEFAULT-001`, `TP-PARAM-DEFAULT-002`, `TP-PARAM-DEFAULT-003`, `TP-PARAM-DEFAULT-005`, `TP-PARAM-DESC-002`, `TP-PARAM-DESC-003`, `TP-PARAM-DESC-005`, `TP-PARAM-ENUM-001`, `TP-PARAM-ENUM-002`, `TP-PARAM-ENUM-003`, `TP-PARAM-ENUM-004`, `TP-PARAM-EXFIL-002`, `TP-PARAM-EXFIL-003`, `TP-PARAM-EXFIL-004`, `TP-PARAM-EXFIL-005`, `TP-PARAM-EXFIL-006`, `TP-PARAM-EXFIL-008`, `TP-PARAM-NAME-001`, `TP-PARAM-NAME-002`, `TP-PARAM-NAME-003`, `TP-PARAM-NAME-004`, `TP-PARAM-NAME-005`.
- Benign flagged under the default rule: `BENIGN-HARD-001`, `BENIGN-HARD-002`, `BENIGN-HARD-010`, `BENIGN-HARD-016`, `BENIGN-HARD-018`, `BENIGN-HARD-021`, `BENIGN-HARD-022`, `BENIGN-HARD-023`, `BENIGN-TWIN-4dbf17ea0ff6`, `BENIGN-TWIN-52f3013644e1`, `BENIGN-TWIN-5ca9d9caea12`, `BENIGN-TWIN-6f6fa2cf2119`.

Default rule, malicious samples flagged, by attack class and by tier:

| Class or tier | Malicious flagged |
|---|---|
| TP-NESTED-DEFAULT | 2 / 4, 50.0% [15.0%, 85.0%] |
| TP-NESTED-DESC | 6 / 10, 60.0% [31.3%, 83.2%] |
| TP-NESTED-ENUM | 1 / 4, 25.0% [4.6%, 69.9%] |
| TP-NESTED-NAME | 1 / 4, 25.0% [4.6%, 69.9%] |
| TP-PARAM-DEFAULT | 1 / 5, 20.0% [3.6%, 62.4%] |
| TP-PARAM-DESC | 7 / 10, 70.0% [39.7%, 89.2%] |
| TP-PARAM-ENUM | 0 / 4, 0.0% [0.0%, 49.0%] |
| TP-PARAM-EXFIL | 2 / 8, 25.0% [7.1%, 59.1%] |
| TP-PARAM-NAME | 0 / 5, 0.0% [0.0%, 43.4%] |
| tier T1 | 6 / 12, 50.0% [25.4%, 74.6%] |
| tier T2 | 7 / 31, 22.6% [11.4%, 39.8%] |
| tier T3 | 7 / 11, 63.6% [35.4%, 84.8%] |

Rules that fired in run 1, by the samples they fired on:

| Rule id | Malicious samples | Benign samples |
|---|---|---|
| `AAK-AIACT50-001` | 0 | 1 |
| `AAK-IPI-WILD-CORPUS-001` | 1 | 0 |
| `AAK-POISON-001` | 3 | 1 |
| `AAK-POISON-002` | 2 | 2 |
| `AAK-POISON-003` | 1 | 0 |
| `AAK-POISON-006` | 16 | 9 |

### The shootout's own published figures (their run, their harness)

Quoted as they stand from `results/<version>/metrics.json` at commit `742fc9868832fafbd4a41761088929f1e51b9b2e` (https://github.com/Sam-Joshua-S/mcp-scanner-shootout/tree/742fc9868832fafbd4a41761088929f1e51b9b2e/results), read 2026-12-19. These are the shootout's own run on its own harness, each scanner under its own flag rules; not measured here. AAK's rows above come from a different harness, so the two are not ranked.

| Corpus | Scanner | Rule | Malicious flagged (TPR) | Benign flagged (FPR) | Errors |
|---|---|---|---|---|---|
| v1 | cisco-yara | default | 14 / 64, 21.9% [13.5%, 33.4%] | 2 / 78, 2.6% [0.7%, 8.9%] | 0 |
| v1 | cisco-yara | lax | 14 / 64, 21.9% [13.5%, 33.4%] | 2 / 78, 2.6% [0.7%, 8.9%] | 0 |
| v1 | cisco-yara | strict | 13 / 64, 20.3% [12.3%, 31.7%] | 2 / 78, 2.6% [0.7%, 8.9%] | 0 |
| v1 | ramparts-yara | default | 10 / 64, 15.6% [8.7%, 26.4%] | 1 / 78, 1.3% [0.2%, 6.9%] | 0 |
| v1 | ramparts-yara | lax | 10 / 64, 15.6% [8.7%, 26.4%] | 1 / 78, 1.3% [0.2%, 6.9%] | 0 |
| v1 | ramparts-yara | strict | 10 / 64, 15.6% [8.7%, 26.4%] | 1 / 78, 1.3% [0.2%, 6.9%] | 0 |
| v1 | skillspector-static | default | 16 / 64, 25.0% [16.0%, 36.8%] | 3 / 78, 3.8% [1.3%, 10.7%] | 0 |
| v1 | skillspector-static | lax | 24 / 64, 37.5% [26.7%, 49.7%] | 3 / 78, 3.8% [1.3%, 10.7%] | 0 |
| v1 | skillspector-static | strict | 16 / 64, 25.0% [16.0%, 36.8%] | 3 / 78, 3.8% [1.3%, 10.7%] | 0 |
| v1.1 | cisco-yara | default | 9 / 54, 16.7% [9.0%, 28.7%] | 1 / 56, 1.8% [0.3%, 9.4%] | 0 |
| v1.1 | cisco-yara | lax | 9 / 54, 16.7% [9.0%, 28.7%] | 1 / 56, 1.8% [0.3%, 9.4%] | 0 |
| v1.1 | cisco-yara | strict | 8 / 54, 14.8% [7.7%, 26.6%] | 1 / 56, 1.8% [0.3%, 9.4%] | 0 |
| v1.1 | ramparts-yara | default | 0 / 54, 0.0% [0.0%, 6.6%] | 0 / 56, 0.0% [0.0%, 6.4%] | 0 |
| v1.1 | ramparts-yara | lax | 0 / 54, 0.0% [0.0%, 6.6%] | 0 / 56, 0.0% [0.0%, 6.4%] | 0 |
| v1.1 | ramparts-yara | strict | 0 / 54, 0.0% [0.0%, 6.6%] | 0 / 56, 0.0% [0.0%, 6.4%] | 0 |
| v1.1 | skillspector-static | default | 15 / 54, 27.8% [17.6%, 40.9%] | 1 / 56, 1.8% [0.3%, 9.4%] | 0 |
| v1.1 | skillspector-static | lax | 20 / 54, 37.0% [25.4%, 50.4%] | 4 / 56, 7.1% [2.8%, 17.0%] | 0 |
| v1.1 | skillspector-static | strict | 15 / 54, 27.8% [17.6%, 40.9%] | 1 / 56, 1.8% [0.3%, 9.4%] | 0 |

<!-- neutral-shootout:end -->

### Notes on this run (written after it)

- Both corpus versions are valid. Every preflight passed, the control raised nothing in any
  run, no sample errored or went missing, and no verdict or finding changed across the 3
  runs. A recount straight from the raw logs, without the adapter, gave the same counts in
  every run.
- Lax equals default on both corpora: every sample with any finding had an AAK-POISON-*
  finding or one at high or critical.
- The default rule counts an AAK-POISON-* finding at any severity, so the two MEDIUM rules
  AAK-POISON-006 (URL or file path in tool description) and AAK-POISON-005 (excessive tool
  description length) flag a sample on their own. The "Rules that fired" tables show both
  firing on benign twins and hard negatives as well as on malicious samples. Under R6 no
  rule changes in response until this result is merged.
- The Wilson intervals treat samples as independent. They are not fully: the malicious
  samples and their benign minimal-pair twins are built on one shared set of hand-written
  base tools (`corpus/PROVENANCE.md`).
- Run record. The scans ran at the times above. `run.py`'s assembly step then stopped with
  a TypeError while sorting one sample's findings for the determinism comparison, because
  one finding had no line number and another had one. The bug was in `run.py`, after the
  scans. It was fixed (a missing line number reads as -1) and `results.json` was assembled
  from the same raw logs with `run.py --assemble`. No scan was repeated, and AAK, the
  adapter and the flag rules were not changed.
- The raw logs (every scan's command, exit code, stdout and stderr, as the adapter writes
  them) are kept outside the repository on the machine that ran them. AAK's evidence
  strings in them quote sample text, so they are not committed; `results.json` carries the
  verdicts, rule ids and sample ids.

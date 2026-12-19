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

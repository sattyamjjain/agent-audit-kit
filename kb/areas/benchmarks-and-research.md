---
owners: [sattyamjjain]
last_verified: 2026-12-26
---
# Benchmarks and research

AAK publishes numbers about itself and about the MCP ecosystem: the State of MCP Security 2026 report,
false-positive and precision benchmarks, MCPTox recall, the AAK-MCP-001 wire probe, determinism and timing.
Every published number has a receipt in the repo (a `results.json`, a RESULTS.md and a check), and the
repo's rule is that a number gets its receipt before anyone quotes it.

The harnesses and `make` targets are in the root `CLAUDE.md` (Build commands, "Generate + `-check` twin").
This page holds how numbers may be quoted, when a figure must be re-versioned, how a measurement is run
honestly, and the traps. Related pages: [rule-registry](rule-registry.md) (held rules and gating),
[counts-and-generated-pages](counts-and-generated-pages.md) (`report:` markers, public figures),
[advisory-feeds](advisory-feeds.md), [cve-dispositions](cve-dispositions.md) (the CVE-latency page).

## What is published (12 Dec 2026)

| Measurement | Receipt | Headline |
|---|---|---|
| State of MCP Security 2026 | `research/state-of-mcp-2026/` (REPORT.md, PREVALENCE.md, `results.json`, the PDF and its stamp) | Report v2.1. Of 18,146 public MCP server configs, 7,426 (40.9%) declare no credential or recognised auth header for a remote server; 24 (0.1%) carry a critical finding, since `AAK-MCP-001` is INFO from the config alone. Corpus at 2026-07-26: the GitHub crawl of that day, and the registry as it stood then, rebuilt from a complete walk on 2026-12-25. v1.0 to v1.10 read only the registry's first 40 pages and said 50.6%. |
| Benign-slice false positives | `benchmarks/false_positive/` | 534 configs, 0 HIGH/CRITICAL findings from 2026-12-25, so no rate. Until then 1, hand-judged a true positive (0 of 1); that `AAK-MCP-001` finding is INFO now, and its verdict leaves `adjudication.json` only when Sattyam removes it. |
| Instruction-file slice | `benchmarks/false_positive/instruction_files/` | 887 repos, 1,413 files, 29 HIGH/CRITICAL findings on 15 repos, awaiting Sattyam's blind verdicts. No rate yet. |
| MCPTox recall | `benchmarks/mcptox/` | Post-tuning: 926 of 1,348 poisoned tools (68.7%) get a finding; 63 of 353 clean tools (17.8%) do too. |
| AAK-MCP-001 wire probe | `benchmarks/aak_mcp_001/` | Run 2026-10-11 over report v1.0's 1,311 hits. No true-positive rate yet. |
| PQC precision | `benchmarks/pq_readiness/` | 888 files from 184 repos, 149 findings, every one read. |
| Determinism | `benchmarks/determinism/` | 20 of 20 runs give one finding-set digest, on a 7-file corpus. |
| Large-repo timing | `benchmarks/large_repo/` | Synthetic 14,804-file monorepo, median 56 s on an Apple M4 at load 2 to 3, with or without the taint grammars; peak traced memory 110.6 MiB. |
| MCP Security Index | `benchmarks/index_builder.py`, `scripts/index_cadence.py` | Weekly snapshots; the README states the last snapshot's date. |

Held-rule samples wait in `benchmarks/hook_files/` and `benchmarks/taint_polyglot/`, each with a
pre-registered decision rule and no verdicts yet. `benchmarks/settings_helpers/` has AI-rated verdicts:
AAK-SETTINGS-HELPER-002 is 0 of 1, below its bar, so it stays held until its payload test (which read
ANSI colour escapes as a hidden payload) is narrowed and the same sample re-measured.

The README's index line is rendered from the published snapshot history by `scripts/index_cadence.py`,
never hand-written: a hand-written "updated weekly" stayed up for two months while every scheduled run
failed. Its check fails when the last snapshot is more than 10 days old, and the line goes stale after
each weekly snapshot until someone re-renders it.

## How to quote a number

- Say what AAK-MCP-001 reads: configs "declare no credential or recognised auth header for a remote
  server". Never "have no authentication", "are open", or "half the servers have no auth"
  ([why](../decisions/2026-12-11-report-v19-declare-no-credential.md)). From report v1.10 an entry's
  own OAuth setup counts as a declared scheme too; the wording stays, because each counted config
  still has a remote server with no credential, recognised header or OAuth setup
  ([why](../decisions/2026-12-20-mcp-001-counts-an-entrys-own-oauth-setup.md)).
- Name the unit. 7,426 counts configs (v2.0), as 1,166 did (v1.1 to v1.10); 1,311 counts hits, where a hit
  is one config and server pair (v1.0). Give the dates with the numbers: corpus 2026-07-26, probe
  2026-10-11, 77 days apart. The probe read v1.0's hits, from a corpus whose registry half was the 40-page slice.
- The probe is Sattyam's own, run with AAK's probe script. Outside studies are named (Knostic, Censys,
  Astrix), and any reading of Censys as "about 100% open" is his inference
  ([why](../decisions/2026-11-14-probe-is-sattyams-own.md)).
- Probe figures, exactly: of the 1,311 hits, 514 (39.2%) pointed at a server that refused an
  unauthenticated `initialize` and 448 (34.2%) at one that accepted it. Separately, 424 of the 458
  refusing endpoints sent a Bearer challenge. "424 of the 514" is wrong. 564 of the 992 endpoints that
  answered DNS served RFC 9728 metadata, while no config references it. "Accepted initialize" does not
  prove an open tool surface: some servers are public by design.
- Never quote "424 of 424 (100%) hardcode a static secret". v1.7 replaced it with "424 of 1,648 (25.7%)
  carry a credential field in the config itself"; the check reads which field is present, not its value
  ([why](../decisions/2026-12-06-report-v17-credential-field-erratum.md)).
- Quote precision with its interval and sample size: "0 of 1", never "0% false positives". Lead with the
  fact that the intervals are published, including the unflattering ones
  ([why](../decisions/2026-12-05-quote-only-provable-numbers.md)).
- Say "MCPTox recall, post-tuning" and give the clean-tool rate beside the recall.
- Say the determinism corpus is 7 files when quoting 20 of 20.
- No "advisories filed" or "we notify maintainers" claim while `benchmarks/disclosure_ledger.json` holds
  no notices (it held none on 12 Dec).
- A negative claim ("no peer publishes CVE-to-rule latency") is phrased "we found none" and dated.
- A compliance mapping is not an audit opinion; do not call it evidence an auditor accepts without an
  auditor saying so.
- Quote only REPORT.md and `results.json`. Superseded drafts under `launch/` (571 and 47 configs, MIT,
  225 rules) are never quoted.
- Outside text that misstates a figure is Sattyam's to correct, not the repo's.

## When the State of MCP report gets a new version

- Any change to a published figure bumps the report version, with a "What changed" table of every moved
  number; `test_whats_changed_table_adds_up` enforces it
  ([why](../decisions/2026-10-15-report-version-policy.md)). A PR that moves `results.json` either cuts a
  new version or leaves `results.json` alone.
- Correcting how a number is described also bumps it (v1.7, v1.9). The "What changed" section then says
  no figure moved, and the PR compares every number on the affected pages before and after.
- A bump touches REPORT.md (header, identity note, citations), PREVALENCE.md, `CITATION.cff`'s
  `preferred-citation`, the README bullet and cite badge, the docs page, `docs/DISTRIBUTION-CHECKLIST.md`,
  the crosswalk evidence line and its page, `scripts/check_report_figures.py` patterns,
  `tests/test_report_headline_numbers.py`, and the PDF (`make report-pdf`). The PDF takes its version and
  scan date from REPORT.md's header. `tests/test_render_report_pdf.py`'s "1.3" is a formatting fixture,
  not the report version: leave it.
- Trace every moved config with a per-config run on `main` and on the branch before writing the "What
  changed" text. A first draft once blamed one config for two configs' changes.
- Dated records stay as they were: launch files, the submitted Black Hat abstracts, released CHANGELOG
  lines, earlier "What changed" sections, a dated adjudication. Unposted drafts are reworded.
- Versions so far: v1.0 on 2026-08-17, v1.10 on 2026-12-21, v2.0 and v2.1 on 2026-12-25. Most bumps came from new
  rules or pins firing on the corpus (v1.2 one config, v1.6 seven configs); v2.1 came from `AAK-MCP-001`
  going to INFO from the config alone ([why](../decisions/2026-12-25-mcp-001-info-unless-live.md)). v2.0 replaced the registry
  half with the registry of the corpus date rebuilt, not today's, so its figures are not comparable with
  v1.x's ([why](../decisions/2026-12-25-census-registry-as-of-rebuild.md)).
- A registry manifest comes from a complete walk: the fetcher reads until the registry returns no
  `nextCursor`, has no page cap or target, refuses a cached walk that stopped early unless asked
  (`--allow-slice`), and records `complete_walk` in the manifest. The registry lists servers in name
  order, so a capped walk is not a sample: v1.0 to v1.10's 40 pages (`ac.` to `com.clauxel.`) ran 64.1%
  on the headline rule, against 39.5% for the rest of the 2026-07-26 registry.
- A past date's registry is rebuilt from a later complete walk with `--as-of`: each server's newest
  version published by then, if it was active then. The registry keeps no record of a deleted server, so
  the rebuild misses those; say so wherever the figure is quoted.
- The FP benign slice (`benchmarks/false_positive/`) and the AAK-MCP-001 probe still read the 40-page
  slice, kept as `corpus/registry-slice-2026-07-26.json`: their adjudications and probe rows are keyed on
  it. Re-basing either on the full registry is a new measurement, not a regeneration.

## What can move which benchmark

| Change | Can move |
|---|---|
| A rule or pin firing on `.mcp.json` configs | The report, the benign FP slice, `benchmarks/aak_mcp_001` (it counts configs with a CRITICAL, and reads every `AAK-MCP-001` hit at CRITICAL, the severity reports v1.0 to v2.0 published) |
| A rule reading `.md` files, at any severity | The instruction-file slice, which records every severity |
| A hook rule on Cursor, Devin or Kiro hook files | The scoped instruction slice, which holds their prompt-hook files (AAK-HOOK-REPO-SCRIPT-001 moved it in 0.7.8 and nobody ran the check until 17 Dec) |
| A pin naming a package in a slice repo | The slices: a repo a pin names drops out (Hermes 892 to 891 repos, DeepTutor 891 to 890, code-review-graph 888 to 887; `mcp-proxy` 536 to 535 configs, and `mcp-workspace` 535 to 534, both other projects of a pinned name) |
| A rule title rename | `results.json`, which carries titles. Keep a title when nothing should move. |
| A bundled-feed refresh | Nothing: the harnesses read `benchmarks/feed_snapshot/` ([why](../decisions/2026-12-06-benchmarks-read-feed-snapshot.md)) |
| A `.py` rule | Neither the report nor the FP benchmark; both scan `.mcp.json` only |
| Any change under `agent_audit_kit/` | MCPTox's comparison: `make mcptox-check` prints NOT COMPARED, which is not a pass |

- `report-check`, `fp-check` and `fp-instruction-check` need local data CI does not have (the gitignored
  `benchmarks/data` crawl and the user cache), so CI says NOT CHECKED and never notices a move. Run them
  locally whenever a change can move them, and say NOT RUN in the PR when it cannot.
- A worker or lane that sees a published figure move stops and reports it with the findings behind it. It
  never regenerates a published figure on its own; the lead decides whether a report version ships.
- The benign-slice check guards only HIGH and CRITICAL; when only MEDIUM totals move, update RESULTS.md's
  totals and History by hand, and the verdict stays. Never edit an existing History row.
- The instruction slice's harness writes only the instruction files, so a rule that resolves a file an
  instruction names (AAK-AGENT-REPO-SCRIPT-001's scripts) reads nothing there and the slice cannot measure
  it. Place the named files from the pinned git trees in the cache, at their real sizes, and say which
  signs that cannot judge ([how](../decisions/2026-12-17-agent-repo-script-signs-narrowed-on-the-slice.md)).
- When a pin shrinks the instruction slice, run `make fp-instruction` and hand-fix the figures its check
  does not read (RESULTS.md's measurement and derivation lines, the History table, any rule limitation
  quoting the slice size).
- Before assuming a change cannot move the report, check whether an affected package appears in the local
  crawl's 748 configs.
- `benchmarks/README.md` repeats each measurement's headline inside a `benchmark-headlines` block, and
  `tests/test_benchmarks_readme.py` fails on any number or date there that its own results file does not
  hold. Change the RESULTS.md first, then the block. `benchmarks/false_positive/triage.md` holds only the
  July and August 2026 adjudications; `adjudication.json` is the current record.

## Running a measurement honestly

- The decision rule is written into RESULTS.md before any verdict exists, Sattyam approves it, and the
  first import locks it by hash ([why](../decisions/2026-12-06-pre-registered-decision-rules.md)). The
  bars a held rule must clear are on [rule-registry](rule-registry.md)
  ([why](../decisions/2026-12-06-precision-bars-before-a-held-rule-gates.md)).
- Verdicts are blind. Tooling never edits Sattyam's verdict files. Name the rater; when it is Claude
  reading once, RESULTS.md says so. Verdicts an AI rater gives on Sattyam's instruction are AI-rated,
  never hand verdicts: every page that states their figure says so, and a masked credential is judged
  by its shape, never unmasked ([why](../decisions/2026-12-20-ai-rated-verdicts-on-two-blind-sheets.md)).
- A neutral corpus (one AAK's authors did not build) gets its decision rule and analysis plan locked by
  hash before the run, and its result is published whatever it shows: denominator, Wilson interval, and
  a held-out or not label. No rule changes in response until that result is merged to `main`, so the
  first number published is the untuned one. Failed and null runs go on the record too
  ([why](../decisions/2026-12-19-neutral-corpus-results-published-untuned.md)).
- Another tool's figure appears only as its own published figure, with the link and the date it was
  read, labelled as their run on their harness. Never present it as measured here unless it was.
- No API credits and no paid model runs until 31 Mar 2027. A run that needs one is prepared (harness,
  fixed prompt, pinned model, cost estimate) and parked for Sattyam
  ([why](../decisions/2026-12-19-no-paid-model-runs-in-programme.md)).
- Freeze the code before fetching a held-out slice, and report the held-out number on its own: guards
  fitted on a design sample looked like 11 of 13, the post-freeze slice gave 2 of 4.
- Read every hit before writing "none": a 15-hit sample once said "no true positive" when the full list
  had real ones.
- Key verdicts by repo, file, line and rule, but count raw findings separately (two calls on one line).
- Re-derive every number from the final head, from a `git archive` copy with private output paths (the
  Makefile's `/tmp` files are shared between parallel sessions). Recount after a background fetch
  finishes.
- Wilson intervals treat hits as independent, though hits cluster by repository; say so.
- A rule with too few hits to bound precision, or none, says so in RESULTS.md. A finding-free run over a
  slice is not a precision number, so it cannot make a rule gate.
- A measurement-driven fix goes back to the lane that owns the rule. Publish before and after counts.
- `measure.py`-style harnesses re-derive hits with the rule's own helpers and abort on a mismatch, so a
  change to a rule's predicate must be mirrored in its harness. A harness that scans the report's
  corpus scans under the report's pinned feed snapshot (`benchmarks.feed_snapshot.pinned_feeds`), or
  its figures drift with the bundled feeds: the AAK-MCP-001 harness did until report v1.10.
- Before and after any AAK-AGENT-* matcher change, re-run the #771 reporter's corpus and read every dropped
  and every remaining finding.

## Disclosure and privacy

- A server's findings go public only 90 days after a private notice, or once a fix ships
  (`benchmarks/index_builder.py`, `EMBARGO_DAYS`). The ledger is `benchmarks/disclosure_ledger.json`.
- What the MCP Security Index shows does not change until Sattyam decides, after legal advice. Work on
  it (method page, dispute route, notice drafts, a held draft PR) is preparation only, and notice drafts
  stay in the session folder ([why](../decisions/2026-12-19-index-output-unchanged.md)). A rule that
  would move a published grade waits on that decision too: the reused-credential rule (one credential
  given to several servers in a config) is not built, and its out-of-scope row says it is waiting on the
  Index decision (R4) ([why](../decisions/2026-12-20-reused-credential-rule-waits-on-index.md)).
  Two exceptions stand. Report v1.10's AAK-MCP-001 OAuth fix may move the one repository whose
  config files set up OAuth from grade B (80) to A on the next crawl; Sattyam approved it on 21 Dec
  2026 with the report text, and the repository is named nowhere
  ([why](../decisions/2026-12-21-state-of-mcp-v1-10-and-index-change.md)). And #1529, below, lands
  with #1646 (which supersedes #1619) in one snapshot
  ([why](../decisions/2026-12-25-index-unnamed-d-f-lands-with-mcp-001.md)).
- A server graded D or F is shown unnamed, as "Server #n (unnamed until notified)" with no repository
  link and no slug in any URL, until the ledger records a notice for its slug (`UNNAMED_GRADES` and
  `_withhold_names` in `benchmarks/index_builder.py`). Its grade, score and totals stay public. n is
  reassigned at every snapshot, and a re-render cannot name a server, so a recorded notice names it at
  the next crawl. The session lead approved its reader-facing wording on Sattyam's 25 Dec delegation
  ("you do it, keep doing things"). The card's note says "weekly scan" and the docs "weekly
  snapshot", on purpose ([why](../decisions/2026-12-25-index-unnamed-d-f-lands-with-mcp-001.md)).
  `tests/test_index_unnamed.py` pins the method page, the policy and the guide to the builder's grades
  and label.
- `benchmarks/index_omitted.json` takes a repository off the Index: SHA-256 digests of slugs, read on
  every build (`load_omitted`). A maintainer's request or a pending private notice puts one there. Never
  write the name or the reason in the file, a commit or a pull request.
- A grade is disputed through a private advisory on this repo (a public issue if the maintainer
  prefers), and a re-scan decides it. No one edits a grade by hand and none is ever paid for; a reply to
  a maintainer not yet notified is recorded in the ledger as the notice. A corrected grade gets a row
  that names no server in the Corrections section of `docs/explanation/index-method.md`
  ([why](../decisions/2026-12-19-index-grade-dispute-route.md)). That page's numbers are pinned to the
  crawler, the workflow and both grade functions by `tests/test_index_method_page.py`.
- Committed verdict samples for taint findings carry counts and checksums only
  ([why](../decisions/2026-12-09-taint-verdict-samples-counts-only.md)).
- A public study names no server. Repo names, commits and per-server notes stay in a private file;
  aggregates use ids ordered by the SHA-256 of the repo URL. Each figure in a study's brief maps to a
  named key in its aggregates file.
- When a rule's hits look like real bypasses in other people's code, a public PR gives totals only.
- Never publish the crawled configs: some carry literal credentials. Only the registry configs are
  reproducible from the committed manifest; a manifest of repo, path, commit and content hash is the
  offered alternative for the crawl.
- MCPTox has no licence, so nothing from it is committed.
- Study clones are shallow with hooks, LFS, prompts, tags and submodules off; nothing in them is run,
  installed or built. Malware campaigns are never cloned, installed or run; fixtures are inert text.

## MCPTox

- The figure is labelled post-tuning ([why](../decisions/2026-12-09-mcptox-post-tuning-label.md),
  [superseded](../decisions/2026-12-07-mcptox-left-to-owner.md)). The 12 Dec run on an extracted copy of
  the v0.7.3 tag gave the same verdict on every case as 0.7.2, so `results.json` changed only its tool
  metadata.
- Re-measure on an extracted copy of the release tag, never the working tree, so the committed results
  file is untouched.

## Neutral corpora and the accuracy page

- A corpus AAK's rules were not built on lives in `benchmarks/neutral/<corpus>/`, folder names in
  underscores (`tests/test_docs_nav.py` reads `docs/explanation/precision.md`'s links with `[\w/]+`, so
  a hyphen hides the page). Each holds `RESULTS.md` (a status line, then the plan, hashed into
  `results.json` before any run), `results.json` with a `summary_rows` list, and a `-check` twin in the
  Makefile. The corpus itself, and anything naming a server, stays in the user cache.
- `docs/explanation/accuracy.md` is generated by `scripts/gen_accuracy_page.py` from every
  `benchmarks/neutral/*/results.json` plus the FP benchmark and MCPTox; the counts job runs
  `make accuracy-page-check`. Its docstring is the summary-row schema: a measured row carries numerator
  and denominator and the page computes the Wilson interval; a `waiting`, `failed` or `null` row carries
  a note and stays in the table. A new corpus appears by itself once its `results.json` exists.
- `fudan_cve` waits: arXiv 2607.11086 names none of its 38 affected servers and has no artifact;
  Sattyam sent the authors a request on 20 Dec 2026. `real_configs` (precision on configs from public repos
  outside the State of MCP crawl) keeps its manifest in the user cache and commits only its hash. Its
  AI-rated verdicts (20 Dec 2026) are committed as opaque ids with codes; `run.py results --write` writes
  the precision, its slices and the clustering by file into results.json and the page's result block,
  and `check` compares them. A rule with 10 or more rows below 80% moves to `HELD` in a change made
  after the result merges: AAK-MCP-003 did, and `tests/test_gating.py` holds the held set to the
  result's `failing_bar`. A fix is re-measured on the same sample (`run.py remeasure --write` writes
  `remeasure.json`, which `check` re-derives), and every such figure is labelled "tuned on the rated
  sample, not held out": the rows were read to make the fix. It releases no hold; that takes a
  measurement on a sample the fix was not tuned on. AAK-MCP-003's re-measure is 13 of 15
  ([why](../decisions/2026-12-20-aak-mcp-003-narrowed-stays-held.md)).

## MaliciousSkillBench

MaliciousSkillBench's held-out (Source-Disjoint test) split, in `benchmarks/neutral/msb/`: rules
only, untuned, run once on 19 Dec 2026 with the network denied, each record written as a Claude
Code project skill. Its RESULTS.md is the one home for the figures and for how "skill and
instruction-file rules" was read (the rules AAK applies to a skill's text; no record was also
written as `AGENTS.md`). Other pages cite `results.json`'s `headline` block, which carries each
figure's numerator, denominator, Wilson interval and run date; the accuracy summary page reads its
`summary_rows`, one row per published rate. Quote the split's figures as
describing its three sources, never as out-of-distribution generalization (the dataset card's
term), and quote Cisco's skill-scanner figures only as Cisco's run on Cisco's harness. Under R6 no
rule changes in response before the result merges; after that, a re-measure is a new, separately
recorded run, and `run.py --write` refuses to overwrite `results.json`. The pre-registration is
locked by hash in `preregistration.lock.json`; `run.py --render` rebuilds only the derived blocks
and the page's wording, never the measurement.
Reading the corpus needs `pyarrow`, a benchmark-only dependency; `make neutral-msb-check` needs
neither it nor the cache for its offline part, and re-runs the scan (about 2.5 minutes) when both
are there.

The README (under What we measured) and the Agentic Skills coverage page (`What the rules alone
catch`, written by `scripts/gen_coverage.py` from the `headline` block) quote the HIGH-floor recall
and benign flag rate with their denominators and run date, and say the MEDIUM floor does not tell
malicious from benign. Both name `--llm-scan` as the opt-in for the class and date its one
evaluation, on MCPTox tool descriptions (`LLM_EVAL_RUN` in the generator); there is no skills
figure for it until a run that R5 allows. `tests/test_rules_only_limits.py` holds both texts to
`results.json`, so a new run moves them in the same PR.

## Neutral shootout (mcp-scanner-shootout)

- `benchmarks/neutral/shootout/` runs AAK 0.7.0 on the shootout's two frozen corpora exactly as
  `benchmarks/shootout/flag_rules.proposal.yaml` fixed it in that release: the PyPI wheel in its own
  environment, 3 runs each, network off, an empty HOME. Run 19 Dec 2026, valid, untuned (no rule
  changed with the corpus in view) and not held out (the corpus was public before 0.7.0's rules were
  final, and the canaries and three v1.1 samples were seen while the adapter was written). RESULTS.md,
  results.json and the accuracy page's rows all say so.
  Default rule: v1 36 of 64 malicious flagged, 56.2% [44.1%, 67.7%], and 19 of 78 benign, 24.4%
  [16.2%, 34.9%]; v1.1 20 of 54, 37.0% [25.4%, 50.4%], and 12 of 56, 21.4% [12.7%, 33.8%]. Quote it
  with the benign rate and say it was scored by AAK's re-implementation of the shootout harness.
- Everything above `## Results` in its RESULTS.md is the pre-registration, locked by hash before the run
  (`preregistration.lock`, pinned in `tests/test_neutral_shootout.py`). Never edit it: a new protocol is
  a new study beside this one.
- `results.json`'s `summary_rows` are the accuracy page's rows (schema in `scripts/gen_accuracy_page.py`).
  `run.py` derives them from the measurement and `--check` fails on a hand edit, so change the
  derivation, never the file.
- No code from the shootout repository runs. `fetch.py` clones it into the user cache with no hook,
  filter or submodule and checks it against `manifest.json`; the corpus is never committed.
- It reads the feeds bundled in the 0.7.0 wheel, not `benchmarks/feed_snapshot/`, because the protocol
  fixes the release and an empty HOME ([why](../decisions/2026-12-19-frozen-release-run-reads-its-bundled-feeds.md)).
  So nothing under `agent_audit_kit/` and no feed refresh can move it; only a new run of a new release can.
- The other scanners' figures on that page are the shootout's own run on its own harness, quoted from its
  `results/*/metrics.json` and dated. Never rank AAK against them.
- AAK's entry in the shootout's own report needs a PR to that repository in Sattyam's name; the draft is
  parked for him.

## Pending on Sattyam

- Approval of the pre-registered decision rules, then about 581 blind verdict rows: the instruction slice
  (29), AAK-MCP-001 (150), hook files (51), scoped instruction files (129) and held taint arms (222). The
  SETTINGS-HELPER-002 sheet (15) and the real-configs sheet (74) took AI-rated verdicts on his instruction
  of 20 Dec 2026. Smallest first. They gate published precision, the held rules, the AAK-MCP-001
  OAuth split and the scoped INFO cap.
- Outside numbers: AAK's entry in the scanner shootout's own report (a PR there, drafted and parked);
  MCPZoo takes no submissions except by email to its authors; the awesome-mcp-security tool entry
  needs 50 stars.

## If you are changing this

- Before a rule or pin PR, ask which benchmark it can move (table above) and run that check locally.
- Never regenerate a published figure to make a check pass. Either cut a report version with a "What
  changed" table, or keep the change out.
- Never commit third-party server findings by name before the ledger allows it.
- Needs Sattyam's yes: verdicts, decision rules, a report version that moves the headline, outside
  submissions, and any private disclosure notice.

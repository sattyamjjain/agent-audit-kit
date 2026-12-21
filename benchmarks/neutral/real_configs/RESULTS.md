# Precision on real MCP configs: HIGH and CRITICAL findings, AI-rated

**Status: measured** on 20 Dec 2026, from AI-rated verdicts. On Sattyam's instruction the 74
findings were judged by Claude Opus 5.5, the AI session that built most of AAK's rules: no person
judged them, and the rater is not independent of the rules it judges (item 6 of the decision rule).
The precision, its interval and the rules below the plan's 80% bar are under Result. The result is
held out and untuned, and published as it came out.

AAK's other false-positive figure is measured on configs converted from MCP Registry records, and
it rests on one finding (`benchmarks/false_positive/`). This study asks the plainer question on
files people actually commit: of the HIGH and CRITICAL findings AAK reports on real MCP client
configs in public repositories, how many are right? The configs come from a fresh sample drawn
after the rules were frozen, from repositories outside the State of MCP crawl, the corpus AAK's
MCP config rules have been measured on.

Part d of the W4 work item of the programme order of 19 Dec 2026. The decision rule and the
analysis plan below were committed before the sample was drawn.

## Result

<!-- result:start (run.py results --write) -->

Precision on all 74 rows: 36 / 74 = 48.6%, 95% interval [37.6%, 59.8%], ambiguous rows counted against (AI-rated).

AI-rated: every verdict is the AI rater's, not a person's, and the rater is not independent of the rules it judges. Rater: Claude Opus 5.5 (AI rater, on Sattyam's instruction of 20 Dec 2026), verdicts imported 2026-12-20. Precision counts ambiguous rows against (the plan's reading); the second reading leaves them out.

| Slice | Rows | TP | FP | Ambiguous | Precision | 95% interval | Ambiguous left out | 95% interval |
|---|---:|---:|---:|---:|---|---|---|---|
| all rows | 74 | 36 | 26 | 12 | 36 / 74 = 48.6% | [37.6%, 59.8%] | 36 / 62 = 58.1% | [45.7%, 69.5%] |
| detection rules | 68 | 35 | 26 | 7 | 35 / 68 = 51.5% | [39.8%, 62.9%] | 35 / 61 = 57.4% | [44.9%, 69.0%] |
| version pins | 6 | 1 | 0 | 5 | 1 / 6 = 16.7% | [3.0%, 56.4%] | 1 / 1 = 100.0% | [20.7%, 100.0%] |
| group: claude-code | 12 | 3 | 4 | 5 | 3 / 12 = 25.0% | [8.9%, 53.2%] | 3 / 7 = 42.9% | [15.8%, 75.0%] |
| group: cursor | 10 | 8 | 2 | 0 | 8 / 10 = 80.0% | [49.0%, 94.3%] | 8 / 10 = 80.0% | [49.0%, 94.3%] |
| group: vscode | 5 | 2 | 1 | 2 | 2 / 5 = 40.0% | [11.8%, 76.9%] | 2 / 3 = 66.7% | [20.8%, 93.9%] |
| group: claude-desktop | 8 | 3 | 5 | 0 | 3 / 8 = 37.5% | [13.7%, 69.4%] | 3 / 8 = 37.5% | [13.7%, 69.4%] |
| group: other-clients | 39 | 20 | 14 | 5 | 20 / 39 = 51.3% | [36.2%, 66.1%] | 20 / 34 = 58.8% | [42.2%, 73.6%] |

Per rule: a rate for each rule with 10 or more rows (item 7), and only counts below that, with no verdict on the bar (item 8).

| Rule | Rows | TP | FP | Ambiguous | Precision | 95% interval | Ambiguous left out | 95% interval |
|---|---:|---:|---:|---:|---|---|---|---|
| `AAK-AGENT-TRUST-003` | 2 | 2 | 0 | 0 | counts only | none | counts only | none |
| `AAK-AZURE-MCP-001` | 1 | 0 | 1 | 0 | counts only | none | counts only | none |
| `AAK-HOOK-REPO-SCRIPT-001` | 1 | 1 | 0 | 0 | counts only | none | counts only | none |
| `AAK-MCP-002` | 3 | 0 | 2 | 1 | counts only | none | counts only | none |
| `AAK-MCP-003` | 31 | 13 | 17 | 1 | 13 / 31 = 41.9% | [26.4%, 59.2%] | 13 / 30 = 43.3% | [27.4%, 60.8%] |
| `AAK-MCP-009` | 1 | 1 | 0 | 0 | counts only | none | counts only | none |
| `AAK-MCP-AWSAPIMCP-CVE-2026-16584-001` | 1 | 0 | 0 | 1 | counts only | none | counts only | none |
| `AAK-MCP-DBHUB-CVE-2026-134803-001` | 1 | 1 | 0 | 0 | counts only | none | counts only | none |
| `AAK-MCP-K8S-CVE-2026-61459-001` | 1 | 0 | 0 | 1 | counts only | none | counts only | none |
| `AAK-MCP-N8NMCP-CVE-2026-54052-001` | 1 | 0 | 0 | 1 | counts only | none | counts only | none |
| `AAK-MCP-SDK-CVE-2026-115563-001` | 1 | 0 | 0 | 1 | counts only | none | counts only | none |
| `AAK-MCP-SDK-CVE-2026-52869-001` | 1 | 0 | 0 | 1 | counts only | none | counts only | none |
| `AAK-MCP-SERENA-CVE-2026-49471-001` | 4 | 0 | 0 | 4 | counts only | none | counts only | none |
| `AAK-MCP-STDIO-LAUNCHER-INJECT-001` | 6 | 2 | 4 | 0 | counts only | none | counts only | none |
| `AAK-PERM-AUTOAPPROVE-001` | 2 | 2 | 0 | 0 | counts only | none | counts only | none |
| `AAK-RUNTIME-ADV-001` | 2 | 2 | 0 | 0 | counts only | none | counts only | none |
| `AAK-SECRET-004` | 8 | 7 | 1 | 0 | counts only | none | counts only | none |
| `AAK-SECRET-008` | 1 | 0 | 0 | 1 | counts only | none | counts only | none |
| `AAK-TRANSPORT-001` | 5 | 5 | 0 | 0 | counts only | none | counts only | none |
| `AAK-TRANSPORT-004` | 1 | 0 | 1 | 0 | counts only | none | counts only | none |

Clustering: 74 rows from 48 files in 48 repositories (34 files with 1 row, 10 files with 2 rows, 1 file with 3 rows, 1 file with 4 rows, 1 file with 5 rows, 1 file with 8 rows). The intervals treat rows as independent; rows from one file are not, so the real uncertainty is wider. `AAK-MCP-003`'s 31 rows come from 20 files.

Failing the bar (item 8): `AAK-MCP-003`, 41.9% on 31 judged rows, is in `HELD` in `agent_audit_kit/rules/gating.py`: it was fixed and this sample re-measured (below), a figure tuned on the rated sample, not held out, so it stays held, reporting at its severity and failing no build, until the fix is measured on a sample it was not tuned on.

Re-measured after a fix, 2026-12-20, tuned on the rated sample, not held out: the same rows, scanned again by the fixed code. The fix was made by reading these rows, so the after figure shows what the fix removed and whether it removed a true positive, not how the rule does on configs it has not seen.

| Rule | Before | 95% interval | After (tuned on the rated sample, not held out) | 95% interval | No longer reported (TP / FP / ambiguous) | New, not judged | 80% bar on this sample |
|---|---|---|---|---|---|---:|---|
| `AAK-MCP-003` | 13 / 31 = 41.9% | [26.4%, 59.2%] | 13 / 15 = 86.7% | [62.1%, 96.3%] | 0 / 16 / 0 | 0 | met |

<!-- result:end -->

Every figure in this section is written from `results.json` by `run.py results --write`, and
`run.py check` fails when they differ. The verdicts are in `verdicts.json` as opaque finding ids
with their group, rule and code; the rows' locations and the rater's notes stay in the user cache.

## The sample

<!-- sample:start (run.py results --write) -->

Drawn 2026-12-19: 500 config files from 499 repositories (manifest SHA-256 `edd0733f57305914`, kept in the user cache), 180 HIGH or CRITICAL findings.

| Group | Files | Sheet rows |
|---|---:|---:|
| claude-code | 100 | 12 |
| cursor | 100 | 10 |
| vscode | 100 | 5 |
| claude-desktop | 100 | 8 |
| other-clients | 100 | 39 |
| all | 500 | 74 |

Sheet rows: 74 from 20 rules, 68 from detection rules and 6 from version pins (pin set: the four pin tables (agent_audit_kit/rules/pins.py absent)). Counted, not on the sheet: AAK-MCP-001 106. Scanned by AAK 0.7.12 (package digest `e350acb27184fb54`).

<!-- sample:end -->

The sheet itself, the pinned files and the manifest live outside the repository: the files and the
manifest in the user cache (`$XDG_CACHE_HOME/agent-audit-kit/neutral-real-configs/`), the sheet
wherever its rater keeps it. The manifest names repositories, and some of them are MCP servers,
so this repository commits only its SHA-256 (`sample.json` `manifest_sha256`). Whether the
manifest may be published, so that anyone can re-fetch the exact files, is Sattyam's decision.

## Commands

```bash
# network, once: search, select, pin (needs the State of MCP crawl to leave its repositories out)
AAK_STATE_OF_MCP_CRAWL=/path/to/benchmarks/data PYTHONPATH=. python benchmarks/neutral/real_configs/run.py draw
# network: refill the cache from the private manifest, verifying every SHA-256
PYTHONPATH=. python benchmarks/neutral/real_configs/run.py fetch
# offline: re-derive sample.json, then results.json and this page's sample block
PYTHONPATH=. python benchmarks/neutral/real_configs/run.py scan --write
PYTHONPATH=. python benchmarks/neutral/real_configs/run.py results --write
# only if the pin set grew after the scan and before the first verdict (say so in History)
PYTHONPATH=. python benchmarks/neutral/real_configs/run.py results --write --repin
# the blind sheet, outside the repository (CSV plus a Markdown twin), values masked
PYTHONPATH=. python benchmarks/neutral/real_configs/run.py blind-sheet /outside/real-configs-sheet.csv
# a filled sheet's verdicts into verdicts.json (all or nothing), then the counts
PYTHONPATH=. python benchmarks/neutral/real_configs/run.py import-verdicts /outside/real-configs-sheet.csv --rater NAME
PYTHONPATH=. python benchmarks/neutral/real_configs/run.py tally
# the -check twin (make neutral-real-configs-check)
PYTHONPATH=. python benchmarks/neutral/real_configs/run.py check
```

## Decision rule and analysis plan (pre-registered)

Written on 2026-12-19, before the sample was drawn and before any verdict. `results.json` records
this section's SHA-256 (`decision_rule_sha256`, computed by `benchmarks/adjudication.py`
`section_sha256`), `run.py import-verdicts` refuses a sheet once it differs, and
`make neutral-real-configs-check` fails if a word of it changes. On 20 Dec 2026 Sattyam handed both
its approval and the verdicts to the rater item 6 names; a change before the first verdict records
a new hash and says so in the History table.

**The sample.**

1. **Files.** MCP client config files committed at the project paths AAK reads, the rows of kind
   `mcp` in `surfaces.CLIENTS`, at the repository root, in five groups: Claude Code, Cursor, VS Code,
   Claude Desktop, and other clients (Roo Code, Windsurf, Kiro, Amazon Q, Gemini CLI, Kilo Code).
   Found with GitHub code search (`run.py` `QUERIES`), forks excluded, on one day.
2. **Held out.** A repository whose name matches a file of the State of MCP crawl
   (`benchmarks/data`) is left out, so no repository from the report's corpus is in the sample.
   The sample is scanned once, by the AAK the branch carrying it is based on; `results.json`
   records its version, the git tree of `agent_audit_kit/` and the package digest. No rule is
   changed in response to this study until its result is merged.
3. **Selection.** The house tool (`benchmarks/code_search_sample.py`): duplicates by blob SHA
   dropped, one file a repository in a group, at most 100 files a group, each cut in an order
   drawn from a hash of each hit (seed `aak-neutral-real-configs/2026-12-19`). Each file is pinned
   at its commit by git blob SHA and SHA-256, and read only from the user cache.
4. **Scan.** Each repository's pinned file, staged alone at its path, through `engine.run_scan`
   with default options (every rule, no user config, no `--llm-scan`, no `--live`), inside
   `benchmarks/feed_snapshot.pinned_feeds()`. Every HIGH or CRITICAL finding is recorded.
5. **Sheet.** Every recorded finding is a row except AAK-MCP-001's. AAK-MCP-001 findings are
   counted and published, not judged here: whether a remote server with no credential in the
   config accepts anyone cannot be read from the config, and that rule has its own pre-registered
   study (`benchmarks/aak_mcp_001/`). Rows come in an order drawn from a hash of each finding, with
   the rule's id and title, the file at its pinned commit, the matched line and three lines either
   side; no severity, evidence, message or proposed verdict. Credential-shaped values are masked by
   AAK's redactor; the link shows the file itself.

**The verdicts.**

6. **Codes.** One rater, one code per row. The rater is Claude Opus 5.5, the AI session that built
   most of AAK's rules, rating on Sattyam's instruction of 20 Dec 2026, so the verdicts are
   AI-rated, not a person's, and the rater is not independent of the rules it judges; every figure
   from them says it is AI-rated. The sheet is blind only in that it shows no severity, evidence,
   message or proposed verdict. The rater reads each file at its pinned commit from the user cache,
   every line through AAK's redactor as the sheet's are, and never unmasks a value. Where a row
   turns only on whether a masked value is a placeholder, a local script reports the value's shape
   and never the value: whether it matches a placeholder pattern or a well-known default password,
   its length, its character classes, their counts and its entropy, the lengths of its segments,
   and whether it starts with a vendor's published token prefix at that format's length. A row the
   shape does not decide is `ambiguous`. `true_positive`: the file shows what the rule's title says.
   `false_positive`: it does not. `ambiguous`: the file does not decide it. For a version pin, the
   title's claim is that the config launches a release inside the affected range: a launch that
   names no version is `ambiguous`, because the file does not say which release runs. A
   placeholder where a credential would be (`your-api-key`, `${VAR}`, `<token>`) is not a
   credential.
7. **Rates.** Precision is true positives over judged rows, ambiguous rows counted against, as a
   point estimate with its Wilson 95% interval. It is published for all rows, for detection rules
   and for version pins separately (the pin set recorded in `results.json` at the scan:
   `agent_audit_kit.rules.pins.pin_rule_ids()` if that module exists, else the rule ids of the four
   pin tables), per group, and per rule for each rule with 10 or more rows. Precision with
   ambiguous rows left out is published beside each as a second reading. The number of distinct
   repositories and of rows per file are published too: the interval treats rows as independent,
   and rows cluster by file.
8. **What follows.** A rule with 10 or more judged rows whose point precision is below 80%
   (ambiguous counted against: the bar decision 2026-12-06 set for instruction-file and settings
   rules, borrowed here for config rules) is listed on this page as
   failing the bar, and moves to `HELD` in `agent_audit_kit/rules/gating.py` (it reports, it does
   not fail a build) in a change made after this result is merged, until it is fixed and the same
   sample re-measured with before and after counts. A rule with fewer than 10 rows is reported with
   its counts and gets no verdict on the bar. No other change follows from the result.
9. **Second rater.** A second rater's sheet, if there is one, is compared with
   `benchmarks/adjudication.py` `agreement` (Cohen's kappa) and published, never imported.
10. **Publication.** Counts, rates and rule ids only: no repository, path, line or server name is
    committed. The result is published whatever it shows, labelled held out and untuned, and the
    accuracy page (`docs/explanation/accuracy.md`) takes its row from `results.json`.

## History

| Date | Status | Note |
|---|---|---|
| 2026-12-19 | waiting | Decision rule and plan pre-registered before the draw. |
| 2026-12-19 | waiting | Sample drawn and scanned: 500 files, 74 sheet rows. |
| 2026-12-19 | waiting | Item 8 reworded after the draw, before any verdict or approval: the 80% bar was called "the house bar for a rule that gates"; decision 2026-12-06 sets it for instruction-file and settings rules, so the item now says it is borrowed. The bar is unchanged; the decision rule's hash is new. |
| 2026-12-20 | waiting | Item 6 and the approval sentence above it reworded before the first verdict was imported, though after the rater had read the sheet: Sattyam handed the approval and the verdicts to an AI rater, Claude Opus 5.5, so item 6 now names it, says the verdicts are AI-rated and not independent, and describes how masked values are judged by shape. The codes and every other item are unchanged; the decision rule's hash is new. |
| 2026-12-20 | measured | 74 verdicts imported, AI-rated by Claude Opus 5.5 on Sattyam's instruction: 36 / 74 = 48.6% [37.6%, 59.8%], ambiguous rows counted against; AAK-MCP-003, 13 / 31 = 41.9%, fails the 80% bar. No rule was changed before this result. |
| 2026-12-20 | measured | AAK-MCP-003 held, then narrowed: no `AWS_` name test, no value that is wholly one `%VAR%` reference, no path under a `_PATH`, `_FILE` or `_DIR` name. Re-measured on the same 31 rows (`run.py remeasure --write`, `remeasure.json`): 13 / 15 = 86.7% [62.1%, 96.3%], AI-rated, tuned on the rated sample, not held out; 16 false positives and no true positive no longer reported, no new finding, no other rule on the sheet moved. It stays held until the fix is measured on a sample it was not tuned on. In the same change AAK-MCP-001 stopped reporting a server entry that sets up OAuth itself: a fresh scan of the cached sample counts 105 of its findings, from 106 (claude-code 36, from 37), all off the sheet, so no verdict or precision figure moves, and the sample block above stays as drawn. |

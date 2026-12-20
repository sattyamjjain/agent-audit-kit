# Precision on real MCP configs: HIGH and CRITICAL findings, judged by hand

**Status: waiting** for Sattyam's approval of the decision rule below ("rules ok") and for his
blind verdicts. No verdict exists, so this page states no precision.

AAK's other false-positive figure is measured on configs converted from MCP Registry records, and
it rests on one finding (`benchmarks/false_positive/`). This study asks the plainer question on
files people actually commit: of the HIGH and CRITICAL findings AAK reports on real MCP client
configs in public repositories, how many are right? The configs come from a fresh sample drawn
after the rules were frozen, from repositories outside the State of MCP crawl, the corpus AAK's
MCP config rules have been measured on.

Part d of the W4 work item of the programme order of 19 Dec 2026. The decision rule and the
analysis plan below were committed before the sample was drawn.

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

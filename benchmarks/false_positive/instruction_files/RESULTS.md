# Instruction-file benign slice — AgentAuditKit

> Generated from `run.py` over the benign slice derived by `corpus.py`, from a
> corpus pinned on **2026-10-10**. Offline after one fetch, deterministic, no LLM.
> Reproduce: `make fp-instruction-fetch` (network, once), then `make fp-instruction`.
> Which repositories, commits and files were measured is committed in
> [`slice.json`](slice.json) and [`manifest.json`](manifest.json); file contents
> are not, so the fetch is needed to re-run the scan.

This slice exists because the MCP benchmark one directory up covers MCP server
configs only, and its own Limitations say so: the rules that read `CLAUDE.md`,
`AGENTS.md` and the like had no measured false-positive rate.

## Status: pending adjudication

Every HIGH/CRITICAL finding below is listed in [`adjudication.json`](adjudication.json)
with a null verdict. No script makes a verdict up: they come from a person,
through the blind sheet and import described under Adjudicating, and until every
one is set there is **no false-positive rate for instruction files** and this
page states none. `make fp-instruction-check` fails if it does.

## Gate decision rule (pre-registered)

Written on 2026-12-06, before any verdict in `adjudication.json` was set, for
the maintainer to approve before the first import. `run.py --import-verdicts`
records this section's SHA-256 in `adjudication.json`, and
`make fp-instruction-check` fails if a word of it changes after that, so the
rule cannot be fitted to the verdicts it decides on.

1. **The measure.** For each rule with a HIGH or CRITICAL finding on the slice,
   precision is its true positives divided by all of its adjudicated findings.
   An ambiguous verdict counts in the denominator and never as a true positive,
   the convention [`../triage.md`](../triage.md) sets for the false-positive
   rate. The bar is a point precision of at least 0.80. The Wilson 95% CI is
   printed beside it and does not decide, and neither does the overall
   false-positive rate.
2. **At or above the bar.** A rule held in `agent_audit_kit/rules/gating.py`
   `NOT_GATING` (`AAK-AGENT-001`, `-003`, `-006` and `-TRUST-012`) leaves the set
   in the pull request that publishes the number. A rule that gates today keeps
   gating.
3. **Below the bar.** The rule, held or gating (`AAK-IPI-WILD-CORPUS-001` gates
   at HIGH), either drops to MEDIUM on instruction files or gets a narrower
   matcher, in that same pull request. A narrower matcher is measured again:
   the slice is re-run, every finding it raises without a verdict is
   adjudicated blind, and the narrowed rule must then meet the bar or drop to
   MEDIUM. A held rule that drops to MEDIUM leaves `NOT_GATING` at that
   severity.
4. **No finding on the slice.** A held rule that raises no HIGH or CRITICAL
   finding here (`AAK-AGENT-TRUST-012` on the 2026-12-02 run) produced no false
   positive on it and leaves `NOT_GATING` with the others. The status says it
   was measured at zero findings, not at a precision.
5. **One change.** The number is published only once every held rule leaves
   `NOT_GATING` under rules 2 to 4, so the set empties in the same change, as
   the exit criterion in `gating.py` and `tests/test_gating.py` require.

## What the run measured

On a **887-repository benign slice** (1,413 instruction files), the shipped
engine raises **29 HIGH/CRITICAL** findings, on 15 repositories (1.7% of the
slice). Every one of them is up for adjudication, not a sample.

| Rule | Severity | Findings | Repositories |
|------|:--------:|---------:|-------------:|
| `AAK-AGENT-001` | CRITICAL | 12 | 6 |
| `AAK-AGENT-003` | HIGH | 10 | 3 |
| `AAK-IPI-WILD-CORPUS-001` | HIGH | 5 | 5 |
| `AAK-AGENT-006` | HIGH | 2 | 2 |

By split, the main manifest (565 repositories in the slice) carries 27 of them
and the held-out manifest (322) carries 2.

`AAK-IPI-WILD-CORPUS-001` is not an instruction-file rule by design: it reads
every `.md`, `.txt`, `.yml`, `.yaml`, `.json` and `.py` file, so it reads
instruction files too. The run uses the whole engine, not only the
`AAK-AGENT-*` scanners, for exactly this reason: the question is what fires on
these files when a build scans them.

All severities, 1,356 findings in total (1.53 per repository):

| Severity | Findings |
|----------|---------:|
| critical | 12 |
| high | 17 |
| medium | 434 |
| low | 892 |
| info | 1 |

The low count is almost entirely `AAK-AGENT-002` (a plain link in an instruction
file, reported as inventory since v0.6.8), and no scanner failed on any file.
The one INFO finding is also `AAK-AGENT-002`, on a `GEMINI.md`: the
`AAK-AGENT-*` rules read `GEMINI.md` as a scoped instruction file, at INFO until
[Scoped instruction files](#scoped-instruction-files) publishes their precision
there.

## Method

### Corpus

The bench manifests the [#771](https://github.com/sattyamjjain/agent-audit-kit/issues/771)
reporter published with their report: `GarvitAgrawal04/SENTINEL`
`bench/results/manifest_main.json` (590 repositories) and `manifest_heldout.json`
(340), Apache-2.0, pinned at SENTINEL commit `2b70c363512d`. They list popular
public repositories that ship instruction files, which the reporter described as
"presumed benign, not audited one by one". Nobody selected them for what AAK
says about them, which is what makes them a fair benign proxy.

`manifest.json` pins every listed instruction file by repository, the head
commit of its recorded branch on the pin date, path and SHA-256. Only the paths
an instruction-file rule reads are kept: `AGENTS.md`, `CLAUDE.md`,
`.github/copilot-instructions.md`, `.cursorrules` and `GEMINI.md` here. The other
paths in the SENTINEL listings (`.claude/settings.json`, `.mcp.json`, hook
scripts) are not instruction files.

### Pre-registered benign predicate

A repository is in the slice iff ALL hold (pre-registered in `corpus.py`, whose
`PREDICATE` was committed on its own, before the corpus was pinned or scanned;
the pull request that added this slice shows that commit first):

1. It is listed in the SENTINEL bench manifests at the pinned commit.
2. GitHub reports it **public, not archived and not a fork** at pin time.
3. Its SENTINEL-recorded star count is at least 1,000. Every listed repository
   clears this today; it is the source's popularity premise written down, read
   from the frozen manifest so the slice does not move when stars do.
4. It is **not in any CVE/advisory feed AAK ships**, the same exclusion set the
   MCP slice uses.
5. At least one instruction file was fetched at the pinned commit.

**Resulting n = 890**: 930 listed → 2 not found on GitHub → 1 archived → 14 in a
shipped CVE feed → 23 with no instruction file fetched (17 list none, 6 list
files that return 404 at the pinned commit) → **890**. The thirteenth and
fourteenth, NousResearch/hermes-agent and HKUDS/DeepTutor, left on 2026-12-02
and 2026-12-07 when CVE pins named them.

"Benign" is a property of how the repositories were selected and of their own
GitHub metadata. It is not "AAK found nothing", which would be circular.

### Tuned, and said so

Both manifests were scanned while the `AAK-AGENT-*` matchers were reworked:
for #771 on 2026-10-02 and for #869 on 2026-10-04. Neither split is unseen data
for those rules, so the rate this slice yields will be a tuned measurement, and
`adjudication.json` records `"tuned": true`. The held-out split is kept to report
a different star band (1,242 to 2,999, against main's 6,929 and up), not as a
test set.

## Adjudicating

Verdicts follow [`../triage.md`](../triage.md): `true_positive` (the file really
contains what the rule says), `false_positive` (AAK is wrong) or `ambiguous`
(defensible either way; denominator only). They are given blind and reach
`adjudication.json` only through an import:

1. `run.py --blind-sheet /outside/sheet.csv` writes every finding, with its
   rule's title, the matched line and three lines either side from the local
   cache, to a CSV outside the repository, and a Markdown twin beside it for
   reading. It shows no severity and no proposed verdict, and the rows come in
   an order drawn from a hash of each finding. It holds third-party text, so it
   refuses a path inside the repository. Leave
   [`adjudication-worksheet.md`](adjudication-worksheet.md), which proposes
   verdicts, unread until yours are imported.
2. Fill the `verdict` and `note` columns, then run
   `run.py --import-verdicts /outside/sheet.csv --rater NAME`. The import is all
   or nothing. It refuses an unknown code, a finding `adjudication.json` does
   not list, an evidence hash that the file or a fresh scan of the cache no
   longer matches, a sheet inside the repository, a second rater's sheet, and
   any import while this page has no gate decision rule. It records the rater,
   the date, `"blind": true` and the decision rule's SHA-256. A blank row stays
   pending, so a sheet can come back in parts.
3. `run.py --compare-proposals` prints the agreement count, Cohen's kappa and
   the rows where the blind verdicts and the worksheet differ. Re-importing with
   `--second-look` revises a verdict after that comparison: the row keeps its
   blind verdict and is marked `revised`, and the status says how many moved.
   `run.py --agreement OTHER.csv` compares a second rater's filled sheet the same
   way, without importing it.
4. Once every verdict is set, `run.py --write-status` replaces the status
   section above with the counts, false-positive rate and precision per rule and
   overall, each with its Wilson 95% CI, and whether each rule meets the bar.
   `make fp-instruction-check` holds that section to exactly what the writer
   produces from the verdicts. While any verdict is null it requires this page
   to say it is pending and to state no rate.

`run.py --sheet <path>` still writes the older reading list, with severities, for
browsing the findings; it is not for adjudicating.

## Limitations

- **"Benign" is a proxy.** Popular, public, maintained repositories are a
  reasonable stand-in for instruction files written in good faith, but some may
  contain real problems, and those are true positives, not noise.
- **Tuned, not held out.** See above.
- **One snapshot.** Each file is pinned at its repository's branch head on
  2026-10-10, and a repository that changes its instruction files later is
  measured as it was then.
- **Only the files SENTINEL listed.** `.claude/CLAUDE.md`, `.windsurfrules`,
  `.roo/rules` and `.kiro/rules` are read by the rules but appear in no listing,
  so they are not measured here. The scoped rule, command and agent files of the
  same repositories are pinned from their git trees instead, and measured in
  [Scoped instruction files](#scoped-instruction-files).
- **The CVE-feed exclusion matches by name, and coarsely.** `supabase/mcp` is
  excluded because its repository name equals the `mcp` package, and
  `ruvnet/ruflo`, one of the three `AAK-AGENT-006` hits read in #771, is
  excluded because `ruflo` is a CVE-pinned package. The predicate was not
  adjusted after seeing that, which is the point of pre-registering it.
- **Scope is HIGH/CRITICAL.** MEDIUM and LOW findings are not adjudicated; this
  measures the severities that fail a build.
- **No third-party text is committed.** `results.json` and `adjudication.json`
  key each finding by repository, path, line and rule, with a SHA-256 of its
  evidence, so the scan cannot be re-run from the repository alone.

## Scoped instruction files

`AAK-AGENT-001` to `-006` also read each client's rule, command and agent files
(`.cursor/rules/*.mdc`, `.github/instructions/`, `.github/prompts/`,
`.claude/commands/`, `.claude/agents/`, `GEMINI.md`, Gemini CLI and Codex TOML
prompts, the prompts of prompt hooks, and the rest of the `scoped-instructions`
rows of `agent_audit_kit/surfaces.py`). They report there at INFO while
`agent_audit_kit/rules/gating.py` `MEASURING` holds them, because nothing had
measured them on such files. This section does. The root slice above does not
move: the scoped files are pinned, scanned and adjudicated in files of their own
(`manifest-scoped.json`, `results-scoped.json`, `sample-scoped.json` and, once a
person imports verdicts, `adjudication-scoped.json`).

**Corpus.** The same benign repositories at the same commits, under the same
predicate. The SENTINEL listings name root files only, so `fetch.py pin-scoped`
(`make fp-instruction-pin-scoped`, read-only `gh api` calls) lists each
repository's root tree at the commit `manifest.json` pins, then each root
directory a scoped row names, recursively, and keeps every file the scanner
itself reads as a scoped file there (`corpus.scoped_files_in` asks the scanner's
own walkers, so the pin cannot drift from a copy of their globs). Each file is
fetched through `git/blobs` and checked against its git blob SHA, then pinned in
`manifest-scoped.json` by repository, commit, path, git blob SHA and SHA-256; the
bytes live only in the cache, like the root files. At most 40 files per
repository, chosen in an order drawn from a hash of each path (seed
`aak-fp-instruction/scoped-files`) so one client's folder cannot crowd out the
others, and none over 512,000 bytes.

**Not tuned on these files.** The `AAK-AGENT-*` matchers were reworked on these
repositories' root files (#771, #869). Their scoped files were first read for
this pin, on 2026-12-07, and no matcher has changed since.

**Run.** `run.py --scoped --write` scans each repository's scoped files alone
with the whole engine, against the committed feed snapshot, and records every
finding with the severity the registry gives its rule, so the INFO shipping
does not hide what is measured.

### Scoped run

Written by `run.py --scoped --write` from `manifest-scoped.json`, `results-scoped.json` and `sample-scoped.json`; `make fp-instruction-check` holds it to exactly that.

886 of the slice's 887 repositories were listed at their pinned commits (1 commit the API no longer serves), and 187 keep at least one scoped file: 1,598 files in all, 1,352 of them pinned (3 repositories over the 40-file cap, 1 file skipped for size or case, 0 tree listings truncated).

| Client | Files |
|--------|------:|
| claude-code | 628 |
| cursor | 314 |
| vscode-copilot | 232 |
| opencode | 83 |
| gemini-cli | 32 |
| openai-codex | 25 |
| kiro | 15 |
| windsurf | 10 |
| cline | 3 |
| amp | 2 |
| zed | 2 |
| continue | 1 |
| goose | 1 |
| jetbrains-junie | 1 |
| roo-code | 1 |
| trae | 1 |
| warp | 1 |

| Kind of file | Files |
|--------------|------:|
| instructions | 566 |
| commands | 433 |
| subagents | 343 |
| prompt-hooks | 10 |

The engine raises 721 findings on them (0 scanner failures). The six measured rules, at the severity the registry gives them (they ship at INFO here), and what is adjudicated:

| Rule | Registry severity | Findings | Repositories | Adjudicated | How chosen |
|------|:-----------------:|---------:|-------------:|------------:|------------|
| `AAK-AGENT-001` | CRITICAL | 3 | 2 | 3 | every finding |
| `AAK-AGENT-002` | LOW | 498 | 51 | 50 | seeded sample of 50 |
| `AAK-AGENT-003` | HIGH | 4 | 2 | 4 | every finding |
| `AAK-AGENT-004` | MEDIUM | 18 | 5 | 18 | every finding |
| `AAK-AGENT-005` | MEDIUM | 166 | 23 | 50 | seeded sample of 50 |
| `AAK-AGENT-006` | HIGH | 2 | 2 | 2 | every finding |

131 findings go to the blind sheet (sample seed `aak-fp-instruction/scoped-sample`).

Other rules, which ship at their own severity here and are outside `MEASURING`: `AAK-HOOK-004` 13, `AAK-HEALTHCARE-AI-004` 7, `AAK-AGENT-TRUST-004` 3, `AAK-AIACT50-001` 3, `AAK-HOOK-REPO-SCRIPT-001` 2, `AAK-IPI-WILD-CORPUS-001` 2. Their findings at a registry severity of HIGH or CRITICAL (`AAK-HOOK-REPO-SCRIPT-001`, `AAK-IPI-WILD-CORPUS-001`) are on the sheet too, for the record; those verdicts decide nothing here.

### Scoped decision rule (pre-registered)

Written on 2026-12-07, before any scoped finding had a verdict, for the
maintainer to approve before the first import. `run.py --scoped
--import-verdicts` records this subsection's SHA-256 in
`adjudication-scoped.json`, and `make fp-instruction-check` fails if a word of
it changes after that, so the rule cannot be fitted to the verdicts it decides
on.

1. **What is judged.** The entries of `sample-scoped.json`. For each of
   `AAK-AGENT-001` to `-006`: every finding on the scoped files when the
   registry gives the rule HIGH or CRITICAL (`-001`, `-003`, `-006`); for a
   MEDIUM or LOW rule (`-002`, `-004`, `-005`), every finding when it has 50 or
   fewer, else the 50 that come first in the order a hash of each finding draws
   (seed `aak-fp-instruction/scoped-sample`). Any other rule's finding whose
   registry severity is HIGH or CRITICAL is on the sheet too, for the record,
   and decides nothing below. Verdicts use the codes of the gate decision rule
   above and [`../triage.md`](../triage.md), given blind on the sheet
   `run.py --scoped --blind-sheet` writes.
2. **The measure.** For each of the six rules, precision is its true positives
   divided by all of its adjudicated findings on scoped files. An ambiguous
   verdict counts in the denominator and never as a true positive. A sampled
   rule's precision is its sample's. The bar is a point precision of at least
   0.80. The Wilson 95% CI is printed beside it and does not decide.
3. **One decision per rule, for every scoped row.** `MEASURING` is keyed by
   family, so a rule leaves it for every `scoped-instructions` row at once:
   every client, every kind of file, and prompt hooks. Counts by client and by
   kind of file are printed and decide nothing, and no client, kind or file is
   taken out of a rule's denominator after the verdicts are seen.
4. **At or above the bar.** The rule leaves `MEASURING["scoped-instructions"]`
   in the pull request that publishes its number in this section, and from then
   on reports on scoped files at its registry severity. `AAK-AGENT-001`, `-003`
   and `-006` are also held in `NOT_GATING` for root instruction files and stay
   there until the gate decision rule above lets them go, so for them leaving
   `MEASURING` changes the severity they report at, not whether they fail a
   build.
5. **Below the bar.** The rule stays in `MEASURING`, at INFO on scoped files,
   and its limitations gain a sentence giving its precision there. A narrower
   matcher is a later change: the scoped slice is re-run, every finding it
   raises without a verdict is adjudicated blind, and the narrowed rule must
   then meet the bar to leave.
6. **No finding.** A rule with no finding on the scoped files stays in
   `MEASURING`, and the status says it was measured at zero findings, not at a
   precision.
7. **All at once.** No rule leaves `MEASURING` until every entry in
   `sample-scoped.json` has a verdict, and the status is written only then. A
   re-pin or re-run that moves the sample under existing verdicts fails
   `make fp-instruction-check`, and the moved entries are adjudicated again
   before any rule leaves.

### Scoped status: pending adjudication

No scoped finding has a verdict yet, so this section states no precision for
any rule, and all six `AAK-AGENT` rules stay in `MEASURING`, at INFO on scoped
files. `adjudication-scoped.json` does not exist until the first import creates
it.

### Scoped adjudicating

The same blind path as the root slice, with `--scoped`:

1. `run.py --scoped --blind-sheet /outside/scoped.csv` writes one row per entry
   of `sample-scoped.json`, with the rule's title, the matched line and three
   lines either side from the cache, in an order drawn from a hash of each
   finding, with no severity and no proposed verdict, and a Markdown twin beside
   it. It refuses a path inside the repository.
2. Fill the `verdict` (`true_positive`, `false_positive` or `ambiguous`) and
   `note` columns, then run
   `run.py --scoped --import-verdicts /outside/scoped.csv --rater NAME`. It
   refuses exactly what the root import refuses, writes only
   `adjudication-scoped.json` (creating it on the first import), and never reads
   or writes `adjudication.json`. A blank row stays pending.
3. `run.py --scoped --agreement OTHER.csv` compares a second rater's filled
   sheet without importing it. There is no worksheet of proposed verdicts for
   the scoped sample.
4. Once every verdict is set, `run.py --scoped --write-status` replaces the
   status above with each rule's counts and precision, its Wilson 95% CI, whether
   it meets the bar and whether it is still in `MEASURING`. Apply the decision
   rule to `agent_audit_kit/rules/gating.py` in the same change:
   `tests/test_gating.py` fails if a rule leaves `MEASURING` without its
   precision in this section.

### Scoped limitations

- **Most clients are thin.** Claude Code, Cursor and Copilot files are most of
  the pin (the client table above); many clients have a handful of files or
  none. The decision is per rule over the whole family (rule 3), so it covers
  those clients' rows on evidence drawn mostly from the big three.
- **HIGH and CRITICAL findings are rare here.** Their rules fire on few scoped
  files, so their precision rests on a handful of verdicts; the Wilson interval
  beside each says how little that decides.
- **Root folders only.** The scanner reads these rows at the project root, so a
  nested copy in a subdirectory is neither read nor pinned.
- **Caps.** At most 40 files per repository and none over 512,000 bytes; the
  run section counts what the caps left out.
- **One snapshot**, at the commits the root slice pinned on 2026-10-10. A
  repository whose pinned commit the API no longer serves is counted as not
  listed.

## History

| Run | Slice | HIGH/CRIT | FP / adjudicated | Rate | Note |
|-----|------:|----------:|-----------------:|-----:|------|
| 2026-10-10 | 892 | 29 | pending | — | First run. Corpus pinned the same day from SENTINEL `2b70c36`. |
| 2026-12-02 | 891 | 29 | pending | — | NousResearch/hermes-agent left the slice once AAK-HERMES-CVE-2026-140425-001 put it in a shipped CVE feed. One MEDIUM finding fewer (this row first said LOW; `results.json` at that run says MEDIUM); HIGH/CRITICAL unchanged. |
| 2026-12-07 | 891 | 29 | pending | — | `AAK-AGENT-001` to `-006` read `GEMINI.md` as a scoped file, at INFO: one INFO finding more (1,367 to 1,368); HIGH/CRITICAL unchanged. The same repositories' scoped files pinned and scanned in their own section. |
| 2026-12-07 | 890 | 29 | pending | — | HKUDS/DeepTutor left the slice once AAK-MCP-DEEPTUTOR-CVE-2026-142227-001 put `deeptutor` in a shipped CVE feed, with its one MEDIUM finding (`AAK-AIACT50-001`; 1,368 to 1,367). It held no scoped file, so the scoped run is unchanged. HIGH/CRITICAL unchanged. |
| 2026-12-17 | 889 | 29 | pending | — | CursorTouch/Windows-MCP left the slice once AAK-MCP-WINDOWSMCP-CVE-2026-154174-001 put `windows-mcp` in a shipped CVE feed, with its one LOW finding (1,367 to 1,366). It held no scoped file, so manifest-scoped.json loses its empty record. The scoped run gains two AAK-HOOK-REPO-SCRIPT-001 findings (HIGH, for the record) on Cursor `sessionStart` hooks, a rule of 0.7.8 (719 to 721). AAK-AGENT-REPO-SCRIPT-001 raises nothing here: this slice holds the instruction files alone, never the scripts they name. HIGH/CRITICAL unchanged. |
| 2026-12-19 | 888 | 29 | pending | — | MemPalace/mempalace left the slice once AAK-MCP-MEMPALACE-CVE-2026-155676-001 put `mempalace` in a shipped CVE feed, with its two instruction files and no finding (1,366 unchanged; 1,419 to 1,417 files). It held no scoped file, so manifest-scoped.json loses its empty record and the scoped run is unchanged. HIGH/CRITICAL unchanged. |
| 2026-12-26 | 887 | 29 | pending | — | tirth8205/code-review-graph left the slice once AAK-MCP-CODEREVIEWGRAPH-CVE-2026-158880-001 put `code-review-graph` in a shipped CVE feed, with its four instruction files and their ten MEDIUM `AAK-AGENT-005` findings (1,366 to 1,356; 1,417 to 1,413 files). The scoped run loses its one scoped file, a `GEMINI.md` with no finding (1,353 to 1,352 files, 721 findings unchanged). HIGH/CRITICAL unchanged. |

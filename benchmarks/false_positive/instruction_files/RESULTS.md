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

On a **891-repository benign slice** (1,421 instruction files), the shipped
engine raises **29 HIGH/CRITICAL** findings, on 15 repositories (1.7% of the
slice). Every one of them is up for adjudication, not a sample.

| Rule | Severity | Findings | Repositories |
|------|:--------:|---------:|-------------:|
| `AAK-AGENT-001` | CRITICAL | 12 | 6 |
| `AAK-AGENT-003` | HIGH | 10 | 3 |
| `AAK-IPI-WILD-CORPUS-001` | HIGH | 5 | 5 |
| `AAK-AGENT-006` | HIGH | 2 | 2 |

By split, the main manifest (569 repositories in the slice) carries 27 of them
and the held-out manifest (322) carries 2.

`AAK-IPI-WILD-CORPUS-001` is not an instruction-file rule by design: it reads
every `.md`, `.txt`, `.yml`, `.yaml`, `.json` and `.py` file, so it reads
instruction files too. The run uses the whole engine, not only the
`AAK-AGENT-*` scanners, for exactly this reason: the question is what fires on
these files when a build scans them.

All severities, 1,368 findings in total (1.53 per repository):

| Severity | Findings |
|----------|---------:|
| critical | 12 |
| high | 17 |
| medium | 446 |
| low | 893 |

The low count is almost entirely `AAK-AGENT-002` (a plain link in an instruction
file, reported as inventory since v0.6.8), and no scanner failed on any file.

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

**Resulting n = 891**: 930 listed → 2 not found on GitHub → 1 archived → 13 in a
shipped CVE feed → 23 with no instruction file fetched (17 list none, 6 list
files that return 404 at the pinned commit) → **891**. The thirteenth,
NousResearch/hermes-agent, left on 2026-12-02 when a CVE pin named it.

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
  so they are not measured here.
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

## History

| Run | Slice | HIGH/CRIT | FP / adjudicated | Rate | Note |
|-----|------:|----------:|-----------------:|-----:|------|
| 2026-10-10 | 892 | 29 | pending | — | First run. Corpus pinned the same day from SENTINEL `2b70c36`. |
| 2026-12-02 | 891 | 29 | pending | — | NousResearch/hermes-agent left the slice once AAK-HERMES-CVE-2026-140425-001 put it in a shipped CVE feed. One LOW finding fewer; HIGH/CRITICAL unchanged. |

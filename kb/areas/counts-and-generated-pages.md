---
owners: [sattyamjjain]
last_verified: 2026-12-12
---
# Counts and generated pages

AAK prints its own numbers in many places: rule, scanner, command, framework and category counts,
the README test count, coverage tables, the CVE latency figure, the GitHub About text. Most surfaces
are generated from the registry; hand-written prose counts are guarded by `scripts/check_counts.py`.
How the guards and regenerators work is in the root `CLAUDE.md` ("Counts: constants and surfaces
generated, prose guarded", "The guard is phrase-based", "Generate + `-check` twin"). This page holds
the rulings, the reasons and the traps.

Why it matters: a reader who checks one public number and finds it wrong discounts the rest. Public
figures are therefore generated from code, or carry a dated check
([why](../decisions/2026-12-06-public-figures-generated-or-dated.md)).

Related pages: [CVE dispositions](cve-dispositions.md) (latency page, ledger),
[releases](releases.md) (release cut steps), [benchmarks and research](benchmarks-and-research.md)
(report figures and their markers).

## Regenerate, never hand-fix

- A conflict in a generated file is resolved by taking main's side and regenerating from the merged
  registry. Then bump only the prose lines `check_counts.py` names, on exactly those lines.
- Never `git checkout --ours` or `--theirs` a whole README. It drops the branch's other edits; a
  badge line had to be re-added by hand once. Resolve numbers-only hunks in place, then regenerate.
- Keep the count-touching files in the last commit of a branch
  (`chore(counts): regenerate the count surfaces for <N> rules`). A rebase onto a moved main is then
  regenerate-only. On rebase, drop an old counts commit rather than cherry-pick it: it conflicts in
  every generated file.
- In a multi-agent build, lanes never run the sync scripts and never touch counts, README,
  `CLAUDE.md`, `rules.json`, generated docs or `CHANGELOG.md`. The lead regenerates once on the
  combined branch, after every lane's final commit, since a lane may still rename a rule id
  ([why](../decisions/2026-11-11-lead-regenerates-counts-once.md)). A lane's expected test failures
  are exactly those: counts, `rules.json`, generated pages, `docs/cve-latency.md`, the test-count
  anchor.
- `sync_rule_count.py --check` compares counts only. After any edit to a rule's text, rerun
  `PYTHONPATH=. python scripts/sync_rule_count.py --regenerate`, or `rules.json` drifts and the bot
  proposes the fix after merge.
- The rule-count bot (`sync-rule-count.yml`) runs on every push to main that touches rule or scanner
  source. It proposes drift as a PR from `bot/rule-count-sync`; it used to push to main directly,
  which the main ruleset now refuses. Re-check main before landing the next commit.
- Keep generated numbers out of commit messages and CHANGELOG lines. "Test count regenerated
  (3,762)" went stale on the next rebase. A released CHANGELOG line is left as released.
- Conflict tooling: `docs/cli.md` is partly hand-written, so it is not a generated file; a resolver
  that treated it as one dropped two PRs' rows. Any hunk carrying a CVE id, a GHSA id or a date, and
  any data JSON file, goes to a person: a resolver once lost six dates from
  `docs/data/cve-published.json` because the clash "differed only in digits".

## What a rule change moves

The root `CLAUDE.md` lists the regenerate commands. The traps around them:
- `sync_rule_count.py --regenerate` does not own every README number. The OWASP rows belong to
  `gen_owasp_coverage.py`, and `docs/coverage/*.md` to `gen_coverage.py`. After regenerating,
  `git diff origin/main -- README.md` should show only the branch's own change.
- A full pytest run rewrites README's OWASP block and `docs/owasp-agentic-coverage.md` in place when
  they are stale, instead of failing. Run `git status` after every suite run, and after killing one:
  a killed run once left `docs/comparisons.md` claiming 99 frameworks.
- `benchmarks/determinism/RESULTS.md` records the rule count. Regenerate it with
  `python benchmarks/determinism/run.py --write`, then restore its wall-clock line, which is this
  machine's timing and only churn.
- `public/owasp-agentic-coverage.json` carries a `last_updated` stamp. Drop a regeneration whose
  whole diff is that stamp. Read the diff before reverting, though: a reflexive revert once threw away
  a real 371 to 375 change, and at the 0.7.0 cut one threw away the 744-rule update.
- The README's fix-recipe share moves with the rule count; `test_fix_recipe_coverage` fails until it
  is regenerated.
- A new compliance framework moves the framework count: run `make cli-reference` too (the
  `--compliance` values change) and bump every "N frameworks" line the guard names.
- Stale bytecode: the sync can rewrite `agent_audit_kit/__init__.py` within the same second it was
  loaded, and Python then serves the old `SCANNER_COUNT` from the `.pyc`. Touch the file after
  syncing, or delete that one `.pyc`.
- `check_counts.py` reports on stderr. Read its whole output, not a tail. A line holding two counts
  in one phrase may need a second run; loop until clean.
- `check_counts.py` reads git-tracked files only. Check an untracked file's counts by hand.
- A count in a phrasing no guard reads rots silently. In `CLAUDE.md`, reuse a guarded phrasing, or
  point at a page whose count a test checks (`docs/RELEASING.md` for the release job count).

## README

- `tests/test_readme_contract.py` caps the README at 2,500 words. Over the cap, move a section into
  `docs/` and link it; never cut meaning to fit. It sat at about 2,497 words on 6 Dec, so every
  addition must pay for itself. Three scanner paragraphs moved out on 6 Dec; the fix-recipe paragraph
  moved to `docs/fix.md` with the OpenSSF badge (#1398).
- The `<!-- test-count:total -->` anchor counts `def test_` functions. Any PR that adds or removes
  tests regenerates it. So test-adding PRs merge one at a time: the second rebases, takes main's line
  and lets the sync recount. PRs that add no tests can merge in parallel.
- The index-cadence line goes stale at each weekly MCP Security Index snapshot (Mondays, 07:11 UTC).
  From then the link-check job fails every PR that touches markdown, until
  `python scripts/index_cadence.py` re-renders the line on that branch. Nothing bot-commits it. A
  snapshot older than 10 days fails regardless.
- Headline report figures sit inside `report:` markers and are generated from `results.json`.

## The rule total and its split

Outside a generated table, the rule total is shown with the number of detection rules and the number of
per-CVE version pins beside it, and never as the lead claim
([why](../decisions/2026-12-19-rule-total-shown-with-its-split.md)). Both numbers must come from
`scripts/sync_rule_count.py`, beside `RULE_COUNT`, and be guarded like the total; a hand-written copy of
either is a bug.

- `DETECTION_RULE_COUNT` and `PIN_RULE_COUNT` sit beside `RULE_COUNT` in `agent_audit_kit/__init__.py`,
  from `rules.pins.rule_split()`. `sync_rule_count.py` writes them, the `rule-count:detection` and
  `rule-count:pins` markers (README, `docs/index.md`, `docs/launch/CHECKLIST.md`), `docs/rules.md`
  and `funding.json`; `render_repo_metadata.py` fills the About template's `{DETECTION_RULE_COUNT}`
  and `{PIN_RULE_COUNT}`. `check_counts.py` reads "N detection rules" as the detection half and
  "N per-CVE version pins" as the pins, so a hand-written total phrased as "N detection rules"
  fails. `tests/test_rule_split.py` asserts the two add up to `RULE_COUNT`.

## The GitHub About text

- `make repo-description` renders it from the counts. Never retype it: a hand-typed version once
  differed by one character and failed the guard.
- `make count-check` ends with `render_repo_metadata.py --check-live`, which compares the live About
  ([why](../decisions/2026-09-27-about-text-checked-live.md)). A branch that changes a count fails it
  until after merge. That is expected. CI's tokenless job prints "not compared ... Skipped, not a
  pass".
- Set the About right after the count change merges, never before. Ahead of main, it turns the daily
  `description-liveness.yml` red. Release's `description-liveness` and `count-liveness` jobs gate no
  publish job; they are red, not blocking.
- Who edits it: as of 12 Dec 2026, ForMe applies the edit on Sattyam's yes, batched so he approves one
  edit per round of merges ([why](../decisions/2026-12-11-about-edits-on-owner-yes.md)). After a
  count-changing merge, give the rendered text and say the live check stays red until it is applied.

## The coverage page and its bot PR

- `scripts/build_coverage_page.py` writes `site/coverage/index.html`. `coverage-page.yml` rebuilds it
  nightly at 04:17 UTC and proposes it as a PR from `bot/coverage-page`. It used to push to main.
- Merge that PR at least once a week. `ci.yml`'s counts job fails every PR once the committed page's
  CVE-latency figure is more than 7 days old.
- When a page change lands on main, open PRs that touch the page conflict, and a conflicting PR runs
  no CI at all; the checks list shows one skipped job. Merge main in and rebuild the page; never
  hand-resolve it.
- Rebuild the page in any PR that changes latency rows (see [CVE dispositions](cve-dispositions.md)).

## Rule pages on the docs site

- One page per rule is built at deploy time and never committed. A new rule has no page until
  `mcp-security-index.yml` redeploys the site (weekly). Triggering a deploy by hand publishes the site,
  so it needs Sattyam's OK.
- Never link a generated per-rule page from a hand-written doc: lychee checks `docs/` as committed,
  where the page does not exist. Link `rules/index.md`.

## Numbers outside the repo

- An outside list entry quoting AAK carries a dated rule count ("440 rules (as of v0.6.31)") and the
  Apache-2.0 licence (relicensed from MIT on 2026-09-08).
- When a pin batch merges without a release, `RULE_COUNT`, the badge and the About run ahead of PyPI.
  Plan the release in the same pass, or say how long the drift will last.
- `docs/comparisons.md` was out of date on 6 Dec 2026. Refresh it before anyone links it.
- Rerun every quoted count the day before any presentation.

## The docs site

- `docs/` is the MkDocs source of the public docs site. `scripts/mkdocs_hooks.py` adds one page per
  registry rule and the State of MCP report at build time; those pages are never committed.
- `docs/index.md` is the same file as `docs/INDEX.md` on macOS's case-insensitive file system. That is
  why this knowledge base lives in `kb/`, not `docs/`; never move it there.
- The playground (`docs/playground/`) loads Pyodide from jsDelivr, pinned to one release with a
  Subresource Integrity hash, and checks Pyodide's package list and the AAK wheel against their hashes
  before using them. It is not self-hosted.
- The site must load nothing from Google Fonts (`font: false`), and `docs/trust/privacy.md` lists every
  outside host a page contacts. A theme feature, embed or script that adds one changes that page too.
- Deploying the site is Sattyam's call (see below).

## If you are changing this

- Never resolve a generated file by hand, and never commit one you have not regenerated on the
  final head. "Merged cleanly" does not mean "current": run `sync_rule_count.py --check` after every
  restack.
- Adding a count phrasing to prose: reuse a `PATTERNS` phrasing in `scripts/check_counts.py`, or add
  one there. A new phrasing nothing guards is how two `CLAUDE.md` lines rotted.
- Two PRs that both add tests, or both edit rule text in `builtin.py`, will conflict. Merge them in
  sequence and regenerate between.
- Editing the About, deploying the docs site, or changing the README word cap needs Sattyam's yes.

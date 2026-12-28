---
owners: [sattyamjjain]
last_verified: 2026-12-20
---
# CI and repo governance

How a change gets onto `main`: the branch ruleset, the CI checks, the bots, the security scorecards, and the
merge habits that keep a sole-maintainer repo honest. The release workflows have their own page,
[releases](releases.md). `.github/CLAUDE.md` already has the workflow-writing rules and what each job checks;
this page holds the rulings behind them and the traps.

## The `main` ruleset

- `main` requires a pull request and nine passing checks, with no bypass: the five Linux test legs (Python
  3.9 to 3.13), the Windows leg on 3.12, "Timing tests", "Reports and proxy (Python 3.12)" and "Rendered
  counts match the registry" ([why the two](../decisions/2026-12-20-timing-tests-in-parts-beside-the-legs.md)). Force-push and
  deletion are blocked. The JSON is `.github/ruleset-main-step-b.json`
  ([why](../decisions/2026-12-09-main-requires-pr-and-eight-checks.md)). The macOS leg is not required: it
  runs nightly and before every release instead
  ([why](../decisions/2026-12-13-macos-leg-nightly-and-release.md)).
- The live ruleset carries fields the repo JSON lacks (`required_reviewers`,
  `require_extra_approval_for_unattributed_changes`, `allowed_merge_methods`, `do_not_enforce_on_create`).
  To change it, GET the live ruleset, edit that, and PUT it back; never PUT the repo file as it stands.
- It went on in two steps, because a required check also applies to direct pushes and would have blocked the
  bots that pushed to `main` ([why](../decisions/2026-12-06-ruleset-in-two-steps.md)). Before 9 Dec the
  ruleset existed but was disabled and pointed at no branch, so Scorecard's Branch-Protection read 0.
- No approving review is required (a sole maintainer cannot approve his own PR), and "require branches to be
  up to date" is off. A stale but green PR still merges, so check it against current `main` yourself.
- CodeQL, the self-scan, link-check and fuzzing are not required checks. A red one does not block a merge, so
  read them before merging. Nor is SafeDep: its red on a CVE batch's fixtures, which pin vulnerable releases
  on purpose, is accepted, and the fixtures stay as the pin reads them
  ([why](../decisions/2026-12-26-safedep-red-on-pinned-fixtures-accepted.md)).
- Even when Sattyam says "merge now", the ruleset makes the PR wait for its nine checks.

## The bots

- No workflow pushes to `main`. Each bot pushes its own branch and opens or updates a PR through
  `scripts/bot_pr.py`; only the docs deploy pushes, to `gh-pages`.
- That needs the repository setting "Allow GitHub Actions to create and approve pull requests". Sattyam turned
  it on on 2026-12-09. It also lets Actions approve PRs, which is why it waited for his explicit yes. If it is
  ever off again, `bot_pr.py` prints a warning naming the setting and stays green, the coverage page stops
  refreshing, and CI goes red about a week later.
- GitHub holds the CI runs of a PR that `GITHUB_TOKEN` opens until someone with write access approves them
  (the merge box, or the runs' approve API). Read a bot PR's diff before merging: #1403 added 12 npm
  malware packages from OSV and touched nothing else.
- The coverage-page bot rewrites `site/coverage/index.html`. When its PR merges, an open PR that touched that
  page conflicts with `main`, and a conflicting PR runs no CI at all: only GitGuardian reports. Rebase, take
  main's page, regenerate it from the branch's data with `TZ=UTC`, and push with a lease.

## Merging

- Claude merges open PRs on green without asking, under Sattyam's standing ownership
  ([why](../decisions/2026-12-08-standing-merge-and-patch-tag-ownership.md)). Release tags are covered on the
  [releases](releases.md) page. Sattyam may say stop at any time.
- Wait for every CI leg before merging, not the first checks to report
  ([why](../decisions/2026-11-12-wait-for-every-ci-leg.md)). A check list read seconds after a push holds only
  app checks; #1370 merged early that way and let a flaky failure onto `main`.
- Merges are squash merges, subject = PR title plus `(#N)`. The 0.7.0 completeness build was the one
  rebase-merged exception, to keep one commit per item.
- Merge with the head pinned (`gh pr merge --match-head-commit` takes the full SHA, never an abbreviation),
  then compare `main`'s tree with the head CI tested. GitHub refuses a merge issued seconds after a force-push,
  until `headRefOid` shows the pushed head.
- Stacked PRs: stack in merge order with every base left as `main` (`deleteBranchOnMerge` is off). After each
  squash, replay the next with `git rebase --onto origin/main <old base head>`, check its tree equals the green
  head, push with a lease and merge. Stop on any tree mismatch or conflict. Each stacked PR's body says its
  diff shows earlier PRs until they merge. PRs that each change the README test count merge one at a time.
- No closing keywords for CVE issues or partial fixes. GitHub reads "close #N" anywhere in a body or a commit
  message and closes the issue as completed on merge. After pushing, check `closingIssuesReferences` is empty.
- A squash merge concatenates every commit message onto `main`, and `git commit -F` strips lines starting
  with `#`. Never start a body line with `#1234`.
- Dependabot PRs merge only after checking each lock-file hash is one PyPI publishes for that version, and
  each action pin's SHA against its tag (dereference an annotated tag). One whose CI ran on an older `main` is
  checked to touch none of the newly merged files.
- Claude Code's safety check may refuse a merge, a PR or issue close, an issue comment or a remote branch
  delete as an external or destructive write. Hand those to Sattyam as `!` commands, with any body written to
  a file first. Never route around a refusal through the raw API.
- On the maintainer's machine the gh CLI can fall back to a read-only account mid-session. Switch accounts
  right before each write, `git push` included.

## Checks and their known failures

- CI tests Python 3.9 to 3.13 on Linux and 3.12 on Windows on every pull request. `macos.yml` tests 3.12 on
  macOS nightly (02:37 UTC), on demand, and inside every release, where `build` waits for it. A red nightly
  blocks no pull request, so read the latest one before cutting a release. CI must test the Python the image runs
  ([why](../decisions/2026-12-06-docker-image-python-313.md)). The 3.9 leg runs on `ubuntu-24.04` because
  26.04 runners have no 3.9 build; until #1178 pinned it, every PR's test legs were red.
- Tests run across each runner's cores with pytest-xdist (`-n auto`); the Linux legs then run the `timing`
  tests one at a time, which is now the long pole (14 to 22 minutes a leg). A full run takes about 25 to 38
  minutes, the 3.12 leg longest because it alone also runs the SARIF, OWASP and `score` scans
  ([why](../decisions/2026-12-13-ci-parallel-tests-and-no-repeat-work.md)). A failing Linux leg cancels the
  others (fail-fast). A newer push to a pull request cancels its outdated run; pushes to `main` never cancel
  each other, and the Windows leg does not run on them.
- CodeQL fails a PR on any new high alert in changed code, test files included. It flagged substring host
  checks (`"github.com" in token`, `startswith("github.com/")`), a TLS minimum below 1.2, nested-quantifier
  regexes and SQL built from a request in test fixtures. Read alerts through the check run's annotations. A
  CodeQL failure with no finding is usually the Actions app's hourly API limit; re-run it. Medium alerts show
  only as warnings. Old false positives were dismissed with reasons (2026-12-08: three that print counts and
  booleans, never a secret).
- GitGuardian scans every commit of a PR. A test constant whose name holds AUTH, TOKEN, KEY or SECRET and
  whose value is long reads as a secret: name such constants `*_RULE` or `*_PIN`, compute fingerprints in
  tests, and build `.env` fixtures at run time. Fix a slip in the commit that added it and force-push the
  feature branch. Incidents stay "Triggered" after the fix; marking them false positives is Sattyam's job in
  the dashboard. All incidents so far have been false positives.
- The self-scan job runs the local Action, so it also builds the merged Dockerfile. What it fails on is on the
  [scanners](scanners.md) page.
- Link check (`link-check.yml`): lychee runs on PRs, pushes and the Monday cron; the daily cron runs nav
  liveness alone, which skips on PRs. A 403 or 503 from an outside site is usually transient: `curl` it, then
  `gh run rerun <id> --failed`. Exclude only an exact URL that stays blocked, with a dated comment, never a
  domain the README depends on (github.com is never excluded). Links to rule pages fail until the docs site is
  built, so write rule ids as plain text unless the page is hand-written. A link-rot fix outside the PR goes in
  its own small PR; then `gh pr update-branch` the blocked one, since a re-run reuses the old merge ref.
- The `index-cadence` job goes red on any docs PR after each weekly MCP Security Index snapshot, until the
  README line is re-rendered (`.github/CLAUDE.md` says how).
- Scorecard keeps its 15-minute limit on the step, not the job
  ([why](../decisions/2026-10-20-scorecard-v2-5-0-keeps-step-timeout.md)). To answer "is main green", count a
  cancelled run, and an in-progress run older than an hour, as failing.
- Fuzzing: `fuzz-pr.yml` fuzzes a PR that touches the package for five minutes inside a 30-minute job;
  `fuzz-batch.yml` runs weekly on Sundays and keeps the corpus. When GitHub's artifacts API keeps failing, the
  corpus download can use up the 30 minutes with no crash; re-run it.
- Infrastructure faults: a leg whose log stops mid-run lost its runner (re-run that leg); a macOS leg can be
  cancelled when no runner is free; a Windows Node script can take over 30 s to start (fix only if it recurs).

## Scorecard, OSV and Dependabot

Scorecard sat at 6.5 on 2026-12-05 and reached 7.7 to 7.8 by 10 Dec. Fuzzing and Vulnerabilities score 10.

- Vulnerabilities: the hits came from deliberately vulnerable lockfiles under `tests/fixtures/`. Each such
  folder carries an `osv-scanner.toml` marking it intentional, written by `make osv-ignores`, and a test fails
  on a new fixture folder without one ([why](../decisions/2026-12-08-scorecard-vulnerabilities-and-fuzzing.md)).
- Pinned-Dependencies: everything CI, the image and the fuzz build install is hash-pinned under `requirements/`.
  The alerts left are intentionally unpinned fixtures, dismissed as "used in tests", so 10/10 is out of reach
  by design ([why](../decisions/2026-12-10-fixture-pin-alerts-dismissed.md)). A fixture Dockerfile with a comment
  after a `LABEL` once made that check error out; `tests/test_dockerfiles_parse.py` now parses every one.
- Code-Review stays red until a second person reviews PRs. No Claude session, bot or second account
  approves a PR to move it; only a real outside reviewer does
  ([why](../decisions/2026-12-19-no-review-theatre.md)). Branch-Protection, CII Best Practices, CI Tests, SAST
  and Code-Review alerts were still open on 10 Dec; the Best Practices passing badge was earned that day.
- The lock files raised about 150 Dependabot alerts on the Python 3.9 and 3.10 pins that no fixed release
  supports; they were dismissed ([why](../decisions/2026-12-10-dismiss-old-python-lock-alerts.md)).
- `dependabot.yml` never proposes a ruff minor or major bump: a new ruff minor adds lint rules that turn CI red,
  so adopting one is a reviewed change with its fixes committed.
- Dependabot leaves the floors in `pyproject.toml` and `requirements/*.in` alone
  (`versioning-strategy: increase-if-necessary` on its pip and uv entries): a floor is
  the oldest release a user may install, and some newer releases drop Python 3.9, which AAK supports.
- Workflows hold no admin-scope token ([why](../decisions/2026-12-10-no-admin-tokens.md)).
- Every action is pinned to a commit, permissions are read-only at the top, and a checkout drops its credential
  unless its job pushes ([why](../decisions/2026-11-14-workflow-hardening-from-aikido.md)).

## Timing tests in CI

Linear-time tests are the most common false red. The playbook:

- Before calling a failure real, check the machine's load. Under load 8 to 18, re-run every timing test at low
  parallelism, or the failing one alone. Then time it back to back on the tip before and after the suspect
  change. If it passes but sits near its limit, resize it in a small fix PR rather than re-running again.
- No fixed CPU limit that holds locally but not on CI: a 2 s cap took 0.45 s locally and 2.01 s on a runner.
  Compare N against 4N instead (linear is about 4x, quadratic about 16x).
- Timing helpers pause the garbage collector
  ([why](../decisions/2026-12-10-pause-gc-in-timing-helper.md)).
- Tests that read a clock are marked `timing` automatically, and every test leg runs
  `pytest -n auto -m "not timing"`. Those legs may deselect nothing else; `tests/test_python_versions.py` and
  `tests/test_ci_timing_split.py` pin their commands, so revert any diagnostic edit to them.
- The timing tests run one at a time on runners of their own: on pull requests, Python 3.9 and 3.13 in two
  parts each (`AAK_TEST_SHARD`, split by `tests/_shards.py`); after each merge, 3.10 to 3.12; and every version
  in the release `test` job ([why](../decisions/2026-12-20-timing-tests-in-parts-beside-the-legs.md)). A red
  "Timing tests (Python 3.11, after merge)" on `main` blocks nothing, but the next release will fail on it, so
  fix it while the cause is fresh. To change the number of parts, change the matrix and the `/2` in
  `AAK_TEST_SHARD` together; the required check stays "Timing tests".
- The account's runners are shared with the owner's other repositories, so every workflow that runs on
  `pull_request` cancels the run a newer push makes outdated, and never a push to `main`
  (`tests/test_pr_run_concurrency.py`). Before that, a merge queue's rebases left outdated CodeQL, self-scan,
  registry-parity, playground, fuzz and link-check runs going: about 876 minutes on 20 Dec 2026.
  The "Timing tests" aggregator runs under `!cancelled()`: with `always()` it ran even in a cancelled run and
  held the group, so the newer run waited for a runner to finish a job whose result nobody needed.
- Megabyte parametrize ids once made CI logs 31 MB and jobs run 31 to 77 minutes; `tests/conftest.py` now
  shortens long ids and refuses any id over its limit.

## Local gates before a PR

Push first and let CI run the full suite ([why](../decisions/2026-12-20-push-first-ci-runs-the-full-suite.md)).
Before the push: `make lint`, `make typecheck`, `count-check` and the test files the change touches. While CI
runs: the self-scan diff against `main`, and `report-check`, `fp-check`, `fp-instruction-check` and
`neutral-real-configs-check` when the change could move them, since CI has neither the crawl nor the caches. Run
the full suite locally only to reproduce a CI failure, in a clean worktree. CI tests the PR merged into `main`,
so reproduce on the branch merged with `main`.

- Integrators run a fixed list of repo-wide guard test files after every pick
  ([why](../decisions/2026-12-06-repo-wide-guards-every-pick.md)).
- The default local mypy cannot target 3.9. To reproduce the 3.9 leg, install `[dev]` (plus `pytest-xdist`) in
  a 3.9 venv and run mypy and the suite there. The 3.9 run once found 61 failures the default Python missed,
  all from reading `result.stderr` off a bare `CliRunner` (Click 8.1 mixes it into stdout); use
  `tests/_cli.py` `split_runner()`.
- Run the Makefile benchmark checks with outputs in your own scratch folder when other sessions run them;
  they write fixed paths under `/tmp`.
- Clear ignored files between branches (`git clean -qfdx`). The repo ignores `env/`, so #1196's `env/`
  fixtures were never committed and only a clean checkout showed it. `git add` refuses `.env`-named files, and
  the global gitignore drops `.claude/settings.local.json` fixtures (check `git status --ignored`, then
  `git add -f`).
- A gate piped into `tail` reports `tail`'s exit code; redirect to a log and read `$?`. A capped run that ends
  before pytest prints its summary proves nothing. An `ls` glob that matches nothing hands pytest no paths, and
  it runs the whole suite.
- A conflict-resolution script that fails its own check can still let the next `git add && git rebase
  --continue` run. Grep the diff for conflict markers before pushing.

## The image build context

`.dockerignore` is an allow-list. With none, `COPY . /app` shipped the test fixtures, and Trivy reported a fake
mlflow install under `tests/fixtures` as the image's own (#1060). Add any new file the wheel build reads;
`tests/test_dockerignore.py` pins the list.

## Trust and governance pages

These pages are public statements about how AAK is run. Each says what holds today; changing one
changes a promise, so it needs Sattyam's yes.

- Only the latest release gets security fixes; a fix ships in a new release and is never backported
  (`SECURITY.md`).
- A new maintainer gets merge rights first, and release rights after shadowing two releases
  (`GOVERNANCE.md`, `MAINTAINERS.md`). Until a second maintainer joins, Sattyam holds every right.
  `docs/trust/succession.md` names no successor yet; finding one is an open question.
- `GOVERNANCE.md`'s "Review wanted" section names the areas that most need an outside reviewer
  and says no bot, AI assistant session or second account approves a pull request
  ([why](../decisions/2026-12-19-no-review-theatre.md)). The `good first issue` issues are the
  way in for a newcomer; keep the section's paths real (`tests/test_trust_docs.py` checks them).
- The 90-day disclosure clock runs only from a recorded notice in the disclosure ledger
  (`docs/disclosure-policy.md`); see [benchmarks-and-research](benchmarks-and-research.md) for how
  the index publishes a server's findings.
- The project holds the OpenSSF Best Practices badge at the passing level (project 17948, since
  10 Dec 2026); README shows it. `docs/trust/osps-baseline.md` states the repo's controls.

## Agent sessions in this repo

`.claude/settings.json` is committed and holds two guards, no allow rules, hooks or modes ([why](../decisions/2026-12-20-agent-sessions-guarded-by-committed-settings.md)):

- an `Edit` deny rule on `benchmarks/false_positive/**/adjudication.json`, whose verdicts are human
  judgement. It stops Claude's file tools and the shell commands Claude Code recognises, not a script
  that opens the file itself;
- `claudeMdExcludes` patterns that keep the hostile `CLAUDE.md` and `AGENTS.md` fixtures under
  `tests/fixtures/` and `examples/` out of a session's instructions.

`tests/test_agent_guardrails.py` fails on a new `adjudication.json` or fixture instruction file outside
the patterns, on a pattern that would hide one of the repo's own `CLAUDE.md` files, and on any other key.
The patterns start with `**/` so they also match inside `.claude/worktrees/`. Root `AGENTS.md` is the
short guide for agents that do not read `CLAUDE.md`; keep it free of counts.

## If you are changing this

- Before requiring a new check in the ruleset, confirm no workflow pushes to `main` and no path filter leaves a
  PR waiting forever for that check. Ruleset changes are Sattyam's to apply.
- A new workflow follows `.github/CLAUDE.md`: SHA-pinned actions, read-only top-level permissions, no
  credential on checkout unless the job pushes. A bot opens a PR through `scripts/bot_pr.py`.
- Repo settings, secrets, admin tokens, environments and the second-maintainer question are Sattyam's calls.
  Report what you find; do not change them.
- When CI is red, decide noise or regression with the timing playbook above before re-running; do not
  re-run the same flaky job repeatedly.
- `docs/trust/osps-baseline.md` states the repo's controls. A ruleset or setting change can make it wrong, as
  the 9 Dec ruleset did (#1378).

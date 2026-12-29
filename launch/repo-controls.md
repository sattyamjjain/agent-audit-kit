# Repository controls: owner steps

The repo-controls PR added `.github/CODEOWNERS`, `.github/ruleset-main.json`,
the issue chooser and the Scorecard badge. These steps need the GitHub UI, an
account or a post in the owner's name. Checked against the live repository on
2026-12-06. Run `gh auth switch --user sattyamjjain` right before each write
command: the active account can revert to a read-only one mid-session.

Applied on 2026-12-09: step 1 (Step A) and step 6 (the Actions setting, then
Step B). `gh api repos/sattyamjjain/agent-audit-kit/rules/branches/main --jq '.[].type'`
prints `deletion`, `non_fast_forward`, `pull_request` and
`required_status_checks`.

## 1. Main ruleset, Step A (applied 2026-12-09)

Step A blocks force-pushes to `main` and deleting it, nothing else. It has no
pull-request or status-check rule, because a ruleset's required checks also
apply to direct pushes, and four workflows pushed to `main` with `GITHUB_TOKEN`
(`sync-rule-count.yml`, `coverage-page.yml`, `badge-ox-coverage.yml`,
`sync-repo-metadata.yml`). They now open pull requests instead; step 6 turns
on what they need and then applies Step B.

A disabled ruleset named `main` already exists (id 14711490, created
2026-04-05) with both rules but no target branch. Update it in place from a
checkout of `main` that has `.github/ruleset-main.json`:

```sh
gh auth switch --user sattyamjjain
id=$(gh api repos/sattyamjjain/agent-audit-kit/rulesets --jq '.[] | select(.name == "main") | .id')
gh api -X PUT "repos/sattyamjjain/agent-audit-kit/rulesets/$id" --input .github/ruleset-main.json
```

If the lookup prints nothing, the old ruleset is gone; create it instead with
`gh api -X POST repos/sattyamjjain/agent-audit-kit/rulesets --input .github/ruleset-main.json`.

Check: `gh api repos/sattyamjjain/agent-audit-kit/rules/branches/main --jq '.[].type'`
prints `deletion` and `non_fast_forward`. Scorecard's Monday run then shows
Branch-Protection above 0; full credit needs Step B and a second reviewer.

## 2. OpenSSF Best Practices

Done on 2026-12-10: [project 17948](https://www.bestpractices.dev/projects/17948)
is at the passing level, and `python scripts/add_best_practices_badge.py 17948`
put the badge after the Scorecard badge in the README.

## 3. Discussions (after 0.7.0, out since 2026-12-07)

Discussions is on, with Announcements and Q&A categories and no threads yet.
Post the two seeds in [`launch/community-seeds.md`](community-seeds.md) and pin
the Announcements one. The issue chooser already sends questions to Q&A.

## 4. Good first issues

Nothing to label yet: no issue was open on 2026-12-19. The
`good first issue` label exists. File the four example issues in
[`launch/community-seeds.md`](community-seeds.md) with that label.

## 5. Lists (after 0.7.0, out since 2026-12-07)

[`launch/awesome-list-prs/`](awesome-list-prs/) has one file per list, with
its contribution rule as read and the text to paste: ottosulin/awesome-ai-security
(submit), Puliczek/awesome-mcp-security (submit the State of MCP report; the
scanner waits for 50 stars) and punkpeye/awesome-mcp-servers (on hold until
the server has a glama.ai listing; `aak mcp serve` shipped in 0.7.0).

The repository website needs no step: it is already set to
https://www.sattyamjjain.in/oss/agent-audit-kit, the same page as PyPI's Homepage.

## 6. Let the bots open pull requests, then apply Step B

Five workflows regenerate committed files and now propose them through
`scripts/bot_pr.py`: each pushes its own branch and opens or updates one pull
request into `main`.

| Workflow | Branch | Runs |
|---|---|---|
| `sync-rule-count.yml` | `bot/rule-count-sync` | push to `main` touching rules or scanners |
| `coverage-page.yml` | `bot/coverage-page` | nightly, and on a manifest or ledger change |
| `badge-ox-coverage.yml` | `bot/ox-coverage-badge` | push to `main` touching the OX manifest |
| `sync-repo-metadata.yml` | `bot/repo-metadata` | last job of `release.yml` |
| `malicious-feed-bundle.yml` | `chore/malicious-feed-bundle` | daily |

**a. Turn the setting on.** Settings > Actions > General > Workflow
permissions: tick "Allow GitHub Actions to create and approve pull requests"
and save. It has been on since 2026-12-09. While it is off, each bot still pushes its branch
but GitHub refuses the pull request; the run stays green with a warning naming
the setting, and its job summary links to the page that opens the pull request
by hand.

```sh
gh auth switch --user sattyamjjain
gh api -X PUT repos/sattyamjjain/agent-audit-kit/actions/permissions/workflow \
  -F can_approve_pull_request_reviews=true -f default_workflow_permissions=read
```

Check: `gh api repos/sattyamjjain/agent-audit-kit/actions/permissions/workflow`
prints `"can_approve_pull_request_reviews":true` and
`"default_workflow_permissions":"read"`.

**b. Watch one bot pull request flow.** Run `gh workflow run coverage-page.yml`
(or wait for 04:17 UTC). A pull request from `bot/coverage-page` opens. GitHub
holds the CI runs of a pull request that `GITHUB_TOKEN` opens or updates: click
"Approve workflows to run" in its merge box, wait for the checks, and merge.

**c. Apply Step B.** It is Step A plus a pull-request rule with 0 required
approvals (a sole maintainer cannot approve his own pull request) and the
required checks `test (3.9)` to `test (3.13)`, the Windows leg
(`Tests (windows-2025, Python 3.12)`), `Timing tests`, `Reports and proxy (Python 3.12)`
and `Rendered counts match the registry`, each from the GitHub Actions app. The
timing tests and the report checks ran inside `test (3.12)` and the other legs until
2026-12-20, when they became jobs of their own beside the legs. The macOS leg was required too until
2026-12-13; it now runs nightly and before every release (`macos.yml`). Update the same ruleset in place:

```sh
gh auth switch --user sattyamjjain
id=$(gh api repos/sattyamjjain/agent-audit-kit/rulesets --jq '.[] | select(.name == "main") | .id')
gh api -X PUT "repos/sattyamjjain/agent-audit-kit/rulesets/$id" --input .github/ruleset-main-step-b.json
```

Check: `gh api repos/sattyamjjain/agent-audit-kit/rules/branches/main --jq '.[].type'`
prints `deletion`, `non_fast_forward`, `pull_request` and
`required_status_checks`. Rename a CI job or add a matrix leg and the Step B
file has to follow: `tests/test_repo_controls.py` fails when it names a check
`ci.yml` does not report, because such a check would block every merge.

**After Step B.** Every change to `main` arrives by pull request, the bots'
too. Merge the coverage-page pull request at least once a week: CI's counts
job fails every pull request once the committed page's CVE-latency figure is
more than 7 days old. This ruleset does not cover tags. A second one, "release
tags", has refused to move or delete a `v*` tag since 29 December 2026.

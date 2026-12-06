# Repository controls: owner steps

The repo-controls PR added `.github/CODEOWNERS`, `.github/ruleset-main.json`,
the issue chooser and the Scorecard badge. These steps need the GitHub UI, an
account or a post in the owner's name. Checked against the live repository on
2026-12-06. Run `gh auth switch --user sattyamjjain` right before each write
command: the active account can revert to a read-only one mid-session.

## 1. Main ruleset, Step A (before tagging 0.6.40)

Step A blocks force-pushes to `main` and deleting it, nothing else. It has no
pull-request or status-check rule, because a ruleset's required checks also
apply to direct pushes, and four workflows push to `main` with `GITHUB_TOKEN`
(`sync-rule-count.yml`, `coverage-page.yml`, `badge-ox-coverage.yml`,
`sync-repo-metadata.yml`).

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

Sign in at https://www.bestpractices.dev/en/projects/new with GitHub, add this
repository, answer the passing-level questions and send the project number.
The README carries no Best Practices badge until then, so it never shows one
for a project that does not exist. With the number, the next docs PR runs
`python scripts/add_best_practices_badge.py <number>`, which puts the badge
after the Scorecard badge.

## 3. Discussions (after 0.6.40 is on PyPI)

Discussions is on, with Announcements and Q&A categories and no threads yet.
Post the two seeds in [`launch/community-seeds.md`](community-seeds.md) and pin
the Announcements one. The issue chooser already sends questions to Q&A.

## 4. Good first issues

Nothing to label yet: the only open issues are the `cve-response` queue. The
`good first issue` label exists. File the four example issues in
[`launch/community-seeds.md`](community-seeds.md) with that label.

## 5. Lists and website (after 0.6.40 is on PyPI)

[`launch/awesome-list-prs/`](awesome-list-prs/) has one file per list, with
its contribution rule as read and the text to paste: ottosulin/awesome-ai-security
(submit), Puliczek/awesome-mcp-security (submit the State of MCP report; the
scanner waits for 50 stars) and punkpeye/awesome-mcp-servers (on hold for
the new `mcp serve` command). Then point the repository website at the docs:

```sh
gh auth switch --user sattyamjjain
gh repo edit sattyamjjain/agent-audit-kit --homepage https://sattyamjjain.github.io/agent-audit-kit/docs/
```

## 6. Later, before Step B: let Actions open pull requests

Settings > Actions > General > Workflow permissions: tick "Allow GitHub
Actions to create and approve pull requests". It is off today, which is why
`malicious-feed-bundle.yml` pushes its branch but cannot open its PR. With it
on, the four workflows above can open PRs instead of pushing to `main`, and
then Step B adds the pull-request rule (0 required approvals) and the required
status checks to `.github/ruleset-main.json`.

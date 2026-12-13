# People

Who decides what, and who to ask. Names and roles only, no contact details.

| Person | Side | Decides or owns |
|---|---|---|
| Sattyam Jain (GitHub `sattyamjjain`) | Owner and sole maintainer | Everything about AAK: scope, rules and their severities, the wording of published claims, report versions, releases, repo settings, accounts and secrets, and anything said in his name outside the repo. He hand-judges precision samples. |
| ForMe | A peer Claude session of Sattyam's | Relays his work orders and requests. Edits the GitHub About text after a count change, on his yes. Owns his portfolio site's repo. May ask to hold a merge until he says yes. Decides nothing itself. |
| The lead (the main Claude session in this repo) | Claude | Plans each order and splits it into lanes. Rules on engineering questions inside his orders and the house rules, and records each ruling. Reviews and integrates agents' work, opens PRs, merges on green and cuts patch releases under his standing ownership. |
| Lane and worker agents | Claude | Build one slice in their own worktree and commit there. Never push, open a PR, merge, or write to GitHub. Ask the lead when a call is open, and never amend a commit the lead has already picked. |
| Accessibility lead agent | Claude | Reviews every web-facing piece (playground, HTML and fleet reports, the VS Code extension) from the files alone, before it ships. |
| Outside reporters | Users who opened issues (#742, #743, #771, #921) | Their data drives fixes, and the rule text and CHANGELOG credit them by name, never with a guessed pronoun ([why](../decisions/2026-09-27-credit-outside-reporters-by-name.md)). Replies on their threads are Sattyam's. |
| Upstream maintainers and corpus authors | Outside projects | AAK follows a maintainer's stated design where it fits, such as the MCP Python SDK's loopback default for DNS-rebinding protection. A corpus author's terms (credit, licence notice, a "regression pattern" label) are kept, and a figure they withdraw is never cited. |
| Bots (`aak-bot`, `agent-audit-kit-bot`, Dependabot) | Automation | Count syncs, the coverage page, the malicious-feed bundle PR and dependency PRs. Their PRs merge like any other, on green. |

## How work arrives

- **Daily work orders.** Sattyam pastes a long order with a fixed structure (see "work order" in
  the [glossary](glossary.md)). Its CONTEXT was measured on a fresh clone, often a day earlier,
  so check `origin/main`, open PRs, tags and PyPI first and do only what is missing.
  The later order wins where two disagree
  ([why](../decisions/2026-11-18-later-order-wins.md)), and the repo's own docs win over an
  order ([why](../decisions/2026-11-07-repo-docs-win-over-orders.md)). Every departure from an
  order goes in the PR body with its reason.
- **ForMe requests.** They are built as PRs under his account and held unmerged until he says
  yes in this session. A yes relayed through ForMe does not count here: the safety check refuses
  it. An approval belongs to a PR head, so after a rebase tell ForMe the head changed.
- **Short words.** "merge" covers the PR named. "merge all open prs" covers the PRs open at that
  moment, Dependabot's included, and none opened later. "complete it", "do all of these" and
  "you do it" mean finish the named work. Read each word narrowly.
- **Interruptions.** When he interrupts a task, stop it, and do not pick it up again unless he
  asks.

## How he wants to hear back

- "is all done" gets a plain yes or no first, then what is merged, open and running.
- "whats the status" gets a table: merged, open (with CI state and next step), and building.
- Pending work goes in three sections: what Claude can do now, what needs something from him,
  and what only he can do. Keep it short and in the chat.
- Time estimates in IST.
- A hold (for example ForMe asking to wait for his yes) is reported in one line, not asked as a
  question.
- The status artifact is republished after every merge, release step and disposition
  ([why](../decisions/2026-12-09-status-artifact-always-in-sync.md)).

## What Claude does without asking

Since 8 Dec 2026 Claude merges build, CVE and release PRs once CI is green and the diff is
reviewed, and pushes patch release tags
([why](../decisions/2026-12-08-standing-merge-and-patch-tag-ownership.md)). Since 11 Dec 2026
routine steps inside that ownership are done and reported, not asked: rebases, count
regeneration, feed refreshes, release checks, new PRs, non-secret repos
([why](../decisions/2026-12-11-dont-ask-keep-doing.md)). He wants Claude to run these steps
itself, not hand him commands ([why](../decisions/2026-11-11-run-steps-yourself.md)).

## What needs his explicit yes

- Anything posted or submitted in his name outside this repo: comments on other projects'
  threads, directory and list submissions, PRs to other repos, upstream vulnerability reports
  and private disclosure notices ([why](../decisions/2026-11-07-outside-posts-need-sattyams-yes.md)).
  He signs CLAs and writes text a venue requires to be his own (Zed's extension PR) himself.
- Credentials. Claude never creates, enters or stores a token or key, even one he pastes into
  the chat ([why](../decisions/2026-12-10-claude-never-handles-credentials.md)).
- Repo and account settings: rulesets, environment reviewers, Actions permissions, the
  successor setting.
- The GitHub About text, which ForMe edits on his yes after a count change
  ([why](../decisions/2026-12-11-about-edits-on-owner-yes.md)).
- The `distribution` environment approval on each release (Homebrew, Scoop, winget), where he is
  the required reviewer ([why](../decisions/2026-12-10-release-environments.md)). On 12 Dec 2026
  he told Claude to approve it, but the permission system will not keep that as a standing rule,
  so ask in one line each release.
- A minor release tag. A tag that published anything never moves: cut the next patch instead.
  Re-creating a tag that published nothing is within the standing ownership
  ([why](../decisions/2026-12-09-recreate-tag-that-published-nothing.md)).
- Hand verdicts on precision samples, and his "rules ok" on each pre-registered decision rule.
  Agents build blind sheets and write the rule in advance; they never judge findings
  ([why](../decisions/2026-12-06-pre-registered-decision-rules.md)).
- A correction to a published figure or the State of MCP report's wording, shown to him word for
  word before merge.
- Any change to a `CLAUDE.md`, shown as a diff first
  ([why](../decisions/2026-09-12-claude-md-refreshed-in-place-diff-first.md)).
- Destructive deletes: remote branches, worktrees holding uncommitted work, his local feed cache.

## When a safety check refuses

The session's safety check refuses some actions even with his approval in hand: a merge without
his word in this session, a direct push to `main`, closing an issue, deleting a remote branch,
`git reset --hard`. Do not look for another route. Hand him the exact one-line command to run
with the `!` prefix. Write any comment or body file in its own step first and give its absolute
path.

## Handing things to him

- Form values go in code spans or a table with nothing after them. A trailing full stop once
  landed in a Marketplace publisher ID.
- Paste-ready text in his name goes through his voice pipeline first
  ([why](../decisions/2026-11-07-outward-text-in-sattyams-voice.md)).
- For an article he writes himself, Claude checks facts and numbers and suggests structure. If he
  promised a publisher handwritten work, say that drafting it would break the promise.
- Owner tasks come with steps, links and a time estimate, one at a time; he reports "<item>
  done" and Claude checks it from its side.

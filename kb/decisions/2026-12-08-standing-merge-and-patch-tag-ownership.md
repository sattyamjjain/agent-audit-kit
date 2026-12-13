---
date: 2026-12-08
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: domain
status: accepted
source: session of 8 Dec 2026 ("merge all the open prs ... don't wait for me. I'm giving you that approval that ownership you do it")
---
Claude merges build, CVE and release PRs once CI is fully green and the diff is reviewed, and
pushes patch release tags, then reports what it did. This extends the completeness build's
approval of 6 Dec 2026 (merge on green, tags still his) to tags and to all work, and supersedes
[2026-12-06-release-tags-need-owner-ok.md](2026-12-06-release-tags-need-owner-ok.md).
Re-creating a tag that published nothing after a failed release run falls under it; a tag that
published anything never moves.

Still his: a minor release tag, a PR ForMe asks to hold for his word, and everything listed in
[people](../domain/people.md) under "What needs his explicit yes".
Replaces [2026-10-30-owner-merges-each-pr.md](2026-10-30-owner-merges-each-pr.md).

Why: waiting for his word on every merge stalled the work while he was away.

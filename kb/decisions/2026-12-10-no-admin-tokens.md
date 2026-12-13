---
date: 2026-12-10
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: releases
status: accepted
source: owner runbook, item 3 (10 Dec 2026)
---
No `REPO_ADMIN_TOKEN` and no `METADATA_SYNC_TOKEN`. The release job prints the rendered About line instead of setting it, and the About is set by hand from `scripts/render_repo_metadata.py`.

Why: a token with Administration write could delete the repository or its rulesets and strip environment reviewers, from an unreviewed tag job, only to save pasting one line.

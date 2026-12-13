---
date: 2026-10-28
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: domain
status: accepted
source: session of 28 Oct 2026
---
Every AAK artifact lives inside the agent-audit-kit folder. Worktrees go in
`.claude/worktrees/<name>`. Notes, briefs, PR bodies, evidence, tools and scratch data go in
`.claude/sessions/<task>/`. Both are excluded from git. Never create a folder beside the repo,
and never keep durable work in the session scratchpad, which a restart wipes. The stray sibling
folders found that day were moved in.

Why, in his words: "this project is only related to agent-audit-kit, whatever you wants to do it
should be done only in that folder." A restart on 17 Oct 2026 had already lost 22 agents' briefs
and PR bodies that sat in the scratchpad.

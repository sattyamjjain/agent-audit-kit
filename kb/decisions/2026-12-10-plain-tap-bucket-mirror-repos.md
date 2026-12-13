---
date: 2026-12-10
decided_by: Claude (session lead), under Sattyam's "you run and create things, dont ask me"
recorded_by: sattyamjjain
area: releases
status: accepted
source: owner setup session of 10 Dec 2026
---
The Scoop bucket and the plugin mirror (`agent-audit-kit-plugin`) are plain public repositories with no rulesets and no templates. The bucket is not built from Scoop's BucketTemplate. Claude creates such repositories itself; secrets stay with Sattyam.

Why: a ruleset would block the mirror's deploy key, and the template's auto-update bot would rewrite the manifest the release job writes.

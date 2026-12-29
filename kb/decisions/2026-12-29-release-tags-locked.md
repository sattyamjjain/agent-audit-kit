---
date: 2026-12-29
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: releases
status: accepted
source: his approval in the session chat on 29 Dec 2026; the "release tags" ruleset read back the same day
---
Version tags are locked, and published releases will be. A ruleset with no bypass blocks moving or deleting
any `v*` tag. GitHub's immutable releases get switched on once the workflow that drafts a release, attaches
every asset and publishes it last is on `main`.

When a release run fails, re-run the failed jobs. If code must change, cut the next patch version, even when
the tag published nothing. This replaces the ruling of 9 Dec that let such a tag be re-created.

Why: the Action and the release assets are fetched by tag, so a tag or an asset that can change after
publishing can hand users something other than what was released.

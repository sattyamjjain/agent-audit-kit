---
date: 2026-12-06
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: owner decisions of 6 Dec 2026 (completeness build, decision 3); `aak hook` in #46, shipped in 0.7.0
---
The config-gate hooks (`aak hook HOST EVENT`) deny an agent's edit that adds a HIGH or CRITICAL finding
to an agent config, and fail closed: any internal error (a payload it cannot read, a patch it cannot
apply, a scanner that did not finish, a config it cannot parse) denies the edit with a reason. The user
opts out with `--on-failure allow`, `AAK_GUARD_SKIP_ON_ERROR=1`, or `AAK_GUARD_DISABLE=1`. The gate
never answers an explicit "allow". Shell vetting fails closed the same way, and the plugin's hooks fail
closed when `uv` is missing.

Why: a gate that fails open protects nothing. An attacker who can make the check error would get every
edit through.

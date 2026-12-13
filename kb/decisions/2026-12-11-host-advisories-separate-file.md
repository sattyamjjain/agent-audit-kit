---
date: 2026-12-11
decided_by: Claude (LM Studio lane and merger session)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work orders of 10 and 11 Dec 2026; PR #1412
---
Advisories for installed host apps (LM Studio first) live in a new, bundled-only file, `data/host_advisories.json`, not in `runtime_advisories.json`. `aak update` does not refresh it. How the installed version is read, and when, is Sattyam's 10 Dec ruling (2026-12-10-lm-studio-version-under-machine-only.md).

Why: LM Studio is on no registry, and `runtime_advisories.json` covers runtimes a project declares, with no build suffix in its version model; LM Studio writes its versions with one.

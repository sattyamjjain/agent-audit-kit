---
date: 2026-12-02
decided_by: Claude (config lane), a departure from the work order
recorded_by: sattyamjjain
area: scanners
status: accepted
source: work order of 2 Dec 2026 (item 5d); PR #1304
---
AAK-TRUST-010 reports other tools' hook-off settings only at the values that turn hooks off: HUSKY only at "0",
SKIP only beside a root pre-commit config, `core.hooksPath` only at `/dev/null`. PRE_COMMIT_ALLOW_NO_CONFIG is
not reported. A `core.hooksPath` pointing at an empty folder also skips hooks but is a stated limitation.

Why: husky's runner and each tool's docs or source say only those values turn hooks off. GIT_CONFIG_PARAMETERS
is in no git manual; its parsing came from git's source and was measured against a failing hook.

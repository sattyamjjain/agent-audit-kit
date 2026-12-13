---
date: 2026-11-11
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: counts-and-generated-pages
status: accepted
source: CVE batch #1221 (seven agents); restated in every lane brief since, e.g. 4 Dec and 12 Dec 2026
---
In a multi-agent build, lanes leave every generated or count-bearing file alone: counts,
`rules.json`, README, `CLAUDE.md`, generated docs pages, `docs/cve-latency.md`, `CHANGELOG.md`. The
lead regenerates them once on the combined branch, after every lane's final commit, in the branch's
last commit.

Why: every lane moves the same files, so per-lane regeneration only produces conflicts that must be
regenerated again. A lane renaming a rule id late would also leave earlier regenerations wrong.

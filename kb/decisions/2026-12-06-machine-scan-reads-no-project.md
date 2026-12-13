---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: machine-discovery
status: accepted
source: completeness build session of 6 Dec 2026; item #39 landed 7 Dec
---
`aak scan --machine` and `--stdin` refuse each other. As built, `--machine` also refuses PATH, `--diff`,
`--sessions`, `--llm-scan` and `--probe-tls`, and runs only the scanners that declare `surface_scope`.

Why: `--machine` judges this machine's user and system configs, never a project's files, so the options that
judge a project's files make no sense beside it. The error tells the user to scan the project with
`--include-user-config` instead.

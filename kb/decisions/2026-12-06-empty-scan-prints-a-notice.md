---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: completeness research defect D4; build item D6 (PR #1337), 6 Dec 2026; shipped in 0.7.0
---
A scan that read no agent surface prints "no agent configuration was found" with pointers to
`aak discover` and `--include-user-config`, in place of the clean line: on the console, on stderr when
the console report is not on the terminal, as a SARIF warning notification and in the PR summary. JSON
carries `summary.agentSurfaceFiles`. The notice is never a finding, and the exit code does not change.

Why: an empty directory printed a green "No findings" and "Files scanned: 0" and exited 0, so a user
who scanned the wrong folder concluded they were safe. Failing instead would turn every CI run on a
repository without agent files red.

---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: completeness build security fix, 6 Dec 2026; shipped in 0.7.0
---
`aak notify` reads its sinks, destinations and credential variable names only from the operator's own
config under `AAK_HOME`, or from a file the command line names. A `.aak-notify.yaml` in the scanned
directory is never read unless the option names it. Every sink kind (Slack, PagerDuty, Linear, Jira,
Teams, signed webhook) is covered by the hostile-repository test, and a guard test fails if a new sink
is left out.

Why: it used to read `.aak-notify.yaml` from the scanned directory, which chose which environment
variables were sent to PagerDuty or Linear. An untrusted repository could choose which secrets left the
machine.

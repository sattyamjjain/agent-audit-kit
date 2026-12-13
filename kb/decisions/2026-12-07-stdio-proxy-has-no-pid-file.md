---
date: 2026-12-07
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: runtime-and-live
status: accepted
source: build item #49, stdio proxy
---
The stdio proxy (`aak proxy --stdio -- CMD`) writes no pid file, opens no health port, and `aak kill`
does not apply to it. The client starts one per server and stops it as it would the server.

Why: one proxy runs per server, so a single pid file cannot name them, and a health listener would add
network attack surface to a feature that needs none.

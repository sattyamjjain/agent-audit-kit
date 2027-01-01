---
date: 2026-12-31
decided_by: Sattyam
recorded_by: sattyamjjain
area: releases
status: accepted
source: his "yes" on 31 Dec 2026 to the session's question whether to release 0.7.19 now, before four outside pull requests, or hold it for the January cut
---
0.7.19 goes out on 31 December, not in the planned cut on or after 5 January 2027. It falls under the
cadence's case (b), CRITICAL records: CVE-2026-162819 and CVE-2026-162826 (the `ghcr.io/baarai/artex`
image). Everything already on `main` ships with it. #1765, #1771, #1759 and #1760 wait for the next one.

Why: 0.7.18 reports the fixed agent-infra 1.2.30 at CRITICAL when it is started with `--port`, says no
release is fixed, and so fails builds by default. That is a rule, so `aak update` cannot correct it.

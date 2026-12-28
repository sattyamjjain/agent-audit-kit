---
date: 2026-12-27
decided_by: Sattyam
recorded_by: sattyamjjain
area: releases
status: superseded-by 2026-12-28-0717-early-for-a-security-fix.md
source: his "yes" on 27 Dec 2026 to the session's recommendation, asked under the 27 Dec work order, item 3
---
0.7.17 waits for the planned cut on or after 5 January 2027. It is not cut out of band under
CVE-2026-19202 (`toolbox-core`, CRITICAL, pinned in #1676), although that record meets the
KEV-or-CRITICAL case. The scan time limit, on by default at 1,800 seconds (`--max-scan-time`),
ships in that patch and does not wait for a minor.

Why: NVD published the record on 22 September 2026, so nine more days change little, and a cut now
would also ship the 25 December severity changes ahead of the planned release. `docs/trust/versioning.md`
asks for a minor when a default changes, and no minor is cut before 31 March 2027; the limit touches
only a scan that runs longer than 30 minutes. This covers the time limit, not other default changes.

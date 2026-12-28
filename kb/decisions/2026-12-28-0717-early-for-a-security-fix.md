---
date: 2026-12-28
decided_by: Sattyam
recorded_by: sattyamjjain
area: releases
status: accepted
source: his "yes" on 28 Dec 2026 to the session's question whether to make two security fixes and release them as 0.7.17 once all checks pass
---
0.7.17 goes out as soon as its checks pass, not on or after 5 January 2027. It falls under the
cadence's case (a), a security fix in AAK itself. Everything already on `main` ships with it, the
1,800-second scan time limit and the 25 December severity changes included.

Why: the repository is public, so a security fix waiting on `main` until January would be readable
before anyone could install it. The fix, the version cut and the tag go out together, in one pull
request. The time limit still ships in a patch, for the reason the 27 December decision gave: no
minor is cut before 31 March 2027, and it touches only a scan that runs longer than 30 minutes.

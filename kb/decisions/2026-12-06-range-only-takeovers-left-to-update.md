---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: completeness build decisions log (6 Dec 2026)
---
A takeover whose OSV record and GitHub advisory give only a range, with no explicit versions, is left out of the bundled malicious-release feed, with a line saying `aak update` carries it.

Why: a takeover entry lists the releases it reports. An open range such as `>= 0.2.0` would also report every clean release the package ships after the takeover, for good. GHSA-8568-jrmh-jq4r, a Go package, was the first such record.

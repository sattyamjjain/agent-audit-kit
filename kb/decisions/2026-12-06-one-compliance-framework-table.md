---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: completeness build, Phase 5 planning, 6 Dec 2026 (#87, gap-report item P2-12); shipped in 0.7.0
---
`aak scan --compliance` and `aak report --framework` read one table, `output/frameworks.FRAMEWORKS`, and
both list findings no control covers under `Unmapped`. An unknown framework name exits 2. The merge
regrouped findings in the PDF for seven frameworks; that was accepted, with a CHANGELOG note for
auditors. The old shape stays as a view for one release.

The same change fixed the console FAIL line, which printed the lowest severity instead of the highest.

Why: `scan --compliance` accepted eight framework names while `report --framework` accepted fourteen, so the two
reports could disagree about the same project.

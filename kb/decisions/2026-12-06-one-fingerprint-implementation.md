---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: MASTER-PLAN R7, 6 Dec 2026; shipped in 0.7.0
---
`sarif/fingerprints.py` is the only fingerprint code. SARIF's `primaryLocationLineHash`, the JSON
report's `fingerprint`, waivers and baselines all key on its `partial_fingerprint`. Its values are the
ones `output/sarif.py` wrote before the move, and `tests/test_fingerprints.py` compares them with a copy
of the old functions. `aak diff` keeps its line-keyed result key, a documented difference from
`--baseline`.

Why: GitHub matches code-scanning alerts on that hash. One changed byte re-keys every alert every user
has, and a waiver or baseline entry would stop matching too.

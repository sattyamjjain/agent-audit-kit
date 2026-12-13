---
date: 2026-10-15
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: credibility batch of 12 to 15 Oct 2026 (PR #989); Sattyam's "Merge, release, advisory" order of 15 Oct
---
AAK-HOOK-004 ("Hook runs a command on tool use, prompt submit or session start") is LOW, an inventory
finding. It was HIGH.

Why: as HIGH it alone failed 121 of 159 real settings files, nearly all of them ordinary formatter and
notification hooks. A rule that fails most real files at very low precision teaches users to turn the
gate off. The specific dangerous hook shapes have their own HIGH rules (AAK-HOOK-001 to -003,
-FAILOPEN-001).

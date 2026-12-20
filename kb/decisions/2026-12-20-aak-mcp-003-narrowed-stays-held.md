---
date: 2026-12-20
decided_by: Claude Opus 5.5 (session lead), on the coordinator session's instruction for item 6 of 20 Dec 2026
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: chat, 20 Dec 2026, item 6 of the work list; benchmarks/neutral/real_configs/RESULTS.md and remeasure.json
---
AAK-MCP-003 no longer takes an `AWS_` name alone for a secret's name, and no longer reports a value
that is wholly one `%VAR%` reference or that starts like a path under a name ending in `_PATH`,
`_FILE` or `_DIR`. It stays in `HELD`.

- Those shapes were 16 of its 17 false positives in the real-configs study (AI-rated verdicts): 12
  `AWS_REGION` and `AWS_PROFILE` values, 3 file paths and 1 `%VAR%` reference. The 17th, a default
  database password, still reports: telling a default from a real one needs more than the config.
- The same 74-row sample was scanned again by the fixed code, with before and after counts
  (`run.py remeasure --write` writes `remeasure.json`; `check` re-derives it). Before, 13 of 31
  (41.9%); after, 13 of 15 (86.7%, Wilson 95% [62.1%, 96.3%]). 16 false positives and no true
  positive left; no new finding appeared, and no other rule moved on the sample.
- The fix was made by reading those rows, so every place the after figure appears labels it "tuned on
  the rated sample, not held out". It shows the fix removed what it was aimed at and no true positive.
  It does not say how the rule does on configs it has not seen.
- A held rule leaves `HELD` only on a measurement of its fix on a sample it was not tuned on. A
  re-measure of the rated sample, whatever its figure, releases no hold. This is stricter than item 8
  of the study's plan, which names the same-sample re-measure as the exit; the plan's text and hash
  are unchanged, and the page states the stricter rule beside the result.
- The fix moves published figures: State of MCP report v1.10 (six high findings leave three configs,
  two of which move up a grade), shipped in one version with the AAK-MCP-001 OAuth change of the same
  day. It moves no MCP Security Index row: re-fetched on 20 Dec, no published row with a high finding
  scores differently. Sattyam read the report text word for word and approved it on 21 Dec 2026
  (Section 7 of the programme order;
  [2026-12-21-state-of-mcp-v1-10-and-index-change.md](2026-12-21-state-of-mcp-v1-10-and-index-change.md)).

Why: a figure measured on the rows a fix was read from cannot show the fix generalises, so it cannot
be the evidence that puts a rule back in the gate.

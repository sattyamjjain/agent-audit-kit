---
date: 2026-12-20
decided_by: Sattyam Jain (owner), by delegation ("for 6 you do it")
recorded_by: sattyamjjain
area: benchmarks-and-research
status: accepted
source: chat, 20 Dec 2026, item 6 of the work list (the blind verdicts on the real-configs and settings-helpers sheets, with the "rules ok" step that goes with them)
---
Sattyam handed two things to Claude Opus 5.5, the AI session that built most of AAK's rules: the
approval of the real-configs decision rule, and the verdicts on two blind sheets (real MCP configs,
74 rows; settings helpers, 15 rows). The verdicts are AI-rated, not hand verdicts:

- The real-configs decision rule named Sattyam as its rater. Its item 6 was reworded before the
  first verdict was imported, so a new hash is recorded and its History table says so. The
  settings-helpers decision rule names no rater; the Commands paragraph on its page now names the
  AI rater.
- Every surface that states a figure from these verdicts says it is AI-rated: both RESULTS.md pages,
  the accuracy page and any README line. They are never called hand verdicts.
- The rater never unmasks a credential. Where a row turns only on whether a masked value is a
  placeholder, a local script prints the value's shape, never the value, and a row the shape does
  not decide is `ambiguous`.
- The verdicts go in through each sample's own `import-verdicts --rater`, which records the rater
  and the decision rule's hash. A later rater, a person say, is compared with Cohen's kappa, never
  imported over them.

Why: Sattyam told the session to stop waiting on him. An AI rater gives each held measurement a
number now, labelled as what it is, where the alternative was no number at all. The ruling of the
same day that hand verdicts stay human (2026-12-20-programme-closeout-without-waiting.md) still
holds for hand verdicts: these are not hand verdicts, and every page that states them says so.

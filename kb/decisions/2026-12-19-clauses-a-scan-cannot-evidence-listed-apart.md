---
date: 2026-12-19
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: programme order of 19 Dec 2026, work item W8; the auditor-pack lane
---
A framework clause that no rule can judge from files (CERT-In's risk tier, operating effectiveness,
the logging of the execution chain, an approval given at run time, emergency stop, testing,
monitoring) goes in the framework's `not_evidenced` list with the record that does show it. The
console, text and PDF reports print that list apart from the controls, never as PASS, and it is not
counted in "Controls met". It is never made a control mapped to loosely related rules.

Why: every control must map a rule (`test_entry_is_well_formed`), and the console prints PASS for a
control with no findings even when nothing was judged. A control built for such a clause would tell
an auditor it passed. The same order asked the bundle's auditor index to say plainly that AAK
cannot show a log was written or an approval given at run time.

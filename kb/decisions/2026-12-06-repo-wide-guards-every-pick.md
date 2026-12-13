---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: completeness build session of 6 Dec 2026; list grown on 7 Dec
---
After every cherry-pick or merge, the integrator runs a fixed list of repo-wide guard test files (25 at first,
37 by 7 Dec), not only the tests of the files that changed. The list grows whenever a slip gets past it.

Why: targeted runs missed three real slips in a row, each caught by a repo-wide guard
(`test_posix_paths`, `test_precommit_hook_selection`, `test_refused_files`). Later breaks in suppression policy,
public API pins and help text added their files.

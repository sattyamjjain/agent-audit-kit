---
date: 2026-12-09
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 9 Dec 2026, item 1; PR #1411 (merged 11 Dec)
---
Add a fourth mapping step, run only during `aak update` and only for GitHub CNA records that map to nothing. Candidates are the npm and PyPI packages named like the repository, plus npm search hits linked to it. A candidate counts only when its own metadata names the same repository and it published a release inside the record's range. Exactly one accepted candidate maps; several are printed for a reviewed row; candidates with no repository field are counted unverifiable. Answers are cached in `AAK_HOME`, one request a second, and tests use no network. "Never from a name alone" still holds.

Why: GitHub's CNA writes the repository owner as vendor and its name as product, often with no package until GitHub reviews the advisory. The feed dropped those records, so a CRITICAL escape in a published npm sandbox stayed invisible.

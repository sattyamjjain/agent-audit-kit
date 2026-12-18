---
date: 2026-12-18
decided_by: Sattyam Jain (the 18 Dec work order names the pin); Claude (session lead) set its range
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: 18 Dec work order, item 1; CVE-2026-154724 read in Agentica's PyPI sdists on 2026-12-18
---
Agentica's CVE-2026-154724, a sandbox escape where the host's `git status` runs a `core.fsmonitor`
command that the sandboxed agent planted in a nested repository, is pinned
(AAK-AGENTICA-CVE-2026-154724-001, CRITICAL), although the flaw is off the MCP path and the
2026-11-11 ruling would leave it to the advisory feed. The range starts at 1.4.17, the first release
with an OS sandbox, not at the record's 0: earlier releases run `execute` unconfined, so there is no
boundary to escape, and the feed reports them after `aak update`.

Why: the order names the pin, and the flaw is the class AAK-GIT-CONFIG-EXEC-001 reports in the tree
itself, so a project that ships an affected Agentica gets the version finding beside the config
finding. This is one named exception. Other off-path records still go to the feed.

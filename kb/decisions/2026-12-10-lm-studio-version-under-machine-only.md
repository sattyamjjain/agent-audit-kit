---
date: 2026-12-10
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: machine-discovery
status: accepted
source: work orders of 10 and 11 Dec 2026; PR #1412
---
AAK reads the installed LM Studio's version and reports CVE-2026-133995 and CVE-2026-119979, only under
`aak scan --machine` and `--include-user-config`. It reads only locations the vendor docs name or a real install
confirms, executes nothing (`lms -v` prints a CLI commit, not the app version), and reports an unreadable version
as INFO, never a guess. The `+1` build suffix is compared as LM Studio writes it, and a build-less 0.4.22 is judged
affected with the finding saying so. The advisories sit in a bundled-only data file.

Why: the app ships from its own site and no registry, so no project declares it and no pin can judge it (119979
was ruled out of scope for pins in November; that ruling stands for pins).

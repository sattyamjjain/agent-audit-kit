---
date: 2026-12-26
decided_by: the session lead, on Sattyam's delegation of 25 Dec 2026
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: the lead's rulings on the 26 Dec CVE batch (#1665), question 4
---
AAK-MCP-STATA-CVE-2026-159269-001 reports `stata-mcp` from 1.13.41 below 1.23.0, not every release
the record lists up to 1.22.0. The earlier releases stay as a stated limitation with a fixture.

The wheels show where the flaw starts. Up to 1.13.25 the batch file is named after the time. From
1.13.26 it is named after the do-file, but up to 1.13.40 the path goes to cmd.exe as one string
inside double quotes, which a Windows file name cannot hold. From 1.13.41 the path is passed as a
list with `shell=True`, and Python's `list2cmdline` leaves an `&` bare, so a do-file named
`x&calc.do` runs a second command.

Why: a pin reports the releases the code at the tags shows to carry the flaw. The record's wider
range is stated in the rule's limitation instead of claimed.

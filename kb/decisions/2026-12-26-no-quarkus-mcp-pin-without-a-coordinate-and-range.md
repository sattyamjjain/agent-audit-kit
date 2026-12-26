---
date: 2026-12-26
decided_by: the session lead, on Sattyam's delegation of 25 Dec 2026
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: the lead's rulings on the 26 Dec CVE batch (#1665), question 2
---
Red Hat's two Quarkus MCP records, CVE-2026-157949 and CVE-2026-157950, get no pin, whether a
presence-only one or any other kind. That holds until upstream ships a fix or a record gives a Maven
coordinate and a range. Both records name the Red Hat build of Apicurio Registry 3 and a package in
Red Hat's own browser, with no coordinate and no version. The quarkiverse project publishes no
advisory for either, and its main branch still numbers transient connections from a static counter.
Both stay disposed as not reported.

Why: a pin on `io.quarkiverse.mcp:quarkus-mcp-server-*` at any version would claim a range neither
record gives. A rule never claims a package or a range its record does not name.

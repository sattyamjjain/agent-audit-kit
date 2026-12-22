---
date: 2026-12-22
decided_by: Claude (batch session), applying the owner's ruling of 2026-12-13; flagged for Sattyam in the batch PR
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: the 22 Dec 2026 disposition batch for mcp-memory-service (CVE-2026-157278); the batch PR that disposes it
---
When a record's flaw is a deployment file's default and a class rule already reads that kind of
file but misses the record's value, the value joins the rule's list and the record joins the rule's
`cve_references`, with the record's own file as a fixture. No new rule and no pin.

mcp-memory-service's `tools/docker/docker-compose.http.yml`, from 5.0.4 below 13.0.0, sets
`MCP_API_KEY=${MCP_API_KEY:-your-secure-api-key-here}` and publishes port 8000 on every interface
(CVE-2026-157278). AAK-AUTH-PLACEHOLDER-KEY-001 already reads a compose service's `environment` and
its `${VAR:-x}` fallbacks, but `your-secure-api-key-here` was not one of its words, so 0.7.14 reported
nothing on the 12.11.0 file. The word joins `_helpers.PLACEHOLDER_SECRET_WORDS`, and the rule reports
the file at HIGH: `MCP_API_KEY` holds none of `auth`, `admin`, `master` or `root`, the words the
19 Dec order set for CRITICAL.

Why: the owner's ruling of 2026-12-13 gives a deployment-file default a rule for its whole class of
file rather than a pin. Here the class rule exists, so a second rule for the same class would report
the same line twice. Only the record's own value joins the list: the other words 13.0.0 refuses at
startup (`config/transport.py`'s `PLACEHOLDER_API_KEYS`) are not words any record names, and the
19 Dec order set the list. The list is shared with AAK-MCP-NOAUTH-DEFAULT, so the change was
measured against the FP benchmark, the instruction slice and the neutral corpus before it merged.

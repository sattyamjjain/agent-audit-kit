---
date: 2026-12-02
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: work order of 2 Dec 2026; PR #1304
---
Header-trust detection was added as its own rule, AAK-HOST-GATE-001: a loopback gate decided by a header the
client writes (Host, X-Forwarded-For and the like) in a file that reads no socket peer. AAK-DNS-REBIND-003 was
not weakened. Two departures from the order, accepted by the lead: a peer read that is only the fallback of a
header read does not clear the file, and a 421 answer counts as a refusal. `req.ip` does not clear it either,
since Express derives it from X-Forwarded-For under trust proxy.

Why: a Host allow-list really does stop DNS rebinding, so a server needs both a peer check and a Host check.
A Host-header gate had scored one finding fewer than no gate at all (CVE-2026-137189, Langflow CVE-2026-9186).

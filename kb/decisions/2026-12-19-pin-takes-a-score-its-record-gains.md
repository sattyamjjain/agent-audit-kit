---
date: 2026-12-19
decided_by: Claude (session lead), applying the rule that severity follows the record's current vector; Sattyam Jain (owner) had left the IoTDB call open on 18 Dec and answered "complete everything" on 19 Dec
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: session of 19 Dec 2026; NVD's API record for CVE-2026-135747 read that day; PR #1491
---
A pin rule rated from a vendor's word because its record had no score takes the record's score once
the record carries one, a CISA ADP score included, since NVD shows the ADP's vector on the record and
the advisory feed reads it. `AAK-MCP-IOTDB-CVE-2026-135747-001` was LOW, the ASF's "low", and became
MEDIUM: NVD's record now carries CISA's ADP's 6.5 under CVSS 3.1.

The ledger is not rewritten. Its row keeps the "n/a" CVSS it had at disposition
([2026-10-20-ledger-cvss-frozen-at-disposition](2026-10-20-ledger-cvss-frozen-at-disposition.md)),
and a dated prose section records the change with no second table row
([2026-11-29-one-ledger-row-per-cve](2026-11-29-one-ledger-row-per-cve.md)).

No sweep is scheduled. The rules rated from a vendor's word were read on 19 Dec: CVE-2026-154815 and
CVE-2026-126021 still carry no score, and CVE-2026-96620 and CVE-2026-71563 carry scores their rules'
severities match. A record that gains a score is corrected when it is next read.

Why: the pin was LOW only for want of a score. With the score, the feed held the release at MEDIUM
beside the LOW pin, so the flaw was reported twice on one line, and the two findings disagreed. With
the pin at MEDIUM the feed's finding stands down
([2026-12-18-low-pin-stands-down-floored-feed-finding](2026-12-18-low-pin-stands-down-floored-feed-finding.md))
and the flaw is reported once.

Consequence: a `--severity medium` floor or `--fail-on medium` gate now sees `iotdb-mcp-server` below
0.3.0 through the pin. It saw it before through the feed's MEDIUM finding.

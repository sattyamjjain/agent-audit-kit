---
date: 2026-12-24
decided_by: Sattyam Jain (owner), asked in session on 24 Dec 2026 ("Raise to HIGH")
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: session of 24 Dec 2026; NVD's API records for CVE-2026-128880 and CVE-2026-156321 read that day; IBM bulletin node/7302156; the PR fix(feeds): report ContextForge, n8n and fake coding-agent CLIs
---
When two CVE records describe one flaw, the pin that reports it takes the higher score and cites both,
so a scan reports the flaw once. `AAK-MCP-CONTEXTFORGE-CVE-2026-156321-001` went from MEDIUM to HIGH and
now cites CVE-2026-128880 beside CVE-2026-156321. Both records describe the A2A routes that ignore a
team-scoped token's team, both cite IBM's PR 7690 (merged as a784f4ea), and both put the fix in 1.1.3.
VulnCheck scores its record 5.4; IBM, the vendor, scores its own 8.1.

The question came up because the 24 Dec order mapped IBM's ContextForge records to the PyPI package.
The feed then reported IBM's record at HIGH beside the MEDIUM pin on 1.0.0 to 1.1.2. A pin covers a
feed finding only at or above its severity, so the feed's finding stood and the flaw showed twice.

The pin's image arm (`ghcr.io/ibm/mcp-context-forge` below v1.1.3) is the same rule and went to HIGH
too, although the order had said the image stays at MEDIUM. Sattyam chose this over keeping MEDIUM and
reporting the flaw twice.

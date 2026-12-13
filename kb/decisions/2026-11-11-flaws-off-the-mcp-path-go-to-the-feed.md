---
date: 2026-11-11
decided_by: Claude (session lead); applied by Sattyam Jain with the #1221 decisions
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: CVE batch #1221 (n8n); reaffirmed 14 Nov, 4 Dec, 6 Dec (LiteLLM)
---
A flaw outside a watched product's MCP surface (n8n workflow nodes, triggers and credentials;
LiteLLM proxy logging, login and SSO) gets no pin. The advisory feed reports it after `aak update`,
the MCP rule's floor stays, and the ledger row naming the CVE stops a refile.

Why: raising the MCP rule's floor would report releases for flaws they do not have (n8n 2.41.4 to
2.45.4 under a HIGH MCP rule). The feed already says the right thing about the package.

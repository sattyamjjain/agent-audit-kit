---
date: 2026-11-11
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: CVE batch #1221 and wave #1227, 11 Nov 2026; restated in the ledger
---
A self-hosted app is pinned, usually by image tag, when the flaw is in the app's own MCP code. A
whole-app flaw that the MCP endpoint merely shares (Vikunja's and ByteStash's API-token check,
NocoDB's password reset) is out of scope. A record that names the MCP tools as the way in is in
(Postiz). This overrides older out-of-scope rulings: GitLab #831 was re-pinned on 25 Nov.

Why: an image tag or compose file gives a nameable affected version, and AAK is an MCP scanner.
Pinning a whole-app flaw would claim an MCP flaw the product does not have.

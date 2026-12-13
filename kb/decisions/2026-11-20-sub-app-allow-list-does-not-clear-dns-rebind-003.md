---
date: 2026-11-20
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: work order of 20 Nov 2026; PR #1270
---
A Host allow-list on the mounted MCP sub-app alone does not clear AAK-DNS-REBIND-003. A bind to every
interface raises nothing extra, and a loopback bind does not clear it.

Why: DNS rebinding reaches a server on loopback, and the sub-app's middleware does not cover the outer app's
own routes.

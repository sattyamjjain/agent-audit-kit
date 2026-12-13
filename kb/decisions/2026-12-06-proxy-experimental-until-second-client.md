---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: runtime-and-live
status: accepted
source: engineering decision D12, 6 Dec 2026; label dropped in #1382 on 9 Dec 2026
---
The proxy keeps an "experimental" label until a second, independent client, the TypeScript MCP SDK,
passes a real-client test, beside the Python SDK one. Running the TypeScript client needed npm
installs the build did not do, so the owner ran it. It passed and #1382 removed the label.

Why: one client passing proves little about wire compatibility; two SDKs from different stacks
passing is the bar for calling it working.

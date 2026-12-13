---
date: 2026-12-10
decided_by: Claude (session lead), under Sattyam's standing ownership
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: session of 10 Dec 2026; PR #1394 (and #1410 for the DeepSeek timing test)
---
The stall-test timing helper pauses the garbage collector inside the timed run only, and keeps its time
limit. A test asserts the collector is back on afterwards. The `mcp_wire` growth tests and the DeepSeek timing
test do the same.

Why: a recurring false failure on the Python 3.10 and 3.11 legs, late in the suite. Full collection passes over
pytest's heap (1.35 million objects) were charged to the large input, so the ratio of two sizes measured the
suite's heap (50 to 60 times) rather than the scanner (8 to 13 times alone).

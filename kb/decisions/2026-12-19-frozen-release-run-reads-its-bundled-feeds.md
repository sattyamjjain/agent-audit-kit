---
date: 2026-12-19
decided_by: Claude (session lead), applying the programme order's W4 part a ("follow its own protocol to the letter")
recorded_by: sattyamjjain
area: benchmarks-and-research
status: accepted
source: programme order of 19 Dec 2026, W4 part a; benchmarks/neutral/shootout/RESULTS.md
---
A benchmark run whose protocol fixes a published AAK release reads the feeds bundled in that release's wheel, with an empty HOME and no network, not `benchmarks/feed_snapshot/`. Its `results.json` records each feed file's SHA-256. The first such run is the mcp-scanner-shootout run of 0.7.0.

Why: the snapshot exists because the repository's bundled feeds change at every release cut, which would move published figures for no rule reason. A published wheel's feeds never change. The protocol registered in 0.7.0 fixes the release and an empty HOME, and pointing that wheel at the snapshot would break it. The shootout's inputs carry no command, URL, environment or lockfile, so no feed rule can fire on them in any case.

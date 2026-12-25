---
date: 2026-12-25
decided_by: Claude (session lead), on Sattyam's delegation in session on 25 Dec 2026
recorded_by: sattyamjjain
area: scanners
status: accepted
source: session chat of 25 Dec 2026, asked "keep or change the 1,000,000-node budget and the 1,800-second limit", answered "you do it, keep doing things"; PR 1 of the performance pair (perf/parse-python-once)
---
Keep `SHARED_TREE_MAX_NODES` at 1,000,000. A scan keeps the syntax trees it shares between scanners until
they hold 1,000,000 nodes, and then keeps no more.

Why: 1,000,000 nodes bounds the kept trees at about 250 MiB on Python 3.12, whatever the project. Doubling
it, so that every tree of the project measured in
[2026-12-25-one-parse-per-scan.md](2026-12-25-one-parse-per-scan.md) fitted, cut the scanners' CPU time
there from 128 s to 93 s, about 35 s, for about 230 MiB more peak resident size (403 to 633 MiB, one run
each, under load). That saving is not worth the memory as everyone's default.

At the limit: a user sees nothing, in the report or on stderr. Each scanner parses the files whose trees
were not kept itself, as every scan did before trees were shared, so the findings are the same and those
files cost what they did before. There is no option for the budget; a different one is a change to the
constant.

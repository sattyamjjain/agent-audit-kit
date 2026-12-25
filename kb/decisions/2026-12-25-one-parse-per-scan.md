---
date: 2026-12-25
decided_by: Claude (performance lane), on the lead's adoption order of 25 Dec 2026
recorded_by: sattyamjjain
area: scanners
status: accepted
source: adoption order of 25 Dec 2026, performance pair, PR 1 (perf/parse-python-once); measurements in the session folder adoption-1225/fixes/perf-parse-budget
---
A scan keeps the syntax trees `parse_python` builds and hands the same tree to every scanner that parses
the same source, until the kept trees hold `SHARED_TREE_MAX_NODES` nodes (1,000,000), and then keeps no
more for the rest of the scan.

Why: the scanners run one after another and each reads every Python file again. On the larger of the two
slowest projects of the adoption set (about 1,300 Python files), a scan parsed 1,213 distinct sources 26,097
times, most of them 17 to 25 times, and walked 59 million nodes, 82 percent of them from a module's root.
Holding every tree of that project costs about 460 MB on Python 3.12, about 32 bytes of tree per byte of
source or about 260 bytes a node, so the trees cannot be kept without a bound.

Not an LRU, though the order suggested one: the access is cyclic (every scanner goes through the files in
the same order), so an LRU smaller than the project evicts each tree just before its next use and never
hits. Keeping the first trees until the budget is spent gives a hit on every later parse of those files.
The node count, not the file count or the source size, is the bound, because it is what the memory
follows. On that project the scanners' CPU time fell from 164 s with no trees kept to 128 s at 1,000,000
nodes and 93 s at 2,000,000, where every tree fitted, and the peak resident size rose from 162 MiB to 403
and 633 MiB (all one run each, at load averages of 25 to 100). 1,000,000 bounds the extra memory at about
250 MiB on any project; a larger budget is a one-line change if that trade is wanted.

The key is the source, text and bytes kept apart, not the path, size and modification time: two reads of
one path can differ, and a scanner that parses text it built must never get another file's tree. Only a
tree that parsed is kept; a refused or broken source is parsed, and refused, by every scanner that reads it,
as before, so each still records the refusal.

A shared tree must not change. No scanner assigns to a node; `_helpers.chain_ends` stores a memo of a
subtree on its node, a pure function of that subtree, and the tests allow that attribute alone.

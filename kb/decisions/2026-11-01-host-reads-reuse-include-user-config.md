---
date: 2026-11-01
decided_by: Claude (session lead), reported to Sattyam
recorded_by: sattyamjjain
area: machine-discovery
status: accepted
source: work order of 1 Nov 2026; PR #1162
---
Reading host state, starting with the npx and uv launcher caches, uses the existing `--include-user-config`
switch rather than a new flag. Later host readers (editor extension folders, installed app versions) followed
the same rule.

Why: the order's own rule said to reuse an existing optional gate. One switch for reading the user's home keeps
a project scan from reading the machine by surprise.

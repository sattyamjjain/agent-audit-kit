---
date: 2026-12-20
decided_by: Sattyam (option A, 20 Dec 2026, in the AAK session)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: LFD126 brief item 2 (course takeaway C12); programme order of 19 Dec 2026; PR for item 2
---
A file a reader refuses (too deep, too large for a parser, a crafted shape) is reported per file as an INFO
`AAK-INTERNAL-SCANNER-FAIL` finding, filed by the engine. The scan is then INCOMPLETE and exits 1 unless
`--allow-scanner-failure`. Non-regular files (FIFOs, devices) are skipped in silence. A size cap is silent
too, but the rule's limitation states it.

The exception is an agent client's own file: an MCP config, a hook or settings file, a client's approval
settings or an instruction file. One over its reader's cap, or one that does not parse as its client parses
it, is refused the same way, by default, by the scanner that reads that kind of file first (`mcp_config`,
`hook_injection`, `agent_permissions`, `agent_config`), so the file is reported once per family rather than
by every scanner that reads it (a file of two families, such as an `opencode.json` with MCP servers and
approval settings, once by each). A `manifest.json` or `server.json` is reported only once its text looks like
an MCP file. No opt-in `--strict` flag: the exit-code contract already says an incomplete scan exits 1.

Why: a `.mcp.json` with one stray comma scanned as complete, with no findings and no notice, while a valid
copy fired AAK-MCP-005. A skipped file must never read as a clean result. These are the files AAK exists to
read, so an unread one is a gap in the verdict, not noise; source files and manifests keep the silent cap.

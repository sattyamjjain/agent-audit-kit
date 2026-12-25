---
date: 2026-12-25
decided_by: Claude (session lead), in the 25 Dec adoption-plan order relayed from Sattyam
recorded_by: sattyamjjain
area: scanners
status: accepted
source: lead's review of the SDK 2.x marker change for the TypeScript pattern arm, 25 Dec 2026
---
A change to the pattern arm may not bring in a new wrong finding at any severity, HIGH included,
not only no new wrong CRITICAL. So the TypeScript and JavaScript pattern arm of AAK-TAINT-001
counts a path built from constants as a value the call fixes: the module's own location
(`import.meta.url`, `import.meta.dirname`, `import.meta.filename`, `__dirname`, `__filename`), and
`new URL` or a `path` or `url` function (`join`, `resolve`, `normalize`, `dirname`, `basename`,
`relative`, `fileURLToPath`) called on such values alone, under a name the file binds to `path` or
`url`, nested at most four calls deep. A function the file defines itself is not counted.

Why: SDK 2.x's server import, made a marker so the arm reads 2.x servers, brought one new
AAK-TAINT-001 finding into two MCP framework repositories: a build smoke test running
`spawnSync(process.execPath, [fileURLToPath(new URL(...)), "version"])`, which no caller can reach.
With paths counted, that finding goes. Measured on the sixteen vendors' repositories and the two
framework repositories with main's gate, where the pattern arm still reports 39 AAK-TAINT-001
findings, it removes none of them.

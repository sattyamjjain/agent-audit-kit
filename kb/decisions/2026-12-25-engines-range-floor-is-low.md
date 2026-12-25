---
date: 2026-12-25
decided_by: Claude (session lead), on Sattyam's 25 Dec order to fix overstated CRITICAL findings; approved by Sattyam Jain (owner), in session on 25 Dec 2026: asked "Merge the 15 green PRs? The four severity changes?", he answered "do all, keep doing things, dont wait for my approval"
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: 25 Dec adoption-plan order relayed by his ForMe session; the lead's fix order for AAK-RUNTIME-ADV-001; the PR fix(runtime): report an engines.node floor at LOW
---
AAK-RUNTIME-ADV-001 still judges an `engines.node` range where an advisory reaches the lowest release
the range admits, but that advisory keeps its severity only when it reaches every release the range
admits: an exact version, or a range that admits nothing at or past the fix (`^20.19.0` on an
end-of-life line, `<22.15`). A range that also admits a release carrying the fix (`>=20`,
`^20.19.0 || >=22.12.0`, `^26.0.0`, `24.x`) is a floor that lets an affected runtime run, not an
affected runtime the project pins, so it is reported LOW and its evidence names the fixed releases it
admits. A range whose lowest release no advisory reaches stays unreported, as before, though a later
line it admits may be affected (`>=22.24.0` admits 24.0.0): reporting those would put a LOW on nearly
every package's engines until floors pass every fix.

A runtime the project pins keeps the advisory's severity: a Dockerfile `FROM`, `.nvmrc`,
`.node-version`, `.tool-versions`, a managed `runtime:` and an MCP launcher path. The rule reads no
PHP or Python range, and no `volta.node`, `devEngines.runtime`, composer.json `require.php` or
`requires-python`; adding a reader for any of them is a separate change.

Why: on the 16 vendor MCP server repos pinned on 25 Dec, 0.7.16 gave 24 CRITICAL and one HIGH from
`engines.node` ranges, each judged at the lowest release it admits although every one admits the
fixed releases; on one repo it was the only CRITICAL, so it alone failed the build. The rule's own
evidence said "engines says what the package supports, not what runs". The registry severity stays
CRITICAL: a KEV advisory on a pinned runtime is still a build failure, as it was when this rule caught
a real Node.js Brotli finding an adopter fixed.

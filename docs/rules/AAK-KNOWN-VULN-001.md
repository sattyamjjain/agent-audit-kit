# AAK-KNOWN-VULN-001

**A locked, pinned or installed release is affected by a published advisory**

| Field | Value |
|---|---|
| Severity | The highest of the advisories it names, each CRITICAL from CVSS 9.0, HIGH from 7.0, MEDIUM from 4.0, LOW below that or when GitHub or NVD rates it LOW, and CRITICAL whatever its score when CISA's KEV catalog lists it; INFO for a range |
| Category | `SUPPLY_CHAIN` |
| Shipped | v0.6.29 |
| Scanner | `agent_audit_kit/scanners/known_vulns.py` |
| Feed | `agent_audit_kit/advisory_feed.py`, NVD's CNA records through `agent_audit_kit/nvd_feed.py`, CISA's KEV catalog (`kev.json`) |
| OWASP MCP | MCP04:2025 (Software Supply Chain Attacks & Dependency Tampering) |
| OWASP Agentic | ASI04 (Agentic Supply Chain Vulnerabilities) |

## Why it exists

On 26 and 27 Oct 2026 advisories were published against vLLM (below 0.32.0),
MLflow (3.12.0rc0 up to 3.17.0), the OpenHands Software Agent SDK (below 1.52.0)
and NVIDIA's NeMo Agent Toolkit. A project that locked one of those releases
passed every rule on 0.6.28, because AAK knew a vulnerable release only through
a hand-written pin. Meanwhile `aak update` was already downloading OSV's complete
PyPI and npm exports for the malicious-release feed, and discarding every record
that was not `MAL-`. This rule keeps those advisory records and checks every
release a scan resolves against them.

Two days later, on 28 and 29 Oct, IBM published CVEs against Langflow OSS 1.0.0
through 1.12.8, scored 9.8. OSV had no package record of them, so the feed knew
nothing, and a project that locked langflow 1.12.8 passed every rule on 0.6.29.
The one machine-readable range was IBM's own, in NVD's record of each CVE. The
feed now also reads those CNA records, for the CVEs OSV has no package record of
(see [Sources](#sources)).

## What it catches

A PyPI, npm, Go or crates.io release that an advisory lists as affected, wherever
the project resolves it:

- a lockfile that resolves it: `uv.lock`, `poetry.lock`, `Pipfile.lock`,
  `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (v1),
  `Cargo.lock` (a block with a `source` line: the root crate, path dependencies and
  workspace members have none and are the project's own code);
- a `go.mod` that requires it: every `require` line, direct or `// indirect`. A
  `replace` to another module and version is judged as that module, one to a local
  path drops the module, and `exclude` is ignored. `go.sum` is not read: it lists
  modules outside the build list. A `go.mod` older than `go 1.17`, or with no `go`
  line, lists only part of the build, and a finding on one says so;
- a declaration that pins it: `vllm==0.31.1` in `requirements.txt`, an exact
  version in `pyproject.toml`, `Pipfile` or `package.json`, or a launch such as
  `uvx pkg==1.2.3` or `npx -y pkg@1.2.3` in an MCP config;
- a range every release of which is affected, such as `vllm<0.32`;
- an installed `<name>-<version>.dist-info` in a site-packages directory, a
  project's `.venv` and an unpacked image root filesystem included;
- with `aak scan --include-user-config`, a release a launcher keeps on this host:
  a package in npm's npx cache (`<cache>/_npx/<hash>/node_modules/<name>`) or a
  dist-info in one of uv's tool environments (`<cache>/environments-v*/`), read
  as [AAK-MALICIOUS-RELEASE-001](AAK-MALICIOUS-RELEASE-001.md) reads them. The
  evidence names the cache path. Without the flag nothing outside the project is
  read.

A range that admits affected and unaffected releases, such as `vllm>=0.30`, is
one INFO finding naming the advisories it admits, so a CI gate on HIGH does not
fail on a range that may resolve to a fixed release. When a lockfile in the same
directory resolves the package, the range is not reported at all: the lockfile
says what is installed. A declaration without a version is not judged, except an
MCP config's launch: one that pins no release (no version, a tag or a range) is
[AAK-KNOWN-VULN-003](AAK-KNOWN-VULN-003.md).

The finding names the advisory, its CVE ids, its score, the release and the
release that fixes it; a sample is under [Related advisories](#related-advisories).
When several advisories list the same release, one finding names them all, each
with its fix, and ends with the lowest release at or above every fix that no
advisory in the feed lists, or says that no single release fixes them all and
which advisory names no fix. A locked release with 21 advisories is one finding,
not 21 (see [How a release matches](#how-a-release-matches)).
When the fix is on a date line npm has since deprecated, the finding says so, for the
packages `agent_audit_kit/data/date_line_packages.json` names: the four npm reference
servers went back to SemVer at 1.0.0 in October 2026, so 2025.7.1, the fix an older
advisory names for server-filesystem, is not where to go any more.

## The feed

A scan reads `~/.agent-audit-kit/advisories.json` when `aak update` has written
it, else the copy bundled with the release, and never touches the network. The SARIF
run's `properties.dataFeeds.knownVulnerabilities` and the console summary say
which copy was read and when it was generated.

- `aak update` builds the cached copy in the same pass that rebuilds the
  malicious-release feed, from the same nine downloads (PyPI, npm, crates.io, Go,
  Maven, NuGet, RubyGems, Packagist and SwiftURL, about 300 MB; `--ecosystems`
  reads fewer, and a registry it skips keeps the bundled entries). It keeps
  every record that is not `MAL-`, not withdrawn, and has an `ECOSYSTEM` or
  `SEMVER` range or a list of affected versions. On 2026-10-29 that was 23,579
  package entries for 5,392 packages (PyPI 15,252, npm 8,327), 8.7 MB.
- A RustSec record marked informational (`unmaintained`, `unsound` or `notice`, 521
  of the 3,055 crates.io records on 2026-11-07) is left out: RustSec files those as
  notices and cargo-audit reports them as warnings.
- A cached copy over 60 MB would keep only HIGH and CRITICAL advisories, and
  `aak update` and the summary would say so. The feed is well under it today.
- The bundled copy is rebuilt at each release cut (`make bundled-feeds`, which
  runs `scripts/refresh_bundled_advisories.py`) from the same OSV exports and
  NVD's last 120 days of CNA records, kept to a lane: the packages the version
  pins name, agent, MCP and model-runtime names (a name token such as `mcp`,
  `agent`, `langchain`, `gradio` or `vllm`, a compound such as `mcpserver`), the
  `@modelcontextprotocol` npm scope, and a reviewed list of packages earlier
  copies held (MLflow, anyio, SurrealDB, lmdeploy and others). Outside that lane it
  keeps every advisory entry CISA's Known Exploited Vulnerabilities catalog lists, in
  any package and any registry the feed reads (that entry, not the package's other
  advisories), so a flaw attackers already use is reported offline. It stays under
  2.5 MB (over it, HIGH, CRITICAL and KEV-listed entries are kept), and a release is
  not published when its copy, or its copy of the KEV catalog, is more than 2 days
  older than its tag. Through 0.6.39 the bundled copy held only the five OSV records and
  fifteen NVD entries named under [Related advisories](#related-advisories).
  Without `aak update`, an advisory for a package outside the lane, or one
  published after the release, is not known.

## Sources

The feed has two sources, and a finding says which one it came from.

**OSV**, read as above: every PyPI and npm advisory record in OSV's exports.

**NVD's records of CNA version data**, for the CVEs OSV has no package record
of. A CVE's CNA (IBM for Langflow, VulnCheck, GitHub) writes which product
versions are affected in its CVE record, and NVD's CVE API 2.0 carries that
data at `vulnerabilities[].cve.affected[].affectedData[]`: a vendor, a product,
sometimes a `packageURL`, a `collectionURL` and `packageName`, or a `repo`, and `versions[]` of `version`,
`lessThan` or `lessThanOrEqual`, `versionType` and `status`. NVD's own CPE
`configurations`, added once NVD has analysed a record, are not read: a CPE names
a vendor and product, not a package.

- **What `aak update` reads.** Every NVD record modified in the last 120 days,
  NVD's longest window (`aak update --nvd-days N` reads fewer; `--nvd-days 0`
  reads none), 2,000 a page, pausing between requests as NVD asks: six seconds
  without an API key, less with `NVD_API_KEY` in the environment, which is sent
  as a header and never printed. On 2026-10-30 a 120-day window held 100,047
  records, 51 pages of about 4 MB at about 20 seconds each: plan for 20 minutes
  and 200 MB. The entries read replace the NVD entries read before, so the feed
  holds the NVD records modified in that window.
- **Which package a record names**, in this order and never from a name alone:
  the CNA's `packageURL` when it is `pkg:pypi/...` or `pkg:npm/...` (a
  packageURL of another registry is not overridden); else its `collectionURL`
  when that is PyPI or npm: a package's own page (`https://pypi.org/project/<name>/`,
  `https://www.npmjs.com/package/<name>`, with a `packageName`, if any, naming
  the same package), or the registry's root as the CVE JSON 5 schema's examples
  write it (`https://pypi.python.org`, `https://registry.npmjs.org`) with the name
  in `packageName`. A page and a `packageName` that disagree map nothing, and the
  record is counted unmapped rather than guessed at; any other `collectionURL` (a
  GitHub URL, a vendor's site) is passed over. JFrog's prefab-ui record (in the
  table below) names its package this way and no other. Else a row of the reviewed
  map, `agent_audit_kit/data/cna_package_map.json`, whose repository is the
  CNA's `repo`, or whose vendor and product are the CNA's. A row is added only
  after checking that the package's own page on pypi.org or npmjs.com names the
  same repository. On 2026-12-12 the map has eleven rows, among them IBM's
  "Langflow OSS" (PyPI `langflow`), the repositories sindresorhus/open and
  modelcontextprotocol/inspector (npm `open` and `@modelcontextprotocol/inspector`),
  VulDB's "samanhappy MCPHub" (npm `@samanhappy/mcphub`), and four GitHub
  repositories whose advisories name no package: CircleCI-Public/mcp-server-circleci
  (npm `@circleci/mcp-server-circleci`), agentfront/enclave (npm `@enclave-vm/core`
  and `enclave-vm`, the same sandbox under its two names, so its records map to
  both) and opena2a-org/agent-identity-management (npm `@opena2a/aim-sdk`), and
  vitejs/vite (npm `vite`, which the repository keeps in `packages/vite`), added on
  2026-12-12 for Vite's KEV-listed record. The same record names vitejs / vite-plus, which no row
  maps: npm's `vite-plus` names voidzero-dev/vite-plus, and github.com/vitejs/vite-plus
  does not exist.
- **A repository and no package.** GitHub's CNA writes a repository's owner as
  the vendor and its name as the product, and often no package until GitHub
  reviews the advisory. For such a record of GitHub's that maps to nothing above,
  `aak update` asks the registries: npm's package of the product's name, PyPI's,
  and the packages npm's search (250 results) links to `github.com/<vendor>/<product>`,
  the first five of them read. A package counts only when its own metadata names
  that repository (npm's `repository`, PyPI's project links) and it has published
  a release inside the record's range. Exactly one such package maps the record,
  and only when it names the repository's root; several map nothing, and
  `aak update` prints them for a reviewed row, because npm holds copies of some
  agent servers republished under other scopes with the original's repository
  field (on 2026-12-11, `@iflow-mcp/mcp-server-circleci` and
  `@mseep/mcp-server-circleci` beside `@circleci/mcp-server-circleci`, and
  `@iflow-mcp/ymw0407-auth-fetch-mcp` beside `auth-fetch-mcp`). One that names a
  folder of the repository (npm's `repository.directory`, a PyPI link to
  `/tree/<ref>/<path>`) is printed too: it is one part of a repository that may
  publish several, and the record may be about another. The exception is the package
  named as the record's product and kept in a folder of that name: when exactly one
  accepted package's name and folder's last segment both equal the product (compared
  without case), none at the root is accepted and none was left unread, it maps, however
  many other folders were accepted. Without its row, Vite's KEV-listed record maps that
  way to npm `vite` (`packages/vite`), beside `create-vite` (`packages/create-vite`),
  which does not. On 2026-12-11 the only
  package for Misskey's record about its server was `misskey-js`, the SDK in
  misskey-dev/misskey's `packages/misskey-js`, and Termix's and Gortex's records
  likewise found only a plugin SDK and a TypeScript decoder. A repository
  whose packages name no repository at all (npm's `sqlite-mcp-server` 1.0.3) is
  counted unverifiable and maps nothing. The lookup skips a record whose CVE OSV
  already lists, asks one request a second about at most 100 repositories an
  update (`aak update --registry-lookups N`, the most severe and newest records
  first; 0 skips it), reads no answer over 10,000,000 bytes, and keeps each
  answer in `AAK_HOME` for 30 days, in a cache file it reads only up to
  20,000,000 bytes (past that, every repository is asked again). An npm package
  document over the cap is read in two parts, each under it: its releases from npm's
  abbreviated document (`Accept: application/vnd.npm.install-v1+json`) and its
  repository from `/<name>/latest`; npm's full `vite` was 39,064,262 bytes on
  2026-12-12, the abbreviated one 2,378,132. Either part missing or over the cap leaves
  the package not read. Scans never ask.
- A record that maps to no package is counted and dropped, and `aak update`
  prints how many and the ten (vendor, product) pairs that most often mapped to
  nothing, then, on a line of their own, those of GitHub's records OSV does not
  list, then the repositories with several candidate packages. A record for
  software on neither registry can map to a launch row of the same map instead,
  which [AAK-KNOWN-VULN-002](AAK-KNOWN-VULN-002.md) reads.
- **Which versions.** Only `status: affected` entries, read on the registry's
  order whatever `versionType` says of `semver`, `custom` or `python` (a git
  commit is not read): `version` with `lessThan` is affected up to, not
  including, that release; with `lessThanOrEqual`, up to and including it, which
  is how IBM wrote "1.0.0 through 1.12.8". A `version` with neither is one
  release when it is one, and otherwise read as GitHub's advisory grammar, the
  only way GitHub's CNA writes a range: `< 0.5.0` is affected below 0.5.0,
  `>= 2.2.0, < 3.0.1` from 2.2.0 below 3.0.1, `<= 1.2` up to and including 1.2,
  `>= 1.0.0` from 1.0.0 on, and `= 1.4.2` that release alone. `> x` starts at the
  first version after x, which semver has (3.0.1-0 after 3.0.0) and PEP 440 does
  not, so on a PyPI package it is not read. Other text (`1.0 to 1.8.0`, two
  clauses with no comma) is not read, and a record left with no range is
  counted. `changes` split a range where the
  status moves. `defaultStatus: affected` makes every release affected but those
  the entries exclude, read only when each exclusion is a range ending before a
  release or open-ended; a record whose exclusions no interval can state is not
  read rather than reported wider than the CNA wrote it.
- **Severity.** The record's CVSS 3.x base score, computed from its vector, NVD's
  own (Primary) metric before the CNA's; without one, the CVSS 4.0 metric's
  label; without either, MEDIUM. The finding says "NVD CNA record" and links the
  record on nvd.nist.gov.
- **OSV wins.** An NVD entry is dropped when an OSV entry for the same package
  names its CVE, as its id or an alias, so a CVE is reported once, with OSV's
  ranges, as soon as OSV has a record of it.
- **When NVD cannot be read**, `aak update` rebuilds the OSV half, keeps the NVD
  entries scans read before (the cached feed's, else the bundled ones), says so,
  and exits non-zero. A scan never reads NVD.

## How a release matches

- In the order its registry uses: PEP 440 for PyPI, so MLflow's
  `>=3.12.0rc0, <3.17.0` takes 3.12.0rc0 and 3.17.0rc1 and leaves 3.17.0, and
  semver for npm.
- Against the record's ranges, read in version order as OSV's specification
  evaluates them, and its listed versions. A git range, which names commits, is
  not read.
- A PYSEC record and its GHSA twin are one advisory, reported once under the
  GHSA id with both ids named. Two GHSA records are never merged, even when a
  PYSEC record names both.
- One finding per release and place: each affected release a lockfile resolves,
  at its first entry (a lockfile that holds two releases of a package gets two
  findings), a declaration, an installed dist-info or a cached copy. It names
  every advisory that lists the release and carries the highest severity among
  them. A lockfile is read for its first 64 distinct releases of a package.
  Through 0.7.16 the rule filed one finding per file, package and advisory, so one
  locked release with many advisories printed one block for each.

## Severity

The severity is the advisories', not the rule's: the highest among those the
finding names, each CRITICAL from a CVSS 3.x base score of 9.0, HIGH from 7.0,
MEDIUM from 4.0, LOW below that. The score is computed from the record's CVSS
3.x vector. Without one, GitHub's label decides (CRITICAL, HIGH and LOW as they
are, MODERATE as MEDIUM), and a record with neither is MEDIUM. A CVSS 4.0 vector
is not scored. An NVD entry is scored as [Sources](#sources) says: its CVSS 3.x
vector, else its CVSS 4.0 label (LOW for LOW or NONE), else MEDIUM. NONE reports
at LOW, not INFO, which the default `--severity low` floor would hide.

Through 0.7.16 an advisory rated LOW, by a score below 4.0 or by GitHub's or
NVD's label, was reported at MEDIUM: the feed's file has no LOW level and the
finding took the file's MEDIUM. The file still holds MEDIUM, and the finding
reads the score or label it keeps beside it. A cached feed written before 0.7.11
kept no label, so a label-scored entry in it cannot tell LOW from MODERATE and
stays MEDIUM until `aak update` rewrites it.

The score is the record's own. vLLM's record carries GitHub's vector
(`AV:N/AC:H/...`, 8.1), so vLLM 0.31.1 is HIGH, although NVD scored the same flaw
9.8.

## Known exploited (CISA KEV)

An advisory that CISA's Known Exploited Vulnerabilities catalog
lists is CRITICAL whatever its score, and the finding names the day CISA added it and
the due date, with "ransomware use known" when CISA says so. On 0.7.3 a vite 8.3.6
lockfile gave no vite finding, offline or after `aak update --ecosystems npm`, though
CISA added Vite's dev-server flaw to the catalog on 11 Dec 2026 with a due date of
14 Dec (see [Related advisories](#related-advisories)).

- **Where the catalog comes from.** `aak update` reads it with one GET of
  `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  (about 2 MB) and keeps a slim copy, `kev.json`, beside the advisory feed in
  `AAK_HOME`: per entry the CVE id, vendor, product, the date added, the due date,
  CISA's ransomware field and the GHSA ids its notes name, with the catalog's version
  and release time. A scan reads that copy, else the one bundled with the release,
  which each release cut refreshes (`scripts/refresh_bundled_kev.py`, first in `make
  bundled-feeds`); the copy travels through `aak update --export` and `--import`. When
  the read fails, `aak update` keeps the copy scans read, says so and exits 2.
- **How an advisory matches.** By any of its ids and aliases: a `cveID` of the
  catalog, or a GHSA id its notes name. An NVD entry also carries NVD's own
  `cisaExploitAdd` and `cisaActionDue`, which count when the catalog copy predates
  the listing.
- **What stays.** A level that says the release is uncertain is kept and names KEV
  too: INFO for a range that admits affected and unaffected releases. Where a
  version-pin rule reports the CVE on the same line below CRITICAL, it no longer
  stands this finding down (see [Version pins](#version-pins)).
- **When no copy can be read**, the scan files one INFO AAK-INTERNAL-SCANNER-FAIL
  note naming the problem, so `aak scan` exits 1 as incomplete unless
  `--allow-scanner-failure`, and every advisory keeps its own severity.

## Version pins

A hand-written pin is a judgement someone read the advisory for. Where another
rule reports every CVE id of the advisory on the same line of the same file (the
declaration or lockfile entry both point at) at or above this finding's
severity, only that rule's finding is kept: on 2026-10-29, 82 of the 134
pin-table rows named a CVE that OSV also lists. Elsewhere this rule still
reports, for instance in a lockfile below the root, which the pin table does not
read, in an installed `dist-info`, which no pin reads, or where a configuration
rule cites the CVE on another line of the file. A KEV-listed advisory is CRITICAL, so
a pin below CRITICAL beside it no longer stands it down: LiteLLM 1.83.8 in a uv.lock
gets both its version pin (HIGH) and this rule's CRITICAL finding naming CISA's listing
of 18 Nov 2026.

## How to fix

Upgrade to the release the finding names as fixed on that line (for a finding
naming several advisories, the release it names as fixing them all), re-lock, and
rebuild the environment or image. For a manifest range, raise its lower bound
past the fix. Where the advisory lists no fixed release, remove or replace the
package, or keep the component the advisory names unreachable until one ships.
Run `aak update` so the scan reads the current advisories rather than the copy
bundled with the release.

## Related advisories

The advisories that showed the gap, as NVD and OSV listed them on 2026-10-29
(the first four), 2026-10-30 (the Langflow and open records) and 2026-10-31
(lmdeploy). They are context, not this rule's
references: the rule reports whatever advisory the feed holds.

| Product | CVE | OSV record | In the bundled feed |
|---|---|---|---|
| vLLM below 0.32.0 | CVE-2026-115915 | GHSA-h3rc-j82p-2c3h (CVSS 3.x 8.1) | yes |
| MLflow 3.12.0rc0 up to 3.17.0 | CVE-2026-116692 | GHSA-26p8-2jq9-3vq9 (CVSS 3.x 9.8) | yes |
| anyio below 4.14.2, TLS host names | CVE-2026-63374 | GHSA-82r6-8w77-94w6 (GitHub rates it CRITICAL, CVSS 4.0 only) | yes |
| anyio below 4.14.2, process-pool workers | CVE-2026-64847 | GHSA-5p39-cfhj-2xmp (GitHub rates it MODERATE, CVSS 4.0 only) | yes |
| OpenHands Software Agent SDK below 1.52.0 | CVE-2026-112346 | none yet | no; [AAK-AGENT-SERVER-NOAUTH-001](AAK-AGENT-SERVER-NOAUTH-001.md) reads its launchers |
| NVIDIA NeMo Agent Toolkit | CVE-2026-65145 | none yet | no |
| Langflow OSS 1.0.0 through 1.12.8 | CVE-2026-110186 | none | yes, from IBM's record in NVD (CVSS 3.x 9.8) |
| Langflow OSS 1.0.0 through 1.12.8 | CVE-2026-93680 | none | yes, from IBM's record in NVD (CVSS 3.x 9.8) |
| Langflow OSS 1.0.0 through 1.12.3 | CVE-2026-104339 | none | yes, from IBM's record in NVD (CVSS 3.x 9.8) |
| npm open 7.2.0 up to 11.0.0, @modelcontextprotocol/inspector 2.0.0 up to 2.12.0, opencode-ai 1.0.137 up to 1.18.33 | CVE-2026-119025 | none | yes, from VulnCheck's record in NVD, which names each package by packageURL (CVSS 3.x 7.5) |
| prefab-ui 0.14.0 up to 0.21.0, the Generative UI sandbox FastMCP's `generate_prefab_ui` runs | CVE-2026-120338 | none (GHSA-595q-jv4r-q7j9 is a repository advisory only) | yes, from JFrog's record in NVD, which names the package by `collectionURL` and `packageName` (CVSS 3.x 10.0) |
| @samanhappy/mcphub 1.0.0 through 1.0.45 and 1.1.0 through 1.1.7, fixed in 1.1.8 | CVE-2026-120323 | none | yes, from VulDB's record in NVD, which lists each release and maps by the reviewed row (CVSS 3.x 4.3); AAK-MCP-MCPHUB-CVE-2026-79748-001's floor reports the same releases, so its finding is the one kept |
| Go github.com/mark3labs/mcp-go v0.48.0 up to v1.2.1, a malicious MCP server gets the user's token minted for another resource | CVE-2026-123272 | none (GHSA-xf6j-693p-wqxx is a repository advisory only) | yes, from VulnCheck's record in NVD (CVSS 3.x 8.0), read 2026-11-07 |
| Go github.com/diillson/chatcli v1.159.0 up to v1.215.2, the same flaw in ChatCLI's MCP OAuth login | CVE-2026-123271 | none (GHSA-95vg-3r9c-2v5q is a repository advisory only) | yes, from VulnCheck's record in NVD (CVSS 3.x 8.0), read 2026-11-07 |
| crates.io surrealdb 3.1.0 up to 3.3.0, an MCP session takeover with a low-privilege token | CVE-2026-121419 | none (GHSA-pgh9-49q4-hqcx is a repository advisory only) | yes, from VulnCheck's record in NVD (CVSS 3.x 8.1), read 2026-11-07 |
| InternLM LMDeploy 0.9.0 through 0.18.0, no fixed release | CVE-2026-119706 | a git commit-range record only, none for PyPI `lmdeploy` | yes, from VulnCheck's record in NVD, which names the package by packageURL (CVSS 3.x 9.8) |
| npm vite from 4.0.0 below 6.4.6, 7.3.8, 8.1.7, 8.2.5 and 8.3.7, on CISA's KEV catalog from 11 Dec 2026 (read 2026-12-12) | CVE-2026-140097 | none (OSV answered 404 for GHSA-p4f5-76q4-ffq7) | yes, from GitHub's record in NVD through the reviewed vitejs / vite row, kept by the KEV lane outside the agent lane (CVSS 4.0 9.1, CRITICAL) |

A finding on the vLLM one reads:

```text
uv.lock resolves vllm 0.31.1, which GHSA-h3rc-j82p-2c3h (CVE-2026-115915, CVSS 3.x 8.1)
lists as affected; it is fixed in 0.32.0 (https://osv.dev/vulnerability/GHSA-h3rc-j82p-2c3h).
```

one on a Langflow record NVD carries:

```text
uv.lock resolves langflow 1.12.8, which CVE-2026-110186 (NVD CNA record, CVSS 3.x 9.8)
lists as affected; the advisory lists no fixed release, and 1.12.8 as the last affected
one (https://nvd.nist.gov/vuln/detail/CVE-2026-110186).
```

and one on Vite's CVE-2026-140097, which CISA added to its Known Exploited
Vulnerabilities catalog on 11 Dec 2026, read from NVD's record through the reviewed
vitejs / vite row and kept in the bundled feed by the KEV lane:

```text
package-lock.json resolves vite 8.3.6, which CVE-2026-140097 (NVD CNA record, NVD rates it
CRITICAL; CISA KEV, added 2026-12-11, due 2026-12-14) lists as affected; it is fixed in 8.3.7
(https://nvd.nist.gov/vuln/detail/CVE-2026-140097).
```

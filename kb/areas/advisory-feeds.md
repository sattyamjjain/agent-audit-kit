---
owners: [sattyamjjain]
last_verified: 2026-12-28
---
# Advisory feeds

AAK judges dependencies, launches and installed runtimes against data it ships with and refreshes, never
against the network at scan time. The feeds are the malicious-release feed (OSV's `MAL-` records), the
advisory feed (OSV advisories, NVD's CNA records, the advisories reviewed projects publish on their own
GitHub repositories, and CISA's KEV catalog), the runtime and host advisory
tables, and the older `vuln_db.json`. `aak update` refreshes the user's cached copies, and every release
refreshes the copies bundled in the wheel.

How each module works is in its docstring (`advisory_feed.py`, `nvd_feed.py`, `malicious_feed.py`,
`feed_bundle.py`, `scripts/refresh_bundled_*.py`). This page holds the rulings, who made them, and the
traps. Related pages: [releases](releases.md) (the 2-day freshness gate and the cut),
[cve-dispositions](cve-dispositions.md) (pins versus the feed),
[benchmarks-and-research](benchmarks-and-research.md) (the benchmarks read a frozen feed snapshot).

## The data sets

| Data | Bundled file | Refreshed by | Read by |
|---|---|---|---|
| Malicious releases | `data/malicious_releases.json` | `aak update` (every OSV `MAL-` record); the bundle by the daily bot PR and each release cut | AAK-MALICIOUS-RELEASE-001 and -002, AAK-MALICIOUS-EXTENSION-001 (its `extensions` list), AAK-SKILL-INSTALL-MALICIOUS-001 |
| Advisories | `data/advisories.json` (`entries`, `nvd`, `launch`, `repo_advisories`) | `aak update` (all but `repo_advisories`); the bundle at each release cut | AAK-KNOWN-VULN-001, -002 (launched software), -003 (unpinned launches) |
| KEV catalog | `data/kev.json` | `aak update` (one GET); the bundle at each cut, first | all three KNOWN-VULN rules |
| Runtime advisories | `data/runtime_advisories.json` | hand-edited PRs from vendor pages | AAK-RUNTIME-ADV-001 to -004 |
| Host advisories | `data/host_advisories.json` | hand-edited PRs; bundled only | the LM Studio rules under `--machine` |
| Legacy vulnerability DB | `data/vuln_db.json` | `aak update` downloads main's copy | AAK-SUPPLY-006 |

## The offline contract

- A scan never touches the network. It reads the cached copy in `AAK_HOME` (`~/.agent-audit-kit/` by
  default) when one parses, else the bundled copy. A test patches urllib, http.client and socket to raise.
- Every report names the copy each feed came from and its age (`dataFeeds` in SARIF and JSON, the console
  footer), so a stale bundled feed shows in the finding.
- `aak update` downloads each OSV export once and hands every record to both feeds. A failed download of
  any ecosystem fails the update and leaves both cached feeds as they were
  ([why](../decisions/2026-11-10-one-download-both-feeds.md),
  [superseded](../decisions/2026-11-07-crates-advisory-feed-only.md)).
- `aak update` exits 2 when an update fails and keeps the old cache
  ([why](../decisions/2026-10-28-update-exits-2-keeps-cache.md)). When NVD is down it still rebuilds the
  OSV half and keeps the NVD entries it had. A failed KEV read keeps the cached or bundled catalog and
  says which.
- GitHub's malware advisories are read only with `--github-malware`
  ([why](../decisions/2026-10-28-github-malware-opt-in.md)).
- NVD answers without a key; `NVD_API_KEY` only raises the rate. Never source `.env` to find one. Without
  a key NVD rate-limits by IP, which hosted runners share.
- Costs to expect: a first plain `aak update` with an empty HOME took 14 minutes and 760 MB, 12.5 minutes
  of it NVD's 120 days. `--nvd-days 0` took 91 seconds and keeps the bundled NVD entries, so it loses no
  coverage. The OSV exports are about 300 MB.
- NVD changes about 13 records a minute while `aak update` pages its window, and sorts by publication
  date, so a record it changes leaves the window and moves the others. The window is read from the top
  index down, its first page again once the total moved, and then the records changed since its end;
  the feed's NVD window ends where that last read ended, minutes past the run's start. Never page it
  upward, and never step `startIndex` back by a drop: at that rate almost every page would be read
  again ([why](../decisions/2026-12-22-nvd-window-read-top-down.md)).

## Where the data comes from

- Shipped data is exactly what the source returns, compacted. Never hand-write a range or hand-edit a
  generated feed; if the source has no record, leave the package out and tell Sattyam
  ([why](../decisions/2026-10-29-bundled-data-from-source-only.md)). This holds for a single entry too:
  the 12 Dec malware entry went through `refresh_bundled_malicious.py`.
- When a campaign's only gap is names missing from the bundled feed, the fix is a refresh through the
  normal feed path, not a hand edit and not a new rule.
- The feeds keep their sources' licences, CC BY 4.0 for GitHub's, PyPA's and Go's records. A new source
  needs its licence checked and a credit in `NOTICE`, which ships in the wheel, image and binaries.
- Test convention: save the OSV record unedited as a fixture, and assert the bundled entry equals
  `osv_entries(record)` byte for byte. Edit the JSON as text, minimally: re-dumping it reformats untouched
  lines. `advisories.json` is one line; when two branches change it, merge by content from git's three
  versions and write it back compact.
- The malicious-release feed's `git` lane lists commits of a hijacked repository, bundled by hand: a
  commit matches by full SHA or a unique prefix of 7 or more, a tag only once the repository deleted it
  ([why](../decisions/2026-12-16-malicious-feed-git-lane.md)). List a commit a source names or one whose
  files GitHub's API shows carrying the payload.
- Seed notes come from the source article's own words, not the order's paraphrase. List only what the
  source calls malicious (ARTEX: two image repositories, not the six other publishers the article names)
  ([why](../decisions/2026-11-10-oci-whole-repository-entries.md)). Use a file hash only when a primary
  source prints one.
- When an order names a source that does not exist, record what does exist and say so in the PR
  (`docker.io/litellm/litellm`, not the order's 404 `berriai/litellm`).
- npmjs.com shows scripts a bot check. Never try to get past it: read the registry's JSON and the
  project's repository instead.

## How an NVD record reaches a package

OSV can lag a CNA by days, while NVD already carries the CNA's own range. Sattyam's principle since
30 Oct: a record maps to a package "never from a name alone", and OSV's ranges win where both sources
cover a CVE ([why](../decisions/2026-10-30-nvd-cna-records-reviewed-map.md)). The steps, first match wins:
1. The CNA's packageURL, for the registries AAK reads.
2. Its `collectionURL`: a registry's package page, or the registry root with the name in `packageName`.
   A page and a name that disagree map nothing
   ([why](../decisions/2026-11-02-collectionurl-mapping.md)).
3. A reviewed row of `data/cna_package_map.json`. Add a row only after the package's own pypi.org or
   npmjs.com page names the same repository; the row carries its `reviewed` date and, where the page
   could not be read, the evidence used instead.
4. During `aak update` only, for a GitHub CNA record that maps to nothing: the registries' own word about
   which package names that repository. Exactly one accepted package maps; several are printed for a
   reviewed row ([why](../decisions/2026-12-09-registry-repo-mapping-step.md)). A package in a monorepo
   folder maps when its name and folder both equal the product
   ([why](../decisions/2026-12-12-monorepo-folder-mapping.md)).

Also:
- Launch rows map records about software a project starts rather than installs (a binary, a `go run`
  module, an image), by repository or vendor and product. Seed them only with names read in the
  project's own repository. No launch row when every launch by name would be reported for each advisory
  (Gortex, 25 Nov).
- OSV's range wins over NVD's backport lines, so LiteLLM's backports stay reported for CVE-2026-145673.
- A CNA block with `defaultStatus: affected` is affected in every release it does not exclude, except
  one shape: nothing excluded, no single release listed, and every affected range ending at a version.
  That block is affected in its ranges alone. VulnCheck writes records this way, and read strictly AAK
  reported every release of repomix (CVE-2026-59702) at CRITICAL. Where the CNA's end is earlier than
  the fix, cover the gap another way (mcp-gitlab's repository row)
  ([why](../decisions/2026-12-23-cna-closed-range-under-default-affected.md)).
  OSV records whose only range is a git range, and NVD records with CPE data only, add nothing.
- A row maps every record of its vendor and product, older ones included. IBM's ContextForge row
  (24 Dec) also maps 16 older IBM records, from September to December: each stands down beside the
  pin that names it on the same line, so it is reported once, and the two no pin named yet joined
  one in the same PR (cve-dispositions.md). MongoDB's record of 23 Dec names its
  server, two more npm packages and an image under one vendor and product, so its row maps all four
  blocks to `mongodb-mcp-server` and the other three stay unreported.
- `aak update` prints the most frequent unmapped (vendor, product) pairs so the map grows from evidence,
  and GitHub CNA's on their own line: the mixed list was all Microsoft Windows products.
- Trap: npm scoped names are fetched URL-encoded (`@scope%2Fname`); a test mock keyed on the plain name
  fails falsely.

## Repository advisories

Some projects publish advisories only on their GitHub repository, with no CVE id; neither NVD nor OSV may
ever carry them. LiteLLM published 27 between 16 and 18 Dec 2026, two CRITICAL, and AAK 0.7.13 reported
nothing for litellm 1.114.0 ([why](../decisions/2026-12-21-read-advisories-published-on-a-project-repository.md)).

- A package is read only through a reviewed row of `data/repo_advisory_sources.json`, added once the
  package's own registry record names the repository (`checked` says which field). The rows: litellm,
  mcp-server-git, @modelcontextprotocol/server-filesystem, @modelcontextprotocol/inspector,
  langgraph-checkpoint, open-webui, awslabs.aws-serverless-mcp-server, @zereight/mcp-gitlab, fastmcp,
  fastmcp-slim, eve, n8n, vibe-kanban and jupyter-mcp-server. A repository's advisories for packages no row names are not read (FastMCP's
  for npm `@prefecthq/fastmcp-ts`, gitlab-mcp's and n8n's for their Docker images).
- `fastmcp` requires `fastmcp-slim` at its own version, and FastMCP's advisories name both, so a file
  that declares both gets one finding per package, each naming every advisory. The @zereight/mcp-gitlab row is there for
  GHSA-7c3w-fxgh-frc7, below 2.1.32: NVD's CVE-2026-61462 for the same flaw ends at 2.1.18, and no other
  source covers 2.1.18 to 2.1.30
  ([why](../decisions/2026-12-23-cna-closed-range-under-default-affected.md)).
- Only the release refresh reads them (`GITHUB_TOKEN=$(gh auth token) make bundled-feeds`); without a
  token it keeps the list the file has and says so. `aak update` makes no call for them: its cache has
  no `repo_advisories` key and borrows the bundled list, so every cached feed's `bundledLists` names it,
  and that list is as old as the release.
- A repository advisory is dropped when an OSV or NVD entry for the same package names its GHSA id or
  its CVE, at the bundle's build and again when a scan loads the feed, so it leaves once OSV imports it.
  An NVD entry names a GHSA id through its `advisories` field: the GitHub advisory links in the record's
  references (`nvd_feed.cited_advisories`). Without it, an advisory with no `cve_id` stayed beside the
  NVD entry for the CVE that cites it (LiteLLM's GHSA-2364-6whj-g7vx, 21 Dec).
- The lane keeps every package a row names (`REPO_LANE`), so the bundle holds the OSV records that drop a
  repository advisory; the rows outside the lane (langgraph-checkpoint, open-webui) brought their OSV
  records in on 21 Dec. That was the session's call, to make the twin check work offline.
- Maintainers write ranges by hand. A range with no end beside one patched release (LiteLLM's
  GHSA-mpqq-3cc5-fgh2: `>= 1.86.0`, patched in 1.86.3) ends at that release, as GitHub's OSV records
  read `first_patched_version`; read as written it reported every litellm release since 1.86.0. A
  range the reader cannot parse (`>1.83.14, < 1.83.3`) is skipped.
- A project that keeps several release lines can write one fixed release per line as ranges with no
  start: n8n's `< 1.123.112` beside `< 2.50.19`. Read as written the second range admits the fixed
  1.123.112. When two or more ranges have no start and end at plain x.y.z releases on minor lines of
  their own, each later one starts at the next line after the end below it (2.0.0; 2.50.0 after 2.49.7),
  and a range left empty is dropped; two ends on one minor line, or a suffixed end, leave every range as
  read ([why](../decisions/2026-12-24-repository-advisory-ranges-one-per-release-line.md)). Measured on
  24 Dec over the 102 n8n advisories of that shape whose GitHub-reviewed copy the bundle holds, counting
  plain npm releases: 0 name the same releases as GitHub's copy as read, 94 by line. Of the other eight,
  three have an end in n8n's text that GitHub's copy does not (GHSA-cw9w-vv67-hf73, GHSA-65xw-2v52-jhxc,
  GHSA-xwx6-jjhv-84p8), and in five GitHub starts the 2.17 line at 2.17.0 where this reads 2.0.0. GitHub
  also starts n8n's 2.x line at 2.0.0-rc.0, which this reading alone leaves out (2.0.0's five
  pre-releases). An advisory that lists no fix on a line keeps that line reported: GHSA-73vr-6rfj-jg48
  gives only `< 2.50.19` for npm, so 1.123.112 stays reported for it. When the majors differ the later
  range starts at the next major: n8n's `< 3.2.2` after `< 2.48.3` (CVE-2026-130167) reads from 3.0.0
  alone, and npm has no 3.x release.
- A start that reading guesses gives way to a lower one the advisory's CVE record states
  ([why](../decisions/2026-12-26-feed-follows-a-cve-record-s-lower-explicit-floor.md)). For each
  advisory with a CVE id whose start it guesses (`advisory_feed.release_line_record`), the refresh reads
  NVD's copy of the record, one request each, with `--nvd-days 0` too, and a failed read fails the
  refresh. From the record's entries whose vendor and product are the repository's owner and name
  (`nvd_feed.repo_record_ranges`), a range takes the lowest start one gives for the same end, compared on
  the registry's order. A start of `0` or one at or above the guess changes nothing, and nor does any
  record for an advisory naming two packages in one registry: the record names the repository, not a
  package. So a bundle the refresh builds reads CVE-2026-130167 from 2.49.0 and reports `n8n` 2.49.0 to
  2.50.20, and starts CVE-2026-130166's 2.x range at 2.0.0-rc.0. Measured on 26 Dec over the 751
  advisories the rows' repositories had published: 65 asked for a record and 27 moved, all n8n's, 26 of
  them to 2.0.0-rc.0. Two of the 27 are repository entries in the bundle; OSV's copies of the other 25
  already start at 2.0.0-rc.0, and a scan reads those. The watcher reads repository advisories without
  the record, so its `pin floor stale` check can miss a floor that only the record's lower start runs
  past.
- 20 of n8n's 260 npm advisories write constraints the reader cannot parse (`< 1.123.22, >= 2.0.0 < 2.9.3`,
  `<1.123.17, <2.5.2`) and add nothing; GitHub-reviewed copies of all 20 were in the bundle on 24 Dec.
- A finding names the GHSA id and the repository: `GHSA-6g5v-v6mm-qqfv (advisory on
  github.com/BerriAI/litellm, CVSS 3.x 9.9)`. A pin that names the GHSA id in `incident_references`
  stands it down, as a CVE pin does.

## Known exploited (KEV)

- A dependency or launch matching a KEV-listed advisory is CRITICAL, and the finding names CISA's added
  and due dates. The bundled advisory feed keeps every KEV-listed entry, in any package, ahead of the size
  cut. A KEV finding stands beside a lower-severity pin on the same line
  ([why](../decisions/2026-12-12-kev-listed-is-critical.md)).
- A missing or corrupt `kev.json` never crashes a scan: the scan runs with one INFO note and each advisory
  at its own severity. Feeds written before KEV parse unchanged.
- KEV dates are joined when the feed loads, not stamped on OSV entries at update time.
- A 0.7.3 `aak update --import` refuses a feed bundle that carries `kev.json`. The CHANGELOG and the
  air-gapped how-to say so.

## Feed findings beside pin rules

- One AAK-KNOWN-VULN-001 or -003 finding stands for one release in one place (each affected release a
  lockfile resolves, a declaration, an installed or cached copy, a launch) and names every advisory that
  lists it, at the highest level among them, ending with the lowest release that fixes them all
  ([why](../decisions/2026-12-25-one-feed-finding-per-release.md)). AAK-KNOWN-VULN-002 is still one per
  file and advisory.
- Where a pin rule reports the same CVE on the same line at or above the level the feed finding carries
  for that advisory, the pin's finding stands and the advisory leaves the feed's, which is dropped once it
  names none ([why](../decisions/2026-12-25-feed-advisory-rated-low-reports-low.md)).
- The feed file has no LOW level, so a record CVSS 3.x scores below 4.0, or one GitHub or NVD labels
  LOW, is held at MEDIUM. A finding reads the score, or the label kept as `rated`, and reports such an
  advisory at LOW (`Advisory.level`; NVD's CVSS 4.0 NONE too, not INFO), so a LOW pin stands it down by
  severity alone: mcp-atlassian's 3.1, concord-mcp's 3.7, and NocoDB's CVE-2026-47388, which GitHub labels
  LOW ([why](../decisions/2026-12-25-feed-advisory-rated-low-reports-low.md)). A KEV-listed advisory is
  CRITICAL. An unscored record, a label-scored entry with no `rated`, or one scoring 4.0 or more keeps its
  MEDIUM beside a LOW pin. A MEDIUM feed finding whose advisories all score below 4.0 still counts as LOW
  in the stand-down.
- -003's launch that may fetch a fixed release, and -002's launch whose version could not be read, are
  MEDIUM, or LOW for a LOW advisory: never above the advisory's own level.
- A finding on a record scored only by a label names the label the source gave (`rated` in the feed
  entry): "GitHub rates it LOW", not the bucket. An entry written before the field says "MODERATE or LOW"
  or "MEDIUM or lower".
- A manifest range is reported at full severity only when every release it admits is affected; otherwise
  one INFO finding ([why](../decisions/2026-10-29-ranges-report-info.md)).
- The advisory feed exists so a release need not wait for a hand-written pin
  ([why](../decisions/2026-10-29-advisory-feed-from-osv-download.md)). Flaws off the MCP path are left to
  it; see [cve-dispositions](cve-dispositions.md).
- A feed refresh can change what a scan reports with no code change: after 0.7.3's refresh an offline
  scan reported the CircleCI MCP server records a batch had left to the feed.

## The bundled malicious-release feed

What a fresh install, a pre-commit hook and an Action run with `update-feeds: 'false'` see. It admits:
- takeovers of established packages: the registry shows a clean release at least 30 days older than the
  advisory ([18 Nov, superseded](../decisions/2026-11-18-bundled-malicious-takeovers-only.md));
- malicious agent and MCP packages, and any package AAK's pin tables name, even when never clean
  ([why](../decisions/2026-11-26-agent-lane-in-bundle.md));
- model and runtime names and typosquats of agent-host dependencies
  ([why](../decisions/2026-11-28-model-lane-and-typosquats.md));
- compound names such as skilldrop or mcpserver ([why](../decisions/2026-11-29-compound-lane-tokens.md));
- misspellings of real MCP package names: a name, or one of its tokens, at most two edits from
  `@modelcontextprotocol`, `mcp-remote`, `mcp-handler` or `chrome-devtools-mcp` (`@modelcontextprotcol/sever`,
  `mpc-remote`). This test is `malware_lane`'s alone: the advisory feed's refresh reads `agent_lane`,
  which does not take it ([why](../decisions/2026-12-23-mcp-lookalikes-in-the-malware-lane.md));
- fakes of named coding agents: a whole name token in `CODING_AGENT_NAMES` (`codebuff`, `opencode`,
  `cline`, `aider`, `windsurf`), as in `codebuff-cli`. Also `malware_lane`'s alone. A fake that names
  no listed agent (`orbitron-cli`, of the same campaign as `codebuff-cli`) stays out
  ([why](../decisions/2026-12-24-coding-agent-fakes-in-the-malware-lane.md)).

It leaves out brand-new typosquats outside the lane, generic names (waveferry), range-only takeovers
([why](../decisions/2026-12-06-range-only-takeovers-left-to-update.md)), and malware in registries the
refresh does not read (it reads GitHub's malware advisories for pip, npm, rust and go). `aak update`
carries all of those.

Rules and traps:
- Existing entries are never dropped or changed.
- Whole tokens only, and a compound counts only from a name token's start. A wider lane admits more
  confirmed malware, never a clean package, because the input is malware advisories only. `LANE_CAP`
  (50 a run) bounds it; past that the run prints `REVIEW` and the cut re-runs it until it does not.
- An npm `-security` placeholder version never counts as a clean release.
- `.github/workflows/malicious-feed-bundle.yml` runs daily and proposes `chore/malicious-feed-bundle`.
  GitHub holds the CI of a PR that `GITHUB_TOKEN` opens: approve its runs. A force-push by the workflow's
  token starts no CI on the new head. Since `checked_at` exists, every successful run changes the branch.
- A bot PR made redundant by a release refresh (same entries on `main`) is closed as superseded with a
  comment, not merged (#1421).
- A change to the bundled file moves `generated_at`, which changes the example on the
  AAK-MALICIOUS-RELEASE-002 rule page, and new entries move feed-count tests ("N entries" strings).
- Size so far: 7 entries on 12 Nov, 72 by 29 Nov, 148 by 0.7.3.

## The bundled advisory feed

- Each release cut rebuilds it from the same downloads `aak update` makes
  ([why](../decisions/2026-12-06-release-pr-refreshes-feeds.md)). Through 0.6.39 it held five hand-picked
  OSV records, so offline coverage was close to zero.
- It admits the agent lane's names, the packages the pin tables name, the scopes and packages listed in
  `EXTRA_SCOPES`, `EXTRA_PACKAGES` and `AGENT_PACKAGES` of `scripts/refresh_bundled_advisories.py`, and
  every KEV-listed entry. The lane reads names, so an agent, MCP or LLM package whose name holds no lane
  token (`langgraph`, `rmcp`) is missing until `AGENT_PACKAGES` lists it. A name added there gets only its
  OSV entries from a rebuild with `--nvd-days 0`, which carries the NVD half over from the previous copy:
  its NVD-only records (VulnCheck's for `supergateway`, `aegra-cli`, `ccglass` and Go's `github.com/charmbracelet/crush`) arrive
  at the next refresh that reads NVD: the release cut's, or one the change that adds the name runs. A
  rebuild with no token carries the repository advisories over the same way. A general tool with an MCP mode, a vector store or a machine-learning
  library is left to `aak update`; SiYuan's Go kernel module is also too big, at 228 OSV entries and about
  93 KB of the budget. A package an order names must be admitted, or the PR says why it already is.
- Its budget is 2,500,000 bytes (`BUNDLED_ADVISORY_MAX_BYTES`). Past that only HIGH and CRITICAL stay,
  KEV entries first, and the PR says so. On 12 Dec it was 1,890,565 bytes.
- Each release refresh must carry the malware and GHSA entries the work order names that today show only
  after `aak update` (0.7.3: zotero-mcp-server, skillguard-scan, braintrust, @opena2a/aim-sdk). Check the
  published wheel reports them offline.
- Never move a bundled feed's date by hand
  ([why](../decisions/2026-11-25-bundled-advisory-stamp-not-bumped.md)).
- On 6 Dec, 131 feed advisories across 17 pinned packages (openclaw 43, n8n 14) had no pin row. The feed
  reports them, so they were logged for triage, not treated as blocking.

## Freshness

- A feed is stale past 3 days (`--max-feed-age`; 0 turns the age test off, an unknown age is always
  stale). `--fail-on-stale-feed` is opt-in ([why](../decisions/2026-11-19-feed-age-warning.md)).
- A stale bundled copy prints a NOTE; a stale cached copy prints a WARNING
  ([why](../decisions/2026-12-06-bundled-stale-feed-note.md)).
- The malicious feed's age counts from the later of `generated_at` and `checked_at`
  ([why](../decisions/2026-11-21-freshness-from-checked-at.md)).
- Releases ship feeds at most 2 days older than the tag; see [releases](releases.md).
- The GitHub Action runs `aak update --nvd-days 0` before each scan by default
  ([why](../decisions/2026-11-19-action-update-feeds-nvd-days-0.md)).
- Nothing refreshes the bundled advisory feed between releases; a scheduled feeds workflow is undecided
  (open question).

## Runtime and host advisories

- One entry per vendor security release, its CVEs as aliases
  ([why](../decisions/2026-11-12-node-release-one-runtime-entry.md)). Node's page says end-of-life lines
  are always affected, so old lines are reported too. Aliases never reach a finding's evidence; only the
  entry's id and title do.
- Rows copy every id, severity, affected line and fixed release from the vendor's page, with its URL and
  `read_at`: "do not infer". A row is data only when a rule already reads that runtime (uv
  CVE-2026-149508 on 12 Dec). Keep the schema when adding rows.
- A newer floor moves tests that used older fixed versions as clean; move those tests to the new fixed
  versions.
- An `engines.node` range is judged where an advisory reaches its lowest release, at the advisory's
  severity only when the advisory reaches every release the range admits; a range that also admits a
  release carrying the fix is a floor and reports LOW. A pinned runtime (an image, a version file, a
  launcher path) keeps the advisory's severity, and the rule reads no PHP or Python range
  ([why](../decisions/2026-12-25-engines-range-floor-is-low.md)).
- A local copy in `AAK_HOME` is read before the bundled one; a scan never fetches either.
- Installed host apps use their own bundled-only file
  ([why](../decisions/2026-12-11-host-advisories-separate-file.md)). The LM Studio reader runs only
  under `--machine` or `--include-user-config` and reports an unreadable version as INFO, never a guess
  ([why](../decisions/2026-12-10-lm-studio-version-under-machine-only.md)); see
  [machine-discovery](machine-discovery.md).

## vuln_db.json

`aak update` on every installed release downloads `main`'s copy, so its entries must stay readable by old
parsers: keep `affected`, add an optional exact `versions` list. A test runs 0.6.30's parser over it, and
`KNOWN_VULNERABLE_PACKAGES` must equal the file
([why](../decisions/2026-11-07-vuln-db-readable-by-old-clients.md)). A cached copy in `AAK_HOME` wins over
the bundled one, so fixes reach users after their next `aak update`.

## The air-gapped feed bundle

- `aak update --export` and `--import` move feeds to machines with no network. An import with neither a
  digest nor a signature is refused, and signing happens only when asked.
- `--sign` with no CI identity used to open a browser sign-in, which hangs headless CI. It now fails fast
  when no signing identity is found.
- The bundle's 400 MB cap on the malicious-release file is still a guess. The planned owner step after the
  first release with bundles (set it to twice a measured release bundle) is not recorded as done (open
  question).

## Tests

- `tests/conftest.py` freezes the advisory feed and KEV catalog for every test; a test marked
  `shipped_feeds` reads the shipped ones. CVE-batch tests that recorded what a batch measured read the
  feed v0.7.2 shipped, and new batch tests do not assert shipped content
  ([why](../decisions/2026-12-12-batch-tests-read-a-frozen-feed.md)).
- The autouse `_no_nvd_reads` fixture fails any test that would call NVD; `_isolated_home` gives every
  test an empty home, npm and uv caches.
- Save live NVD responses unedited under `tests/fixtures/nvd_cna/` before writing a parser for them. If
  NVD lacks the CNA data, fall back to the CVE JSON 5 record from cveawg.mitre.org and say which was used.

## If you are changing this

- A scan must stay offline. Any new fetch belongs in `aak update`, with a cap, a timeout, a cache in
  `AAK_HOME`, a stub in tests, and a row in `scripts/network_surfaces.py`. The repository advisories are
  the exception Sattyam ordered: only the release refresh and the watcher fetch them.
- Changing a feed's file shape: old cached files and older releases still read it. Keep fields
  additive and test an old parser where `aak update` downloads from `main`.
- Changing the lane, the map or the budget moves what offline scans report. Say in the PR what entered
  and what left, with counts.
- Never bump a feed's date, hand-write an entry, or guess a package from a name.
- Needs Sattyam's say: new data sources, dropping a mapping row, and anything that makes a scan touch
  the network.

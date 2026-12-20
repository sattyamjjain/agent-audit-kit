# Roadmap

**Written 2026-12-06, updated 2026-12-07 when the build it describes closed,
and on 2026-12-19 when the programme below was set.**
This is the plan AAK is built against. The phases of the 2026 build give no
dates; the programme has an end date. Each part has a goal and a list of checks
anyone can run. A check that needs an account, a live
service or a person's verdict is recorded as waiting, never as passed. The
[CHANGELOG](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CHANGELOG.md)
records every change as it lands.

## Programme: proof over features (Q1 2027)

Set on 2026-12-19, in force until 2027-03-31. An outside review of AAK, its
rivals and the market found that what holds AAK back is not how much it
detects. It is whether a stranger can check what AAK says, and whether anyone
besides its author can work on it. Until the end of March, proof, trust and
distribution come before new detections. CVE dispositions, feed refreshes, bug
fixes and security fixes go on as before. A new command, output format,
compliance framework, CI template, editor integration or agent platform waits,
unless an item below names it or a user asks for it in an issue.

Releases slow down with it. There is at most one planned release a month, cut
in the first week, the first on or after 2027-01-05. A patch goes out between
cuts only for a security fix in AAK, a CVE whose record is on CISA's exploited
list or rated CRITICAL, or a bug that breaks `aak scan`, the GitHub Action or
installation. Between cuts, `aak update` and the Action's `update-feeds` input
keep the feeds current, as the [versioning policy](trust/versioning.md)
describes.

Status on 2026-12-19: started. Each item gets a status line as its work merges.

### Every public claim matches the code

Each place that says something about AAK is checked against the code or the
RESULTS.md behind it: the README, the PyPI page, the repository description,
`funding.json`, the docs site, the launch notes, `benchmarks/README.md`, the
Action, and the plugin, extension and MCP Registry manifests. A figure that
nothing checked gets a check.

Done when:

- `make count-check` and the test suite pass, and a wrong figure planted in
  `benchmarks/README.md` fails a test.
- Every statement about another tool on the [comparison page](comparisons.md)
  carries the date it was checked and a link, and every statement about AAK
  points at a fixture or a generated page.

Waiting: the GitHub repository description, which only the owner edits.

### The rule total comes with its split

Wherever the rule total appears outside a generated table, the number of
detection rules and the number of per-CVE version pins appear beside it. Both
are generated from the registry.

Done when:

- A test asserts that detection rules plus pins equal the total.
- `scripts/check_counts.py` reads the split's phrasing, so a stale copy fails
  `make count-check`.

### One planned release a month

Done when:

- `docs/RELEASING.md` and the [versioning policy](trust/versioning.md) state
  the cadence, and `tests/test_releasing_doc.py` passes.
- The [CVE latency page](cve-latency.md) says in one sentence what its dates
  measure. The measure itself does not change.

### Accuracy on corpora AAK did not build

AAK's own false-positive figure rests on one finding, and its MCPTox recall was
measured after tuning. This item measures AAK on corpora other people built and
publishes the first result whatever it shows.

Every run follows the same rules. The decision rule and the analysis plan are
fixed by hash before the run. No rule changes in response until the result is
merged. Corpora are fetched by checksum into a local cache and never committed,
and the harness reads the frozen feed snapshot, not the live feeds. Public pages
name no server. Every rate has its denominator and a Wilson interval. Another
tool's figure appears only as that tool published it, with a link and a date.

- The mcp-scanner-shootout: AAK's entry, run by the protocol its proposal file
  pre-registers. Submitting it upstream is the owner's.
- MaliciousSkillBench: AAK's skill and instruction-file rules, rules only, on
  the held-out split. Recall at HIGH and above and at MEDIUM and above, and the
  flag rate on the benign records.
- The CVE list of a Fudan University study of eight MCP scanners: recall twice,
  with the CVE version pins and without them, since a pin for a known CVE is a
  hit by construction.
- Precision on real configs: measured on 20 Dec 2026 from AI-rated verdicts
  (an AI rater on Sattyam's instruction, not a person), with its rate, interval
  and the rules below the bar on its RESULTS.md.

Done when:

- Each corpus has `benchmarks/neutral/<corpus>/` with its harness,
  `results.json`, RESULTS.md and a `make` check, or a recorded reason it is
  waiting.
- One accuracy page lists every run, failed and null runs included: corpus,
  date, n, metric, value, interval, held-out or not, tuned or not.

Waiting: hand verdicts on the precision sheet, and any data a study's authors
have not published.

### What rules alone miss, with its number

The measured rules-only figure for malicious skills goes on the Agentic Skills
coverage page and in the README's limitations, with its denominator and date.
It says that `--llm-scan` is the opt-in for that class and how far that mode's
own evaluation has got.

Done when: a test ties the stated figure to its `results.json`.

### A scan runs nothing from the tree it scans

0.7.9 could run a hostile repository's git configuration during
`aak scan --diff`, and 0.7.10 fixed it. This item proves the whole class is
closed.

Done when:

- A test runs `scan`, `scan --diff`, `discover`, `score`, `vet`, `pin`,
  `verify`, `fix --dry-run`, `evidence create` and `check-file` over a
  hostile-repository fixture set under a Python audit hook. It fails on any
  process start other than git through AAK's hardened wrapper, on any socket
  connection, and on any import from the scanned tree. It runs on every CI leg.
- A trust page generated from that test's allow-list says which commands start
  a process or connect by design (`--live` after consent, `aak proxy`, the
  opt-in network flags) and which never do.

### MCP 2026-07-28, and the next specification

Done when:

- Every item of the 2026-07-28 changelog that a static read can judge has a
  rule with a firing and a quiet fixture, or an entry in
  [what AAK does not do](coverage/out-of-scope.md) saying why not. A
  deprecation is reported at INFO.
- A tracking page lists the security changes targeted for the next
  specification release (DPoP, workload identity federation, ID-JAG, token
  exchange), says that no rule ships before a change is final, and gives the
  checklist for the day the release lands.

### Evidence an auditor can use

The evidence bundle gets an index in the order auditors read: an inventory of
agents, tools and servers, least-privilege evidence, human-approval gates,
per-call logs, and change control. For each, it says what AAK shows from files
and what it cannot, and names the runtime layer that covers the rest. AAK cannot
show that a log was written or an approval given at run time.

Done when:

- The bundle stays byte-identical under `SOURCE_DATE_EPOCH`, and a page for
  auditors in `docs/for/` explains it.
- CERT-In's AI security auditing guidelines are mapped only from their primary
  text, labelled as derived. Until that text is read, the mapping is waiting.

Waiting: questions for an empanelled auditor, which the owner sends.

### The Index: method, and how to dispute a grade

Done when: the [disclosure policy](disclosure-policy.md) has a section on
disputing a grade, and a method page says how a grade is computed, where the
crawl comes from, and what a grade does and does not mean.

Waiting: any change to what the Index shows, and any private notice. Both are
the owner's decisions.

### Identity checks a static read can decide

The candidates: one credential reused across several servers in a config; a
long-lived static key where the same config shows the server offers OAuth; and a
client that stores credentials without the issuer they came from. Each one a
static read decides gets a rule with both fixtures, and the rest go on the
out-of-scope list. DPoP waits for the next specification.

Done when: each candidate has a rule or an out-of-scope entry.

### From a scan to a starter runtime policy

A scan's findings become a starter policy file for agent-airlock, a runtime
policy tool by the same author. The file can only refuse or tighten: deny and
restrict entries for what the scan flagged, and an empty allowlist for the user
to fill.

Done when: the emitted file validates against agent-airlock's published
`policy_v1` schema, pinned by hash in a test, and a test proves no allow entry
can be emitted.

### Room for a second person

Done when:

- Eight to ten `good first issue` issues are open, each small enough for an
  evening and pointing at the files involved.
- GOVERNANCE.md says which areas most need an outside reviewer.

The OpenSSF Scorecard Code-Review check moves only when an outside reviewer
reviews. No bot, Claude session or second account approves a pull request to
move it.

Waiting: reaching out to possible contributors, which is the owner's.

## Complete as of 2026-12-07

Measured against the market as surveyed on 2026-12-06, every item of the six
phases below has its code, tests and documentation in this repository as of
2026-12-07. That is what "complete" means on this page, and the checks under each
phase are the evidence, run on that date.

The claim does not cover:

- the work listed under [Still open](#still-open): results that wait on a
  person's verdicts, channels and listings that wait on an account, and runs on a
  live service;
- two removals deferred to the release after the one that ships their
  deprecation notices;
- everything in [what AAK does not do](./coverage/out-of-scope.md);
- anything the market added after 2026-12-06, which is new work.

The checks recorded below ran on macOS on 2026-12-07. Windows and Linux are
covered by the CI test legs.

## Where AAK stands

AAK reads the MCP configs, hooks, rule and instruction files, settings and
permission files of the main coding assistants, on macOS, Windows and Linux, from
one table that also drives `aak discover` and the coverage pages. With `--live`
it lists a server's tools, asking before it starts each one. It runs inside
the assistants as a plugin, Agent Skills, a local MCP server and config-gate
hooks, and in editors through a language server. Teams can baseline and waive
findings, and the CI templates put results where each platform shows them. A
default scan is still offline. The [comparison page](comparisons.md) sets this
against other tools.

## Phase 0: stop the silent failures

Fix what looked shipped and was not: the pre-commit hook selected no file, the
GitLab template installed an old release and filed its SARIF where GitLab does
not read it, a fresh install warned that its own feeds were stale, a folder
with no agent configuration printed a clean result, some options promised
work the code did not do, and the CLI reference missed commands. `aak proxy`
becomes a working log-and-inspect proxy for MCP's Streamable HTTP transport.

Done when:

- `pre-commit run --all-files` picks up agent files and fails on a planted
  CRITICAL finding.
- A test ties the GitLab template's version to the package version.
- A fresh install on release day prints no stale-feed warning.
- Scanning an empty folder says that no agent surface was found.
- The [CLI reference](cli.md) lists every command.

Status on 2026-12-07: built, listed under Unreleased in the CHANGELOG.

- The hook's file selection and its fail-on-CRITICAL arguments pass
  `tests/test_precommit_hook_selection.py`, which uses pre-commit's own manifest
  loader and file classifier. A literal `pre-commit run --all-files` in a
  separate repository was not part of this run.
- `tests/test_gitlab_template.py` passes.
- A scan with an empty home directory, reading the bundled feeds, printed no
  stale-feed warning. The release-day form of this check runs at the release,
  after the bundled feeds are refreshed.
- A scan of an empty folder printed the no-agent-configuration notice.
- `scripts/gen_cli_reference.py --check` passes.

## Phase 1: usable on a team's real repository

Baselines, waivers that carry an owner and an expiry date, inline
suppressions, a versioned JSON report and Python API, `aak rule show`, grouped
`--help`, and a trust pack that says what AAK reads, sends and stores. Every
item on the coverage pages gets a label: checked statically, checked only with
an opt-in flag, or out of reach without a running system.

One default changes in this phase: `aak scan` fails on CRITICAL findings by
default, and `--fail-on none` restores exit 0. The
[suppression guide](how-to/suppress-and-baseline.md) shows how to record existing
findings first.

Done when:

- One command baselines a legacy repository.
- A waiver with an owner and an expiry appears in SARIF `suppressions[]` and
  opens again once it expires.
- `aak rule show` works offline.
- `docs/trust/` is published.
- Every coverage item carries one of the three labels above.

Status on 2026-12-07: built, listed under Unreleased in the CHANGELOG.

- On a copy of `examples/vulnerable-configs/`, `aak scan --create-baseline`
  recorded every finding, and the next scan with `--baseline` exited 0.
- A waiver with an owner and a future expiry date came out in SARIF as an
  accepted suppression naming the owner. The same waiver with a past date came
  out as a rejected suppression, and the scan failed.
- `aak rule show AAK-MCP-001` printed the rule with network access denied to the
  process.
- The [trust pages](trust/index.md) are in the site's navigation, and
  `tests/test_trust_docs.py` and `tests/test_trust_pages.py` pass. The deployed
  site was not checked.
- `tests/test_coverage_boundaries.py` passes: every item of every mapped
  taxonomy carries a label.

## Phase 2: read every file the main coding assistants run or load

One table of each client's config, hook, rule and settings files drives the
readers, `aak discover` and the coverage pages. Windows and macOS paths get
tested. Codex's TOML config, more clients' hook files, scoped rule directories
and auto-approve settings are read. `aak discover` with no path inventories the
machine. `aak scan --live` lists a server's tools, prompts and resources after
you consent to each server it starts (`--yes` for CI), and never calls a tool.

Done when:

- Every probe file from the threat research produces a finding, with a test
  that reads each one.
- `aak discover` with no path finds the top ten clients' configs on macOS,
  Windows and Linux.
- Precision on scoped rule files is measured on a corpus of public
  repositories before any rule that reads them reports at HIGH.
- `--live` lists tools only after consent.

Status on 2026-12-07: built, listed under Unreleased in the CHANGELOG.

- `test_every_surface_is_read` passes for each of the 167 project files the
  readers cover: 166 probe files each produce the findings the test names, and
  the other, VS Code's extension recommendations, is read for the malicious
  extension feed. Eight project files are not read yet, each with its reason on
  the [clients page](coverage/clients.md).
- On macOS, `aak discover` found every listed client's user configs in a test
  home. For Windows and Linux, every client's path resolves in the per-OS table
  tests; the tests that read real files there run on the Windows and Linux CI
  legs, not in this run.
- Scoped rule, command and agent files are read at INFO. Their sample is drawn
  and pinned from public repositories and waits on hand verdicts, so no rule
  reports them above INFO yet.
- The `--live` consent, stdio and HTTP tests pass.

## Phase 3: inside the assistant

A plugin for the main coding assistants, agent skills, a new `mcp serve`
command so an agent can call the scanner over MCP, a new `check-file` command
for one file at a time, the stdio proxy, the editor extensions released with
the package, and config-gate hooks. A hook denies a
config edit that brings a CRITICAL or HIGH finding, and fails closed when AAK
itself errors, with `onFailure: allow` as the opt-out.

Done when:

- `claude plugin validate --strict` passes.
- AAK's own skills, plugin, hooks and MCP tool descriptions pass `aak scan`.
- AAK is listed in the official MCP Registry, and directory submissions are
  filed.
- A hook denies a planted edit that adds a remote server with no
  authentication, in under a second.

Status on 2026-12-07: built, listed under Unreleased in the CHANGELOG. Two
checks wait on the first release and the maintainer's accounts.

- `claude plugin validate --strict` (Claude Code 2.1.337) passes on the built
  plugin and on its marketplace.
- The plugin, skills, hooks and MCP server pass their dogfood tests: nothing at
  HIGH or CRITICAL, and each MEDIUM or LOW finding that remains is listed with its
  reason on the [plugin page](agent-plugin.md).
- Not yet: the MCP Registry listing, which the release workflow publishes on the
  first release, and the directory submissions, which follow it.
- `aak hook claude pre-tool-use` denied the planted edit in each of 20 runs, one
  new process each, in at most 0.28 seconds, run from a source checkout.
  [Config-gate hooks](config-gate.md#latency) gives the timing when `uvx`
  starts it.

## Phase 4: enterprise and reach

GitLab SAST and JUnit output, a Sigstore-signed feed bundle for air-gapped
hosts, more package ecosystems (Maven, NuGet, RubyGems, Packagist, Swift
Package Manager), organisation policy, standalone binaries, Homebrew, Scoop
and winget packages, MITRE ATLAS and OWASP LLM Top 10 pages, and a number from
an outside benchmark.

Done when:

- GitLab Free shows AAK findings in the merge request test summary and as a
  downloadable SAST report, and GitLab Ultimate shows them in the Security
  tab.
- An air-gapped host imports a Sigstore-signed feed bundle.
- `brew install sattyamjjain/tap/agent-audit-kit` works.
- The ATLAS and OWASP LLM Top 10 pages are generated, with reviewed and
  derived counts.
- An outside benchmark number is published, or a dated note says why not.

Status on 2026-12-07: built, listed under Unreleased in the CHANGELOG. Three
checks wait on a live service or an account.

- Not yet run on GitLab. The `gitlab-sast` report validates against GitLab's
  report schema and the JUnit report against Jenkins' schema in the tests.
- The feed-bundle tests pass for digest-checked bundles; the two that need the
  `sigstore` package were skipped in this run. A real Sigstore signature needs
  an OIDC identity, so none was made here, and the release workflow signs the
  first bundle.
- Not yet: `brew install` waits on the tap repository. The release workflow
  writes the formula, and [Install](install.md#package-managers) lists the
  channel as pending.
- The [ATLAS](coverage/mitre-atlas.md) and
  [LLM Top 10](coverage/owasp-llm-top10-2025.md) pages are generated with both
  counts. Every reference on them is derived; none has been reviewed by a person
  yet.
- No outside number yet. [Third-party grading](benchmarks/third-party-grading.md)
  records, with dates, why the OASB attempt returned no score and why the
  scanner shootout has not been run.

## Phase 5: depth

Data flow through MCP servers written with the main SDKs in Python,
TypeScript, Go and Rust, sinks in more languages, rules for new MCP and A2A
spec features, custom YAML rules with `aak rule test`, and an `aak fix` that
applies only fixes marked safe unless you ask for more.

Done when:

- One vulnerable fixture per server SDK and language produces a data-flow
  finding.
- Custom YAML rules pass `aak rule test --strict`.

Status on 2026-12-07: built, listed under Unreleased in the CHANGELOG.

- Each of the 46 vulnerable fixtures under `tests/fixtures/taint/`, across
  Python, TypeScript and JavaScript, Go, Rust, Java, Kotlin, C#, Ruby, PHP and
  Swift, produced a finding. Swift is matched by patterns, not data flow. The
  Go, Java, Kotlin, C#, Ruby, PHP and Swift rules are held (see below).
- `aak rule test --strict examples/custom-rules` passes all five example rules.

## Still open

### Waiting on hand verdicts

- Published precision for the instruction-file rules held out of the gate, and
  the true-positive rate of AAK-MCP-001. The blind verdict sheets are written;
  the numbers, and any rule change the pre-registered decision rules call for,
  follow the verdicts.
- Splitting AAK-MCP-001's OAuth arm into its own rule, only if those verdicts
  trigger the pre-registered rule for it.

### Held rules

A held rule reports at its severity in every output, but `--fail-on`, `--ci`,
the GitHub Action and `aak diff --fail-on-new` do not count it.
[Precision](explanation/precision.md) lists the measurement that releases each.

- Instruction-file rules: AAK-AGENT-001, -003, -006, AAK-AGENT-TRUST-012,
  AAK-AST03-001, -002, AAK-AST05-001 and AAK-POISON-007. Their precision is not
  published yet.
- Data-flow rules for Go, Java, Kotlin, C#, Ruby, PHP and Swift. Their precision
  on code nobody wrote for a test is not measured yet.
- AAK-SETTINGS-HELPER-002. No settings file of the kind it reads was on hand to
  measure it.
- Scoped rule, command and agent files report at INFO until their precision is
  published.

The hook rules read other clients' hook files at full severity. Their reach is
measured, their precision there is not: no corpus on hand held such a file.

### Waiting on an account or a live run

- Homebrew, Scoop, winget, aqua and mise: the release workflow writes the
  packages; each channel opens once its repository or listing exists.
- The VS Code Marketplace and Open VSX listings of the editor extension wait on
  publisher accounts. Each release attaches the `.vsix`.
- The plugin mirror repository, which the release workflow pushes the plugin to.
- The MCP Registry listing and the assistant directory submissions, after the
  first release.
- The MDM scripts have not run in a Jamf, Kandji or Intune tenant.
- The CI templates for GitLab, Azure Pipelines, Jenkins, Bitbucket, CircleCI and
  Tekton have not run on those services.

### Removals deferred to 0.9.0

- The GitHub Action's `upload-sarif` input and the hidden `watch-cve --emit`
  option.
- The `count` and `agents` keys of `aak discover --format json`.

Each was deprecated, with a notice, in 0.7.0, the release that shipped this build.
The [versioning policy](trust/versioning.md#deprecation) keeps a deprecated surface
working for two minor releases, so 0.9.0 removes them and nobody loses one without
first seeing the warning.

## Out of scope

Runtime gateways that block traffic, hosted dashboards, red teaming, and
attack classes that only a running system shows stay out of this plan.
`aak proxy` logs and inspects; it will not enforce. A default scan stays offline:
every network use is an opt-in flag or command, and the
[CLI reference](cli.md) says which. The full list, with the reason for each item
and what AAK offers instead, is [what AAK does not do](./coverage/out-of-scope.md);
the OWASP coverage pages label the matching part of each entry.

## How "complete" was checked

On 2026-12-07 each phase's checks above were run again, along with these checks
that what AAK did well before the build still holds:

- The [CVE latency page](cve-latency.md) regenerates unchanged
  (`make cve-latency-check`).
- The determinism benchmark gives one finding-set digest across 20 runs.
- A default scan opens no connection: `tests/test_trust_pages.py` passes, and a
  scan of `examples/vulnerable-configs/` with network access denied to the
  process finished normally.
- The false-positive figures match their results: a fresh benign-slice run is
  identical to the committed one, and the instruction-file slice is up to date.
  The published MCPTox recall matches its `results.json`; a fresh MCPTox run is a
  new measurement, since the rules changed after it was taken, and comes with the
  release.
- `scripts/check_counts.py` and `scripts/sync_rule_count.py --check` pass. The
  GitHub repository description was not compared (that needs the network).

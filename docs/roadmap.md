# Roadmap

**Written 2026-12-06, updated 2026-12-07 when the build it describes closed.**
This is the plan AAK was built against. It gives no dates. Each phase has a goal
and a list of checks anyone can run. A check that needs an account, a live
service or a person's verdict is recorded as waiting, never as passed. The
[CHANGELOG](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CHANGELOG.md)
records every change as it lands.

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
- `aak proxy` stays experimental until the TypeScript SDK client passes its
  real-client test. The Python SDK client passes.
- The CI templates for GitLab, Azure Pipelines, Jenkins, Bitbucket, CircleCI and
  Tekton have not run on those services.

### Removed in 0.9.0

- The GitHub Action's `upload-sarif` input and the hidden `watch-cve --emit`
  option.
- The `count` and `agents` keys of `aak discover --format json`, whose inventory
  became `discover-v2` without them.

Each was deprecated, with a notice, in 0.7.0, the release that shipped this build.
The [versioning policy](trust/versioning.md#deprecation) keeps a deprecated surface
working for two minor releases, so 0.9.0 removed them only after 0.7.x and 0.8.x
had warned about each.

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

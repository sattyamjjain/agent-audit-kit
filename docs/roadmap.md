# Roadmap

**Written 2026-12-06.** This is the plan AAK is being built against. It gives
no dates. Each phase has a goal and a list of checks anyone can run, and a
phase counts as done only when all of its checks pass. When one finishes, its
status line here gets the date and the release it shipped in, and the
[CHANGELOG](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CHANGELOG.md)
records every change as it lands.

## Where AAK stands

The scanner itself is deep: offline, it reads MCP configs, hooks, skills, A2A
cards, CI workflows, Dockerfiles and lockfiles, and maps each finding to the
OWASP lists and to regulatory frameworks. The gaps sit between that engine and
the person using it. Two CI on-ramps failed without saying so. A team cannot
yet baseline or waive a finding in one step. Several clients' hook, rule and
settings files are never opened. AAK cannot list a live server's tools, and
nothing of it runs inside a coding assistant. The
[comparison page](comparisons.md) sets these against other tools.

The phases below close those gaps in dependency order. Suppressions come before
new surfaces, for example, because reading more files adds findings a team must
be able to triage.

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

Status on 2026-12-06: in progress. The pre-commit hook and GitLab template
fixes are merged and listed under Unreleased in the CHANGELOG.

## Phase 1: usable on a team's real repository

Baselines, waivers that carry an owner and an expiry date, inline
suppressions, a versioned JSON report and Python API, `aak rule show`, grouped
`--help`, and a trust pack that says what AAK reads, sends and stores. Every
item on the coverage pages gets a label: checked statically, checked only with
an opt-in flag, or out of reach without a running system.

One default changes in this phase. From 0.7.0, `aak scan` fails on CRITICAL
findings by default; `--fail-on none` restores exit 0. Baselines ship in the
release before it, so a team can record its existing findings first.

Done when:

- One command baselines a legacy repository.
- A waiver with an owner and an expiry appears in SARIF `suppressions[]` and
  opens again once it expires.
- `aak rule show` works offline.
- `docs/trust/` is published.
- Every coverage item carries one of the three labels above.

Status on 2026-12-06: not started.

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

Status on 2026-12-06: not started.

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

Status on 2026-12-06: not started.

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

Status on 2026-12-06: not started.

## Phase 5: depth

Data flow through MCP servers written with the main SDKs in Python,
TypeScript, Go and Rust, sinks in more languages, rules for new MCP and A2A
spec features, custom YAML rules with `aak rule test`, and an `aak fix` that
applies only fixes marked safe unless you ask for more.

Done when:

- One vulnerable fixture per server SDK and language produces a data-flow
  finding.
- Custom YAML rules pass `aak rule test --strict`.

Status on 2026-12-06: not started.

## Out of scope

Runtime gateways that block traffic, hosted dashboards, red teaming, and
attack classes that only a running system shows stay out of this plan.
`aak proxy` logs and inspects; it will not enforce. A default scan stays offline:
every network use is an opt-in flag or command, and the
[CLI reference](cli.md) says which. The full list, with the reason for each item
and what AAK offers instead, is [what AAK does not do](./coverage/out-of-scope.md);
the OWASP coverage pages label the matching part of each entry.

## How "complete" is checked

When the last phase ends, each phase's checks are run again and recorded on
this page with the date. Complete means complete against the market as
surveyed on 2026-12-06. Anything the market adds after that is new work and
outside this claim.

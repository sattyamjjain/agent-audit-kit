# Migrate from mcp-scan

`mcp-scan` is now Snyk Agent Scan: the `mcp-scan` package on PyPI installs
`snyk-agent-scan` and passes its commands through. This page maps the commands and
flags in [Agent Scan's README](https://github.com/snyk/agent-scan#readme), as read on
2026-12-07, to AgentAuditKit. If a flag you use is missing here, it was not in that
README.

## What changes

- No account. Agent Scan asks for `SNYK_TOKEN` before a scan. AAK needs no token and
  no sign-up.
- Nothing leaves the machine. Agent Scan's README says analysis sends MCP server
  configurations, tool names and descriptions, and skill content to its API, with
  secrets redacted first. A default `aak scan` makes no network connection; each
  network use is a flag you pass, listed on [Data handling](../trust/data-handling.md).
- Same input, same output. AAK's rules are deterministic: the same files, release and
  feed copy give the same findings, and every report names the feed copy it read.

## Commands

| Agent Scan | AgentAuditKit |
|---|---|
| `snyk-agent-scan` or `snyk-agent-scan scan` (your agents' configs on this machine) | `aak scan --machine`; `aak discover` lists the files first ([Discover and scan this machine](../discover.md)) |
| `snyk-agent-scan scan CONFIG_FILE` | `aak check-file CONFIG_FILE` for one file, or `aak scan PATH` for a project |
| `snyk-agent-scan ~/.claude/skills` or `.../SKILL.md` | `aak scan PATH` reads every `SKILL.md` below PATH; `aak check-file PATH/SKILL.md` checks one |
| `snyk-agent-scan inspect` (list what servers expose, no analysis) | `aak scan --live --live-out servers.json` lists each server's tools, prompts and resources after you approve it, writes them to the file, and runs the tool-poisoning rules on them ([Live enumeration](../live.md)) |
| `--json` | `--format json` ([JSON report](../reference/json-report.md)); `--format compact` for an agent to read |
| `--dangerously-run-mcp-servers` | `--live --yes`: start every configured stdio server without asking, for CI; each is printed with its command line first |
| `--server-timeout SECONDS` | `--live-timeout SECONDS` |
| `--ignore-risks NAMES`, `--ignore-issues-codes CODES` | `--exclude-rules IDS` turns a rule off; a [waiver](suppress-and-baseline.md#accept-a-finding-with-a-waiver) accepts one finding with an owner, a reason and an expiry |
| `--scan-all-users` | none: AAK reads the user that runs it. The osquery pack in [Fleet inventory](../fleet.md) reads every user's config files across machines |
| `--storage-file FILE` | none: AAK keeps no record of past scans. To catch a tool that changes after you approved it, `aak pin` writes hashes to a file in the project and `aak verify` compares ([Pin and verify](pin-and-verify.md)) |
| Background mode (MDM), reporting to a Snyk instance | [Fleet inventory](../fleet.md): Jamf, Kandji and Intune scripts and `aak inventory merge`, with no AAK server to report to |
| Agent Guard (hooks that check agent activity through Snyk's service) | [Config-gate hooks](../config-gate.md), offline: they judge an agent's edit to an agent config, and a package launch or install it is about to run, before it happens. [`aak proxy`](../proxy.md) logs and inspects one server's traffic; it is experimental and blocks nothing |

## What AAK does not do

- No model reads your tool descriptions by default. A poisoned description that no
  rule matches is missed. `aak scan --llm-scan` asks a model you choose as a second
  opinion, and that run sends the tool text to its provider ([LLM scan](../llm-scan.md)).
- No hosted dashboard or control server. Reports are files: SARIF, JSON, HTML and the
  rest on [Output formats](../reference/output-formats.md).
- [What AAK does not do](../coverage/out-of-scope.md) lists the rest, and
  [Comparisons](../comparisons.md) sets the two tools side by side.

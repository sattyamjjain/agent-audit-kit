# Reading AgentAuditKit's compact results

`aak scan --format compact` and `aak check-file --format compact` print one JSON
object, `compact-v1`. Keys are only ever added within `compact-v1`, never renamed.

## Keys

| Key | Meaning |
|---|---|
| `schemaVersion` | Always `compact-v1`. |
| `version` | The agent-audit-kit release that produced the output. |
| `complete` | False when a scanner failed or refused a file. Findings may then be missing, so the result is not clean. |
| `counts` | Findings at each severity, listed or not: `critical`, `high`, `medium`, `low`, `info`. |
| `shown` | How many findings `findings` lists. |
| `omitted` | Findings at or above the severity floor that were left out of `findings` by the listing cap. |
| `findings` | The listed findings, worst first. |
| `byRule` | Each rule with listed or omitted findings, with `ruleId` and `count`, the most frequent first. |
| `feeds` | Per offline feed (`maliciousReleases`, `knownVulnerabilities`), `ageDays` and `stale`. |
| `notes` | Sentences to pass on: an incomplete scan, findings counted below the floor, suppressed findings, advisory findings hidden (`--include-advisory` lists them), a stale feed. |
| `fileCheck` | Only from `check-file`: which file kind it judged, the scanners it ran, and the rules a one-file check cannot run. |

Each entry of `findings`:

| Key | Meaning |
|---|---|
| `ruleId` | The rule, such as `AAK-MCP-001`. `aak rule show` explains it offline. |
| `severity` | `critical`, `high`, `medium`, `low` or `info`. |
| `file` | The file, relative to the scanned directory. |
| `line` | The line, or null when the finding is about the whole file. |
| `title` | What the rule reports. |
| `evidence` | The text that matched, shortened, with credential values masked. |
| `fix` | The first sentence of the rule's remediation. |
| `docs` | The rule's page. |

## Severity

- `critical`: exploitable as configured, such as a known-malicious package or a
  command run from untrusted input. Fix before anything else.
- `high`: a serious weakness an attacker can reach with little effort.
- `medium`: a weakness that needs another condition to be exploited, or a
  missing control.
- `low`: hardening and hygiene.
- `info`: an inventory note, not a problem on its own.

## Exit codes

- 0: nothing reached the failure threshold (`--fail-on`, CRITICAL by default).
- 1: a finding reached it, or the scan was incomplete. The JSON is still printed.
- 2: an error, such as a missing path or a malformed config. Read stderr.

## Categories

Every rule belongs to one category:

- `mcp-config`: MCP server launch lines, URLs, credentials and transport settings.
- `hook-injection`: agent hooks that run shell commands.
- `trust-boundary`: settings that widen what an agent may do without asking.
- `secret-exposure`: credentials written into config or source.
- `supply-chain`: unpinned, vulnerable or malicious packages, images and launches.
- `agent-config`: instruction files such as CLAUDE.md and AGENTS.md.
- `tool-poisoning`: hidden or manipulative text in tool descriptions.
- `taint-analysis`: tool input reaching a shell, eval, file or network call in code.
- `transport-security`: TLS and transport settings.
- `a2a-protocol`: A2A agent cards and endpoints.
- `legal-compliance`: dependency licence and takedown risk.
- `mcp-server-card`: published MCP server cards.
- `composition`: capabilities that are safe alone and risky together.
- `agentic-skill`: skill and plugin bundles.

# Exit codes

Every `aak` command uses the same three codes: 0 when it passes, 1 when it found
something, 2 on an error. They are `EXIT_PASS`, `EXIT_FINDINGS` and `EXIT_ERROR` in
`agent_audit_kit/commands/_common.py`, and [Versioning](../trust/versioning.md) keeps
their meaning stable.

## `aak scan`

Once the report is written, `aak scan` checks these in order and exits with the
first that applies. An error can end it earlier, with 2.

| Code | Meaning |
|:----:|---------|
| 2 | A feed is stale and `--fail-on-stale-feed` is set |
| 1 | INCOMPLETE: a scanner crashed or refused a file it could not parse safely, `--llm-scan` left a tool unanalyzed, or `--live` could not list a server it contacted. This exits 1 whatever `--fail-on` says, unless `--allow-scanner-failure` is set, and the JSON report's `summary` says `"complete": false` |
| 1 | Open findings at or above `--fail-on` (default `critical`; `--ci` sets `high`, and a `fail-on:` key in the config replaces the default). A finding an `aak-ignore` comment, a waiver or the baseline suppressed does not count, nor does a hidden [advisory finding](../cli.md#advisory-findings); with `--create-baseline` this check is skipped. When neither the flag nor the config set the threshold, the FAILED block ends with a line saying so |
| 2 | Error: an invalid path, a malformed config and the like |
| 0 | None of the above |

Before 0.7.0, `--fail-on` had no default, so a scan exited 0 whatever it found
unless `--fail-on`, `--ci` or the config set a threshold. From 0.7.0 an open
CRITICAL finding fails it. To keep the old exit 0, pass `--fail-on none` or set
`fail-on: none` in `.agent-audit-kit.yml`. To adopt AAK on a repository that has
CRITICAL findings today, record them in a
[baseline](../how-to/suppress-and-baseline.md#adopt-aak-on-an-existing-repository)
first: `aak scan . --create-baseline .aak-baseline.json`.

`AAK-AGENT-001`, `AAK-AGENT-003` and `AAK-AGENT-006` read instruction files
(`CLAUDE.md`, `AGENTS.md` and the like). They report at their severities, but
they don't count toward `--fail-on` (or `--ci`, `aak diff --fail-on-new` and the
GitHub Action) until their precision is published in
[`benchmarks/false_positive/RESULTS.md`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/RESULTS.md).
The scan lists them under "Reported, not gating", so a passing build says why.

A scan that read no agent configuration (no MCP client config, hook settings,
skill, plugin manifest or agent instruction file) and reports nothing prints a
`NOTICE:` line instead of the "No findings" line: in the console report, and on
stderr for `--quiet`, `-o`, JSON, SARIF and `--ci` runs. The SARIF run gets a
`warning` notification with descriptor id `AAK-NOTICE-NO-AGENT-SURFACE`, the PR
summary says the same, and JSON's `summary.agentSurfaceFiles` (also SARIF's
`runs[0].properties.agentSurfaceFiles`) counts the agent surfaces the scan read.
The exit code does not change.

## Other commands

Each command's `--help` states its codes; this table collects the ones where 1 or 2
means something more specific than above.

| Command | 1 means | 2 means |
|---|---|---|
| `aak check-file` | a finding at or above `--fail-on`, or an incomplete check ([details](../check-file.md#exit-codes)) | a missing, unreadable or oversized file, a link, a path outside the project root, a malformed config |
| `aak vet` | a reason at or above `--fail-on` (default `high`, so a `block` verdict; [verdicts](../vet.md#verdicts-and-exit-codes)) | a usage or read error |
| `aak verify`, `aak watch --once` | a tool or server changed, was added or was removed since `aak pin` | the pin file cannot be read, or the check fails |
| `aak pin` | | the pin file cannot be written inside the project |
| `aak diff --fail-on-new` | a result tagged `newly_introduced` (rules that do not gate yet are reported, not counted) | |
| `aak rule test` | a custom rule fails its samples | a rule file is invalid |
| `aak rule validate` | | a file is invalid, or a path names nothing |
| `aak rule lint` | a registry violation | |
| `aak evidence create` | the bundle was written, but the scan or the CBOM did not read everything | nothing was written |
| `aak evidence verify` | a file or the signature does not match | the bundle cannot be read, or the signature cannot be checked |
| `aak sbom --format cbom` | INCOMPLETE: a reader failed or refused a file | a usage error |
| `aak coverage` | coverage is below the threshold | |
| `aak policy validate` | | a scan cannot use the policy |
| `aak integrate`, `aak install-precommit`, `aak inventory merge` | | a refusal; nothing is written |

`aak discover` always exits 0, and `aak vex` exits 0 on a clean emit whatever the
scan found. `aak proxy --stdio` exits with the server's status. `aak update` exits
non-zero on any failure and keeps the feeds it had. `aak hook` denies an edit in the
output each host reads (Kiro's is exit 2); [config-gate hooks](../config-gate.md#what-is-gated)
lists them.

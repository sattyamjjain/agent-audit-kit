# Architecture and data flow

AgentAuditKit is a Python package (`agent_audit_kit/`) with a command line
(`aak`, also installed as `agent-audit-kit`), a GitHub Action that runs the
command line in a container, and a Python API. Everything below happens in one
process on the machine that runs it. There is no server side.

## The parts

| Part | Where | What it does |
|---|---|---|
| Command line | `agent_audit_kit/cli.py`, `agent_audit_kit/commands/` | Parses options, reads `.agent-audit-kit.yml`, runs the scan and the opt-in steps around it, writes the report, decides the exit code |
| Engine | `agent_audit_kit/engine.py` | Runs every registered scanner over the project and assembles one result |
| Scanners | `agent_audit_kit/scanners/` | One module per detector. Each reads files and returns findings and the list of files it read |
| Rule registry | `agent_audit_kit/rules/builtin.py` | Every rule's id, title, severity, category, remediation, references and limitations. A scanner names a rule id; the registry supplies the rest |
| Suppressions | `agent_audit_kit/suppression/` | `aak-ignore` comments, waivers and the baseline |
| Offline feeds | `agent_audit_kit/data/`, `~/.agent-audit-kit/` | The malicious-release, advisory, runtime-advisory and vulnerability feeds the scan matches against. `aak update` writes copies under `~/.agent-audit-kit/`, which a scan reads first; the package ships the rest |
| Formatters | `agent_audit_kit/output/` | Console, JSON, SARIF, the OWASP, compliance and AICM reports, the PR summary |
| Opt-in network steps | `agent_audit_kit/verification.py`, `agent_audit_kit/pq_probe.py`, `agent_audit_kit/llm_scan.py`, `agent_audit_kit/advisories.py` | `--verify-secrets`, `--probe-tls`, `--llm-scan`, `--advisories`; see [Data handling](data-handling.md) |
| GitHub Action | `action.yml`, `entrypoint.sh`, `Dockerfile` | Optionally refreshes the feeds, runs `agent-audit-kit scan`, writes SARIF and the step summary, optionally comments on the pull request |

## What happens in `aak scan`

1. **Configuration.** `aak scan PATH` reads `PATH/.agent-audit-kit.yml`, or
   the file `--config` names. A command-line option wins over the same key in
   the file. Waivers, inline-comment settings and the baseline are checked
   before the scan, so a malformed waiver or a missing baseline exits 2 before
   any file is read.
2. **Scanners.** `engine.run_scan` calls `scan(project_root)` on every
   registered scanner. Each one returns its findings and the files it read; a
   scanner never sees what another found. A scanner that raises becomes one
   INFO `AAK-INTERNAL-SCANNER-FAIL` finding, and so does each file a reader
   refused; the other scanners go on.
3. **Filters.** `--rules`, `--exclude-rules` and `ignore-paths` drop findings.
4. **Stand-downs.** A capability-chain finding (`Category.COMPOSITION`) is
   dropped when one of its parts already has a finding at or above its
   severity, and a few overlapping rules stand down for the more specific one
   on the same launch, release or line, so one problem is reported once.
5. **Feed provenance.** The result records which copy of each offline feed the
   scan read, and for the malicious-release and advisory feeds their age and
   whether that is past `--max-feed-age`. The console, JSON and SARIF reports
   print it.
6. **`--diff BASE`** keeps only the findings in files git lists as changed.
7. **Opt-in steps**, in this order: `--verify-secrets` annotates secret
   findings; `--probe-tls`, `--llm-scan` and `--sessions` add their findings.
   These run after the filters in step 3 and `--diff`, so those never drop one;
   the `--severity` floor still applies.
8. **Suppressions.** An `aak-ignore` comment, a waiver or the baseline moves a
   finding from `findings` to `suppressed`. Nothing suppresses an
   `AAK-INTERNAL-SCANNER-FAIL` or `AAK-LLM-002` finding.
9. **Score**, only with `--score`, `--compliance` or `--owasp-report`.
10. **Report.** One formatter writes the report to standard output or `-o`.
    The PR summary goes to `$GITHUB_STEP_SUMMARY` inside GitHub Actions, and
    to the file `--pr-summary-out` names.
11. **`--advisories`** opens a private draft advisory per CRITICAL finding.
12. **Exit code**, decided in this order:

| Check | Exit |
|---|---|
| `--fail-on-stale-feed` and a feed is stale | 2 |
| A scanner failed or refused a file, or `--llm-scan` skipped a tool (INCOMPLETE), unless `--allow-scanner-failure` | 1 |
| `--create-baseline` | 0 |
| A finding at or above `--fail-on` (default `critical`; the rules in `NOT_GATING` in `agent_audit_kit/rules/gating.py` excepted) | 1 |
| Otherwise | 0 |

An error in the command itself (a bad option, an unreadable config) exits 2.
The [CLI reference](../cli.md#exit-codes) has the full exit-code table.

## The scanner contract

Every scanner module exports `scan(project_root, ...)` returning
`(findings, files read)`. It builds each finding with `make_finding(rule_id,
...)` from `agent_audit_kit/scanners/_helpers.py`, which copies the title,
severity, category, remediation and references from the registry, so a
finding says what its rule's published page says; only a few listed modules
may change a finding's severity (`tests/test_findings_match_registry.py`). Scanners read files through the
capped readers in the same module (`read_text_capped`, `loads_json`, `load_yaml`,
`loads_toml`, `parse_python`), which refuse an oversized, deeply nested or
non-regular file instead of reading it. `tests/test_stalls_line_lookups.py`
times the readers on crafted inputs, so a reader that a crafted file makes slow
fails the build.

## Where the feeds live

| Feed | Read by | Copies, in the order read |
|---|---|---|
| Malicious releases | `AAK-MALICIOUS-RELEASE-*`, `AAK-MALICIOUS-EXTENSION-001`, `AAK-SKILL-INSTALL-MALICIOUS-001` | `~/.agent-audit-kit/malicious_releases.json`, then the package's `agent_audit_kit/data/` copy |
| Advisories (OSV and NVD) | `AAK-KNOWN-VULN-001` to `-003` | `~/.agent-audit-kit/advisories.json`, then the package's copy |
| Runtime advisories | `agent_audit_kit/scanners/runtime_advisories.py` | `~/.agent-audit-kit/runtime_advisories.json`, then the package's copy |
| Vulnerability database | `agent_audit_kit/scanners/supply_chain.py` | `~/.agent-audit-kit/vuln_db.json`, then the package's copy |

A copy under `~/.agent-audit-kit/` that does not parse is skipped. Each release
refreshes the bundled malicious-release and advisory feeds, and the release
workflow refuses to publish when either is more than 2 days older than the
tagged commit.

## Outputs

The console report, JSON (`--format json`, versioned as `json-v1`; see the
[JSON report](../reference/json-report.md)), SARIF 2.1.0 (see
[SARIF output](../reference/sarif.md)), the OWASP, compliance and AICM
reports, the PR summary, and from other commands SBOM, AI-BOM, CBOM and
OpenVEX documents and the PDF compliance report. The
[versioning policy](versioning.md) says which of these are contracts.

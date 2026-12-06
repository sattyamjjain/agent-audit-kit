# Getting Started

## Installation

Run it once without installing (`uvx`, which needs uv), install it on its own with
`pipx`, which puts `aak` on your PATH, install it into the current environment with
`pip`, or run the Docker image:

```bash
uvx agent-audit-kit scan .
pipx install agent-audit-kit
pip install agent-audit-kit
docker run --rm -v "$PWD":/project ghcr.io/sattyamjjain/agent-audit-kit:0.6.39 scan /project
```

`uvx agent-audit-kit scan .` runs the newest release. A CI job should run the
same release every time, so name it there, as in `uvx agent-audit-kit@0.6.39 scan .`,
the current release. `aak` is installed beside `agent-audit-kit` as a shorter name
for the same command.

Supported platforms: Linux, macOS and Windows, on Python 3.9 or later. CI runs the
test suite on Linux for every supported Python, and on Windows and macOS on
Python 3.12. Findings name files with forward slashes on every OS, so a baseline
or an `--ignore-paths` list written on one works on the others. On Windows, a
report printed to a pipe or a file writes any character the console code page
cannot hold as `?`; write it with `-o` to keep it whole.

## Basic Usage

Scan the current directory:
```bash
agent-audit-kit scan .
```

The scan exits 1 when it reports a CRITICAL finding. Add `--fail-on none` to
report without failing.

Scan with SARIF output for CI/CD:
```bash
agent-audit-kit scan . --format sarif -o report.sarif
```

Only show critical and high findings:
```bash
agent-audit-kit scan . --severity high
```

Show security score:
```bash
agent-audit-kit scan . --score
```

OWASP coverage matrix:
```bash
agent-audit-kit scan . --owasp-report
```

Compliance check:
```bash
agent-audit-kit scan . --compliance eu-ai-act
```

### Reading the output

Each finding names its rule, where it is, the evidence and the fix. In a
terminal the rule id is a link to the rule's page; where the output is piped,
written to a file or `NO_COLOR` is set, a `Docs:` line gives the URL instead.
Above 50 findings the report groups them by rule: each rule's fix and page
once, then one line per finding, and the Summary lists the ten rules with the
most findings. `--group-by severity` keeps one block per finding, and
`--group-by rule` groups a short report too.

`aak rule show <ID>` explains a rule offline: what it detects, how to fix it,
its limitations, its OWASP and CVE references and how to suppress a finding.
`aak rule list` finds rules by category, severity, OWASP id, CVE or text, for
example `aak rule list --owasp MCP07 --severity critical`. To accept a finding
rather than fix it, see
[Suppress findings and adopt a baseline](how-to/suppress-and-baseline.md).

### If the scan says no agent configuration was found

`NOTICE: no agent configuration was found in ...` means the scan read no MCP
client config, hook settings, skill, plugin manifest or agent instruction file in
that directory, so its empty report is not an all-clear for your agents. Point
the scan at the project that holds them, or, when your agents are configured per
user (`~/.claude.json`, `~/.claude/settings.json`, `~/.codex/config.toml`), run
`agent-audit-kit discover` to list those files and
`agent-audit-kit scan . --include-user-config` to scan them too.

## CI/CD Mode

A plain `agent-audit-kit scan .` already fails the job on a CRITICAL finding.
`--ci` fails on HIGH as well and writes SARIF to `agent-audit-results.sarif`:
```bash
agent-audit-kit scan . --ci --severity high
```

To pick the threshold yourself, pass `--fail-on` (`critical`, `high`, `medium`,
`low` or `none`) or set `fail-on:` in `.agent-audit-kit.yml`. On a repository
that already has findings, record them in a baseline first and gate on new ones
only: see [Suppress findings and adopt a baseline](how-to/suppress-and-baseline.md).

## Pre-commit

Add to `.pre-commit-config.yaml`:
```yaml
repos:
  - repo: https://github.com/sattyamjjain/agent-audit-kit
    rev: v0.6.39
    hooks:
      - id: agent-audit-kit
```

The hook runs when a commit changes an agent config, instruction file, manifest,
lockfile, workflow or Dockerfile, and fails the commit on a HIGH or CRITICAL finding.
Use `agent-audit-kit-all` instead to scan on every commit, as an MCP server's source
needs. Releases up to 0.6.39 published a hook that never ran: run
`pre-commit autoupdate` if your config pins one. See [CI/CD](ci-cd.md#pre-commit).

## GitHub Action

```yaml
- uses: sattyamjjain/agent-audit-kit@v0.6.39
  with:
    severity: low
    fail-on: high
```

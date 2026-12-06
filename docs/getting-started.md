# Getting Started

## Installation

```bash
pip install agent-audit-kit
```

## Basic Usage

Scan the current directory:
```bash
agent-audit-kit scan .
```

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

### If the scan says no agent configuration was found

`NOTICE: no agent configuration was found in ...` means the scan read no MCP
client config, hook settings, skill, plugin manifest or agent instruction file in
that directory, so its empty report is not an all-clear for your agents. Point
the scan at the project that holds them, or, when your agents are configured per
user (`~/.claude.json`, `~/.claude/settings.json`, `~/.codex/config.toml`), run
`agent-audit-kit discover` to list those files and
`agent-audit-kit scan . --include-user-config` to scan them too.

## CI/CD Mode

Exit with code 1 if any finding at or above threshold:
```bash
agent-audit-kit scan . --ci --severity high
```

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

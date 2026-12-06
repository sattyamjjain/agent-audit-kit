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

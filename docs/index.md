# AgentAuditKit

**Security scanner for MCP-connected AI agent pipelines.**

The missing `npm audit` for the agentic AI stack. Scans MCP configurations, hooks, trust boundaries, secrets, supply chain, agent instructions, tool descriptions, and code-level taint flows.

## Quick Start

Run it once without installing (`uvx`, which needs uv), install it on its own with
`pipx`, which puts `aak` on your PATH, install it into the current environment with
`pip`, or run the Docker image:

```bash
uvx agent-audit-kit scan .
pipx install agent-audit-kit
pip install agent-audit-kit
docker run --rm -v "$PWD":/project ghcr.io/sattyamjjain/agent-audit-kit:0.7.16 scan /project
```

Then `agent-audit-kit scan .`, and `agent-audit-kit rule show <ID>` to explain a finding.
The scan exits 1 when it reports a CRITICAL finding; `--fail-on none` reports
without failing. See [Getting started](getting-started.md#cicd-mode) for CI.

New here? [Choose your path](start/index.md) by role or assistant, or take the
[ten-minute tutorial](tutorials/first-scan.md).

## Features

- **<!-- rule-count:total -->856<!-- /rule-count --> rules** across 14 categories: <!-- rule-count:detection -->427<!-- /rule-count --> detection rules and <!-- rule-count:pins -->429<!-- /rule-count --> per-CVE version pins ([how a pin is counted](rules.md#summary))
- **OWASP Top 10 for Agentic Applications** (Version 2026): rules for every entry, ASI01-ASI10, under OWASP's own ids and titles ([per-entry lists](coverage/owasp-agentic-top10.md))
- **OWASP MCP Top 10** (v0.1, 2025 edition): at least one rule for every entry, MCP01-MCP10, unevenly spread ([per-entry lists](coverage/owasp-mcp-top10.md))
- **Adversa AI Top 25**: rules carry AAK-defined `ADV-*` ids under an Adversa AI MCP Top 25 label; nothing checks those ids against Adversa's own list
- **Compliance frameworks** (18): EU AI Act (Art. 15, 50, 55), SOC 2, ISO 27001, ISO 42001, HIPAA, NIST AI RMF, NIST SP 800-53 (FedRAMP Moderate), NIST SP 800-171 Rev. 2 (CMMC Level 2, DFARS 252.204-7012), NSA MCP CSI, + regional (India DPDP, RBI MRM 2026 para 55, CERT-In AI Security Auditing Guidelines (derived mapping), Singapore, Alabama, Tennessee, Colorado SB 26-189 ADMT)
- **Tool pinning** for rug pull detection
- **Taint analysis** for @tool function security
- **Multi-agent discovery** across 25 agent platforms
- **Auto-fix** for common misconfigurations
- **Security scoring** with A-F grades and SVG badges
- **SARIF output** for GitHub Code Scanning integration
- **SBOM + VEX evidence pair** (`sbom`, `vex`) for CRA and EU AI Act bundles — see [VEX and SBOM](vex.md)
- **Pre-commit hook** and **GitHub Action** for CI/CD

## Commands

| Command | Description |
|---------|-------------|
| `agent-audit-kit scan .` | Scan a project |
| `agent-audit-kit discover .` | Find AI agent configs in a project and your home directory |
| `agent-audit-kit rule show ID` | Explain a rule offline: what it detects, how to fix and suppress it |
| `agent-audit-kit rule list` | List the rules, filtered by category, severity, OWASP id, CVE or text |
| `agent-audit-kit pin` | Pin tool definitions |
| `agent-audit-kit verify` | Verify tool pins |
| `agent-audit-kit fix` | Auto-fix issues |
| `agent-audit-kit score .` | Show security grade |
| `agent-audit-kit update` | Update vulnerability DB |
| `agent-audit-kit sbom .` | Emit a CycloneDX 1.7 / SPDX 2.3 SBOM |
| `agent-audit-kit vex .` | Emit an OpenVEX exploitability document, joined to the SBOM on purl |

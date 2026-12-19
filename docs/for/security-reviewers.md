# For security reviewers and auditors

You review an agent project, or audit a team that runs one, and need to know what AAK
checks, how far to trust each finding, and what evidence it can hand you.

## What it checks

- [Per-rule pages](../rules/index.md): what each rule detects, its limitations, its
  references and how to suppress it. `aak rule list --owasp MCP07` filters them
  offline.
- Coverage by framework: [OWASP Agentic Top 10](../coverage/owasp-agentic-top10.md),
  [OWASP MCP Top 10](../coverage/owasp-mcp-top10.md),
  [MITRE ATLAS](../coverage/mitre-atlas.md), and the other pages under Reference.
- [Agent clients and the files AAK reads](../coverage/clients.md), including the files
  it does not read yet.
- [What AAK does not do](../coverage/out-of-scope.md).

## How far to trust a finding

- [Precision](../explanation/precision.md): every published measurement, and which
  rules report without failing a build until theirs is published.
- [How the score works](../explanation/scoring.md), and why a grade is not a verdict.
- [Architecture and data flow](../trust/architecture.md): what happens in a scan, in
  order.

## Evidence

- [Evidence bundles](../evidence.md): the scan's reports, SBOMs, rule bundle and pins
  in one archive with a manifest, optionally signed, and `aak evidence verify` to
  check one. [For auditors](auditors.md) reads a bundle by the five records an
  auditor asks for, and says what no file can show.
- `aak report . --framework soc2` (or `eu-ai-act`, `iso42001`, `nist-ai-rmf` and the
  rest) writes a compliance report as PDF or text.
- [VEX and SBOM](../vex.md): what a project ships, and whether it is exploitable.
- [Output formats](../reference/output-formats.md) and the [SARIF](../reference/sarif.md)
  and [JSON](../reference/json-report.md) references.

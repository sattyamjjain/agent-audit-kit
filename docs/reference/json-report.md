# JSON report

`aak scan PATH --format json` writes the scan as one JSON document on stdout
(`-o FILE` writes it to a file). The document is versioned: it starts with
`"schemaVersion": "json-v1"`, and
[`schema/scan-report-v1.schema.json`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/schema/scan-report-v1.schema.json)
(JSON Schema draft 2020-12) describes every key.

`--format json-v1` names this version explicitly and writes the same bytes as
`--format json`. Use `json-v1` in automation that parses the report: when a
`json-v2` exists, `--format json` moves to it and `--format json-v1` keeps
writing this document.

## The v1 promise

Within `json-v1`, keys are only added. None is renamed, retyped or removed, and
none changes meaning. A consumer must therefore ignore keys it does not know:
every object in the schema allows additional properties, and later releases add
keys to it. A change that would break a v1 consumer ships as `json-v2`.

The exit code does not depend on the format: 0 pass, 1 findings at or above
`--fail-on` or an incomplete scan, 2 an error or, with `--fail-on-stale-feed`, a
stale feed (see the [CLI reference](../cli.md)).

## What changed for consumers of earlier releases

Up to 0.6.39 the report had no version. `json-v1` adds keys and changes nothing
that was there:

- A new first top-level key, `schemaVersion`.
- Ten new keys on every finding, after the existing ones: `helpUri`,
  `fingerprint`, `owaspAstReferences`, `incidentReferences`, `aicmReferences`,
  and the rule schema 4 references `atlasReferences`, `owaspLlmReferences`,
  `cosaiMcpReferences`, `nistAi6001References` and `maestroReferences`.
- Every earlier key keeps its name, type, meaning and order, including
  `relatedLocations`, whose items keep their snake_case keys (`file_path`,
  `line_number`, `message`).
- Two new summary keys, `suppressed` and `suppressedBy`, and, when the project
  uses suppressions, `suppressedFindings`, `notices` and a finding's
  `suppression` ([below](#suppressions)). A suppressed finding is not in
  `findings`, `total` or the severity counts; a project without suppressions
  gets the same `findings` as before.

The VS Code extension reads only earlier keys, and
`tests/test_vscode_json_contract.py` holds the two sides together. To fill in
`fingerprint`, the writer now reads the source line of each reported finding:
one read per file that has a finding, of at most 2,000,000 bytes.

## Top level

| Key | Type | Always | Meaning |
|---|---|---|---|
| `schemaVersion` | `"json-v1"` | yes | The contract version of this document |
| `tool` | `"AgentAuditKit"` | yes | |
| `version` | string | yes | The AgentAuditKit release that wrote the report |
| `summary` | object | yes | Counts for the whole scan (below) |
| `findings` | array | yes | The reported findings (below). A suppressed finding is in `suppressedFindings` instead |
| `suppressedFindings` | array | no | Written when the scan suppressed any finding: the suppressed findings at or above `minSeverity`, each with its `suppression` ([below](#suppressions)) |
| `notices` | array | no | Written when there is one: what the scan has to say about the suppressions themselves ([below](#suppressions)) |
| `dataFeeds` | object | from every scan | Which copy of each offline feed the scan read (below) |
| `analysis` | object | from every scan | Which analysis decided each language's code-flow rules, data flow or the pattern fallback ([below](#analysis)) |
| `scannerFailures` | array | no | One `{scanner, evidence}` per scanner failure, when there is one |
| `fileCheck` | object | no | Written by [`aak check-file`](../check-file.md) and `aak scan --stdin --as`: the one file checked (`path`, `kind`, `checked`, `reason`, `projectRoot`, `relativePath`, `client`, `scanners`, `contextFiles`, `crossFileRulesNotRun`, `crossFileRulesFileOnly`). The findings and `summary` then describe that file only |
| `policy` | object | no | Written when the scan ran under an [org policy](../how-to/org-policy.md): `name`, `source` (a path, or the URL without its query), `sha256`, and as strings `clamps` (settings its floor changed) and `overrides` (findings a severity override changed) |
| `scope` | `"machine"` | no | Written by `aak scan --machine`, which reads this user's and the machine-wide agent configs alone; every `filePath` is then absolute |
| `score` | integer 0-100 | no | Written when the result was scored (`--score`): 100 minus 20 per CRITICAL, 10 per HIGH, 5 per MEDIUM and 2 per LOW finding, never below 0 |
| `grade` | `A`, `B`, `C`, `D` or `F` | no | Written with `score` |
| `scoreReliable` | `false` | no | Written beside `score` when a scanner failed: the score counts only findings that exist, so it is an upper bound |

## `summary`

| Key | Type | Meaning |
|---|---|---|
| `critical`, `high`, `medium`, `low`, `info` | integer | Findings at each severity, counted before the `--severity` floor |
| `total` | integer | Every open finding the scan made, at any severity; suppressed findings are counted in `suppressed` instead |
| `reported` | integer | How many findings `findings` holds; always equal to its length |
| `minSeverity` | string | The `--severity` floor (default `low`) |
| `filesScanned` | integer | Files the scanners read |
| `agentSurfaceFiles` | integer | How many of those are agent surfaces: an MCP client config, hook settings, a skill, a plugin manifest, an instruction file, an A2A card, an IDE task file. `0` with no findings means the scan judged no agent configuration, not that the project is clean |
| `rulesEvaluated` | integer | Rules active in this run |
| `scanDurationMs` | number | Wall time of the scan |
| `scannerFailures` | integer | Scanner failures (`AAK-INTERNAL-SCANNER-FAIL` findings) |
| `llmGaps` | integer | Tools `--llm-scan` was asked to analyze and did not (`AAK-LLM-002`) |
| `complete` | boolean | `false` when either of the two counts above is above 0 |
| `suppressed` | integer | Findings an `aak-ignore` comment, a waiver or the baseline suppressed, at any severity |
| `suppressedBy` | object | `suppressed` by mechanism: `{"inline": n, "waiver": n, "baseline": n}` |
| `advisoryHidden` | integer | Written only when the scan or `aak check-file` hid one: findings of advisory-tier rules, posture checks that fire on nearly every config, left out because `--include-advisory` was not given, at any severity. None of them is in `total`, the severity counts, the score or the gate ([advisory findings](../cli.md#advisory-findings)) |

`total` and `reported` differ by design. The five severity counts and `total`
describe everything the scan found; `findings` holds only what cleared
`minSeverity`, so with the default floor an INFO finding is counted but not
listed. Scanner failures and `--llm-scan` gaps are always listed, whatever their
severity, because they say part of the run is missing.

## `findings[]`

| Key | Type | Meaning |
|---|---|---|
| `ruleId` | string | The rule, `AAK-...` |
| `title`, `description` | string | The rule's title and description |
| `severity` | string | `critical`, `high`, `medium`, `low` or `info` |
| `category` | string | One of the 14 categories, such as `mcp-config` or `agentic-skill` |
| `filePath` | string | The file; one inside the scanned directory is named relative to it |
| `lineNumber` | integer or null | 1-based; null when the finding names no line |
| `evidence` | string | What the rule matched, with credential values masked |
| `remediation` | string | How to fix it |
| `cveReferences` | string array | CVE ids |
| `owaspMcpReferences` | string array | OWASP MCP Top 10 ids, such as `MCP05:2025` |
| `owaspAgenticReferences` | string array | OWASP Top 10 for Agentic Applications ids, such as `ASI02` |
| `adversaReferences` | string array | Adversa AI MCP Top 25 ids |
| `helpUri` | string or null | The rule's page on the docs site, the same URL as SARIF's `helpUri`; for a [custom rule](../custom-rules.md), its `help-uri`; null for a rule id the registry does not hold and a custom rule without one |
| `fingerprint` | string, 64 hex | SARIF's `partialFingerprints.primaryLocationLineHash` for this finding ([formula](sarif.md#fingerprints)). It stays the same when code above the line moves and changes when the line itself changes, so it identifies the same finding across runs the way GitHub code scanning does |
| `owaspAstReferences` | string array | OWASP Agentic Skills Top 10 ids, such as `AST01` |
| `incidentReferences` | string array | Disclosed incidents behind the rule, `<VENDOR>-<DATE>` |
| `aicmReferences` | string array | CSA AI Controls Matrix control ids |
| `atlasReferences` | string array | MITRE ATLAS technique ids, such as `AML.T0051` |
| `owaspLlmReferences` | string array | OWASP Top 10 for LLM Applications 2025 ids, such as `LLM01:2025` |
| `cosaiMcpReferences` | string array | CoSAI MCP threat ids, such as `MCP-T4` |
| `nistAi6001References` | string array | NIST AI 600-1 risks, `NIST-600-1-01` to `-12` (AAK's labels for the document's twelve risks in order) |
| `maestroReferences` | string array | CSA MAESTRO layers, `MAESTRO-L1` to `-L7` |
| `relatedLocations` | array | Only when the finding has them: other files that, with `filePath`, make up the finding, each `{file_path, line_number, message}` |
| `suppression` | object | On every entry of `suppressedFindings`, and on an open finding whose waiver expired ([below](#suppressions)) |
| `origin` | string | `custom`, only on a finding of a [custom rule](../custom-rules.md), whose `ruleId` starts `CUSTOM-` |
| `originalSeverity` | string | Only when an org policy's or the config's `severity-overrides` changed `severity`: the rule's own severity |
| `config` | string | Only when the scanned tree holds a nested `.agent-audit-kit.yml` ([Monorepos](../monorepo.md)): the config that governs the finding's file, the nearest above it, else the root's |
| `owner` | string | Only when a nested `.agent-audit-kit.yml` above the finding's file sets `owner`: the nearest one's |
| `businessUnit` | string | Only when a nested `.agent-audit-kit.yml` above the finding's file sets `business-unit`: the nearest one's |

## Suppressions

How to write them is on [Suppress findings and adopt a
baseline](../how-to/suppress-and-baseline.md). In the report, a finding's
`suppression` is:

| Key | Type | Meaning |
|---|---|---|
| `kind` | string | `inline` (an `aak-ignore` comment), `waiver` (an entry under `waivers` in `.agent-audit-kit.yml`) or `baseline` (the finding is in the `--baseline` file) |
| `status` | string | `accepted` on a suppressed finding; `rejected` on an open finding whose waiver is past its `expires` date |
| `justification` | string | The comment's or the waiver's reason; for the baseline, the entry's `reason`, or which file accepted it when the entry has none |
| `source` | string | Where the decision is written: the comment's `path:line`, `.agent-audit-kit.yml waivers[N]` (numbered from 0) or the baseline's path |
| `owner`, `expires`, `ticket` | string | The waiver's owner, end date (`YYYY-MM-DD`) and ticket; empty for the other kinds |

Each entry of `notices` is `{kind, level, message, path, line}`. `kind` is one
of `inline-invalid`, `inline-content-rule`, `waiver-expired`, `config-loosened`
(with `--diff`: the change edits the scan's own config and loosens it, or edits
the baseline) (each `level` `warning`), `waiver-expiring`, `waiver-long`, `waiver-unused`,
`baseline-stale`, `baseline-no-reason` (findings the baseline accepted from
entries with no `reason`) and `custom-rule-cap` (a custom rule stopped at a cap; `note`);
`path` is empty and `line` null when the notice is not about one place. A notice
gates nothing.

## `dataFeeds`

One object per offline feed: `maliciousReleases`, `knownVulnerabilities` and
`runtimeAdvisories`. Every value is a string. `generatedAt` is when the copy was
built, `origin` is `bundled` (shipped with the release) or `cached` (written by
`aak update`), and the first two feeds also carry `ageDays` (such as `6.1`, or
`unknown`) and `stale` (`true` past `--max-feed-age`). A feed that could not be
read has `error` in place of `generatedAt`, `source` and `origin`. The same
object is the SARIF run's `properties.dataFeeds`; the
[SARIF page](sarif.md#run-properties) lists every key.

## `analysis`

One object per language whose code-flow rules depend on an optional grammar;
`typescript` for AAK-TAINT-001 to -005 in TypeScript and JavaScript, `java` and
`kotlin` for AAK-TAINT-JVM-* and AAK-SPRING-AI-FILTER-EXPR-001, `csharp` for
AAK-TAINT-CSHARP-*, `ruby` for AAK-TAINT-RUBY-*, `php` for AAK-TAINT-PHP-*.
Swift has no row: its rules come from patterns whatever is installed.
Every value is a string. `status` is `data-flow` when the `taint` extra's
tree-sitter grammar loaded and `pattern-fallback` when it did not, `grammar`
names the grammar package and version (empty without one), `candidateFiles`
counts the files the scan read that hold a call named like a tool registration
the engine looks for (a marker, so a file it then finds no handler in counts
too), and `analysedFiles` how many of those the data-flow engine decided (the
rest were pattern-matched or refused). The same object is the SARIF run's
`properties.aakAnalysis`. See [Tool-handler data flow](../taint.md).

## Examples with `jq`

CRITICAL findings as tab-separated rule, file and line:

```bash
aak scan . --format json-v1 --fail-on none \
  | jq -r '.findings[] | select(.severity == "critical") | [.ruleId, .filePath, .lineNumber] | @tsv'
```

Fail a pipeline step when the scan was incomplete:

```bash
aak scan . --format json-v1 -o aak.json --fail-on none --allow-scanner-failure
jq -e '.summary.complete' aak.json > /dev/null
```

Findings per rule:

```bash
jq '[.findings[].ruleId] | group_by(.) | map({rule: .[0], count: length})' aak.json
```

Every suppression with its owner and end date:

```bash
jq -r '.suppressedFindings[]? | [.ruleId, .filePath, .suppression.kind, .suppression.owner, .suppression.expires] | @tsv' aak.json
```

Check that a stored report is one your parser understands:

```bash
jq -e '.schemaVersion == "json-v1"' aak.json > /dev/null
```

Validate a report against the schema (needs `pip install jsonschema`):

```bash
python -c "import json, jsonschema; jsonschema.validate(json.load(open('aak.json')), json.load(open('schema/scan-report-v1.schema.json')))"
```

## See also

- [SARIF output](sarif.md): the same findings for code-scanning tools.
- [Python API](python-api.md): `format_json` writes this document from a
  `ScanResult` without the CLI.

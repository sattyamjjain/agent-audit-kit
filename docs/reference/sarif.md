# SARIF output

`aak scan PATH --format sarif` (or `--ci`, which also sets `--fail-on high` and
`-o agent-audit-results.sarif`) writes a [SARIF 2.1.0](https://json.schemastore.org/sarif-2.1.0.json)
document with one run. This page lists every key AAK writes beyond the format's
required minimum, so an ingester (GitHub code scanning, DefectDojo, a script)
knows what it can read. For uploading to GitHub, see
[SARIF Integration](../cli.md#sarif-integration).

## Run

| Key | Value |
|---|---|
| `tool.driver` | `name` `AgentAuditKit`, `version` and `semanticVersion` the release, `informationUri` the repository, `rules` the rules that have a result in this run |
| `automationDetails` | `id` is `agent-audit-kit/`; GitHub reads the part before the final `/` as the analysis category |
| `invocations` | One invocation: `executionSuccessful`, `toolExecutionNotifications`, `exitCode`, `startTimeUtc`, `endTimeUtc` and, when there is one, `toolConfigurationNotifications` (below) |
| `versionControlProvenance` | The checkout the scan read, when its repository can be named (below) |
| `properties` | The run's property bag: `agentSurfaceFiles`, `dataFeeds`, `aakAnalysis`, `advisoryHidden` and `policy` (below) |
| `results` | One result per reported finding, then, unless `--sarif-suppressed omit`, one per suppressed finding (below) |

With `--split-by-config` and a nested `.agent-audit-kit.yml` in the tree
([Monorepos](../monorepo.md)), the document holds one run for the root config
and one for each nested config, every run written whether or not it has
results, so a package's alerts close when its last finding is fixed. Each
finding is in the run of the config that governs its file. A nested config's
run has `automationDetails.id` `agent-audit-kit/<directory>/`, an invocation
with `executionSuccessful`, the same exit code and times and no notifications,
the same `versionControlProvenance`, and a property bag holding only
`aakConfig`, its config file. The notifications, the configuration
notifications and the properties above stay on the root's run, the first. Do
not set the upload step's `category` input with it: that names one category
for every run.

### `invocations[0]`

`executionSuccessful` is `false` when the scan was incomplete: a scanner crashed
or refused a file, or `--llm-scan` left a tool unanalyzed. The same run exits 1
unless `--allow-scanner-failure` is set.

`exitCode` is the code `aak scan` exits with. The scan decides it before it
writes any report, in the order the exit paths take: 2 for a stale feed under
`--fail-on-stale-feed`, then 1 for an incomplete scan, then 0 under
`--create-baseline`, then 1 for a finding at or above `--fail-on` from a rule
that gates the build, else 0. `startTimeUtc` and `endTimeUtc` are when the scan
started and when it finished, before the reports were written, in UTC to the
millisecond; under `SOURCE_DATE_EPOCH` both are that instant, so a rebuild of one
commit writes the same bytes. `aak check-file` writes none of the three; `aak evidence create`
writes its `createdAt` as both times and no exit code.

`toolExecutionNotifications` holds facts about the run that are not findings in
the code. Each notification has a `level`, a `message` with its `text`, and
either a `descriptor` with an `id` or a `properties` bag:

| Notification | `level` | Identified by |
|---|---|---|
| A scanner crashed, or refused a file it could not parse safely | `error` | `descriptor.id` `AAK-INTERNAL-SCANNER-FAIL` |
| `--llm-scan` did not analyze a tool | `error` | `descriptor.id` `AAK-LLM-002` |
| The malicious-release or advisory feed is stale | `note` for the copy bundled with the release, `warning` for a cached copy from `aak update` or an unreadable feed | `properties`: `feed` (`maliciousReleases` or `knownVulnerabilities`), `origin`, `generatedAt`, `ageDays` |
| The scan read no agent configuration and reports no result | `warning` | `descriptor.id` `AAK-NOTICE-NO-AGENT-SURFACE`, a notification id, not a rule |

The first two are also results (`AAK-INTERNAL-SCANNER-FAIL` and `AAK-LLM-002`),
so a tool that reads only `results` still sees them.

`toolConfigurationNotifications` is written only when the suppressions have
something to say about themselves, or a change loosens the scan's own config ([Suppress findings and adopt a
baseline](../how-to/suppress-and-baseline.md)). Each has a `level`, a `message`,
`descriptor.id` `AAK-NOTICE-SUPPRESSION` (a notification id, not a rule), a
`properties` bag with `aakNotice` naming the kind, and `locations` (a
`physicalLocation`) when the notice is about one place:

| `aakNotice` | `level` | Means |
|---|---|---|
| `inline-invalid` | `warning` | An `aak-ignore` comment next to a finding is malformed (no reason, no rule id, an unknown or retired id) or sits in a file type whose comments AAK does not read |
| `inline-content-rule` | `warning` | An `aak-ignore` comment names a rule that only a waiver may suppress |
| `waiver-expired` | `warning` | A waiver is past its `expires` date; its findings are open again |
| `config-loosened` | `warning` | With `--diff`: the change edits the scan's own config and loosens it, or edits the baseline ([why](../how-to/org-policy.md#when-a-change-loosens-the-config)) |
| `waiver-expiring` | `note` | A waiver ends within 14 days |
| `waiver-long` | `note` | A waiver ends more than 365 days out |
| `waiver-unused` | `note` | A waiver matched no finding (not raised when `--rules`, `--exclude-rules`, `--diff` or a preset narrowed the run) |
| `baseline-stale` | `note` | Baseline entries no longer match a finding |
| `baseline-no-reason` | `note` | Findings the baseline accepted come from entries with no `reason` (a SARIF baseline has no place for one) |
| `custom-rule-cap` | `note` | A [custom rule](../custom-rules.md) stopped at its 100 findings in one file, or the custom rules at 10,000 in the scan |

### `versionControlProvenance`

One `versionControlDetails` object (SARIF 2.1.0, section 3.23), read from the
checkout's files: the scan runs no git, as it runs no other program
([What a scan runs](../trust/what-runs.md)).

| Key | Value |
|---|---|
| `repositoryUri` | The `url` of `[remote "origin"]` in the repository's `config`, with any user name, password or token, query and fragment dropped; git's `user@host:path` form is written `ssh://host/path`. Only `https`, `http`, `ssh` and `git` URLs qualify, so a path or `file:` remote names none |
| `revisionId` | The commit HEAD names: a detached commit id, or the commit of its branch from a loose ref or `packed-refs` |
| `branch` | The branch HEAD names; left out for a detached checkout |
| `mappedTo` | `uriBaseId` `%SRCROOT%`, written only when the scanned directory is the checkout's top, where result paths start |

Inside GitHub Actions, for a scanned directory inside `GITHUB_WORKSPACE`,
`GITHUB_SHA`, `GITHUB_SERVER_URL` with `GITHUB_REPOSITORY`, and a branch
`GITHUB_REF` fill what the files do not give, only when `GITHUB_SHA` is a commit
id and the checkout is that commit or names none. The object is left out when no
repository URI can be given, since SARIF requires one. Git's `include`,
`includeIf` and `insteadOf` are not followed, and whether the working tree
differs from the commit is not recorded.

### Run `properties`

| Key | Value |
|---|---|
| `agentSurfaceFiles` | Always written: how many files the scan read are agent surfaces (MCP client config, hook settings, skill, plugin manifest, instruction file, A2A card, IDE task file). `0` beside an empty `results` is a scan that judged no agent configuration, not a clean one |
| `advisoryHidden` | Written only when the scan or `aak check-file` hid one: how many findings of advisory-tier rules, posture checks that fire on nearly every config, it left out of `results` because `--include-advisory` was not given ([advisory findings](../cli.md#advisory-findings)) |
| `policy` | Written only when the scan ran under an [org policy](../how-to/org-policy.md): `name`, `source` (a path, or the URL without its query), `sha256`, and as strings `clamps` (settings its floor changed) and `overrides` (findings a severity override changed). The JSON report's top-level `policy` is the same object |
| `dataFeeds` | Which copy of each offline feed the scan read: `maliciousReleases`, `knownVulnerabilities` and `runtimeAdvisories`, each an object of strings |
| `aakAnalysis` | Which analysis decided each language's code-flow rules: `typescript` (AAK-TAINT-001 to -005), `java` and `kotlin` (AAK-TAINT-JVM-* and AAK-SPRING-AI-FILTER-EXPR-001), `csharp` (AAK-TAINT-CSHARP-*), `ruby` (AAK-TAINT-RUBY-*) and `php` (AAK-TAINT-PHP-*), each an object of strings: `status` (`data-flow`, or `pattern-fallback` without the `taint` extra's grammar), `grammar` (package and version, or empty), `candidateFiles` (files holding a call named like a tool registration) and `analysedFiles` (those the data-flow engine decided). The JSON report's `analysis` is the same object |

The keys of each feed in `dataFeeds`, all strings: `generatedAt` (when the copy
was built), `source` (where its data came from) and `origin` (`bundled` or
`cached`) for every feed; for the malicious-release feed `entries` (how many) and,
on the bundled copy, `checkedAt` (when its refresh last checked every advisory);
for the advisory feed `nvdWindow` (the dates of the NVD records it holds),
`severityFloor` (the lowest severity kept, when a large feed was cut),
`bundledLists` (lists the cached copy lacks, read from the bundled one:
`repo_advisories`, which `aak update` does not write, and `nvd` or `launch` for a
copy written before AAK read them) and
`kevCatalog` (the copy of CISA's Known Exploited Vulnerabilities catalog read
beside it: its version, which copy and when CISA released it, or `not read (...)`);
and for those two feeds `ageDays` (such as `6.1`, or `unknown`, counted from the
later of `generatedAt` and `checkedAt`) and `stale` (`true` past
`--max-feed-age`). A feed that could not be read has `error` in place of
`generatedAt`, `source` and `origin`. The JSON report's `dataFeeds` is the same
object.

## Rules

Each rule in `tool.driver.rules` (a SARIF `reportingDescriptor`) has `id`,
`name` (the rule's SARIF name), `shortDescription` (the title),
`fullDescription`, `helpUri`, `help` (`text` and `markdown`: the remediation, the
rule's documented limitations, then its references), `defaultConfiguration.level`
and a `properties` bag:

| Key | Value |
|---|---|
| `security-severity` | The rule's severity as a score GitHub reads: `9.5` critical, `7.5` high, `5.0` medium, `2.0` low, `0.5` info |
| `precision` | Written only for a rule a benchmark measured on 10 or more adjudicated findings: `high` at a point precision of 80% or more, `low` below it. `agent_audit_kit/rules/precision.py` lists those rules and the results file each count comes from. A rule held out of the gate never claims `high`, and every other rule, most of them, has no `precision` key |
| `tags` | `security`, the category, then each CVE id and `OWASP-Agentic-<id>`, `Adversa-<id>`, `incident-<id>`, `AICM-<id>`, `OWASP-MCP-<id>`, `OWASP-AST-<id>`, `OWASP-LLM-<id>`, `ATLAS-<id>`, `CoSAI-<id>` and the NIST AI 600-1 and MAESTRO ids for the rule's references ([encoding](../rule-schema.md#sarif-tag-encoding)), at most 20: GitHub rejects a file with more on one rule, so surplus CVE tags are dropped first (each CVE stays in the help text's references) |

`helpUri` is the rule's own page, `https://sattyamjjain.github.io/agent-audit-kit/docs/rules/<id>/`.
A rule id the registry does not hold gets only `id` and `shortDescription`.

A [custom rule](../custom-rules.md) (a `CUSTOM-` id from a rule file) gets the
same descriptor from its rule file: its `helpUri` is the rule's `help-uri`, left
out when it sets none, its last tag is `custom`, and its `properties` add
`aakOrigin` (`custom`) and `aakRuleSource` (the rule file and line that define it).

## Results

| Key | Value |
|---|---|
| `ruleId`, `ruleIndex` | The rule and its position in `tool.driver.rules` |
| `level` | `error` for critical and high, `warning` for medium, `note` for low and info |
| `message` | `text`: the rule's description, then `Evidence:` and what the rule matched, with credential values masked |
| `locations` | One `physicalLocation`: `artifactLocation` with `uri` (the path relative to the scanned directory) and `uriBaseId` `%SRCROOT%`, and a `region` with `startLine` when the finding names a line |
| `fingerprints` | `primaryLocationFingerprint` ([below](#fingerprints)) |
| `partialFingerprints` | `primaryLocationLineHash` ([below](#fingerprints)) |
| `properties` | `security-severity` (the finding's severity, scored as for rules), `remediation` (how to fix it, when the rule has one) and, when an org policy's or the config's `severity-overrides` changed the severity, `originalSeverity` (the rule's own; `level` and `security-severity` follow the override). Only when the tree holds a nested `.agent-audit-kit.yml`: `aakConfig` (the config that governs the finding's file, the nearest above it, else the root's) and, when a nested config above it sets them, `aakOwner` and `aakBusinessUnit` |
| `relatedLocations` | Only when the finding has them: the other files that, with the primary location, make up the finding, each a `physicalLocation` and a `message` |
| `suppressions` | Only on a suppressed result, or on an open one whose waiver expired: one SARIF `suppression` object ([below](#suppressions)) |
| `baselineState` | Only when the scan matched a baseline (`--baseline` or the config's `baseline`): `unchanged` for a result the baseline accepted, `new` for every other |

A result has no `fixes`. A SARIF fix needs machine-applicable `artifactChanges`,
and one with prose only makes GitHub reject the whole upload, so the remediation
goes in `properties` and in the rule's `help`.

## Suppressions

A finding an `aak-ignore` comment, a waiver or the baseline suppressed is written
after the open results with one entry in `suppressions`:

| Key | Value |
|---|---|
| `kind` | `inSource` for an `aak-ignore` comment, `external` for a waiver or the baseline |
| `status` | `accepted`; `rejected` on an open result whose waiver expired |
| `justification` | The comment's or the waiver's reason; for the baseline, the entry's `reason`, or which file accepted it when the entry has none |
| `location` | For a comment only: its `physicalLocation` (`artifactLocation` with `uri` and `uriBaseId`, and a `region` with `startLine`) |
| `properties` | `aakKind` (`inline`, `waiver` or `baseline`) and `source` (the comment's `path:line`, `.agent-audit-kit.yml waivers[N]` or the baseline's path); for a waiver also `owner`, `expires` and `ticket` |

`--sarif-suppressed omit` leaves suppressed results out. GitHub code scanning
ignores `suppressions`, so an uploaded suppressed result opens an alert like any
other; the GitHub Action therefore passes `omit` by default, and inside GitHub
Actions the CLI prints a line on stderr when it writes suppressed results. Other
SARIF readers (the VS Code SARIF viewer, DefectDojo) read the property, which is
why the CLI keeps the results by default. The Action's counts never include a
result with an accepted suppression.

## Fingerprints

| Key | Formula |
|---|---|
| `primaryLocationFingerprint` | SHA-256 of `rule_id:file_path:line:title`, with `0` for a finding that names no line |
| `primaryLocationLineHash` | SHA-256 of the line text, NUL, rule_id (`<line text>\0<rule_id>`) when the finding's line can be read; otherwise SHA-256 of `rule_id:file_path:line` |

GitHub code scanning matches an alert across runs on `primaryLocationLineHash`
alone. Hashing the line's text rather than its number keeps an alert open, not
closed and reopened, when code above it moves, and opens a new one when the
line itself changes. The JSON report's `fingerprint` is this value.

The line is read from the file at the scanned directory joined with the
finding's path, then from the path relative to the working directory. Lines end
at `\n`, `\r\n` or a lone `\r`, and nowhere else. A file larger than 2,000,000
bytes is not read, and its findings get the location formula. Each file is read
once per report, however many findings it has.

`--fingerprint-strategy` chooses what is written: `auto` (the default) and
`line-hash` both write the two fingerprints above (`line-hash` is kept for a
future formula), and `disabled` writes neither. The JSON report's `fingerprint`
does not depend on this flag.

## `aak diff`

`aak diff --baseline OLD.sarif --current NEW.sarif` writes the current run with
each result tagged in its `properties`:

| Key | Value |
|---|---|
| `aak_diff_state` | On each result: `newly_introduced` (in the current run only), `still_present` (in both) or `newly_resolved` (in the baseline only; the baseline's result) |
| `aak_diff_summary` | On the run's `properties`: the counts `newly_introduced`, `newly_resolved` and `still_present` |

`aak diff` keys a result on its rule, file, line and `primaryLocationLineHash`,
so a finding whose line moved shows as one `newly_resolved` and one
`newly_introduced`.

## See also

- [JSON report](json-report.md): the same findings with counts and feed ages,
  under a versioned schema.
- [Rule schema](../rule-schema.md): the reference fields behind `tags`.

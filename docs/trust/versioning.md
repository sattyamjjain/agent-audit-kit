# Versioning, deprecation and rule ids

What a version number tells you, which outputs are contracts, how something
is retired, and what a rule id promises.

## Version numbers

AgentAuditKit is before 1.0, so versions are `0.MINOR.PATCH`.

- A **patch** release adds rules, CVE pins and fresher bundled feeds, fixes
  bugs (including a fix that changes which findings a rule reports), and adds
  commands, flags, config keys, Action inputs and report fields that leave
  everything existing as it was.
- A **minor** release is needed when a default changes, a deprecated surface is
  removed, a published contract gets a new version (a `json-v2`, say), or a
  change asks something of users. Its CHANGELOG has a `### Migration` section
  saying what to do.

Every release lists its changes in
[CHANGELOG.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/CHANGELOG.md)
under the Keep a Changelog headings.

## Release cadence

There is one planned release a month, cut in the first week of the month. The
first under this cadence is on or after 5 January 2027. Between cuts, a patch
release goes out only for:

- a security fix in AgentAuditKit itself;
- a CVE or advisory disposition whose record is on CISA's Known Exploited
  Vulnerabilities list or rated CRITICAL;
- a bug that breaks `aak scan`, the GitHub Action or installation.

Everything else, new CVE pins included, merges to `main` and ships in the next
monthly release. The feeds do not wait for it: `aak update` and the Action's
`update-feeds` input fetch them fresh between releases. The
[CVE-to-rule latency page](../cve-latency.md) measures to the day a rule merged,
and its Release column names the release that first shipped it.

**A patch release can fail a build that passed.** A new rule, a new CVE pin, a
severity change or a fresher feed can report a CRITICAL finding the previous
release did not, and `aak scan` fails on CRITICAL by default. Pin the version
you run in CI (`pip install agent-audit-kit==X.Y.Z`, the Action at `@vX.Y.Z`,
the image at `ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z`) and upgrade on
purpose. The feeds move without a release too: the Action's `update-feeds`
(on by default) and `aak update` fetch them fresh, so a pinned release can
report a package version that was listed as malicious after the last run.

## Worked example: the default gate in 0.7.0

Through 0.6.x, `aak scan` with no `--fail-on`, `--ci` or config `fail-on`
exited 0 whatever findings it reported. From 0.7.0 the default threshold is `critical`
(`DEFAULT_FAIL_ON` in `agent_audit_kit/commands/_common.py`), so a scan that
reports an open CRITICAL finding exits 1. That is a default change, so it
ships in a minor release, and the release does four things:

1. The CHANGELOG's `### Changed` entry says what changed and what did not, and
   its `### Migration` entry says how to keep the old exit (`--fail-on none`,
   or `fail-on: none` in `.agent-audit-kit.yml`) and recommends committing a
   baseline first, so a repository with existing findings fails only on new
   ones ([Suppress findings and adopt a baseline](../how-to/suppress-and-baseline.md)).
2. A run that failed only because of the default ends its FAILED block with a
   line saying so and how to report without failing (`DEFAULT_FAIL_ON_LINE` in
   `agent_audit_kit/commands/scan.py`).
3. Callers that pass their own threshold see no change: the GitHub Action
   (`fail-on`, default `high`), the GitLab template (`AAK_FAIL_ON`) and the
   pre-commit hooks (`--fail-on high`).
4. Nothing was deprecated first. A default change needs no deprecation
   period, but it never ships in a patch release.

## Contracts

These change only as this page says. Everything else (console layout, finding
titles, descriptions, remediation and evidence wording, the scanner modules,
internal module names) can change in any release.

| Surface | Promise | Held by |
|---|---|---|
| Exit codes | 0 pass; 1 findings at or above the threshold, or an incomplete scan; 2 an error, or a stale feed with `--fail-on-stale-feed` | `EXIT_PASS`, `EXIT_FINDINGS` and `EXIT_ERROR` in `agent_audit_kit/commands/_common.py`; the table in [Exit codes](../reference/exit-codes.md) |
| JSON report, `json-v1` | Keys are only added: none is renamed, retyped or removed, and none changes meaning. A breaking change ships as `json-v2`, and `--format json-v1` keeps writing v1 | `schema/scan-report-v1.schema.json`, `tests/test_json_report_schema.py`; [JSON report](../reference/json-report.md#the-v1-promise) |
| Baseline file, `baseline-v1` | The same rule as `json-v1`: within `baseline-v1` fields are only added, and a file written by an earlier release keeps matching | `schema/baseline-v1.schema.json`, `tests/test_baseline.py` |
| Compact report, `compact-v1` | The same rule as `json-v1` | `schema/compact-v1.schema.json`, `tests/test_compact_report.py` |
| SARIF `ruleId` | A rule id keeps its meaning for good (see [Rule ids](#rule-ids)) | `agent_audit_kit/rules/builtin.py`, `tests/test_retired_rules.py` |
| SARIF `partialFingerprints.primaryLocationLineHash` | SHA-256 of the flagged line's text, a NUL and the rule id. The formula does not change, so code scanning keeps matching alerts across releases | `agent_audit_kit/sarif/fingerprints.py`, `tests/test_fingerprints.py` |
| SARIF `helpUri` | `https://sattyamjjain.github.io/agent-audit-kit/docs/rules/<RULE-ID>/`, kept for retired ids too | `agent_audit_kit/rules/links.py`, `scripts/rule_pages.py` |
| Commands and flags | Removed or renamed only in a minor release, after the deprecation below | `docs/cli.md`, generated from the commands by `scripts/gen_cli_reference.py`; `tests/test_cli_scan_extraction.py` pins `aak scan`'s parameters |
| Config keys in `.agent-audit-kit.yml` | As commands and flags | [Configuration file](../reference/configuration.md) |
| GitHub Action inputs and outputs | As commands and flags; an input keeps its argument slot even after it is removed | `tests/test_action_inputs.py` |
| Python API, `agent_audit_kit.__all__` | No name, parameter or field is removed or renamed within a minor series | [Python API](../reference/python-api.md#stability), `tests/test_public_api.py` |

## Deprecation

A command, flag, config key, Action input or report field that is going away:

1. is marked deprecated in a release, listed under `### Deprecated` in the
   CHANGELOG with its replacement and the release that removes it;
2. keeps working for at least two minor releases after that, and each use
   prints one line (on stderr, or as a `::warning` in the Action) naming the
   replacement and the release that removes it;
3. is removed in a minor release, listed under `### Removed`.

The Action's `upload-sarif` input is the current example. It never uploaded
anything, so it became the deprecated name of `write-sarif`: a workflow that
sets it gets a warning naming `write-sarif` and 0.9.0, its value is used for
`write-sarif`, and 0.9.0 removes it (`action.yml`, `entrypoint.sh`).

A surface that never did what it said can go without that period, with the
reason in the CHANGELOG, because keeping it working would keep it misleading.
The `aak watch-cve` feeds that had no fetcher are the example: naming one now
exits 2.

## Rule ids

- **An id names one rule for good.** A retired id is never given to another
  rule: `_r()` in `agent_audit_kit/rules/builtin.py` refuses any id in
  `RETIRED_RULE_IDS`, and `tests/test_retired_rules.py` fails when the package,
  its data files or `rules.json` still name one.
- **A retired id keeps its page.** Old alerts link to its `helpUri`, so that
  page stays, saying when the rule went, why, and what covers it now.
- **Ids are not renamed.** A rule that needs a different id is retired, and a
  new rule takes the new id.
- **Text can change in any release.** A title, description, remediation or
  limitation edit does not re-key code-scanning alerts, waivers or baseline
  entries: they match on `primaryLocationLineHash`, which uses only the line
  and the rule id. SARIF's `primaryLocationFingerprint` includes the title, but
  GitHub does not match on it.
- **Severity can change in any release**, and the CHANGELOG lists each change.
  A severity change can move a finding across your `--fail-on` threshold.
- **A rule can report without gating.** A rule in `NOT_GATING`
  (`agent_audit_kit/rules/gating.py`) reports its findings but fails no build
  until its precision is published.

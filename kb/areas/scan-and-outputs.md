---
owners: [sattyamjjain]
last_verified: 2026-12-20
---
# Scan and outputs

`aak scan` and everything it writes: the exit code a CI job sees, the ways a team accepts a finding
(comments, waivers, a baseline), the org policy a platform team lays over a repository, and the
report formats other tools read (JSON, SARIF, compact, JUnit, GitLab SAST, CSV, HTML, the compliance,
OWASP and PDF reports, evidence bundles) plus the score. Sattyam Jain (owner) set the defaults; most
contracts were fixed during the completeness build of 6 to 7 Dec 2026, shipped in 0.7.0.

The scan's stage order is in the root `CLAUDE.md` (Data flow). Module detail is in
`agent_audit_kit/CLAUDE.md` (Output formatters, One finding on every surface, Config keys, One
framework table). This page holds the rulings and traps.

## The exit code

- Since 0.7.0, `aak scan` exits 1 on any CRITICAL finding no comment, waiver or baseline accepts,
  with no `--fail-on` given. Before, the default was `none`, so a scan with four CRITICAL findings
  passed CI ([why](../decisions/2026-12-06-scan-fails-on-critical-by-default.md)).
- A run that failed only on the default ends its FAILED block with a line naming the default and
  `--fail-on none`. Keep that line: it is the migration note.
- Each surface has its own default, on purpose. `aak scan` and `check-file`: CRITICAL. `--ci`, the
  GitHub Action, the GitLab template and the pre-commit hooks: HIGH. The config gate: HIGH
  ([integrations](integrations.md)).
- A scan that read no agent file prints a notice instead of a green "No findings", in every format.
  The exit code does not change ([why](../decisions/2026-12-06-empty-scan-prints-a-notice.md)).
- Held rules and custom rules with `gating: false` report but never fail the gate. They are listed
  under "Reported, not gating" ([rule-registry](rule-registry.md)).
- The default floor is `--severity low`, so INFO findings are hidden in a default scan.
- `--machine` and `--stdin` refuse each other with a message.

## Accepting a finding

Three ways, one stage, applied before the advisory tier, the score and the gate.

- An `aak-ignore: RULE-ID reason` comment on or above the line. It cannot silence a rule that judges
  text an agent reads, or a malicious-feed rule: those take only a config waiver or the baseline
  ([why](../decisions/2026-12-06-inline-ignore-cannot-silence-agent-read-text.md)). The list is
  `suppression/policy.CONTENT_RULE_IDS`; a test reads every rule id in `CONTENT_MODULES` and fails on
  one missing. AAK-POISON-007 was missed once and two tests stayed red until a stack fix.
- A waiver in `.agent-audit-kit.yml` with rule, reason, owner and `expires`. A waiver past its date
  reopens the finding. AAK warns when `expires` is more than 365 days out
  ([why](../decisions/2026-12-06-every-waiver-has-an-expiry.md)).
- A baseline (`--create-baseline FILE`, then `--baseline` or `baseline:`), matched by fingerprint.
  `--create-baseline` writes advisory-tier findings too and exits 0. An entry may carry a hand-written
  `reason`, which becomes the justification; entries without one draw a note, never a failure, and
  re-creating the file keeps the reasons of entries still found
  ([why](../decisions/2026-12-20-baseline-entries-carry-a-reason.md)).
- An INCOMPLETE finding (a scanner crash, a refused file) is never suppressible by anything.
- SARIF from the CLI keeps suppressed results with `suppressions[]`. The Action omits them by default
  (`sarif-suppressed: omit`), because GitHub code scanning ignores that field and would open alerts
  ([why](../decisions/2026-12-06-cli-sarif-keeps-suppressed-action-omits.md)).

## Fingerprints and alert identity

- `sarif/fingerprints.py` is the only fingerprint code. One changed byte there re-keys every
  code-scanning alert every user has; `tests/test_fingerprints.py` keeps a copy of the old functions
  ([why](../decisions/2026-12-06-one-fingerprint-implementation.md)).
- GitHub matches alerts on `partialFingerprints.primaryLocationLineHash` (the flagged line's content
  plus the rule id). It ignores `primaryLocationFingerprint`.
- So editing a title, description or remediation re-keys nothing. A rule-id rename, or a change to
  the flagged line, does. The 0.6.13 CHANGELOG claimed the opposite; #860 corrected it. Read both
  builders before saying anything about alert churn.
- `aak diff` keys on rule id, file, start line and fingerprint, unlike `--baseline`. A baseline SARIF
  taken before findings had line numbers shows each such finding as both new and resolved.
- Finding order is deterministic across hash seeds since #1043. On older branches, pin
  `PYTHONHASHSEED` or compare sorted.

## What a scanned repository may not decide

The repository being scanned is untrusted input. Its config cannot choose where a scan writes, what it
starts or connects to, or that its findings are ignored.

- `-o`/`output`, `--probe-tls`, every `--live*`, `--yes`, `--org-policy`, `--allow-policy-fetch`,
  `--require-policy-sha256`, `--extra-report`, `--airlock-policy-out`, `--no-suppressions` and
  `--create-baseline` are command-line or environment only. In a config file they are ignored with a warning
  ([why](../decisions/2026-12-06-scanned-repo-cannot-choose-output-or-network.md)).
- Every new network flag is command-line only. `verify-secrets` and `llm-scan` may also be turned on by
  the `defaults` of an org policy the operator names (`--org-policy`, `AAK_ORG_POLICY`), never by a
  repository's config or a policy its `extends` names
  ([why](../decisions/2026-12-28-scanned-repo-cannot-turn-on-verify-secrets-or-llm-scan.md)).
- Under `--diff`, a change that loosens the scan's own config gets a `config-loosened` notice. It is a
  warning and gates nothing: an org policy's floor is what holds a setting. A full scan has no older
  version to compare with, so it says nothing, the GitHub Action included.
- `aak notify` reads its sinks and credentials only from the operator's own config under `AAK_HOME`,
  never from a `.aak-notify.yaml` in the scanned folder
  ([why](../decisions/2026-12-06-notify-destinations-set-by-operator.md)).
- A custom rule file, a nested config and an `extends` path resolve inside the project.
- Git in the scanned directory runs only through `agent_audit_kit/_safe_git.py`: reads fetch
  nothing and turn off fsmonitor, hooks, filters, external diff and textconv drivers and submodule status; `--auto-pr`'s
  checkout, add, commit and push keep the repository's filters and hooks
  ([why](../decisions/2026-12-18-auto-pr-writes-keep-repository-filters-and-hooks.md)).
- A new command that writes a file a user names calls `_output_file.write_output` (or
  `commands/_common.write_report`) and passes the project it read, never `Path.write_text`: inside the
  project or the current directory only a regular file or a new one is written.
- A program AAK starts by name (git, gh, a `--live` server's command) starts from the absolute path
  `agent_audit_kit/_programs.find_program` finds in PATH's absolute entries, never from its bare
  name; taskkill starts from the Windows system folder. `tests/test_programs.py` fails on a
  `subprocess` call whose program is a literal name.
- `tests/test_runs_nothing.py` proves all of this for the command lines in `COVERED` in
  `scripts/runs_nothing.py`. It plants a hostile repository (git payloads, Python start-up files,
  npm scripts, shims, assistant hooks), runs each command under an audit hook, and fails on any
  process but git with `_safe_git`'s exact options and environment (the `GIT_*` tables there), any
  network event, any code run or imported from the tree, and any marker file. A command that may
  run git lists its subcommands in its `COVERED` row. A new way to start a program needs a
  `PROCESS_USES` row, and a new importer of such a module must be named in that row's `callers`, or
  the test fails. After any change to those tables, run `make runs-nothing-page`: they are what
  `docs/trust/what-runs.md` publishes.

## Org policy

- A policy sets floors a repository cannot loosen. Only `--org-policy` and `AAK_ORG_POLICY` fully hold
  that promise; a repository can delete its own `extends`, so CI that needs the guarantee passes
  `--require-policy-sha256`.
- A URL source needs a `#sha256=` pin. It is fetched only under `--allow-policy-fetch`, over TLS 1.2
  or later, then cached by hash.
- Only `aak scan` fetches. Every other path reads `AAK_ORG_POLICY` or `extends` and never downloads.
  The config-gate hooks keep their own `fail-on`; the policy floor does not tighten them. Built so,
  awaiting Sattyam's confirmation ([why](../decisions/2026-12-07-only-scan-fetches-an-org-policy.md)).
- A waiver floor is `{max-days, forbid-rules}`. There is no `require-owner`: every waiver already
  needs an owner.

## Every report agrees with `aak scan`

Score and badge, notify, report, evidence, check-file, `scan --stdin`, the language server, the MCP
server's tools, the gate's notes and the session summary all apply the same suppressions, advisory
tier, org policy, severity overrides and root config lists as `aak scan`
([why](../decisions/2026-12-07-every-report-path-agrees-with-scan.md)). Before, `aak score` and
`aak scan --score` disagreed, which reads as a bug. The gate still decides on every finding, so its
denials did not change. A new report path goes through one of the two doors named in
`agent_audit_kit/CLAUDE.md`; `tests/test_root_config_everywhere.py` checks them.

## Output contracts

- Every AAK-defined document carries `schemaVersion: "<name>-v<N>"` as a string, never an integer, with
  a schema in `schema/`. External formats, the pin file (`"v": 2`) and the rule bundle are exempt
  ([why](../decisions/2026-12-06-versioned-output-documents.md)).
- The JSON report only grows within v1. A PR adding a key edits `schema/scan-report-v1.schema.json` in
  the same change. Taxonomy keys are flat (`atlasReferences`, `owaspLlmReferences`), never nested.
- JSON keys are camelCase and are the VS Code extension's input (`tests/test_vscode_json_contract.py`).
- `dataFeeds` (which copy of each offline feed was read, its age, whether stale) is in JSON and SARIF
  since #1268. Before, JSON had none, though the docstring said otherwise.
- SARIF: GitHub rejects a rule with more than 20 tags. `SARIF_MAX_TAGS` drops CVE tags first; five rules
  broke uploads before #57. Split runs use `automationDetails.id = "agent-audit-kit/<scope>/"` so the
  category GitHub keys on does not change.
- Credentials are masked in evidence on every output (`redaction.py`, #980). Six rules copied secrets
  into JSON, SARIF and alerts in every release from 0.2.0 to 0.6.20; AAK's own advisory
  GHSA-5c69-frmp-5p7h records it.
- CSV cells are guarded against formula injection. The HTML report is one file under a CSP that blocks
  every fetch and script, and shows only a local policy path's file name.
- The agent-airlock starter policy (`--airlock-policy-out`) is agent-airlock's own `policy_v1` TOML, an
  external format: it carries no `schemaVersion`, and any key agent-airlock does not know makes the file
  fail to load. It only denies ([integrations](integrations.md#agent-airlock-starter-policy)).
- The PDF needs the `pdf` extra. An explicit `--format pdf` without it exits 2 with the install hint.
- An evidence bundle's `auditor-index.md` sorts it by the five records auditors ask for and says what
  no file can show. It reads no clock and no path, so the bundle stays byte-identical under one
  `SOURCE_DATE_EPOCH`; the manifest's `auditorIndex` was added within evidence-v1, as an optional key
  ([why](../decisions/2026-12-06-versioned-output-documents.md)).
- The CBOM (`aak sbom --format cbom`) is CycloneDX 1.7 only. It never writes key bytes or PEM text. Its
  serial number is a uuid5 over the content, because CycloneDX reads the same serial as the same BOM.
  Output is byte-identical across runs and hash seeds.
- The console tip prints `uses: sattyamjjain/agent-audit-kit@v<running version>`. The repo has no `v1`
  tag, and the old `@v1` tip broke every copied workflow.

## Score and compliance reports

- `aak score` is 100 minus 20 per CRITICAL, 10 per HIGH, 5 per MEDIUM and 2 per LOW, with A at 90, B at
  75, C at 60 and D at 40. It counts every raw finding, test paths included, so on real repositories the
  grade says little (21 of 24 graded F in the Glama study).
- The MCP Security Index grades at 80, 70 and 60. Sattyam kept both scales
  ([why](../decisions/2026-12-10-keep-both-grade-scales.md)).
- `aak scan --compliance` and `aak report --framework` read one table, `output/frameworks.FRAMEWORKS`.
  An unknown framework exits 2. The merge regrouped some PDF sections, noted in the CHANGELOG for
  auditors ([why](../decisions/2026-12-06-one-compliance-framework-table.md)).
- A framework row maps only controls a rule really checks. RBI MRM para 54 is left unmapped, because a
  row built from loosely related rules would look clean on a project whose gap no listed rule reads
  ([why](../decisions/2026-12-11-rbi-para-54-left-unmapped.md)).
- A control none of whose mapped rules had a file to read is NOT ASSESSED, never NO FINDING, and
  "Controls with no finding" does not count it ([why](../decisions/2026-12-28-unread-control-is-not-assessed.md)). The answer
  leans that way: a rule no scanner module names in its own code counts as not judged unless it
  reported. A framework with a `Scope` (`nist-800-53`, `nist-800-171`)
  says above its controls, in the console, text and PDF reports, how many controls of the whole list
  it maps and that the rest are not judged, and its "Controls with no finding" line says the same.
- `nist-800-53` maps controls of the FedRAMP Rev. 5 Moderate baseline and `nist-800-171` the
  requirements of NIST SP 800-171 Rev. 2 (CMMC Level 2, DFARS 252.204-7012). The figures are counted
  from the lists in `output/federal_baselines.py`, which say where each came from; each 800-171 row
  reads the same rules as the 800-53 control NIST's Appendix D pairs it with. A row may name a
  `RULE_SETS` entry (every version pin, every taint rule but AAK-TAINT-008) instead of listing ids.
  Rev. 2 stays until a rule names Rev. 3; SC-13 and 3.5.10 are left out on purpose
  ([why](../decisions/2026-12-20-federal-compliance-frameworks.md)).
- A regulator's text is quoted verbatim from its page (title, date, para, URL) in the rule text and the
  framework's `source` block. If the page refuses an automated fetch, say so; never paraphrase from
  memory. The exception is CERT-In's AI Security Auditing Guidelines (`cert-in-ai-audit-2026`): no
  licence, so rows cite section numbers and name controls in AAK's own words
  ([why](../decisions/2026-12-19-cert-in-text-never-quoted.md)).
- A clause no file can evidence goes in the framework's `not_evidenced`, printed apart, never as NO FINDING
  and not in "Controls with no finding"; it is never made a control
  ([why](../decisions/2026-12-19-clauses-a-scan-cannot-evidence-listed-apart.md)).
- `cert-in-ai-audit-2026`'s s.9.7 rows read the rule lists of `output/auditor_index.py`, so the
  framework report and the evidence bundle's `auditor-index.md` cannot disagree on a record.
- A law's or standard's row carries the number and heading its official text gives, the pack's `source`
  says whom it binds, from when and when the text was last read, and only findings that bear on the duty
  sit under it. Everything else is Unmapped. A row says NO FINDING, never PASS or met
  ([why](../decisions/2026-12-29-legal-rows-follow-the-official-text.md)).
- A new framework moves the guarded framework count and the GitHub About text
  ([counts-and-generated-pages](counts-and-generated-pages.md)).

## Commands, flags and docs

- `cli.py` stays under 1,300 lines (`tests/test_cli_scan_extraction.py`). A command body lives in
  `commands/`; one that grows past 10 lines moves out first.
- A new command, flag, key or output field also needs: its `--help` section (`commands/_help.py`),
  `EXPECTED_PARAMS`, a row in `scripts/network_surfaces.py`, the config-key or env-var registry, the
  JSON schema, `docs/reference/sarif.md` for a SARIF property, and the pinned tuples in
  `tests/test_public_api.py`.
- Whether a flag was given is asked of Click, never guessed from its default. `aak check-file` still
  compares `--severity` with `"low"`, so a config `severity` beats an explicit `--severity low` there.
- `docs/cli.md` is generated and checked in CI. The generator must render the same bytes under Click
  8.1 to 8.5; Click 8.5 once printed `Sentinel.UNSET` for options without defaults.
- `--profile` is an alias of `--preset`, and `mcp-2026-07-28` is the only MCP revision profile. Do not
  repeat the public description of per-revision profiles and a three-revision diff: they do not exist.
  The profile runs every rule AAK has for that revision; the readiness report measures only
  AAK-OAUTH-006 to -008 ([why](../decisions/2026-12-19-mcp-2026-07-28-profile-runs-the-revisions-rules.md)).

## If you are changing this

- Never change a byte of fingerprint output without a plan for every user's alerts.
- A new config key decides `repo_settable` first. Anything that writes, connects, starts a process or
  hides findings is command-line only.
- A new report path must go through `_policy_scan` or `configured_check`, or it will disagree with
  `aak scan`.
- A JSON field is never removed or renamed within v1. A breaking change is a new schema version.
- Ask Sattyam before: changing a default `fail-on`, letting a config key turn on network use, or adding
  a compliance framework.

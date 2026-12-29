---
owners: [sattyamjjain]
last_verified: 2026-12-12
---
# Rule registry

A rule is what a user sees: an id, a title, a severity, a description, a remediation and a
limitation. The registry (`agent_audit_kit/rules/builtin.py`) is a public API. Each id is a SARIF
`ruleId`, a GitHub code-scanning alert key, a help page and a row in `rules.json`. Auditors read the
text, and tests pin sentences of it. Sattyam Jain (owner) decides ids, severities and what may fail a
build; lead sessions propose and record.

How to add a rule mechanically is in `agent_audit_kit/CLAUDE.md` (Rule registry, OWASP, Schema-4
taxonomies) and `agent_audit_kit/scanners/CLAUDE.md`. This page holds the rulings behind that code.
CVE pin rows (ranges, joins, the ledger) are on [cve-dispositions](cve-dispositions.md); feed-driven
severity (KEV, CVSS bands) is on [advisory-feeds](advisory-feeds.md).

## Ids are forever

- An id is never reused. A retired id moves to `RETIRED_RULE_IDS`, `_r()` refuses it, and its help
  page stays where old alerts point.
- A wrong new id must be renamed before merge, because after release it can never change.
- Gaps are harmless. AAK-AGENT-TRUST-012 shipped with 005 to 011 unused, flagged to Sattyam before
  merge ([why](../decisions/2026-12-02-agent-trust-012-id-gap-kept.md)).
- Renaming a finding's id closes every GitHub alert under the old id and opens new ones. Editing a
  title, description or remediation re-keys nothing: alerts match on the flagged line plus the rule id
  (see [scan-and-outputs](scan-and-outputs.md)).
- Never pick an id under a prefix `output/coverage_map.py` reserves (`AAK-MCP-META`, `AAK-MCP-APPS`,
  `AAK-TASKS`, `AAK-MCP-SCHEMA`). Such an id marks a reserved MCP surface as covered and makes
  `docs/coverage.json` claim coverage AAK lacks. Rename the rule; never edit the table
  ([why](../decisions/2026-12-04-rule-ids-avoid-reserved-coverage-prefixes.md)).
- An id carries an `MCP` segment only when the flaw is on the MCP surface. A product's own shell tool
  or agent-to-agent endpoint gets `AAK-<PRODUCT>-...` (Chatchat, AgentScope, Langflow's A2A endpoint,
  AutoGPT) ([why](../decisions/2026-10-20-non-mcp-surface-ids-drop-mcp.md)). One exception stands: the
  aiui pin was renamed to `AAK-MCP-AIUI-...` on 2 Dec because pin-table rows use that prefix (as the
  litellm and praisonai rows do). Which convention governs a pin for a product with no MCP server is an
  open question.
- A GHSA with no CVE gets a descriptive id (`AAK-MCP-PGEDGE-PLPERL-001`), not a number.

## One title per rule

Every finding carries its rule's registry title. Only severity may differ per finding
(`tests/test_findings_match_registry.py`). So:

- Scope goes in the evidence, never in the title. TRUST-002's title became "... in Claude Code
  settings", and the evidence says user, project or project-local settings
  ([why](../decisions/2026-12-02-registry-titles-are-scope-neutral.md)).
- When a case would make the title false, it needs its own id. The `permissions.ask` finding left
  AAK-HOOK-FAILOPEN-001 because no hook existed in that case
  ([why](../decisions/2026-12-02-ask-bypass-finding-gets-its-own-id.md)). A missing Python hook script
  fails closed, so it became AAK-HOOK-MISSING-BLOCKS-001
  ([why](../decisions/2026-12-03-missing-python-hook-is-low.md)).
- A title states a bound in words ("below 1.2.0"), never `<` (`tests/test_rule_titles.py`).

## Severity

Severity says what the setting does to a user today, not what the file intends.

- A rule that alone fails most real files at low precision drops a level. AAK-HOOK-004 went to LOW
  after failing 121 of 159 real settings files
  ([why](../decisions/2026-10-15-hook-004-lowered-to-low.md)).
- A missing safeguard that grants nothing by itself does not fail a default gate. AAK-TRUST-004 (allow
  entries with no deny list) is MEDIUM, as AAK-TRUST-006 is on the same file
  ([why](../decisions/2026-12-28-trust-004-no-deny-list-is-medium.md)).
- A command a skill tells the agent to run is HIGH; one the client runs by itself is CRITICAL.
  AAK-SKILL-001 is HIGH, and CRITICAL for a command in Claude Code's dynamic context injection,
  which runs when the skill is invoked with no prompt
  ([why](../decisions/2026-12-25-skill-001-high-injection-critical.md)).
- One fact, one severity. AAK-SUPPLY-001 is MEDIUM, and AAK-MCP-007 stands down on the same launch
  ([why](../decisions/2026-10-15-supply-001-medium-and-mcp-007-stands-down.md)).
- A finding that cannot show what its title claims reports one level lower. An AAK-TAINT-001 pattern finding
  is HIGH: only the data-flow arm shows a tool's input reaching the shell
  ([why](../decisions/2026-12-25-taint-001-pattern-findings-report-high.md)).
- A setting the client now ignores reports one level lower. A project-level `bypassPermissions` is
  MEDIUM under AAK-AGENT-TRUST-003, since Claude Code ignores it outside user settings from v2.1.257.
  The user's own file stays HIGH ([why](../decisions/2026-12-06-project-bypass-permissions-medium.md)).
- The exception: AAK-TRUST-009's project arm stays CRITICAL as Sattyam ordered, though Codex 0.129.0
  and later ignore provider keys in a project config. Claude recommended HIGH; he has not answered
  ([why](../decisions/2026-11-07-trust-009-project-arm-stays-critical.md)).
- A secret or personal number in a test or fixture file reports one level lower, its evidence saying
  so (`scanners/_test_paths.py`, every AAK-SECRET-* and AAK-INDIA-PII-* rule but AAK-SECRET-006 and
  -011). It is lowered, never dropped, since a test file can hold a real key, and a key
  `--verify-secrets` confirms live is CRITICAL wherever it sits. Whether scanners should skip test
  paths is still open ([scanners](scanners.md)).
- When client docs contradict each other, report at full severity and write the doubt into the
  limitation or evidence. Never go silent (Amp workspace servers, Cursor's project
  `permissions.json`) ([why](../decisions/2026-12-06-report-and-state-uncertainty-when-client-docs-disagree.md)).
- Report-only rules are INFO, not held. INFO never fails a build. A default scan shows LOW and up, so
  compare self-scans with `--severity info` to see them
  ([why](../decisions/2026-12-05-report-only-rules-are-info.md)).
- No rule compares against today's date. Version thresholds live in a data file updated when a
  release lands (`data/pq_tls_defaults.json`)
  ([why](../decisions/2026-12-05-no-calendar-logic-in-rules.md)).
- A scanner that changes a severity must list its module and the allowed level in the override tables
  of `tests/test_findings_match_registry.py`. A rule registered at one level and lowered on the
  finding needs those rows too.

## Reported but not failing a build

Four separate mechanisms. Do not mix them up.

| Mechanism | Where | Effect |
|---|---|---|
| Held (`NOT_GATING`) | `rules/gating.py` `HELD`, a reason per rule | Full severity, skipped by `--fail-on`, `--ci` and `aak diff --fail-on-new`, listed under "Reported, not gating" |
| Measuring | `gating.MEASURING` | AAK-AGENT-001 to -006 report at INFO on scoped rule, command and agent files |
| Advisory tier | `rules/tiers.py` `ADVISORY` | Hidden from reports unless `--include-advisory`, counted in neither score nor `--fail-on`; severity unchanged |
| INFO severity | the registry | Never fails a build; hidden below the default floor |

Held rules, and why:
- Instruction-file rules (AAK-AGENT-001, -003, -006, -TRUST-012) report but do not gate until
  `benchmarks/false_positive/RESULTS.md` states their precision. Sattyam's 25 Sep 2026 post promised
  that slice first, yet from 0.6.8 to 0.6.36 they failed `--ci`
  ([why](../decisions/2026-11-14-instruction-file-rules-report-but-do-not-gate.md)).
- Rules that judge free text an agent reads join the same hold when added: AAK-POISON-007 and -008,
  AAK-AST05-001, AAK-AST03-001/-002, and the RBI rules AAK-CUSTOMER-AI-001/-002. The RBI rules are
  held, not in the advisory tier.
- Zero findings on the benign slice is not a precision number. It measures false positives only, so
  AAK-AGENT-TRUST-012 stayed held after 0 findings on 1,422 files.
- AAK-PERM-ASK-BYPASS-001 gates, though one arm reads `CLAUDE.md` and `README.md`. It failed builds
  under its old id, and holding it would change what those builds do. Holding it is an open question.
- Code-flow rules for a language new to data flow are held, and so is AAK-SETTINGS-HELPER-002
  ([why](../decisions/2026-12-06-precision-bars-before-a-held-rule-gates.md)). HELPER-002 now has an
  AI-rated number, 0 of 1, below its 80% bar, so its hold reason says it waits on a fix and a re-measure
  ([why](../decisions/2026-12-20-ai-rated-verdicts-on-two-blind-sheets.md)).
- AAK-MCP-003 was held when the real-configs study measured it below its 80% bar on AI-rated verdicts
  ([why](../decisions/2026-12-20-aak-mcp-003-held-below-its-real-config-bar.md)). It no longer reads an
  `AWS_` name alone, a whole `%VAR%` value or a path under a `_PATH`, `_FILE` or `_DIR` name, and
  re-measured on the same sample it is 13 of 15, tuned on the rated sample, not held out. It stays held:
  a held rule leaves `HELD` only on a measurement of its fix on a sample it was not tuned on
  ([why](../decisions/2026-12-20-aak-mcp-003-narrowed-stays-held.md)).
- A data-flow arm that replaces a regex arm which already gated keeps gating (TypeScript, Rust).
  Sattyam may hold them ([why](../decisions/2026-12-06-ts-and-rust-data-flow-arms-gate.md)).
- Plain pattern and syntax-tree rules for a new spec (the MCP auth 2026 rules) gate. Holding them would
  need a new hold reason.
- No rule ships for an MCP SEP before it is Final. A draft is tracked on
  `docs/spec/mcp-2027-03-30.md` until then
  ([why](../decisions/2026-12-19-no-rule-for-a-sep-before-it-is-final.md)).
- `tests/test_gating.py` fails when a new HIGH or CRITICAL rule in `scanners/agent_config.py` is not
  held, and when a hold and its RESULTS.md page disagree.
- SARIF's `precision` comes only from a rule's own published count: 10 or more adjudicated findings,
  `high` at 80% or more, `low` below, nothing otherwise, and never `high` while the rule is held
  (`rules/precision.py`). Most rules claim none
  ([why](../decisions/2026-12-20-sarif-precision-only-from-a-measured-count.md)).

The bars to leave the hold were set before any verdict, so they cannot move after results:
- instruction-file and settings families: point precision of at least 80%, ambiguous verdicts counted
  against, a Wilson interval printed but not deciding;
- code-flow arms: 30 or more adjudicated findings with a Wilson lower bound of at least 60%.

Status on 2026-12-12: the blind verdict sheets are with Sattyam. Nothing leaves `HELD`, and the INFO
cap on scoped files stays, until they come back. Publish the number and empty the set in the same
change.

The advisory tier holds AAK-MCP-ATTEST-001. A rule joins only if it fires on at least 80% of the State
of MCP configs, and never above MEDIUM, so the default and `--ci` gates never see a difference. How
the tier applies on every report is on [scan-and-outputs](scan-and-outputs.md).

## Taxonomies

- An OWASP reference names the risk the rule detects. In Oct 2026, 7 of the 10 MCP ids pointed at
  other risks and were remapped by meaning ([why](../decisions/2026-10-15-owasp-references-name-the-risk.md)).
  A borrowed id is worse than none: a rule no framework names gets a reviewed waiver in
  `rule_lint._FRAMEWORK_WAIVERS` instead.
- CVE pin rules map to MCP04 plus their flaw class. Non-MCP surfaces (hooks, skills, A2A, conftest)
  get no MCP id.
- ATLAS, OWASP LLM, CoSAI, NIST AI 600-1 and MAESTRO ids are derived, not hand-written, and ship
  labelled "derived". "Reviewed" means a person checked that rule and field; `REVIEWED` is empty
  today ([why](../decisions/2026-12-06-taxonomy-mappings-labelled-derived.md)).
- AICM v1.1 changed controls. Each retagged rule's reason is in `output/taxonomies.AICM_RETAGGED_FOR_V1_1`.
- A new rule gets its compliance and AICM rows next to its nearest sibling's.
- A new OWASP Agentic tag on any rule rewrites README and the OWASP coverage page through a test. That
  failure is expected until you regenerate ([counts-and-generated-pages](counts-and-generated-pages.md)).
- A KEV listing date goes in `incident_references` (`CISA-KEV-2026-11-18-LITELLM`), never
  `cve_references`, which OpenVEX and the coverage map read as CVE ids
  ([why](../decisions/2026-11-11-non-cve-ids-in-incident-references.md)). Incident references use the
  house id form (`ARXIV-2611.19764`), never a URL. Feed-driven rules use the advisory ids themselves.

## Rule text

- A new rule needs a test that makes it fire and a test function that names it beside an absence
  assertion (`not in`, `== []`). `tests/test_every_rule_is_tested.py` reads the tests as text and
  fails without both. The older rules it finds no quiet test for are listed there, and that list
  only shrinks.
- Every rule's limitation says what it reads and where it stops. Each stated limit has a fixture pair
  under `tests/fixtures/limitations/<RULE>/{positive,blind_spot}`. A detection change that now fires
  on a `blind_spot` fixture breaks `test_limitation_is_proven`: take that limit out of the text.
- A cap or bound added for speed is a narrowing. Name it in the limitation, with a test pinning both
  sides of the bound.
- Rule prose is an API. Tests in unrelated files pin exact sentences and their position. Pin
  limitations must end with the manifest-cap sentence ("A lockfile over 32 MiB is not read."). Before
  editing text in `builtin.py`, grep `tests/` for `limitations.endswith`, `==`, `.startswith(` and
  `in get_rule(` over the ids you touch, then run the full suite (#1057 went red on every CI job).
- A CVE named in a title or description must be in that rule's `cve_references` (`aak rule lint`,
  run by pytest). Another rule whose id embeds a CVE is named in words ("the MCPHub version pin").
  In `docs/rules/<ID>.md`, CVE ids may appear only after the first `## Related` or `## See also`
  heading (`scripts/backfill_cve_property.py`, run by pytest).
- After any text edit, rerun `PYTHONPATH=. python scripts/sync_rule_count.py --regenerate`. The count
  check compares counts only, so a stale `rules.json` passes CI and the bot commits it after merge
  (#1270).
- Pin limitations say "the MCP configs AAK-SUPPLY-001 reads". Never say `.cursor/mcp.json` or
  `.vscode/mcp.json` is unread: every scanner reads every MCP config location since #1294.
- A remediation names only keys a client really reads (`tests/test_remediation_keys_are_real.py`).
  Keep keys in inline backticks; a quoted `"key":` or a fenced `key: value` line is read as a key to
  honour.
- No remediation recommends a date-based version for an `@modelcontextprotocol/server-*` package
  ([why](../decisions/2026-11-07-no-date-based-reference-server-pins.md)).
- Where no fix exists, the remediation is network, auth or removing the tool, never "upgrade".
- Regulatory rules carry no conclusion words ("compliant", "conforms", "certified"); tests hold the
  ADMT, Art. 50 and customer-AI rules to it. A regulator's text is cited verbatim from its page.
- Credit an outside reporter by name with a link to their issue. Never gender anyone
  ([why](../decisions/2026-09-27-credit-outside-reporters-by-name.md)).
- Cite a standard only where its source was read. Re-verify fast-moving facts before quoting them.
- A measured count in a docstring is never said to change without re-measuring.
- Evidence that names a key literally avoids the `name: value` shape: the redactor masks
  `<word>-token: value`. Write "the `id-token` permission set to `write`".

## Detection rules and version pins

The rule total is always shown with its split ([counts](counts-and-generated-pages.md)), and
`agent_audit_kit/rules/pins.py` says which side a rule is on. A per-CVE version pin is a rule with
an arm that reports a declared, locked or installed release of a named product inside the affected
range of the CVE records it cites, and needs nothing else from the project to fire. That is every
rule a pin-table row emits (`mcp_cve_pins_2026_07._PINS` and `_REPO_PINS`,
`container_image_pins._PINS`, `jvm_mcp_sdk_pins._PINS`, read from the tables), plus the
hand-coded version checks in `HAND_CODED_PINS`. Everything else is a detection rule.

- A rule with a version arm and a code arm counts as a pin. A detection rule can never fire on a
  version alone; the pins number is the one that leans high.
- The id is not the test. A `-CVE-` id can be a code check (the CrewAI rules), and a pin can
  have no CVE in its id (AAK-DORIS-001).
- Feed rules (AAK-KNOWN-VULN-*) match whatever advisory the feed holds and cite no record of their
  own, so they are detection rules. The runtime-advisory rules (AAK-RUNTIME-ADV-*) cite their
  records and fire on a version, so they are pins.
- A new version check written outside the tables goes in `HAND_CODED_PINS`.
  `tests/test_rule_split.py` fails on a rule that cites a CVE and reads like a version check until
  it is in that list or in `DETECTION_DESPITE_VERSION_WORDS` with its reason.

## If you are changing this

- Run the full suite after any `builtin.py` text edit, then regenerate `rules.json`. During the 6 Dec
  build, targeted test runs missed three real slips in a row.
- A new rule needs: a limitation with its fixture pair, an OWASP id by meaning (or a waiver), sibling
  compliance and AICM rows, a title in words, no reserved prefix, and a `HELD` entry if it judges
  free text at HIGH or above.
- Rewording a rule's evidence can stop an engine stand-down pass matching
  (`agent_audit_kit/scanners/CLAUDE.md`, stand-down passes).
- AAK-HOOK-007's threshold is tied to AAK's own plugin ([integrations](integrations.md)).
- Ask Sattyam before: changing a published rule's severity, taking a rule out of `HELD`, renaming a
  shipped id, or changing AAK-MCP-001 (a published report headline rests on it). AAK-MCP-001 counts
  a recognised credential header or an entry's own OAuth setup as a declared scheme
  ([why](../decisions/2026-12-20-mcp-001-counts-an-entrys-own-oauth-setup.md)). It is INFO from the
  config alone; `live/findings.raise_anonymous_no_auth` raises it to CRITICAL for a declaration that
  `aak scan --live` listed with no credential sent, the one severity override outside `scanners/`
  (`tests/test_findings_match_registry.py`). Nineteen out-of-scope CVE rows in `CHANGELOG.cves.md`
  name it as the rule covering a reachable server, so that coverage is INFO without `--live`.
- Changing a rule can move published benchmark numbers ([benchmarks-and-research](benchmarks-and-research.md)).

# Module: agent_audit_kit

<!-- AUTO-MANAGED: module-description -->
## Purpose

The package around the detectors: the Click CLI and its command bodies, the engine, the rule registry, the writers that change a user's project, the offline data feeds and the report formatters. `scanners/` has its own CLAUDE.md. The root CLAUDE.md has the scan's data flow, the scanner contract and the repo-wide conventions; this file has the per-module detail.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Module Architecture

```
agent_audit_kit/
  cli.py               # Flat @cli.command entries, the @cli.group entries (corpus, pipelock), and `scan`, `check-file`, `discover`, `inspect-ide`, `install-precommit`, `update`, `sbom`, `proxy`, `kill` and `rule` attached via add_command; `--help` sections come from commands/_help.py
  commands/            # Command bodies split out of cli.py (issue #701): _common.py (SEVERITY_MAP, FAIL_ON_CHOICES, EXIT_* 0 pass / 1 findings / 2 error, config helpers, all re-exported by cli), scan.py (`scan` + `_run_scan`), install_precommit.py (`install-precommit`, writing through fix.py's inside-project writer, #1044), update.py (`update`: the vuln DB, then one pass over OSV's exports that rebuilds the malicious-release and advisory feeds, then NVD's CNA records into the advisory feed (`--nvd-days`, 0 skips), exit 2 on any failure), sbom.py (`sbom`: the CycloneDX 1.7 SBOM and AI-BOM, 1.6 or 1.5 with `--spec-version`, SPDX 2.3, and the 1.7-only CBOM from `output/cbom.py`), proxy.py (`proxy`, and `kill`, which signals only a PID the proxy's health endpoint confirms), rule.py (`rule show`, `list`, `lint`; text from rules/explain.py), check_file.py (`check-file`; `configured_check`, the config-applied check `run_check`, `scan --stdin --as` and the language server share), inspect_ide.py (`inspect-ide`); imports flow one way, cli → commands, never back
  filekinds.py         # The kind of one path (`classify`, `classify_absolute` for a user file and its project twin): client rows from surfaces.CLIENTS through `surfaces.FILEKIND_OF`, then `GENERIC_ROWS`; segment matching, linear in the path; stdlib and surfaces only, so hooks and the editor classify before the engine loads
  scanner_surfaces.py  # `SCANNER_SURFACES`, module -> the kinds it reads (`modules_for`); proposed by scripts/derive_scanner_surfaces.py, committed as literals, held by tests/test_scanner_surfaces.py; a new scanner adds its row
  fastpath.py          # `check_file` / `check_files`: the file (or content) and its context files in a temporary shadow root, only the kind's scanners through `engine.run_scan(only_modules=...)`, findings on the file kept; `CROSS_FILE` names the rules a one-file check does not run, or runs on the file alone (`partial`), each found by `derive_scanner_surfaces.py --parity --every-root` (docs/check-file.md); `find_project_root`
  rule_lint.py         # Rule-registry hygiene checks behind `aak rule lint`
  rules/               # builtin.py (the registry, Conventions below), gating.py (`HELD`, a reason per rule; `NOT_GATING` is its keys), explain.py (the text `aak rule show` and each rule's help page print), links.py (`help_uri`, the rule-page link SARIF, the JSON report and the console print)
  models.py            # Finding (rule_id, severity, category, evidence, remediation + OWASP MCP/Agentic/AST, CVE, Adversa, incident, AICM, and schema-4 ATLAS/LLM/CoSAI/NIST/MAESTRO refs) and ScanResult dataclasses; Severity, Category enums
  scoring/             # Penalty-based score (100 minus per-severity deductions, clamped to [0,100], mapped to a letter grade); aivss.py = AIVSS vector scoring
  discovery.py         # Agent platform discovery (AGENT_CONFIGS) and the machine-wide `discover-v1` inventory (`inventory`, schema/discover-v1.schema.json)
  rule_owners.py       # Which modules name a rule id in code: the rule pages' Scanner row and `aak scan --machine`'s rules-evaluated count
  pinning.py           # SHA-256 pins of MCP tool definitions behind `pin`/`verify`; scanners/pin_drift.py and watch.py reuse verify_pins
  verification.py      # `scan --verify-secrets` (network): probes Anthropic/OpenAI (AAK-SECRET-001/002) and GitHub/GitLab (008) with the key re-read from the file, never from the truncated evidence; AWS (003) and GCP (009) are reported, not checked
  fix.py, autofix/     # Auto-fix engine and per-rule strategies, and the project writers (Conventions below)
  autopr.py            # Draft-PR delivery for mechanical fixes via the `gh` CLI (never handles tokens)
  diff.py              # `scan --diff REF`: drops findings outside git-changed files (`aak diff` is sarif/diff.py)
  llm_scan.py          # Opt-in LLM analysis of tool descriptions (`scan --llm-scan`: Anthropic/OpenAI/Gemini APIs or local Ollama)
  vuln_db.py, malicious_feed.py, advisory_feed.py, nvd_feed.py   # CVE DB (`update`) and the offline feeds (Conventions below)
  advisories.py        # Private GHSAs for CRITICAL findings (`scan --advisories`)
  feeds/, watch.py     # The `watch-cve` poller (only `nvd` is live, behind `--online`); the `watch` pin-drift daemon
  coverage.py, bundle.py   # OX CVE manifest behind `aak coverage --source ox` (prisma-airs is translators/prisma_airs.py); rule-bundle export + optional sigstore verify
  sessions/            # Session transcript adapters (adapters.py)
  checks/, sanitizers/ # Runtime guards shipped to users, each paired with a rule (e.g. checks/economic_drift.py ↔ AAK-PROJECT-DEAL-DRIFT-001); not scanner helpers
  output/              # Report formatters, one module each (Conventions below); compact.py is `--format compact` (`compact-v1`), the short JSON an agent reads
  proxy/               # `aak proxy`, experimental: relays one HTTP (`--target`) or stdio (`--stdio -- CMD`) server's traffic unchanged, logs it, checks tools/list via `tool_poisoning.check_server_tools`
  mcp_wire/            # stdlib JSON-RPC, SSE, Streamable HTTP, stdio framing and process helpers for both proxies, `--live` and `mcp serve`
  ide/                 # The language server (`inspect-ide --serve`): lsp_diag.py checks each buffer through `configured_check` (no second detection path), framing.py reads LSP frames with caps, selectors.py derives the editors' file lists from filekinds (`make editor-surfaces` writes them into vscode-extension/ and editors/zed/)
  parity/ (runtime parity-check decorator), translators/ (Pipelock policy → AAK config; Prisma AIRS coverage map), integrations/ (notify sinks)
  presets/ (curated rule-id bundles), remediation/ (SARIF → PR-body hints), corpus/ (digest-pinned IPI/FHI payload refresh), sarif/ (baseline diff, fingerprints)
  data/                # Static data (vuln_db.json, the OX CVE manifest, AIVSS defaults, composition boundaries, toxic-flow pairs, payload corpora, Prisma AIRS maps, the startup-hook allowlist, and the bundled malicious-release feed, OSV advisory records and runtime-advisory table, each shadowed by a parseable `~/.agent-audit-kit/` copy, which `update` writes for the two OSV feeds)
```

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Module-Specific Conventions

- **Rule registry**: `rules/builtin.py` registers every rule through `_r()` into `RULES`. A retired id leaves `RULES` for `RETIRED_RULE_IDS` (a `RetiredRule` with title, last release, reason, replacement and the `covered_by` ids its page links), `_r()` refuses to register it again, and its help page stays where old alerts' helpUri points (#1024), so never reuse an id. A title states a bound in words ("below 1.2.0", never `< 1.2.0`: `tests/test_rule_titles.py`, #1250). `scanners/_helpers.make_finding(rule_id, ...)` pulls title/severity/category/remediation/references from the registry, so a scanner never copies rule metadata: `tests/test_findings_match_registry.py` fails on a hand-built `Finding(...)` in `scanners/` and on any finding its fixture scan (`SCAN_ROOTS`) emits whose fields differ from `RULES` (severity is the one field a scanner may change, through `dataclasses.replace`, and only in a module its `SEVERITY_OVERRIDE_MODULES` names, to a level `SEVERITY_OVERRIDE_RULES` lists for that rule). `rules/gating.py`'s `HELD` lists the rules that report but fail no build until a RESULTS.md states their precision: instruction-file rules (#1248) and code-flow rules for a language new to data flow (`benchmarks/taint_polyglot/RESULTS.md`).
- **OWASP and Adversa references**: rules cite OWASP's official ids (MCP Top 10 v0.1 `MCPnn:2025`, Agentic Version 2026 `ASInn`, Skills `ASTnn`), pinned by `tests/test_owasp_taxonomy_pins.py`. A reference names the risk the rule detects, never a slot in a local numbering, and non-MCP surfaces (hooks, skills, A2A) get no MCP id. Rules also carry AAK-defined `ADV-*` ids under an Adversa AI MCP Top 25 label, but the OWASP report counts only those `output/owasp_report.ADVERSA_TOP_25` lists, and nothing checks a rule's id against that table.
- **Schema-4 taxonomies**: no `_r()` call names an ATLAS, OWASP LLM, CoSAI, NIST AI 600-1 or MAESTRO id. `rules/taxonomy_map.py` sets them for every rule after the registry loads (by category, through the OWASP ids, then per-rule `EXPLICIT` rows) and records each field as `reviewed` only when its rule and field are in `REVIEWED`; everything else is `derived`, and the coverage pages print both counts. A new rule needs nothing unless its category default is wrong for it. A new AICM tag must be a v1.1 control in `output/taxonomies.CSA_AICM_TITLES`.
- **Project writers**: fix.py's `_write_inside_project` (refuses symlinks, FIFOs and targets outside the project) is the writer `aak pin` reuses (a recipe goes through `_write_fix`, which a dry run uses to record content for later recipes' reads, #1250), as do `pipelock import` and `aak report` for their default output (`.agent-audit-kit.yml`, the PDF; a named `-o` is written as given); `install-precommit` replaces its config whole through `_replace_inside_project` (new file + rename, same refusals) (#1039, #1044), and so does `aak integrate`, after `integrate/plan.py` has worked out every edit in memory (a refusal writes nothing).
- **Offline feeds**: the malicious-release feed (read by AAK-MALICIOUS-RELEASE-001/-002, AAK-MALICIOUS-EXTENSION-001 and AAK-SKILL-INSTALL-MALICIOUS-001) and the advisory feed (AAK-KNOWN-VULN-001 and -003) are both cached by `update` under ~/.agent-audit-kit/ from the same downloads, else bundled. Scans never fetch, but call either one stale past `malicious_feed.DEFAULT_MAX_FEED_AGE_DAYS` or `--max-feed-age`, and a stale one's WARNING goes to stderr where no console footer is. The advisory feed's `nvd` half is what nvd_feed.py converts from NVD's CNA records, mapped to a package only by packageURL, a PyPI or npm collectionURL, or a reviewed row of data/cna_package_map.json; its `launch` list, mapped by that file's reviewed launch rows, is what AAK-KNOWN-VULN-002 (`scanners/known_vulns_launch.py`) matches against what a project launches.
- **Output formatters**: the scan formatters (console, JSON, SARIF, OWASP, compliance, AICM, PDF, PR summary) take a `ScanResult`; SBOM starts from `project_root` (OpenVEX takes both), and `crosswalk` / `coverage_map` render registry-wide mappings with no scan. json_report.py's camelCase keys are the VS Code extension's input, pinned by tests/test_vscode_json_contract.py. Every rule's helpUri is its page, `<site>/docs/rules/<ID>/`, which the docs build generates (the root CLAUDE.md's docs/ entry).
- **One framework table**: `output/frameworks.FRAMEWORKS` is what `aak scan --compliance` (console) and `aak report --framework` (PDF/text) read; a control maps findings by ASI token, rule id or category, and both reports list the rest under `Unmapped`. Both `click.Choice` lists are built from its keys (scan adds `aicm`, routed to `output/aicm.py` as CSV; report adds `standards-crosswalk`, a static mapping, no scan). `check_counts.py` counts `FRAMEWORK_COUNT`, every kind but `conformance` (`mcp-2026-roadmap`). `compliance.FRAMEWORKS` is a legacy-shape view kept for one release.

<!-- END AUTO-MANAGED -->

<!-- MANUAL -->
## Notes

Add package-level notes here. This section is never auto-modified.

<!-- END MANUAL -->

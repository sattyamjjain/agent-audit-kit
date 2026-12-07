# CLI reference

Moved out of the README on 2026-09-12 so the front page stays scannable.
Nothing here was cut; it is the same content with a home of its own.

`aak` and `agent-audit-kit` are two names for the same program, and both are
installed. `aak` with no command runs `aak scan .`.

### Commands

`scripts/gen_cli_reference.py` writes these tables, one for each section of
`aak --help`, the `--compliance` values in [Scan flags](#scan-flags) and the
[option tables](#options-of-every-command) at the end of the page from the
commands themselves. `make cli-reference` rewrites them, and CI fails when the
page differs from the code. The Network column says when a command connects to
anything; run without the options it names, a command makes no connection. It
comes from `scripts/network_surfaces.py`, the same table
[Data handling](trust/data-handling.md) prints with each endpoint, what is sent
and which credential is read.

<!-- cli-commands:begin -->
#### Start here

| Command | What it does | Network |
|---|---|---|
| [`aak scan`](#scan-flags) | Scan a project for MCP agent security vulnerabilities. | Only with `--verify-secrets`, `--probe-tls`, `--llm-scan` (a local Ollama model stays on the machine), `--advisories`, `--live` (which also starts the stdio servers you approve), `--allow-policy-fetch` (an org policy URL not in the cache), or `AAK_FETCH_SERVER_CARD_URL` set; --machine and --include-user-config read local files only |
| [`aak check-file`](#aak-check-file) | Check one agent file, or content not yet written, in a fraction of a scan's time. | No (it never fetches the card `AAK_FETCH_SERVER_CARD_URL` names) |
| [`aak discover`](#aak-discover) | Discover AI agent configurations. | No (it reads local files only, the machine-wide inventory included) |
| [`aak rule show`](#aak-rule-show) | Explain a rule offline: what it detects, how to fix and suppress it, its limits. | No |
| [`aak rule list`](#aak-rule-list) | List the rules, filtered by category, severity, OWASP id, CVE, detection mode or text. | No |
| [`aak rule lint`](#aak-rule-lint) | Validate the RuleDefinition registry against AAK metadata invariants. | No |
| [`aak rule validate`](#aak-rule-validate) | Check custom rule files and name each rule's first problem as path:line: message. | No |
| [`aak rule test`](#aak-rule-test) | Run custom rules over the annotated samples in the X.test/ folder beside each X.yml. | No |

#### In your assistant

| Command | What it does | Network |
|---|---|---|
| [`aak mcp serve`](#aak-mcp-serve) | Answer MCP requests on stdin and stdout until stdin closes (offline, read-only by default). | No (it speaks MCP over stdin and stdout, starts no configured server and never fetches the card `AAK_FETCH_SERVER_CARD_URL` names) |
| [`aak mcp tools`](#aak-mcp-tools) | Print the tools `aak mcp serve` lists, without starting it. | No |
| [`aak hook`](#aak-hook) | Judge an agent's edit or command before the host runs it (an assistant's hook runs this). | No (it reads the hook input on stdin and the files it names, runs nothing a payload names and never fetches the card `AAK_FETCH_SERVER_CARD_URL` names; the session-start hook AAK writes runs `uvx` without `--offline`, which downloads the package once) |
| [`aak integrate`](#aak-integrate) | Write AgentAuditKit's MCP entry, config-gate hooks, skills or pointer into a project. | No (it writes project files; the MCP entry and the hooks it writes run `uvx`, which downloads the pinned package once) |
| [`aak vet`](#aak-vet) | Check a package, a launch command or a downloaded skill or server directory before installing it. | No (it reads the offline feeds, runs nothing it checks and never fetches the card `AAK_FETCH_SERVER_CARD_URL` names) |

#### Fix and track

| Command | What it does | Network |
|---|---|---|
| [`aak fix`](#aak-fix) | Auto-fix known security issues (safe fixes only unless --unsafe-fixes). | Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does |
| [`aak suggest`](#aak-suggest) | Generate per-finding remediation hints from a SARIF run. | Only with `--auto-pr`, which pushes a branch and opens a draft PR through `gh`; a scan for `--apply-trivial` or `--auto-pr` also reads `AAK_FETCH_SERVER_CARD_URL` |
| [`aak diff`](#aak-diff) | Diff two SARIF files: tag every result with newly_introduced / newly_resolved / still_present. | No |
| [`aak pin`](#aak-pin) | Pin current MCP tool definitions and server launches for rug pull detection. | Only with `--live`, which lists the configured MCP servers (stdio ones after your approval) |
| [`aak verify`](#aak-verify) | Verify MCP tool definitions and server launches against pinned hashes. | Only with `--live`, which lists the configured MCP servers (stdio ones after your approval) |
| [`aak watch`](#aak-watch) | Continuously monitor pinned tool surface for drift (Ctrl-C to stop). | Only with `--webhook` or `AAK_WEBHOOK_URL` set, to post a drift |

#### Reports and evidence

| Command | What it does | Network |
|---|---|---|
| [`aak report`](#aak-report) | Produce an auditor-ready compliance report (EU AI Act Article 15 etc.). | Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does |
| [`aak score`](#aak-score) | Score a project (legacy AAK letter grade) OR annotate a SARIF file with AIVSS v0.8 scores via --aivss. | Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does |
| [`aak sbom`](#aak-sbom) | Emit a CycloneDX 1.7 SBOM or AI-BOM (`--format aibom`), an SPDX 2.3 SBOM, or a CycloneDX 1.7 CBOM (`--format cbom`). | No |
| [`aak vex`](#aak-vex) | Emit an OpenVEX v0.2.0 exploitability document for the scanned project. | Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does |
| [`aak evidence create`](#aak-evidence-create) | Scan PATH and write its reports, SBOMs, rule bundle and pins into one deterministic zip. | Only with `--sign` (Sigstore and an OIDC sign-in) or `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does; the config's `verify-secrets` and `llm-scan` are not run |
| [`aak evidence verify`](#aak-evidence-verify) | Check every file of an evidence bundle against its manifest, and its signature with --signature. | Only with `--signature`, unless `--offline` |
| [`aak coverage`](#aak-coverage) | Report AAK's coverage of external manifests (OX, Prisma AIRS). | No |
| [`aak export-rules`](#aak-export-rules) | Write a deterministic JSON bundle of every rule (for Sigstore signing). | No |
| [`aak verify-bundle`](#aak-verify-bundle) | Verify a release file's SHA-256, or its Sigstore signature and signer. | Only with `--signature`, unless `--offline` |

#### CI and alerts

| Command | What it does | Network |
|---|---|---|
| [`aak install-precommit`](#aak-install-precommit) | Add an agent-audit-kit entry to the project's .pre-commit-config.yaml. | No |
| [`aak update`](#aak-update) | Update the vulnerability database, the malicious-release feed and the advisory feed. | Always, unless `--import` or `--export` with `--no-refresh`: the vulnerability database from this repository on GitHub, OSV's exports, NVD (`--nvd-days 0` skips it), and GitHub's advisory API with `--github-malware`; Sigstore and an OIDC sign-in with `--sign` |
| [`aak notify`](#aak-notify) | Run a scan and dispatch findings to configured notification sinks. | To the sinks in your notify config (`--config`, else `notify.yaml` in `AAK_HOME`), unless `--dry-run`; its scan also reads `AAK_FETCH_SERVER_CARD_URL` |
| [`aak watch-cve`](#aak-watch-cve) | \[experimental\] Poll the NVD feed and print each CVE not seen before. | Only with `--online` (NVD) |
| [`aak bitbucket-insights`](#aak-bitbucket-insights) | Post a SARIF report to Bitbucket Code Insights (needs AAK_BITBUCKET_TOKEN). | Always, unless `--dry-run`: `api.bitbucket.org` over HTTPS, with the token in `AAK_BITBUCKET_TOKEN` |

#### Org and fleet

| Command | What it does | Network |
|---|---|---|
| [`aak policy show`](#aak-policy-show) | Show every setting `aak scan PATH` would use, where each came from, and what the floor changes. | Only with `--allow-policy-fetch`, for an org policy URL that is not in the cache (one GET to that host) |
| [`aak policy validate`](#aak-policy-validate) | Check the policy FILE; exit 0 when a scan can use it, 2 when not. | No (it reads a local file) |
| [`aak inventory merge`](#aak-inventory-merge) | Merge discover-v1 inventories into one table, one row per host, user, client and MCP server. | No (it reads the inventory and scan files given) |

#### Editor and runtime

| Command | What it does | Network |
|---|---|---|
| [`aak inspect-ide`](#aak-inspect-ide) | Run AAK and emit IDE-shaped diagnostics (LSP / JSON / text). | Only for a directory PATH with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does; a file PATH and `--serve` check one file as `aak check-file` does and never fetch the card (`--serve` speaks LSP over stdin and stdout) |
| [`aak proxy`](#aak-proxy) | \[experimental\] Log-and-inspect proxy for one MCP server, Streamable HTTP or stdio. | With `--target`: listens on 127.0.0.1 `--port` and forwards each request to it; `--stdio` connects nowhere |
| [`aak kill`](#aak-kill) | Stop the running `aak proxy`, after it confirms it is the recorded process. | Only to 127.0.0.1, to ask the recorded proxy for its PID before signalling it |
| [`aak parity`](#aak-parity) | Report on @aak.parity.check invocations (Project-Deal-class drift). | No |

#### Maintainer and data

| Command | What it does | Network |
|---|---|---|
| [`aak scanners`](#aak-scanners) | List the scanner modules the engine runs — reproduces SCANNER_COUNT. | No |
| [`aak corpus update`](#aak-corpus-update) | Pull the corpus manifest and refresh local data files (SHA-256 pinned). | Always: the corpus manifest from this repository on GitHub, and the files it lists |
| [`aak pipelock import`](#aak-pipelock-import) | Translate a Pipelock v2.3 YAML policy → .agent-audit-kit.yml. | No |
<!-- cli-commands:end -->

### Common invocations

| Command | Description |
|---------|-------------|
| `agent-audit-kit scan .` | Full security scan; exits 1 on a CRITICAL finding |
| `agent-audit-kit scan . --ci` | CI mode: SARIF + `--fail-on high` |
| `agent-audit-kit rule show AAK-MCP-001` | Explain a rule offline: what it detects, how to fix and suppress it, its limitations and references, and its page |
| `agent-audit-kit rule list --owasp MCP07 --severity critical` | List the rules that match every filter given; `--format ids` prints one id per line |
| `agent-audit-kit rule test .aak/rules --strict` | Run each custom rule file's rules over the annotated samples in its `X.test/` folder ([custom rules](custom-rules.md)) |
| `agent-audit-kit discover` | Find the AI agent configs in your home directory |
| `agent-audit-kit discover .` | Same, plus the project's own per-platform configs (`.mcp.json`, `.cursor/mcp.json`, ...); a client file AAK does not read as that client's config yet is marked so (`not_scanned_files` in `--format json`) |
| `agent-audit-kit pin .` | Pin tool definitions and server launches (SHA-256 hashes) |
| `agent-audit-kit verify .` | Check tools and servers against pins (detect rug pulls) |
| `agent-audit-kit fix . --dry-run` | Auto-fix common misconfigurations |
| `agent-audit-kit suggest run.sarif --pr` | Markdown remediation body for `gh pr create --body-file -` |
| `agent-audit-kit suggest run.sarif --auto-pr` | Apply allow-listed mechanical fixes on a branch and open a **draft** PR |
| `agent-audit-kit score .` | Security grade (A-F) + SVG badge |
| `agent-audit-kit update` | Update the vulnerability database, rebuild the malicious-release feed from OSV (`--github-malware` adds GitHub's malware advisories; needs a token), and rebuild the advisory feed from OSV's PyPI, npm, Go and crates.io exports and NVD's CNA records (`--nvd-days`) |
| `agent-audit-kit proxy --target URL` | Experimental: log and inspect the traffic to one Streamable HTTP MCP server, forwarding it unchanged ([guide](proxy.md)) |
| `agent-audit-kit kill` | Stop that proxy, once it confirms its PID |
| `agent-audit-kit export-rules --out rules.json` | Write deterministic rule bundle + SHA-256 (Sigstore-signable) |
| `agent-audit-kit verify-bundle rules.json [--signature rules.json.sigstore.json] [--tag vX.Y.Z]` | Verify the bundle's digest, or its Sigstore signature and that release.yml signed it (needs `[verify]`) |
| `agent-audit-kit sbom . --format {cyclonedx,spdx}` | Emit a CycloneDX 1.7 (`--spec-version 1.6` or `1.5` for older ingesters) / SPDX 2.3 SBOM for MCP deps |
| `agent-audit-kit sbom . --format cbom` | Emit a CycloneDX 1.7 cryptographic bill of materials ([post-quantum readiness](post-quantum.md)) |
| `agent-audit-kit vex .` | Emit an OpenVEX 0.2.0 exploitability document, joined to the SBOM on purl |
| `agent-audit-kit report . --framework FRAMEWORK --format pdf` | Auditor-ready compliance report (EU AI Act / SOC 2 / ISO 27001 / HIPAA / NIST AI RMF). The PDF needs `pip install 'agent-audit-kit[pdf]'`; without it `--format pdf` exits 2, and leaving `--format` out writes the text version with a NOTE |
| `agent-audit-kit install-precommit` | Add the hook to `.pre-commit-config.yaml` |

### Scan Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--format` | `console` | Output: `console`, `json`, `json-v1`, `sarif`, `compact`, `junit`, `gitlab-sast`, `csv`, `html`. `json` and `json-v1` write the same versioned [JSON report](reference/json-report.md) today; `json-v1` keeps writing it when a later version exists. Every SARIF key is listed in [SARIF output](reference/sarif.md). `compact` is a short JSON summary for an agent to read: the worst 25 findings, each with a one-sentence fix and its rule page, then counts (`schema/compact-v1.schema.json`). `junit` is JUnit XML for a CI test tab, `gitlab-sast` a GitLab SAST report (schema 15.2.4), `csv` one row per finding and `html` one self-contained page; see [Output formats](reference/output-formats.md) |
| `--severity` | `low` | Minimum severity to report |
| `--fail-on` | `critical` | Exit 1 when an open finding is at or above this severity: `critical`, `high`, `medium`, `low`, `none` (never fails). Without the flag, the config's `fail-on` applies, else `critical`; before 0.7.0 the default was `none` |
| `--output` / `-o` | stdout | Write output to file |
| `--extra-report FORMAT=PATH` | | Also write the same findings as FORMAT (any `--format` value) to PATH; repeatable, e.g. `--format sarif -o aak.sarif --extra-report junit=aak-junit.xml --extra-report html=aak.html`. Command line only: a config's `extra-report` is ignored with a warning. Not with `--stdin` |
| `--ci` | | Shorthand: `--format sarif --fail-on high -o agent-audit-results.sarif` |
| `--config` | | Path to `.agent-audit-kit.yml` |
| `--rules` | all | Comma-separated rule IDs to include |
| `--exclude-rules` | | Comma-separated rule IDs to skip |
| `--custom-rules PATH` | | Also run the [custom rules](custom-rules.md) in this rule file, folder of rule files or glob (repeatable), beside those the config's `custom-rules` names. Their findings report and gate as AAK's own do; `--rules` and `--exclude-rules` take their `CUSTOM-` ids |
| `--stdin` / `--as` | | Together: check the content on stdin as the file `--as PATH` below the scanned directory, with the scanners that read its kind, as [`aak check-file --stdin`](check-file.md) does. Not with `--llm-scan`, `--diff`, `--sessions`, `--verify-secrets`, `--probe-tls`, `--compliance`, `--owasp-report`, `--score`, `--baseline`, `--create-baseline`, `--advisories`, `--ci`, `--include-user-config`, `--preset`, `--profile` or `--custom-rules` (exit 2) |
| `--preset NAME` | | Run only the rules of a curated preset (a YAML file under `agent_audit_kit/presets/`), as if they were passed to `--rules`; with `--rules` as well, the two lists are joined. Example: `--preset mcp-ox-2026-04` |
| `--profile NAME` | | Another name for `--preset`. Example: `--profile mcp-2026-07-28` |
| `--ignore-paths` | | Comma-separated paths to exclude |
| `--include-user-config` | | Also read this user's agent configs: every client's user file `aak discover --list-surfaces` lists (`~/.claude.json`, `~/.cursor/mcp.json`, Claude Desktop's, VS Code's and Copilot's, Codex's `config.toml` and `AGENTS.md` under `$CODEX_HOME`, each client's user hook files, the approval settings of Copilot, Cursor, Gemini CLI, Cline, Zed and Amp, ...), the npx and uv launcher caches ([AAK-MALICIOUS-RELEASE-001](rules/AAK-MALICIOUS-RELEASE-001.md), [AAK-KNOWN-VULN-001](rules/AAK-KNOWN-VULN-001.md)), and the editor extension folders such as `~/.cursor/extensions` ([AAK-MALICIOUS-EXTENSION-001](rules/AAK-MALICIOUS-EXTENSION-001.md)). A key in the user's own settings is reported one level lower than in a project's |
| `--machine` | | Scan this machine's agent configs instead of a project: every client's user files and the machine-wide ones (`/etc/...`, `/Library/Application Support/...`, `%ProgramData%`) the surface table lists for this OS, the launcher caches and the extension folders, through the scanners that read them. Offline. Takes no PATH, and not `--diff`, `--sessions`, `--llm-scan`, `--probe-tls` or `--stdin`. See [Discover and scan this machine](discover.md) |
| `--score` | | Show security score and grade |
| `--owasp-report` | | Generate OWASP coverage matrix |
| `--compliance FRAMEWORK` | | Print a compliance report for one framework instead of the findings: <!-- compliance-values -->`alabama-dppa`, `colorado-admt`, `eu-ai-act`, `eu-ai-act-art50`, `eu-ai-act-art55`, `hipaa`, `india-dpdp`, `iso27001`, `iso42001`, `mcp-2026-roadmap`, `nist-ai-rmf`, `nsa-mcp-csi-2026`, `singapore-agentic`, `soc2`, `tennessee-sb1580`, and `aicm` (CSA AI Controls Matrix, written as CSV)<!-- /compliance-values --> |
| `--include-advisory` | | Also list the findings of [advisory-tier rules](#advisory-findings), posture checks that fire on nearly every config (AAK-MCP-ATTEST-001). Without it the scan counts them and leaves them out of the report, the score and `--fail-on`; their severity is unchanged, and naming such a rule in `--rules` lists it too. Config key `include-advisory` |
| `--verify-secrets` | | Ask Anthropic, OpenAI, GitHub and GitLab whether leaked keys are live (opt-in, network; AWS and GCP keys are reported but not checked) |
| `--probe-tls` | | Send one TLS 1.3 ClientHello to each https remote MCP or A2A URL in the project and report an endpoint that chose a classical group over X25519MLKEM768 (opt-in, network; at most 10 endpoints, 5 s each; no config-file key) |
| `--diff BASE_REF` | | Only report findings in files changed since BASE_REF |
| `--llm-scan` | | Ask a model whether each tool's metadata tries to manipulate the agent (opt-in; sends that text to the provider). See [LLM scan](llm-scan.md) |
| `--llm MODEL` | `ollama/gemma2:2b` | Model for `--llm-scan`: `claude-*` (`ANTHROPIC_API_KEY`), `gpt-*` (`OPENAI_API_KEY`), `gemini-*` (`GEMINI_API_KEY`) or `ollama/<model>` (local) |
| `--live` | | Start each configured stdio MCP server after you approve it, connect to each https one, list their tools, prompts and resources, and run the tool-poisoning rules on what they return (opt-in, starts processes and makes network connections; never calls a tool; no config-file key). See [Live enumeration](live.md) |
| `--yes` | | With `--live`: approve every stdio server without asking, for CI; each is printed with its command line before it starts |
| `--live-server NAME` | | With `--live`: contact only this configured server (repeatable) |
| `--live-timeout SECONDS` | `20` | With `--live`: the time one server gets, from its start to its last list (1 to 120) |
| `--live-env NAME` | | With `--live`: expand `${NAME}` in a server's env and headers from your environment (repeatable); nothing else of yours is passed |
| `--live-allow-private` | | With `--live`: also contact https servers at private addresses; link-local and cloud metadata addresses never |
| `--live-out FILE` | | With `--live`: write what each server listed, and why any was not, as JSON (`live-v1`) |
| `--allow-scanner-failure` | | Exit 0 even when a scanner crashed, `--llm-scan` left a tool unanalyzed or `--live` could not list a server |
| `--max-feed-age DAYS` | `3` | Call the malicious-release and advisory feeds stale past this age: a line in the console (on stderr for JSON, SARIF, `-o` and `--quiet`), a notification in the SARIF run, and `ageDays` and `stale` in each report's `dataFeeds`. The line is a NOTE, and the notification level `note`, for the copy bundled with the release, which each release refreshes within two days of its tag; a cached copy from `agent-audit-kit update` or an unreadable feed gets a WARNING and level `warning`. `0` turns the age test off; a feed of unknown age is always stale. `agent-audit-kit update` refreshes both feeds |
| `--fail-on-stale-feed` | | Exit 2 after writing the report when either feed is stale |
| `--org-policy SOURCE` | `AAK_ORG_POLICY`, else the config's `extends` | Run under an [org policy](how-to/org-policy.md): a path, or an https URL ending `#sha256=<hex>`. Its defaults sit under the config, its floor holds the gate, severity, feed age, locked rules, ignored paths and waivers (one stderr line per change), and its lists report MCP servers, hosts and packages (AAK-ORGPOLICY-*). Command line only |
| `--allow-policy-fetch` | | Download an org policy URL that is not in the cache: 10 s, 1 MB, public addresses only, checked against its pin (opt-in, network). Command line only |
| `--require-policy-sha256 HEX` | | Exit 2 unless the org policy in force has this SHA-256; no policy counts as a mismatch. Command line only |
| `--list-configs` | | Print the `.agent-audit-kit.yml` files below PATH, the directory each governs and what each sets, then exit 0 without scanning. See [Monorepos](monorepo.md) |
| `--split-by-config` | | SARIF: one run for the root and one per nested `.agent-audit-kit.yml`, each `automationDetails.id` `agent-audit-kit/<directory>/`, so code scanning keeps each package's alerts apart. Needs `--format sarif` or an `--extra-report sarif=PATH`. Command line only |
| `--sessions PATH` | | Run the session-scoped rules over agent transcripts — OpenAI Agents SDK traces, LangGraph checkpoints, JSONL. See [Session transcripts](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/session-transcripts.md) |
| `--strict-loading` | | Fail loudly if any optional scanner module can't be imported (default: silently skip) |
| `--advisories OWNER/NAME` | | Open a private GitHub security advisory on that repository for each CRITICAL finding (opt-in, network; needs the `gh` CLI signed in) |
| `--advisories-dry-run` | | With `--advisories`, print each advisory instead of opening it |
| `--step-summary` / `--no-step-summary` | on | Inside GitHub Actions, append a Markdown table of the findings to `$GITHUB_STEP_SUMMARY` |
| `--pr-summary-out PATH` | | Also write the Markdown body of the PR comment to PATH (the Docker action uses it) |
| `--fingerprint-strategy` | `auto` | SARIF fingerprints: `auto` and `line-hash` (the same today) write a hash of the finding's source line, or of its location when the line cannot be read, and `disabled` writes none ([formulas](reference/sarif.md#fingerprints)). The JSON report's `fingerprint` is written either way |
| `--quiet` / `-q` | | With `--format console`, print only the findings: no header, summary or tips |
| `--group-by` | `auto` | Console layout: `severity` prints one block per finding under its severity, `rule` prints one block per rule (its fix and help page once, then a line per finding), and `auto` picks `rule` above 50 findings. Above 50 the Summary also lists the ten rules with the most findings |
| `--verbose` / `-v` | | Detailed scan progress; the console report also shows each finding's fingerprint, for writing a waiver |
| `--baseline FILE` | | Suppress the findings recorded in FILE (from `--create-baseline`, or a SARIF report from an earlier run) and report only new ones. See [Suppress findings and adopt a baseline](how-to/suppress-and-baseline.md) |
| `--create-baseline FILE` | | Write every open finding, at every severity, to FILE and exit 0 whatever `--fail-on` says (an incomplete scan still exits 1). Not with `--diff` or `--baseline` |
| `--no-suppressions` | | Ignore `aak-ignore` comments, waivers and the baseline, and report every finding: for a repository you did not write. No config-file key |
| `--show-suppressed` | | With `--format console`, list the suppressed findings in a section of their own |
| `--sarif-suppressed` | `include` | SARIF: keep suppressed findings as results carrying `suppressions[]` (`include`) or leave them out (`omit`). GitHub code scanning ignores `suppressions[]`, so the GitHub Action passes `omit` |

### Directories a scan skips

Most scanners do not read inside these directories below the scanned path: `node_modules`, `.git`, `dist`, `build`, `__pycache__`, `.next`, `.nuxt`, `vendor`, `.venv`, `venv`, `env`, `.tox`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `target`, `out` and `.terraform`. A few rules look inside some of them on purpose: the rules that read installed packages enter `.venv/`, `venv/`, `env/`, `.tox/` and `vendor/` to find `site-packages`, and `AAK-MCP-INSPECTOR-CVE-2026-23744-001` reads the copies vendored in `node_modules/` and `vendor/`.

A scan also skips `.claude/worktrees/`, where Claude Code keeps each worktree as a full checkout of the project, so a project with worktrees is not reported once per worktree. The rest of `.claude/` is read, and so is a `worktrees/` directory anywhere else.

Only directories below the scanned path count: a checkout that itself sits under `build/` (Travis, Bitbucket Pipelines), or `aak scan .` run inside a Claude Code worktree, is read in full. Use `--ignore-paths` to leave out anything else.

### Exit Codes

Once the report is written, `aak scan` checks these in order and exits with the
first that applies. An error can end it earlier, with 2.

| Code | Meaning |
|:----:|---------|
| 2 | A feed is stale and `--fail-on-stale-feed` is set |
| 1 | INCOMPLETE: a scanner crashed or refused a file it could not parse safely, `--llm-scan` left a tool unanalyzed, or `--live` could not list a server it contacted. This exits 1 whatever `--fail-on` says, unless `--allow-scanner-failure` is set, and the JSON report's `summary` says `"complete": false` |
| 1 | Open findings at or above `--fail-on` (default `critical`; `--ci` sets `high`, and a `fail-on:` key in the config replaces the default). A finding an `aak-ignore` comment, a waiver or the baseline suppressed does not count, nor does a hidden [advisory finding](#advisory-findings); with `--create-baseline` this check is skipped. When neither the flag nor the config set the threshold, the FAILED block ends with a line saying so |
| 2 | Error: an invalid path, a malformed config and the like |
| 0 | None of the above |

Before 0.7.0, `--fail-on` had no default, so a scan exited 0 whatever it found
unless `--fail-on`, `--ci` or the config set a threshold. From 0.7.0 an open
CRITICAL finding fails it. To keep the old exit 0, pass `--fail-on none` or set
`fail-on: none` in `.agent-audit-kit.yml`. To adopt AAK on a repository that has
CRITICAL findings today, record them in a
[baseline](how-to/suppress-and-baseline.md#adopt-aak-on-an-existing-repository)
first: `aak scan . --create-baseline .aak-baseline.json`.

`AAK-AGENT-001`, `AAK-AGENT-003` and `AAK-AGENT-006` read instruction files
(`CLAUDE.md`, `AGENTS.md` and the like). They report at their severities, but
they don't count toward `--fail-on` (or `--ci`, `aak diff --fail-on-new` and the
GitHub Action) until their precision is published in
[`benchmarks/false_positive/RESULTS.md`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/RESULTS.md).
The scan lists them under "Reported, not gating", so a passing build says why.

A scan that read no agent configuration (no MCP client config, hook settings,
skill, plugin manifest or agent instruction file) and reports nothing prints a
`NOTICE:` line instead of the "No findings" line: in the console report, and on
stderr for `--quiet`, `-o`, JSON, SARIF and `--ci` runs. The SARIF run gets a
`warning` notification with descriptor id `AAK-NOTICE-NO-AGENT-SURFACE`, the PR
summary says the same, and JSON's `summary.agentSurfaceFiles` (also SARIF's
`runs[0].properties.agentSurfaceFiles`) counts the agent surfaces the scan read.
The exit code does not change.

#### Advisory findings

A rule that fires on nearly every MCP config says more about the ecosystem than
about your project, so it sits in the advisory tier
(`agent_audit_kit/rules/tiers.py`). A rule joins only when it fires on at least
80% of the configs in the State of MCP corpus, and the tier holds nothing above
MEDIUM, so the default gate and `--ci` never see a difference. Today it holds
AAK-MCP-ATTEST-001. `aak scan` counts these findings and leaves them out of the
report, the score and `--fail-on`, and says how many it hid: a line in the
console summary (on stderr for `--quiet`, `--owasp-report` and `--compliance`),
`summary.advisoryHidden` in JSON, `runs[0].properties.advisoryHidden` in SARIF, a
note in `--format compact` and a line in the PR summary. `--include-advisory`,
`include-advisory: true` in `.agent-audit-kit.yml`, or the rule's id in `--rules`
lists them, unchanged.

Every other report applies the same tier with the same two keys, so no two of them
disagree: `aak score` and its badge (`advisoryHidden` in the provenance file),
`aak notify`, `aak report`, `aak check-file` and `aak scan --stdin` (the count in the
console line, JSON and compact notes), the language server, the MCP server's
`aak_scan_project` and `aak_check_config`, and the session summary the config-gate
hooks write. `aak score`, `aak notify`, `aak report` and `aak check-file` take
`--include-advisory` too. The gate decides on every finding, advisory ones included,
so the tier never changes what it denies, whatever its `fail-on`; its notes leave the
hidden findings out.

---
## Configuration

Create `.agent-audit-kit.yml` in your project root:

```yaml
severity: medium
fail-on: high
ignore-paths:
  - vendor/
  - third_party/
exclude-rules:
  - AAK-SUPPLY-001  # We intentionally don't pin npx versions
  - AAK-MCP-007     # (reports the same launches once AAK-SUPPLY-001 is excluded)
include-user-config: false
```

CLI flags always take precedence over config file values. Every key, including
`waivers`, `baseline`, `inline-suppressions` and `sarif-suppressed`, is listed in
the [configuration reference](reference/configuration.md); how to accept findings
with a comment, a waiver or a baseline is in
[Suppress findings and adopt a baseline](how-to/suppress-and-baseline.md), and
every environment variable AAK reads in the
[environment reference](reference/environment.md).

---
## Security Scoring

```bash
agent-audit-kit score .
# Security Score: 85/100  Grade: B
```

| Grade | Score | Meaning |
|:-----:|:-----:|---------|
| A | 90-100 | Excellent — minimal risk |
| B | 75-89 | Good — minor issues |
| C | 60-74 | Fair — needs attention |
| D | 40-59 | Poor — significant risk |
| F | 0-39 | Critical — immediate action required |

Generate an SVG badge for your README: `agent-audit-kit score . --badge`

`aak score` and `aak scan --score` give the same number: neither counts the
[advisory findings](#advisory-findings) the reports hide, unless `--include-advisory`
or `include-advisory: true` asks for them.

`agent-audit-kit score . --badge-json -o .aak/badge.json` writes a shields.io
endpoint badge instead, and `.aak/badge-provenance.json` beside it with the
release, the SHA-256 of its rule bundle, the commit, the date and the counts.
[Secure your MCP server](guides/secure-your-mcp-server.md) shows how to publish
and attest it in CI and how a reader verifies it.

---
## SARIF Integration

This action **emits** SARIF (the `sarif-file` output); it does **not** upload to
Code Scanning itself. Add the canonical `github/codeql-action/upload-sarif` step
so findings appear in the **Security tab** and as **inline PR annotations**:

```yaml
permissions:
  security-events: write   # required for the upload
  contents: read

steps:
  - uses: actions/checkout@v4
  - uses: sattyamjjain/agent-audit-kit@v0.6.39
    id: scan
    with:
      fail-on: high
  - uses: github/codeql-action/upload-sarif@v4
    if: always()           # upload even when the scan step failed the build
    with:
      sarif_file: ${{ steps.scan.outputs.sarif-file }}
```

SARIF output conforms to [SARIF 2.1.0](https://json.schemastore.org/sarif-2.1.0.json)
with `fingerprints`, `partialFingerprints`, `security-severity` scores, and
`%SRCROOT%` relative paths. Each finding carries **OWASP references** and **CVE
links** via the rule-level `help`; per-finding remediation is in result
`properties`. (No SARIF `fixes[]` — those require machine-applicable
`artifactChanges`, so emitting prose there would make Code Scanning reject the
upload.) [SARIF output](reference/sarif.md) lists every key AAK writes.

Each finding quotes what its rule matched as evidence, and every format repeats
it: the console, JSON, SARIF, the PR summary and `aak notify`. A credential in
that quote is masked before any formatter sees it, keeping the shape so the
finding still reads: `?token=***`, `https://***@host`, `--api-key ***`,
`GITHUB_TOKEN=***`, `Authorization: Bearer ***`, `sk-proj-***`. Placeholders
such as `${GITHUB_TOKEN}` are shown as written, because several rules exist to
tell a placeholder from a literal. Releases through 0.6.20 quoted credentials
as written, so SARIF uploaded by those versions can hold them.

---
## Tool Pinning & Rug Pull Detection

MCP servers can silently change tool definitions after you approve them. AgentAuditKit detects this:

```bash
# Create initial pins (commit tool-pins.json to git)
agent-audit-kit pin .

# In CI, verify nothing changed
agent-audit-kit verify .
```

A pin covers each tool's `name`, `description`, `inputSchema`, `annotations`, `title` and `outputSchema`, and each server's launch: `command`, `args`, `url`, `type` and the names of its `env` keys, never their values. Every server is pinned, with or without a `tools` list, so a server whose tools arrive only at run time still has a launch to compare. A pin file written before this format (entries without `"v"`) is still compared, on the name, description and input schema it recorded, and `verify` and `scan` print a note on stderr until you run `pin` again.

Detects: tool definitions or server launches changed (AAK-RUGPULL-001), new tools or servers added (AAK-RUGPULL-002), tools or servers removed (AAK-RUGPULL-003). `verify` exits 1 when it finds any of them and 0 when every tool matches its pin, so the CI line above fails the job on drift. `watch --once` exits the same way (through 0.6.22 it exited 0 after printing a drift); the long-running `watch` reports each drift and keeps watching.

A pin file that exists but cannot be read (not valid JSON, not UTF-8, not a map of pins) is never a pass: `verify` and `watch --once` exit 2, `watch` prints "not verified", and `scan` files `AAK-INTERNAL-SCANNER-FAIL` against the pin file and exits 1 as incomplete. Restore the file from git rather than re-pinning blind: `pin` accepts whatever the config declares now. `verify` and `watch --once` also exit 2 when the check itself fails, as on an MCP config they cannot decode.

---
## Options of every command

Every option of every command except `aak scan`, whose flags are in [Scan flags](#scan-flags) above. Hidden options are left out, as `--help` leaves them out.

<!-- cli-options:begin -->
`--help` works on every command and `--version` on every command except `aak bitbucket-insights`, `aak check-file`, `aak corpus update`, `aak evidence create`, `aak evidence verify`, `aak hook`, `aak integrate`, `aak inventory merge`, `aak mcp serve`, `aak mcp tools`, `aak pipelock import`, `aak policy show`, `aak policy validate`, `aak rule show`, `aak rule list`, `aak rule lint`, `aak rule validate`, `aak rule test` and `aak vet`, so neither is repeated in the tables below.

### `aak`

AgentAuditKit -- Security scanner for MCP-connected AI agent pipelines.

`aak [OPTIONS] [COMMAND] [ARGS]...`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--emit-coverage` | flag | off | Emit the per-rule framework coverage crosswalk (id, severity, CVEs, OWASP MCP, OWASP Agentic, NSA MCP CSI, EU AI Act) and exit. |
| `--format` | `json`, `md` | `md` | Output format for --emit-coverage (default: md). |

### `aak bitbucket-insights`

Post a SARIF report to Bitbucket Code Insights (needs AAK_BITBUCKET_TOKEN).

`aak bitbucket-insights [OPTIONS] SARIF`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--report-id` | text | `agent-audit-kit` | The Code Insights report id; a second id keeps a second report on the same commit. |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `none` | `critical` | The report reads FAILED when an open finding is at or above this severity. Gates nothing. |
| `--dry-run` | flag | off | Print the requests as JSON and connect to nothing; no token needed. |

### `aak check-file`

Check one agent file, or content not yet written, in a fraction of a scan's time.

`aak check-file [OPTIONS] PATH`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--stdin` | flag | off | Check the content on stdin, as the file PATH would hold it; PATH need not exist. |
| `--project-root` | path |  | The project root to judge PATH under. Default: the nearest directory above it holding .agent-audit-kit.yml, else .git, else the one above a client path such as .claude/. |
| `--format` | `console`, `json`, `sarif`, `compact` | `console` | Output format. |
| `--severity` | `critical`, `high`, `medium`, `low`, `info` | `low` | Minimum severity to report. |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `none` |  | Exit 1 if any finding is at or above this severity. Default: the config's fail-on, else critical, as for aak scan. |
| `--config` | path |  | Path to .agent-audit-kit.yml. |
| `--rules` | text |  | Comma-separated rule IDs to run (default: all). |
| `--exclude-rules` | text |  | Comma-separated rule IDs to skip. |
| `--max-findings` | integer, 1 to 200 | `25` | With --format compact, the most findings listed (the rest are counted). |
| `--max-feed-age` | `DAYS` |  | Call the malicious-release and advisory feeds stale past DAYS days, as aak scan does. |
| `--all-scanners` | flag | off | Run every scanner on the one-file root, not only those that read its kind (to debug the selection). |
| `--no-suppressions` | flag | off | Ignore aak-ignore comments, waivers and the baseline. |
| `--include-advisory` | flag | off | Also list the findings of advisory-tier rules (AAK-MCP-ATTEST-001), as aak scan --include-advisory does; the config's include-advisory does the same. |

### `aak corpus update`

Pull the corpus manifest and refresh local data files (SHA-256 pinned).

`aak corpus update [OPTIONS]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--ipi` | flag | off | Update the wild IPI payload corpus. |
| `--fhi` | flag | off | Update the FHI universal-suffix corpus. |
| `--all` | flag | off | Update every corpus listed in the manifest. |
| `--manifest` | text |  | Override the manifest URL (default: public/corpora/manifest.json on main). |

### `aak coverage`

Report AAK's coverage of external manifests (OX, Prisma AIRS).

`aak coverage [OPTIONS]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--source` | `ox`, `prisma-airs` | `ox` | Coverage source to report on. |
| `--format` | `json`, `text`, `badge` | `text` |  |
| `--output`, `-o` | path |  |  |
| `--fail-under` | number |  | Exit 1 if coverage_pct &lt; threshold (CI use). |

### `aak diff`

Diff two SARIF files: tag every result with newly_introduced / newly_resolved / still_present.

`aak diff [OPTIONS]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--baseline` | path |  | Path to the prior SARIF file to diff against. |
| `--current` | path |  | Path to the current SARIF file. |
| `--output`, `-o` | path |  | Write the diff SARIF here. Default: stdout. |
| `--fail-on-new` | flag | off | Exit 1 if any results are tagged `newly_introduced`. Results from rules that do not gate builds yet (instruction-file rules) are reported, not counted. Under an org policy (AAK_ORG_POLICY) whose floor sets fail-on, a new result at or above it exits 1 without this flag. |

### `aak discover`

Discover AI agent configurations.

`aak discover [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--verbose`, `-v` | flag | off |  |
| `--format` | `console`, `json` | `console` | Output format. json writes the versioned discover-v1 inventory (schema/discover-v1.schema.json); its count and agents keys are deprecated. |
| `--redact-identity` | flag | off | In the JSON, replace the host and user names with salted hashes and write paths under the home directory as ~/..., for an inventory shared outside this machine. |
| `--list-surfaces` | flag | off | Print the per-client surface table instead: every file each agent client loads, in a project, the user's home or machine-wide, which scanners read it, and why the rest are not read yet. Reads no file; PATH is not used. |
| `--all-os` | flag | off | With --list-surfaces, list the rows of macOS, Linux and Windows, not only this OS's. |

### `aak evidence create`

Scan PATH and write its reports, SBOMs, rule bundle and pins into one deterministic zip.

`aak evidence create [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--output`, `-o` | path |  | Write the archive here, as given. Default: aak-evidence.zip in the current directory, refused when that name is a link or anything but a regular file. |
| `--config` | path |  | The config to scan with, instead of PATH/.agent-audit-kit.yml; it is filed in the archive. |
| `--framework` | `alabama-dppa`, `colorado-admt`, `eu-ai-act`, `eu-ai-act-art50`, `eu-ai-act-art55`, `hipaa`, `india-dpdp`, `iso27001`, `iso42001`, `mcp-2026-roadmap`, `nist-ai-rmf`, `nsa-mcp-csi-2026`, `singapore-agentic`, `soc2`, `tennessee-sb1580`, repeatable |  | File this framework's report (repeatable). Default: every framework. |
| `--predicate` | path |  | Also write an in-toto predicate about the scan here, for actions/attest with the archive as its subject (docs/evidence.md). |
| `--sign` / `--no-sign` | flag | off | Sign manifest.json with Sigstore, keyless, into manifest.json.sigstore.json inside the archive (network: Sigstore's Fulcio, Rekor and TUF services, and an OIDC identity: the CI job's, else a browser sign-in when stdin and stdout are a terminal; with neither it exits 2 before the scan). Needs pip install "agent-audit-kit\[verify\]". Default: not signed. |
| `--include-host` | flag | off | Record this host's and user's names in the manifest. Default: left out. |

### `aak evidence verify`

Check every file of an evidence bundle against its manifest, and its signature with --signature.

`aak evidence verify [OPTIONS] BUNDLE`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--signature` | flag | off | Also check manifest.json.sigstore.json, with --signer-identity and --signer-issuer naming who must have signed it. Needs pip install "agent-audit-kit\[verify\]". |
| `--signer-identity` | `ID` |  | With --signature: the identity the signing certificate must carry (an email address, or a workflow URL at a ref). |
| `--signer-issuer` | `URL` |  | With --signature: the OIDC issuer of that identity. |
| `--offline` | flag | off | With --signature: use the trust root bundled with sigstore instead of refreshing it. |

### `aak export-rules`

Write a deterministic JSON bundle of every rule (for Sigstore signing).

`aak export-rules [OPTIONS]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--out`, `-o` | path |  | Path to write the signable rule bundle JSON. |

### `aak fix`

Auto-fix known security issues (safe fixes only unless --unsafe-fixes).

`aak fix [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--dry-run` | flag | off | Preview fixes without applying. |
| `--cve` | flag | off | Only run CVE-targeted fixes (dependency version bumps for known CVEs). |
| `--diff` | flag | off | With --dry-run, print the unified diff of each file a fix would change (credential values masked). |
| `--rule` | `ID`, repeatable |  | Only run the fix for this rule id; repeat for more. |
| `--file` | `PATH`, repeatable |  | Only fix findings in this file, relative to PATH or absolute inside it; repeat for more. |
| `--unsafe-fixes` | flag | off | Also apply fixes that can change what runs (docs/fix.md lists each recipe's safety). |
| `--format` | `text`, `json` | `text` | json prints each fix with its safety, status and diff. |
| `--include-user-config` | flag | off | Let the npx/uvx pin recipes take a version from this machine's npx and uv caches; nothing outside PATH is written. |

### `aak hook`

Judge an agent's edit or command before the host runs it (an assistant's hook runs this).

`aak hook [OPTIONS] {claude|codex|copilot|cursor|gemini|kiro|antigravity} {pre-tool-use|config-change|session-start|before-shell|before-tool}`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--fail-on` | `critical`, `high`, `medium`, `low`, `info` |  | Deny an edit that adds a finding at or above this severity (default: high). |
| `--on-failure` | `allow`, `block` |  | What an edit the gate cannot check gets: block denies it (default), allow lets it through with a note. |
| `--shell` | `off`, `warn`, `block` |  | Launch and install commands the offline feeds flag: block denies them (default), warn notes them, off does not look. |

### `aak inspect-ide`

Run AAK and emit IDE-shaped diagnostics (LSP / JSON / text).

`aak inspect-ide [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--format` | `lsp`, `json`, `text` | `text` | Output format. 'lsp' emits a single LSP-shape diagnostics array. |
| `--serve` | flag | off | Run the language server on stdin and stdout: each open file is checked as aak check-file checks it, as you type. A buffer is checked up to 2,000,000 bytes, a message read up to 8 MiB. |

### `aak install-precommit`

Add an agent-audit-kit entry to the project's .pre-commit-config.yaml.

`aak install-precommit [OPTIONS] [PATH]`

No options.

### `aak integrate`

Write AgentAuditKit's MCP entry, config-gate hooks, skills or pointer into a project.

`aak integrate [OPTIONS] HOST[,HOST...] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--with` | `COMPONENT[,...]` |  | What to write: mcp, hooks, skills, instructions, agent (default: mcp,hooks; with --uninstall, everything recorded). |
| `--dry-run` | flag | off | Print each change as a unified diff and write nothing. |
| `--uninstall` | flag | off | Remove what an earlier run wrote, and nothing else. |
| `--on-failure` | `allow`, `block` | `block` | What an edit the hook cannot check gets: block denies it, allow lets it through. |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `info` | `high` | The severity at which the hooks deny an edit. |
| `--pin` | `VERSION` |  | The release every entry runs (default: this one). |
| `--experimental-hooks` | flag | off | Also write hooks for a host whose hook input is not yet verified against a real client. |
| `--allow-user-config` | flag | off | Write a file that is a user's own configuration, such as ~/.gemini/settings.json when PATH is the home directory. |

### `aak inventory merge`

Merge discover-v1 inventories into one table, one row per host, user, client and MCP server.

`aak inventory merge [OPTIONS] PATH...`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--output`, `-o` | path |  | Write the table here, as given; stdout without it. |
| `--format` | `json`, `csv`, `html` |  | fleet-v1 JSON (schema/fleet-v1.schema.json), CSV or one self-contained HTML page. Default: from the --output name (.json, .csv, .html), else json. |
| `--redact-identity` | flag | off | Replace host and user names with the salted hashes `aak discover --redact-identity` writes, and paths under each user's home with ~/..., for a table shared outside the fleet. |

### `aak kill`

Stop the running `aak proxy`, after it confirms it is the recorded process.

`aak kill [OPTIONS]`

No options.

### `aak mcp serve`

Answer MCP requests on stdin and stdout until stdin closes (offline, read-only by default).

`aak mcp serve [OPTIONS]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--root` | path |  | The project root the tools read. Default: CLAUDE_PROJECT_DIR when set, else the working directory. |
| `--allow-write` | flag | off | Also offer aak_apply_fix and aak_pin_write, which write inside the root. |
| `--allow-user-config` | flag | off | Let aak_scan_project read the agent configs in your home directory when asked to. |
| `--allow-outside-root` | flag | off | Let a tool's path argument leave the root. |
| `--max-result-bytes` | integer, 4096 to 16777216 | `262144` | The largest tool result, in bytes of JSON; findings past it are counted, not listed. |
| `--log-level` | `debug`, `info`, `warning`, `error` | `warning` | What the server logs on stderr. |

### `aak mcp tools`

Print the tools `aak mcp serve` lists, without starting it.

`aak mcp tools [OPTIONS]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--protocol-version` | `VERSION` | `2025-11-25` | Show the list as this protocol version sees it (2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05). |
| `--allow-write` | flag | off | Include the two tools --allow-write adds. |
| `--docker-json` | flag | off | Print the Docker MCP Catalog's tools.json shape instead. |

### `aak notify`

Run a scan and dispatch findings to configured notification sinks.

`aak notify [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--config` | path |  | Your notify config: the sinks, and the environment variables their credentials and URL come from. Default: notify.yaml in AAK_HOME (~/.agent-audit-kit). A .aak-notify.yaml in PATH is never read unless this option names it. |
| `--dry-run` | flag | off | Run a scan and print which sinks would have been notified, without making network calls. |
| `--include-advisory` | flag | off | Also send the findings of advisory-tier rules (AAK-MCP-ATTEST-001), as aak scan --include-advisory does; the config's include-advisory does the same. |

### `aak parity`

Report on @aak.parity.check invocations (Project-Deal-class drift).

`aak parity [OPTIONS] [report]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--dimension` | text | `model` | Bucket key (default: model). |
| `--metric` | text | `price` | Metric to compare (default: price). |
| `--max-drift-pct` | number | `1.5` | Allowed per-bucket drift from overall mean (default 1.5%). |
| `--window` | text |  | Rolling window: e.g. 7d, 24h, 60m. |

### `aak pin`

Pin current MCP tool definitions and server launches for rug pull detection.

`aak pin [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--live` | flag | off | Start each configured stdio MCP server after you approve it, connect to each https server, and list their tools, prompts and resources, then run the tool-poisoning rules on what they return. Never calls a tool or sends a credential. Starts local processes and makes network connections; command line only, no config-file key. |
| `--yes` | flag | off | With --live: approve every stdio server without asking, for CI (in a disposable container: starting a server runs its code). Each is printed with its command line before it starts. |
| `--live-server` | `NAME`, repeatable |  | With --live: contact only the configured server NAME (repeatable). |
| `--live-timeout` | `SECONDS` | `20` | With --live: the time one server gets, from its start to its last list (1 to 120, default 20). |
| `--live-env` | `NAME`, repeatable |  | With --live: expand ${NAME} in a server's env and headers from your environment (repeatable). An entry naming any other variable is left unset, and a header without one is not sent. |
| `--live-allow-private` | flag | off | With --live: also contact https servers at private addresses (RFC 1918, CGNAT, unique-local). Link-local and cloud metadata addresses are never contacted. |
| `--live-out` | `FILE` |  | With --live: write what each server listed, and why any was not, to FILE as JSON (live-v1). |

### `aak pipelock import`

Translate a Pipelock v2.3 YAML policy → .agent-audit-kit.yml.

`aak pipelock import [OPTIONS] POLICY_PATH`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--output`, `-o` | path |  |  |
| `--dry-run` | flag | off |  |

### `aak policy show`

Show every setting `aak scan PATH` would use, where each came from, and what the floor changes.

`aak policy show [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--org-policy` | `SOURCE` |  | The org policy, as `aak scan --org-policy` takes it. Default: AAK_ORG_POLICY, else the config's extends. |
| `--allow-policy-fetch` | flag | off | Download a policy URL that is not in the cache, as `aak scan --allow-policy-fetch` does. |
| `--config` | path |  | The .agent-audit-kit.yml to read, as `aak scan --config` takes it. |
| `--format` | `text`, `json` | `text` | text for people, json for a script. |

### `aak policy validate`

Check the policy FILE; exit 0 when a scan can use it, 2 when not.

`aak policy validate [OPTIONS] FILE`

No options.

### `aak proxy`

\[experimental\] Log-and-inspect proxy for one MCP server, Streamable HTTP or stdio.

`aak proxy [OPTIONS] [-- CMD [ARGS]...]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--target` | `URL` |  | The MCP server's Streamable HTTP endpoint, an http:// or https:// URL. |
| `--stdio` | flag | off | Proxy a stdio server instead: start the command given after `--` and relay its stdin and stdout unchanged. |
| `--name` | `NAME` |  | With --stdio: the server's name in the event log and in inspect events (default: the program's file name). |
| `--port` | integer, 0 to 65535 | `8765` | With --target: port to listen on, on 127.0.0.1 only; 0 picks a free one and prints it. |
| `--log` | path |  | Event log (JSONL). Default: ~/.agent-audit-kit/proxy/&lt;UTC time&gt;-&lt;port&gt;.jsonl, or &lt;UTC time&gt;-stdio-&lt;pid&gt;.jsonl with --stdio. |
| `--log-bodies` | flag | off | Also log every message in full, argument values and results included, so the log holds whatever secrets pass through. Off by default. |
| `--no-inspect` | flag | off | Do not check tools/list results for poisoned tool descriptions. |
| `--idle-timeout` | number, 0 or more | `300.0` | With --target: seconds an upstream response may send nothing before the proxy closes it; 0 waits forever. |

### `aak report`

Produce an auditor-ready compliance report (EU AI Act Article 15 etc.).

`aak report [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--framework` | `alabama-dppa`, `colorado-admt`, `eu-ai-act`, `eu-ai-act-art50`, `eu-ai-act-art55`, `hipaa`, `india-dpdp`, `iso27001`, `iso42001`, `mcp-2026-roadmap`, `nist-ai-rmf`, `nsa-mcp-csi-2026`, `singapore-agentic`, `soc2`, `tennessee-sb1580`, `standards-crosswalk` |  | Compliance framework to format for. 'standards-crosswalk' emits the static rule → NSA MCP CSI + OWASP Agentic Top-10 mapping (no scan). |
| `--format` | `pdf`, `text` |  | pdf or text. Without --format: pdf when reportlab is installed, else text. PDF output needs the pdf extra: pip install 'agent-audit-kit\[pdf\]'. |
| `--output`, `-o` | path |  |  |
| `--include-advisory` | flag | off | Also map the findings of advisory-tier rules (AAK-MCP-ATTEST-001), as aak scan --include-advisory does; the config's include-advisory does the same. |

### `aak rule show`

Explain a rule offline: what it detects, how to fix and suppress it, its limits.

`aak rule show [OPTIONS] RULE_ID`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--format` | `text`, `json`, `markdown` | `text` | text for the terminal, json for scripts (the `export-rules` entry plus helpUri, detection, gating, inlineSuppressible and retired), markdown to paste into an issue. |
| `--custom-rules` | `PATH`, repeatable |  | For a CUSTOM- id: the rule file, folder or glob that defines it (repeatable); without it, the files `custom-rules` lists in this folder's .agent-audit-kit.yml. |

### `aak rule list`

List the rules, filtered by category, severity, OWASP id, CVE, detection mode or text.

`aak rule list [OPTIONS]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--category` | `mcp-config`, `hook-injection`, `trust-boundary`, `secret-exposure`, `supply-chain`, `agent-config`, `tool-poisoning`, `taint-analysis`, `transport-security`, `a2a-protocol`, `legal-compliance`, `mcp-server-card`, `composition`, `agentic-skill`, repeatable |  | Only rules in this category; repeat for more. |
| `--severity` | `critical`, `high`, `medium`, `low`, `info`, repeatable |  | Only rules of this severity; repeat for more. |
| `--owasp` | `ID`, repeatable |  | Only rules mapped to this OWASP id: ASI03 (Agentic), AST05 (Agentic Skills), MCP07 or MCP07:2025 (MCP), in any case; repeat for more. |
| `--cve` | `CVE` |  | Only rules that name this CVE id. |
| `--mode` | `static`, `opt-in` |  | static: rules a default scan can report; opt-in: rules only an opt-in flag, command or variable reports (`--llm-scan`, `aak pin`, ...). |
| `--fixable` | flag | off | Only rules `aak fix` can apply. |
| `--search` | `TEXT` |  | Only rules whose id, title or description contains TEXT, in any case. |
| `--format` | `table`, `json`, `ids` | `table` | table for reading, ids for one id per line (join them with commas for `aak scan --rules`), json for the `aak rule show --format json` object of each rule. |

### `aak rule lint`

Validate the RuleDefinition registry against AAK metadata invariants.

`aak rule lint [OPTIONS]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--ci` | flag | off | Exit 1 on any violation. |
| `--rule` | text |  | Lint only this rule_id. |
| `--incident` | text |  | Lint only rules carrying this incident reference (e.g. OX-MCP-2026-05-01, DEADBUGZ-2026-09). |

### `aak rule validate`

Check custom rule files and name each rule's first problem as path:line: message.

`aak rule validate [OPTIONS] [PATH]...`

No options.

### `aak rule test`

Run custom rules over the annotated samples in the X.test/ folder beside each X.yml.

`aak rule test [OPTIONS] [PATH]...`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--format` | `console`, `json` | `console` | console for reading, json (schemaVersion rule-test-v1) for scripts. |
| `--strict` | flag | off | Also fail a rule that no ruleid: or no ok: annotation tests, or that has no X.test/ folder. |

### `aak sbom`

Emit a CycloneDX 1.7 SBOM or AI-BOM (`--format aibom`), an SPDX 2.3 SBOM, or a CycloneDX 1.7 CBOM (`--format cbom`).

`aak sbom [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--format` | `cyclonedx`, `spdx`, `aibom`, `cbom` | `cyclonedx` | SBOM format. `cyclonedx` + `spdx` are standard SBOMs; `aibom` emits a CycloneDX AI/ML-BOM with machine-learning-model components, detected agent-platform SDKs, and rule-bundle provenance properties. `cbom` emits a CycloneDX 1.7 cryptographic bill of materials: the algorithms, protocol settings, certificates and key files (by path and PEM label, never their contents) that AAK's static readers saw, with each place they were seen; it is not a complete inventory and judges nothing. The companion exploitability document comes from `agent-audit-kit vex` and joins to the SBOM on purl. |
| `--spec-version` | `1.5`, `1.6`, `1.7` | `1.7` | CycloneDX version for `cyclonedx` and `aibom`, for an ingester that does not read 1.7 yet. 1.6 lists the tool as 1.7 does; 1.5 writes the document AAK wrote before 1.7 became the default (the legacy `metadata.tools` array, no `$schema`). The CBOM is 1.7 only and SPDX is 2.3, so naming another version with `cbom`, or any with `spdx`, is a usage error (exit 2). |
| `--output`, `-o` | path |  | Write SBOM to file (defaults to stdout). |

### `aak scanners`

List the scanner modules the engine runs — reproduces SCANNER_COUNT.

`aak scanners [OPTIONS]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--json` | flag | off | Emit the scanner manifest as JSON (count + module/name list). |

### `aak score`

Score a project (legacy AAK letter grade) OR annotate a SARIF file with AIVSS v0.8 scores via --aivss.

`aak score [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--badge` | flag | off | Generate SVG badge (project-score mode only). |
| `--badge-json` | flag | off | Write a shields.io endpoint badge to the -o file and NAME-provenance.json beside it (release, rule-bundle SHA-256, commit, date, counts; project-score mode only). |
| `--aivss` | flag | off | Annotate a SARIF file with AIVSS v0.8 scores. |
| `--output`, `-o` | path |  |  |
| `--include-advisory` | flag | off | Also count the findings of advisory-tier rules (AAK-MCP-ATTEST-001), as aak scan --include-advisory does; the config's include-advisory does the same. |

### `aak suggest`

Generate per-finding remediation hints from a SARIF run.

`aak suggest [OPTIONS] SARIF_PATH`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--pr` | flag | off | Emit a Markdown PR body suitable for `gh pr create --body-file -`. |
| `--apply-trivial` | flag | off | Apply the mechanically-safe fixes in-place, for rules marked auto-fixable (safe fixes only unless --unsafe-fixes). Writes a log to .agent-audit-kit/fix-log.json. Same engine as `agent-audit-kit fix`. |
| `--project` | path | `.` | Project root to apply fixes to with --apply-trivial (default: current directory). The SARIF argument says what was found; this says where to fix it. |
| `--dry-run` | flag | off | With --apply-trivial or --auto-pr, report what would change without writing. |
| `--auto-pr` | flag | off | Apply allow-listed mechanical fixes on a new branch and open a DRAFT PR via the `gh` CLI. Off by default. Refuses if any pending fix is for a rule outside the auto-PR allow-list, or if the working tree is dirty. AAK never handles a token: delivery runs under your own `gh auth`. |
| `--unsafe-fixes` | flag | off | With --apply-trivial or --auto-pr, also apply fixes that can change what runs. |
| `--output`, `-o` | path |  | Write the Markdown body here. Default: stdout. |

### `aak update`

Update the vulnerability database, the malicious-release feed and the advisory feed.

`aak update [OPTIONS]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--github-malware` | flag | off | Also add GitHub's malware advisories for the registries read (npm, pip, rust, go, maven, nuget, rubygems, composer and swift) to the feed. Needs GITHUB_TOKEN or GH_TOKEN, and takes about 1,200 API requests. |
| `--ecosystems` | `LIST` |  | Comma-separated OSV registries to download: PyPI, npm, crates.io, Go, Maven, NuGet, RubyGems, Packagist, SwiftURL (also gem, composer, swift; default: all nine, about 300 MB, of which npm is about 220 MB). A registry left out keeps the entries bundled with this release. |
| `--nvd-days` | integer, 0 to 120 | `120` | Also read the CNA version data of NVD records modified in the last N days into the advisory feed, for CVEs OSV has no package record of (at most 120, NVD's window; about 20 minutes and 200 MB for 120 days). 0 keeps the NVD entries cached before. Uses NVD_API_KEY when it is set. |
| `--export` | `BUNDLE` |  | After the update, pack the feeds in AAK_HOME into BUNDLE (a deterministic .tar.gz) for a host with no network, and write BUNDLE.sha256 beside it. A failed update exports nothing. |
| `--no-refresh` | flag | off | With --export: pack the feeds already in AAK_HOME without updating them first (no network). |
| `--sign` / `--no-sign` | flag | off | With --export: also sign BUNDLE with Sigstore, keyless, into BUNDLE.sigstore.json (network: Sigstore's Fulcio, Rekor and TUF services, and an OIDC identity: the CI job's, else a browser sign-in when stdin and stdout are a terminal; with neither it exits 2 before the update). Needs pip install "agent-audit-kit\[verify\]". Default: not signed. |
| `--import` | `BUNDLE` |  | Install the feeds from a bundle --export wrote, with no network. Checks its SHA-256 (--sha256, else BUNDLE.sha256 beside it) or its --signature, then every file against the bundle's manifest, and replaces the cached feeds only when all of it passes. |
| `--to` | `DIR` |  | With --import: install into DIR instead of AAK_HOME (~/.agent-audit-kit); scan with AAK_HOME=DIR to read them. |
| `--sha256` | `HEX` |  | With --import: the bundle's SHA-256, from a source you trust; else BUNDLE.sha256 is read. |
| `--signature` | `PATH` |  | With --import: the bundle's Sigstore signature (BUNDLE.sigstore.json), checked offline against the trust root sigstore ships. Needs pip install "agent-audit-kit\[verify\]". |
| `--release-tag` | `TAG` |  | With --signature: the signer must be this project's release workflow at TAG (vX.Y.Z). Without it, or --signer-identity, the release workflow at any version tag is accepted. |
| `--signer-identity` | `ID` |  | With --signature: the signer a bundle your organisation signed must carry (the certificate's identity: an email address or a workflow URL at a ref). |
| `--signer-issuer` | `URL` |  | With --signer-identity: the OIDC issuer that identity comes from. |
| `--require-signature` | flag | off | With --import: refuse a bundle without --signature. |
| `--allow-older` | flag | off | With --import: install a feed even when it was generated before the copy it replaces. |

### `aak verify`

Verify MCP tool definitions and server launches against pinned hashes.

`aak verify [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--live` | flag | off | Start each configured stdio MCP server after you approve it, connect to each https server, and list their tools, prompts and resources, then run the tool-poisoning rules on what they return. Never calls a tool or sends a credential. Starts local processes and makes network connections; command line only, no config-file key. |
| `--yes` | flag | off | With --live: approve every stdio server without asking, for CI (in a disposable container: starting a server runs its code). Each is printed with its command line before it starts. |
| `--live-server` | `NAME`, repeatable |  | With --live: contact only the configured server NAME (repeatable). |
| `--live-timeout` | `SECONDS` | `20` | With --live: the time one server gets, from its start to its last list (1 to 120, default 20). |
| `--live-env` | `NAME`, repeatable |  | With --live: expand ${NAME} in a server's env and headers from your environment (repeatable). An entry naming any other variable is left unset, and a header without one is not sent. |
| `--live-allow-private` | flag | off | With --live: also contact https servers at private addresses (RFC 1918, CGNAT, unique-local). Link-local and cloud metadata addresses are never contacted. |
| `--live-out` | `FILE` |  | With --live: write what each server listed, and why any was not, to FILE as JSON (live-v1). |

### `aak verify-bundle`

Verify a release file's SHA-256, or its Sigstore signature and signer.

`aak verify-bundle [OPTIONS] BUNDLE`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--signature`, `-s` | path |  | The Sigstore bundle published beside it, e.g. rules.json.sigstore.json. |
| `--tag` | text |  | Release tag the file came from (vX.Y.Z): pins the signer to that release. Without it, release.yml on any version tag is accepted. |
| `--offline` | flag | off | Use the trust root bundled with sigstore instead of refreshing it. |

### `aak vet`

Check a package, a launch command or a downloaded skill or server directory before installing it.

`aak vet [OPTIONS] [DIRECTORY]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--command` | `TEXT` |  | A launch or install command line to judge (npx, uvx, pip install, docker run, ...). Never run. |
| `--package` | `SPEC` |  | One package: npm:name@1.2.3 or pypi:name==1.2.3. |
| `--format` | `console`, `compact`, `json` | `console` | console for reading, compact for one line of JSON, json for indented JSON. |
| `--fail-on` | `critical`, `high`, `medium`, `none` | `high` | Exit 1 when a reason is at or above this severity. |
| `--max-feed-age` | `DAYS` |  | Call the malicious-release and advisory feeds stale past DAYS days, as aak scan does. |

### `aak vex`

Emit an OpenVEX v0.2.0 exploitability document for the scanned project.

`aak vex [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--format` | `openvex` | `openvex` | VEX format. Only `openvex` today; the flag exists so a CSAF arm can be added later without a breaking change to the command's shape. |
| `--output`, `-o` | path |  | Write the VEX document to file (defaults to stdout). |

### `aak watch`

Continuously monitor pinned tool surface for drift (Ctrl-C to stop).

`aak watch [OPTIONS] [PATH]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--interval` | integer | `300` | Seconds between checks (default 300 = 5 minutes). |
| `--webhook` | text |  | HTTP endpoint to POST a Slack-shaped JSON when drift is detected. Falls back to $AAK_WEBHOOK_URL. |
| `--once` | flag | off | Run a single check and exit (useful for cron/CI): 1 on drift, 2 when the pin file is unreadable or the check failed, 0 otherwise. |

### `aak watch-cve`

\[experimental\] Poll the NVD feed and print each CVE not seen before.

`aak watch-cve [OPTIONS]`

| Option | Value | Default | What it does |
|---|---|---|---|
| `--feeds` | text | `nvd` | Comma-separated feed IDs. Available: nvd (NVD 2.0 API; network only with --online). |
| `--online` | flag | off | Allow the nvd feed to fetch from the network. Off by default so CI and offline runs never make a network call; without it the nvd feed reads its on-disk cache. |
| `--interval-seconds` | integer | `1800` |  |
| `--max-iterations` | integer | `0` | 0 = run forever. |
| `--dry-run` | flag | off | Print new entries without recording them as seen, so the next run prints them again. |
<!-- cli-options:end -->

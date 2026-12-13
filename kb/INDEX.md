# Knowledge base

`kb/` holds what the code cannot tell you: client rulings, business rules, and why
things are the way they are. `kb/README.md` says what goes where and in what
format. Read it before you add or change anything in `kb/`.

## Keep it current

- When the user states a business rule, passes on a client ruling, or corrects you on
  one, write a decision file in `kb/decisions/` straight away. Then update the area
  page so it states the new truth. Do not wait for the commit: a long session is
  compacted and loses early detail.
- Before you work in an area, read its page. If your change makes anything in it
  false, fix the page in the same change.
- If a planned change contradicts a recorded rule or decision, and the user has not
  already said the rule changed, ask before you implement. Ask once, while planning,
  at most three questions. Record each answer as a decision.
- Record only what a new developer who reads only the code could plausibly get
  wrong, or undo. Bug fixes, refactors, styling and dependency bumps need no update.
- Edit pages in place so they state the present. Never add dated notes: history
  lives in `kb/decisions/`.
- The files go with the next commit. Keep your own work in progress in
  `CLAUDE.local.md`, which is never committed.

## Areas

One line per area: its page, what it covers, and the code it applies to.

- `kb/areas/rule-registry.md`: rule ids, severities, held and advisory tiers, taxonomies, limitations and rule pages. Code: `agent_audit_kit/rules/`, `rules.json`
- `kb/areas/scanners.md`: detection scanners and file readers: the scanner contract, bounded readers, stand-down passes, taint. Code: `agent_audit_kit/scanners/`, `engine.py`
- `kb/areas/cve-dispositions.md`: CVE pins and the ledger: the watcher, batch PRs, `CHANGELOG.cves.md`, the CVE gate, the latency page. Code: `agent_audit_kit/scanners/*_pins*.py`, `scripts/cve_watcher.py`
- `kb/areas/advisory-feeds.md`: the advisory feed (OSV, NVD, CISA KEV), the malicious-release feed, runtime and host advisories, `aak update`, bundled feeds. Code: `agent_audit_kit/advisory_feed.py`, `nvd_feed.py`, `data/`
- `kb/areas/scan-and-outputs.md`: `aak scan`, config, suppressions and waivers, org policy, exit codes, SARIF and reports. Code: `agent_audit_kit/cli.py`, `commands/`, `output/`, `suppression/`
- `kb/areas/machine-discovery.md`: `aak discover`, `--machine`, the client surfaces table, fleet and inventory, host versions. Code: `agent_audit_kit/discovery.py`, `surfaces.py`
- `kb/areas/integrations.md`: the GitHub Action, pre-commit, CI templates, the agent plugin, config-gate hooks, MCP-server mode, the VS Code and Zed extensions. Code: `action.yml`, `agent_audit_kit/integrate/`, `gate/`, `integrations/`, `vscode-extension/`
- `kb/areas/runtime-and-live.md`: `aak proxy`, `--live`, `--llm-scan`, `--probe-tls`, `aak vet`. Code: `agent_audit_kit/proxy/`, `live/`, `mcp_wire/`
- `kb/areas/releases.md`: cutting, gating, publishing and verifying a release. Code: `.github/workflows/release.yml`, `build-and-attest.yml`, `pyproject.toml`, `CHANGELOG.md`
- `kb/areas/counts-and-generated-pages.md`: count guards, generated pages, README anchors, the GitHub About text, the docs site and playground. Code: `scripts/check_counts.py`, `scripts/sync_*.py`, `scripts/gen_*.py`, `site/`, `public/`, `mkdocs.yml`
- `kb/areas/benchmarks-and-research.md`: the State of MCP report, the FP benchmark, MCPTox, published numbers and their receipts. Code: `benchmarks/`, `research/`
- `kb/areas/ci-and-repo-governance.md`: CI workflows, the branch ruleset, bots, Scorecard, CodeQL, merge rules, the trust and governance pages. Code: `.github/`, `Makefile`, `SECURITY.md`, `GOVERNANCE.md`, `docs/trust/`

## Also here

- `kb/domain/overview.md`: the business, in the client's terms
- `kb/domain/people.md`: who decides what, and who to ask
- `kb/domain/glossary.md`: client terms and what they map to in the code
- `kb/open-questions.md`: what is still unanswered, and who must answer it

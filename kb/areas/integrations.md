---
owners: [sattyamjjain]
last_verified: 2026-12-20
---
# Integrations

Every place AAK runs besides a terminal: the GitHub Action and its image, the pre-commit hooks, the CI
templates, the config-gate hooks inside assistants (`aak hook`), AAK's own MCP server
(`aak mcp serve`), the agent skills and plugin, `aak integrate`, the VS Code and Zed extensions, and
the store and directory listings. Most of it was built in the completeness build of 6 to 7 Dec 2026.
Sattyam Jain (owner) decides defaults that change what users' builds and assistants do, and every
submission made in his name.

Module detail is in `agent_audit_kit/CLAUDE.md` (gate/, integrate/, mcp_server/, ide/) and
`vscode-extension/CLAUDE.md`. This page holds the rulings and traps.

## GitHub Action

- A Docker action. The image's own entrypoint is the CLI (`docker run IMAGE scan /project`);
  `action.yml` selects the input bridge with `entrypoint: /entrypoint.sh`. Until #803 the image ran the
  bridge, so every documented `docker run` exited 2.
- The container runs as root on purpose. Docker actions must write results into the runner's
  workspace, and v0.3.6's non-root user broke every consumer. The Dockerfile says why.
- The image carries the `taint` extra, so Action users get data-flow results.
- The Action never uploads SARIF. `write-sarif` (default `'true'`) writes the file and sets the
  `sarif-file` output; users add `github/codeql-action/upload-sarif` with `security-events: write`.
  `upload-sarif` never uploaded either. It is a deprecated alias of `write-sarif`, removed in 0.9.0
  ([why](../decisions/2026-12-06-upload-sarif-deprecated-removed-in-0-9-0.md)). The published v0.7.0
  Action wrongly says "removed in 0.8.0"; later releases say 0.9.0. The removal waits in draft
  PR #1380.
- Every `python3` in `entrypoint.sh` runs with `-I`, so it imports only the image's installed
  modules; `tests/test_entrypoint_summary.py` fails on one without it.
- Inputs are positional slots read by `entrypoint.sh`. A new input takes the next slot; a removed one
  leaves `''` in its slot. Never renumber (`tests/test_action_inputs.py` `SLOTS`)
  ([why](../decisions/2026-12-06-action-input-slots-never-move.md)).
- `update-feeds` defaults to `'true'` and runs `update --nvd-days 0` before the scan. A failed update
  warns and scans anyway ([why](../decisions/2026-11-19-action-update-feeds-nvd-days-0.md)). So the
  true claim is "the CLI is offline by default; the Action refreshes feeds unless
  `update-feeds: false`".
- Defaults: `fail-on: high`, `sarif-suppressed: omit` ([scan-and-outputs](scan-and-outputs.md)).
- `no-suppressions` (slot 24) defaults to `'false'` and passes `--no-suppressions`, so a pull request
  cannot accept its own findings through the repository's comments, waivers or baseline. It is not the
  default: teams that adopted AAK with a baseline would see every accepted finding fail
  ([why](../decisions/2026-12-20-action-no-suppressions-input.md)).
- There is no `v1` tag or branch. Docs and the console tip pin a release tag.

## Pre-commit hooks

The published hook never ran before #1330: `types: [json, yaml]` requires a file to carry both tags,
so zero files matched and every user saw "Skipped" and thought they were gated. Now neither hook sets
`types`. Their `files` regex covers every file a scanner reads, both fail on HIGH, and neither writes
SARIF into the tree. A second hook, `agent-audit-kit-all`, runs on every commit for MCP server authors
([why](../decisions/2026-12-06-precommit-hook-selects-every-surface.md)).
`tests/test_precommit_hook_selection.py` runs pre-commit's own classifier against the surface table.

## CI templates

- `ci/` holds templates for GitLab, Azure DevOps, Jenkins, Bitbucket, CircleCI and Tekton, pinned to
  the release; the release cut moves `AAK_VERSION`.
- None has run live on its platform. Each docs page says so; replace that line with the run date after
  a real run ([why](../decisions/2026-12-06-ci-templates-ship-before-live-runs.md)).
- GitLab splits a gating job (JUnit, `artifacts: when: always`) from a report job (`--fail-on none`,
  `--format gitlab-sast` as `reports: sast`), because GitLab ingests a report only from a successful
  job ([why](../decisions/2026-12-06-gitlab-template-gating-and-report-jobs.md)). GitLab Free never
  shows SAST in the Security tab; its users get the MR test summary and the downloadable report.
  The template once pinned 0.3.0 and filed SARIF as `sast`, which GitLab does not read.
- `aak bitbucket-insights` talks only to `api.bitbucket.org` over HTTPS, with a token from
  `AAK_BITBUCKET_TOKEN`.

## Config-gate hooks (`aak hook`)

An assistant's hook runs `aak hook HOST EVENT` before a tool call. The gate judges the file the edit
would produce.

- It denies an edit that adds a HIGH or CRITICAL finding, and fails closed: any internal error denies
  the edit with a reason. Opt-outs: `--on-failure allow`, `AAK_GUARD_SKIP_ON_ERROR=1`, or
  `AAK_GUARD_DISABLE=1`. There is no explicit allow decision
  ([why](../decisions/2026-12-06-config-gate-fails-closed.md)).
- The plugin's hooks also fail closed when `uv` is missing.
- The gate defaults to HIGH while `aak scan` defaults to CRITICAL. Claude Code's `ConfigChange` blocks
  only on CRITICAL, since it cannot tell new findings from old
  ([why](../decisions/2026-12-06-gate-thresholds-differ-from-scan.md)).
- The project's `gate:` keys can only tighten. The org policy floor does not tighten the hooks.
- An agent cannot switch the gate off. Edits that remove or narrow an AAK hook handler, set
  `disableAllHooks`, disable the plugin, add an `AAK_GUARD_*` key, or loosen `.agent-audit-kit.yml`
  (exclusions, waivers, baseline, `extends`, lower `severity-overrides`) are denied with "ask the user"
  (`gate/protect.py`). The user can make any of them.
- Shell-command vetting also fails closed; `--shell warn|off` or `AAK_GUARD_SKIP_SHELL=1` loosen it.
- Verified end to end only in Claude Code (2.1.337): the gate denied an agent writing an
  unauthenticated server into `.mcp.json`. Codex, Copilot, Cursor, Gemini, Kiro and Antigravity are
  `UNVERIFIED`, built from vendor pages.
- Latency: a gated edit meets its 400 ms p95 budget. An edit to a file the gate does not judge takes
  about 180 ms against a 150 ms budget, because `cli.py` imports the engine first. The fast path is
  Sattyam's call.

## AAK's MCP server (`aak mcp serve`)

- Stdlib JSON-RPC, not the `mcp` SDK, which needs Python 3.10 and AAK supports 3.9. Offline always: it
  never imports `live`, `verification`, `llm_scan`, `pq_probe` or `advisories`, so it never starts a
  configured server. Read-only unless `--allow-write`; its fix tool applies safe fixes only
  ([why](../decisions/2026-12-06-mcp-server-is-stdlib-and-offline.md)).
- Agent Plugins hosts start a plugin's server inside the plugin's folder. Started there without
  `--root` or `CLAUDE_PROJECT_DIR`, the project tools refuse and say why, instead of scanning the
  plugin and reporting its findings as the user's
  ([why](../decisions/2026-12-07-mcp-server-refuses-to-scan-plugin-folder.md)).
- Codex's and Copilot's docs do not say where they start a server, so AAK's docs tell users to pass
  `--root`.
- `integrations/mcp-registry/server.json` follows `__version__` through the release cut.

## Skills, the plugin and `aak integrate`

- Three skills: audit the project, vet before install, explain a fix. Their `allowed-tools` grant the
  exact scan command line, never a `scan:*` prefix, and never pre-approve a fix
  ([why](../decisions/2026-12-07-skills-pre-approve-exact-commands-only.md)).
- Skills, plugin manifests and `uvx agent-audit-kit==<version>` launchers are pinned to a release and
  moved by `scripts/sync_repo_metadata.py --write` at the cut ([releases](releases.md)).
- One plugin for seven hosts lives in `integrations/plugin/`. Users install it from a mirror repo CI
  pushes at each release. The mirror has no rulesets, which would block the release deploy key
  ([why](../decisions/2026-12-10-plugin-mirror-repo-without-rulesets.md)).
- AAK reports MEDIUM and LOW findings on its own plugin and registry entry (AAK-MCP-005 on every `uvx`
  launch, AAK-MCP-ATTEST-001). They stay, with no waiver: hiding them would game the rules
  ([why](../decisions/2026-12-07-own-plugin-mediums-accepted-without-waiver.md)).
  `tests/test_plugin_dogfood.py` compares the exact expected set three ways.
- AAK-HOOK-007 fires above 15 hook handlers, and the plugin's Claude Code hooks sit exactly at 15. A new
  handler changes the plugin's grouping, never the threshold
  ([why](../decisions/2026-12-06-hook-007-threshold-not-raised-for-own-plugin.md)).
- Known gaps: AAK's readers do not follow a plugin manifest's component paths; no MCP `roots` support;
  no Copilot `lsp.json`.
- `aak integrate HOST` plans every edit in memory and writes nothing on a refusal. It refuses to
  overwrite an AAK block or agent file that differs from its own. It writes no
  `enabledMcpjsonServers`: which servers start without asking is the user's choice
  ([why](../decisions/2026-12-07-integrate-writes-no-mcp-allowlist.md)).
- Codex's public plugin directory excludes plugins with hooks, so `aak integrate codex` is how Codex
  users get the gate.

## agent-airlock starter policy

`aak scan --airlock-policy-out FILE` writes a starter policy for agent-airlock, Sattyam's runtime
enforcement project, from the findings the run's reports list (`output/airlock_policy.py`).

- It only refuses or tightens: an empty `allowed_tools`, `default_deny = true`, and deny entries. It
  never allows a tool or a server, and `verify` refuses anything else before the file is written
  ([why](../decisions/2026-12-19-airlock-policy-never-allows.md)).
- It is an option on `aak scan`, not a command or a `--format` value: the programme order's R1 allows no
  new command or output format, and only the scan holds the settled findings (suppressions, advisory
  tier, severity overrides, floor) every report agrees on.
- TOML, because a JSON policy cannot carry a comment key. It is checked against agent-airlock v1.3.5's
  `policy_v1` schema, vendored in `tests/fixtures/airlock/` and pinned by SHA-256.
- FILE must not exist: a starter policy is meant to be edited, so AAK never overwrites one. The file is
  written 0644, since agent-airlock refuses a group- or other-writable policy on POSIX.
- What maps: tool names from tool-description evidence to `denied_tools`; `SHELL_RULES` and the SSRF
  prefixes to capability and shell denies; servers and everything else to comments.

## Editor extensions

- VS Code: a client of AAK's language server, which checks each open buffer through the code
  `aak check-file` runs, plus an older workspace-scan half. Details in `vscode-extension/CLAUDE.md`.
- A hidden finding reads as clean. So nothing maps to Hint (VS Code hides Hints from Problems and F8),
  and even minor cases where an on-disk finding could stay hidden were fixed before shipping
  ([why](../decisions/2026-12-06-editor-never-hides-a-finding.md)). Known gap against that rule: the
  scan half reads none of `summary.complete`, `scannerFailures` or `llmGaps`, so an INCOMPLETE scan
  shows as a partial clean result.
- The extension took five accessibility review passes. Web pages (the playground) are built to WCAG 2.2
  AA. The playground says a result is not clean when pasted JSON does not parse, and its Node tests
  skip without Node, so every test job needs Node on PATH.
- Marketplace: publisher `sattyamjjain`, created 2026-12-10 (the id can never change). 0.7.2 was
  uploaded by hand; releases publish through trusted publishing (`release.yml`, environment
  `vscode-marketplace`), since personal access tokens were retired on 1 Dec 2026.
- Open VSX (Cursor, Windsurf, VSCodium, Gitpod): namespace `sattyamjjain`, published by trusted
  publishing from `release.yml` since 0.7.4 ([releases](releases.md) has the setup).
- The icon is the site's purple mark ([why](../decisions/2026-12-10-extension-icon-is-the-site-mark.md)).
  A store picks up a new icon only from a new published version.
- Zed: a small Rust/WASM extension, id `agent-audit-kit-lsp` (renamed while it had no users). Listing it
  means a submodule PR whose body a person writes; an overlapping tool is already listed. Its manifest
  names Sattyam by his GitHub no-reply address ([why](../decisions/2026-12-13-zed-author-noreply-address.md)).
- Any CLAUDE.md under a folder that builds its own package goes in that package's ignore file too: the
  wheel's `**/CLAUDE.md` exclude does not reach a `.vsix` (#877).

## Store and directory listings (status 2026-12-12)

All are submitted in Sattyam's name, so each waits for him.

| Where | State and rules |
|---|---|
| Anthropic plugin directory | Submit from the mirror: the main repo is over the 10,000-file limit. Pinned `uvx` launchers are held until a reviewer clears each version, a hold, not a rejection. |
| OpenAI (Codex) directory | A plugin with a local stdio server is desktop-only and partner-allowlisted. Needs a verified developer identity, a short description of 30 characters or fewer, and an icon. A skills-only package was the way in ([why](../decisions/2026-12-13-codex-skills-only-package.md)), but OpenAI refused it at upload on 29 December 2026: no more skills-only submissions for now. His identity is verified. A hosted MCP version needs his decision. |
| Grok Build | A PR to `xai-org/plugin-marketplace` pinned by commit, keywords naming the product. Reviewers are told the Cursor-format `beforeShellExecution` hook has no matcher and is fail-open, with an offer to drop it. |
| Kiro | A registry form; `integrations/plugin` already loads as a Kiro power. |
| github/awesome-copilot | The External Plugin issue form, not a PR. Submitted for 0.7.16 on 27 December 2026 (github/awesome-copilot issue 7554), waiting for a maintainer; do not open a second one. |
| Docker MCP Catalog | Closed: `docker/mcp-registry` has been archived since 16 December 2026, GitHub refuses pull requests to it, and no official replacement was found. The draft stays in `integrations/docker-mcp/`, unsubmitted. |
| MegaLinter | The plugin is `integrations/megalinter/`, built on his exception to the no-new-features order, for MegaLinter only ([why](../decisions/2026-12-28-megalinter-plugin-is-an-exception.md)). Listing is a PR to `.automation/plugins.yml` there. Their `CLAUDE.md` sets the steps an agent's PR must follow and bars any mention of Claude in it, so whether and how to submit is his call. Released MegaLinter (10.2.0) refuses descriptor keys its development docs already ask for. |
| Glama, then the punkpeye list | Glama first; the list wants a Glama badge and backlink. |
| awesome-mcp-security | Tool listings need 50 stars, so the State of MCP report goes in as research. |

## If you are changing this

- A new Action input: next slot in `action.yml` and `entrypoint.sh`, and a row in `SLOTS`. Never move
  or delete a slot.
- Remove `upload-sarif` and the other deprecations only at the 0.9.0 cut. The policy keeps a deprecated
  surface working for two minor releases.
- The gate must stay fail-closed. A new error path denies unless an opt-out is set, and the gate never
  answers "allow".
- Adding a Claude Code hook handler to the plugin crosses AAK-HOOK-007. Regroup instead.
- Never hand-edit a pinned AAK version in a template, skill, manifest or extension. The release cut
  moves them all.
- Ask Sattyam before: anything submitted or published in his name, creating store accounts or tokens,
  making a hook fail open, or changing a surface's default `fail-on`.

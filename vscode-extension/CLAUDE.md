# VS Code Extension — AgentAuditKit

<!-- AUTO-MANAGED: module-description -->
## Purpose

VS Code extension with two halves. A language client starts AAK's language server (`agent-audit-kit inspect-ide --serve`) and sends it every open file a generated glob matches, so the server checks each buffer as `aak check-file` does, as you type. The older half runs `agent-audit-kit scan` over the first workspace folder on the scan command (and on save when `autoScanOnSave` is on, default off) and imports SARIF files. With the server on, nothing scans the workspace at activation.

On the release train: `package.json` `version` is AAK's `__version__` (`tests/test_version_consistency.py`), moved by `scripts/sync_repo_metadata.py --write` in the release PR, because the extension's fallback server is `uvx agent-audit-kit==<its own version>`. On every tag, `release.yml`'s `vscode-extension` job runs `npm test`, packages the .vsix (attached to the GitHub Release) and publishes it to the Marketplace (`vsce publish --oidc`) and Open VSX (`ovsx publish`); each publish skips with a step-summary notice until the owner's publisher accounts exist (`docs/RELEASING.md` section 8). The manifest's `license` mirrors the root Apache-2.0, and `LICENSE` is a byte copy of the root one (`tests/test_editor_surfaces.py`).

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Module Architecture

```
vscode-extension/
  src/
    extension.ts         # Entry point: activate/deactivate, the workspace scan (child_process.execFile) and its command's progress and result messages, and the language server's start and restart commands. No Quick Fix: AAK edits nothing from the editor, and a remediation is in each diagnostic's related information (a test pins its absence)
    lsp.ts               # AgentAuditLanguageServer: the vscode-languageclient LanguageClient, started, stopped and restarted on a settings change
    serverCommand.ts     # No `vscode` import, so `npm test` runs it under plain Node: chooseServerCommand, parseVersion, documentSelector, SERVER_ARGS
    messages.ts          # No `vscode` import either: findingCount ("1 finding"), rulePage (the same URL as rules/links.help_uri), scanFailureReason, the shared diagnosticShape and the SARIF score bands, debounced
    diagnostics.ts       # makeDiagnostic, the one vscode.Diagnostic builder the scan and SARIF import share (never a Hint), and keyOf (rule id + line)
    scanView.ts          # No `vscode` import: ScanView keeps the scan's result per file and leaves out what the language server accounts for there, one entry per server entry; guardedSink; whenStopped
    surfaces.generated.ts # DOCUMENT_PATTERNS and PARTIAL_RULES (fastpath.PARTIAL_RULES), written by scripts/gen_editor_surfaces.py (`make editor-surfaces`); never edit by hand
    sarifReader.ts       # SARIF → diagnostics: loadSarif, applySarifToDiagnostics, registerSarifCommands
    test/                # node:test unit tests of serverCommand.ts, messages.ts and scanView.ts, compiled to out/test/ and left out of the .vsix
  images/icon.png        # 256x256 Marketplace icon, the site mark (scripts/gen-icons.mjs in the website repo)
  LICENSE                # Copy of the root LICENSE
  package.json           # Manifest — contributes.configuration + contributes.commands
  package-lock.json      # Tracked: CI and the release job install with `npm ci` from it; `sync_repo_metadata.py --write` moves its two root version fields with package.json's
  tsconfig.json          # TypeScript config
  README.md              # Marketplace-facing readme
  .vscodeignore          # Package exclusions: sources, out/test/, and this CLAUDE.md (the wheel's **/CLAUDE.md exclude does not reach the .vsix, #877); node_modules/ is packed
  out/                   # Compiled JS output (generated, untracked)
```

- **Activation**: `onLanguage:` json, yaml, jsonc, markdown, toml, and `workspaceContains:` `**/.mcp.json`, `**/SKILL.md`. VS Code has no built-in TOML language, so `onLanguage:toml` fires only with a TOML extension installed; the globs select TOML files either way.
- **Settings**: `agent-audit-kit.enable` (off turns off both halves), `agent-audit-kit.severity` (the scan's floor, critical…info, default `low`), `agent-audit-kit.autoScanOnSave` (default `false`), `agent-audit-kit.languageServer.enabled` (default `true`), `agent-audit-kit.languageServer.command` (string array, default `[]`, `"scope": "machine"` so only user settings set it: a workspace choosing the program would run code on open; a test pins the scope).
- **Commands** (declared in `contributes.commands` and registered in code): `agent-audit-kit.scan`, `agent-audit-kit.showOutput`, `agent-audit-kit.loadSarif`, `agent-audit-kit.restartLanguageServer`
- **Output**: `./out/extension.js` (`main` in the manifest). One log output channel, "AgentAuditKit" (`createOutputChannel(name, { log: true })`, which the language client requires), shared by the scan and the client.
- **Server command** (`chooseServerCommand`): the setting if non-empty; else `agent-audit-kit inspect-ide --serve` when `agent-audit-kit --version` equals the extension's version; else `uvx agent-audit-kit==<version> inspect-ide --serve` when `uvx --version` runs (downloads from PyPI once); else the CLI at another version, noted in the log; else a short warning with Restart Language Server, Open Settings and Show Log buttons (the full text goes to the log). **Never set `transport` in `ServerOptions`**: vscode-languageclient appends `--stdio` to an executable's args for `TransportKind.stdio`, and `inspect-ide` rejects it; unset, the client still uses stdio (`tests/test_editor_surfaces.py` pins this).
- **Diagnostic collections**: the workspace scan writes `agent-audit-kit`, the language client `agent-audit-kit-live`, SARIF imports `agent-audit-kit-sarif`, so none clears another. All three write one shape: source `AgentAuditKit`, message `[RULE-ID] SEVERITY: title` plus `: evidence` when there is evidence, `code` linking an AAK rule's page, CRITICAL/HIGH Error, MEDIUM Warning, the rest Information, never Hint (Problems and F8 skip Hints). The server builds it in Python (`ide/lsp_diag.py` `SOURCE`, `_diagnostic`, `_LSP_SEVERITY`), the extension in `messages.ts` `diagnosticShape` through `makeDiagnostic`; `tests/test_lsp_server.py` holds the two equal. A SARIF `security-severity` reads back through CVSS bands (9, 7, 4, 1; under 1 is INFO), so AAK's 9.5/7.5/5.0/2.0/0.5 return as its five words; the title comes from the run's rule table, the evidence from the message's `Evidence:` tail.
- **Scan de-duplication** (`scanView.ts`): VS Code never merges collections, so the scan keeps its result per file and publishes only the findings the server has not reported on that file since the scan (same rule id, same line), read from the client's own collection (`client.diagnostics`; a source cannot tell them apart any more). The client middleware's `handleDiagnostics` fires `onDidPublish` with `{uri, open, dirty}`; `onDidStop` fires from `stop()` and from the client's state reaching Stopped (`whenStopped`), since a crashed server clears its diagnostics with no publication. Hiding is counted: per key, at most as many scan entries as the server reports (hidden counts keep the most since the scan). Hidden stays hidden: a fix in the buffer never brings the scan's older copy back (a screen-reader user checking the fix with F8 would hear it again). A clean publication of an open file reflects the disk, so for each key the server has reported, the store takes copies of its current entries (`copyDiagnostic`, already the shared shape) in place of as many scan entries as it ever accounted for: a fixed finding leaves the store, one a saved edit moved sits at its new line, and scan entries it never accounted for stay. `PARTIAL_RULES` (the rules the server runs on the file alone) are hidden only while the server reports them now, never kept hidden, never removed from the store, and never copied into it. Closing the file (no longer in `workspace.textDocuments`) drops its hidden counts and the store shows, the last clean state, which is the disk, so a fix closed unsaved shows again; the server stopping drops every hidden count (`serverStopped` is safe to repeat); `replace` resets them to what the server reports then. Findings the server never reports, cross-file ones included, always show. These updates never change the "scan finished" count, which `replace` takes from the scan. `deactivate` stops the server before disposing the collection, and `guardedSink` ignores writes once disposed. A start failure is reported by the client itself (an error with a Go to output button); `lsp.ts` only logs it. `client.start()` runs inside a window progress ("AgentAuditKit: starting language server"), since the first uvx start downloads.
- **Messages people see** (accessibility-reviewed): every notification starts "AgentAuditKit" and counts read as words (`findingCount`, never `finding(s)`); each points somewhere with a button: the scan command ends with "scan finished, N findings (M already shown by the language server)" (`scanFinishedMessage`; N counts every finding, the floor-filtered list; the parenthesis only when M > 0) and Open Problems, or "the scan did not finish: <reason>" (never Node's message, which repeats the command line) and Show Log, or, checked before any progress, the turned-off message and Open Settings; no open folder offers Open Folder; the restart command says restarted or turned off (Open Settings); settings writes restart the server through a 2 s debounce, so a burst of keystrokes gives one start; Show output log moves focus to the log; SARIF loading says how many results it showed, with Open Problems. Settings with code in their text use `markdownDescription`, enums carry `enumDescriptions`, titles have no slashes. `tests/test_editor_surfaces.py` holds these.
- **Scan path**: `extension.ts` invokes the CLI via `child_process.execFile` with a 60 s timeout and a 5 MiB stdout buffer — the extension carries no scanning logic of its own, so in-editor results match `agent-audit-kit scan` within those bounds. No stdout (the timeout, a CLI error) logs `Scan failed`; truncated or unparseable stdout (past the buffer) logs `Failed to parse scan output`; either way `runScan` resolves a reason (`scanFailureReason`) before the collection is cleared, so the previous diagnostics stay, and the scan command shows that reason. Scans on save stay silent but for the log.
- **CLI contract**: `AuditFinding` / `AuditReport` in `extension.ts` mirror the camelCase keys of `output/json_report.py`, read from `scan <folder> --format json --severity <sev>`. `tests/test_vscode_json_contract.py` parses those interfaces and fails when `json_report.py` stops writing a key they read. They read none of `summary.complete`, `scannerFailures` or `llmGaps`, so an INCOMPLETE run (a scanner crash still writes JSON and exits 1) renders as a partial clean result, and the log line states both the `--severity`-filtered `findings` count it publishes and `summary.total`, plus `summary.advisoryHidden` (written only when the scan hid advisory-tier findings) with the `--include-advisory` that shows them.

**A command needs both halves.** `registerCommand` in code makes it callable; `contributes.commands` in the manifest makes it reachable from the Command Palette. `sarifReader.ts` was unreachable for a long stretch because `activate()` never called `registerSarifCommands`, and `scan` and `showOutput` were registered but undeclared, so none of the extension's commands appeared in the palette. When adding a command, do both, then confirm with `npm run compile` that `out/extension.js` requires the new module.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Module-Specific Conventions

- **Language**: TypeScript, compiled with `tsc` (no bundler)
- **Build**: `npm run compile` (`tsc -p ./`); **type-check**: `npm run typecheck` (`tsc --noEmit`)
- **Test**: `npm test` compiles, then runs `node --test "out/test/*.test.js"`. Only modules with no `vscode` import can be tested this way; there is no VS Code integration test (it would download and open VS Code), so keep logic in `serverCommand.ts`-style modules and the VS Code glue thin.
- **Watch**: `npm run watch` (`tsc -watch -p ./`)
- **Lint**: `npm run lint` (`eslint src --ext ts`) cannot run as is: `eslint` is not in `devDependencies`, and there is no ESLint config or TypeScript parser. `tsc` under `strict` is the local check
- **Package**: `npx @vscode/vsce package`; its `vscode:prepublish` script runs `npm run compile` first, so a package never ships a stale `out/`. vsce packs only production dependencies from `node_modules/`, so the .vsix carries vscode-languageclient and its deps (about 420 KB in all)
- **Engine**: VS Code `^1.91.0`, the floor vscode-languageclient 12 requires
- **Category**: `Linters`
- The root `ruff` / `mypy` targets do not cover it; root `pytest` reads its sources and manifest as text (`tests/test_vscode_json_contract.py` pins the CLI contract, `tests/test_editor_surfaces.py` the generated globs, the setting's scope, the types-equal-engine rule, the transport rule, `.vscodeignore` and LICENSE). `.github/workflows/vscode-extension.yml` runs `npm ci`, `tsc --noEmit`, `npm test` and `vsce package` on any change under `vscode-extension/`, then reads the .vsix back (vscode-languageclient present; no CLAUDE.md, sources or tests), and it is the only CI job that builds this code, so a red one on a Dependabot PR is real. Dependabot covers the npm dependencies in one grouped PR, package.json and the lockfile together, except `@types/vscode`, which moves with `engines.vscode` by hand, and `@types/node` majors, which would describe a newer Node than VS Code bundles. CodeQL analyses `src/` as `javascript-typescript`; `paths` in `codeql.yml` keeps the repo's deliberately vulnerable JS fixtures out. `tsconfig.json` lists `types: ["node", "vscode"]` because TypeScript 7 no longer loads every `@types/*` package by default.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: dependencies -->
## Key Dependencies

- `vscode-languageclient` — the one runtime dependency, pinned exactly (`12.0.0`) because the .vsix ships it; version 12 requires `engines.vscode ^1.91.0`
- `@types/vscode` — VS Code API types, pinned to exactly the `engines.vscode` floor (`1.91.0`), so `tsc` rejects an API newer than the oldest VS Code the manifest claims (a test holds the two equal)
- `@types/node` — Node.js types (`node:test` included)
- `typescript` — compiler
- `@vscode/vsce` — packaging and Marketplace publishing; `ovsx` — Open VSX publishing. Both pinned exactly and run with `npx --no-install`, so the release job fetches no other version

The lockfile is tracked, so the runtime dependency's own dependencies (semver, minimatch) are the versions and integrity hashes it names, and move only in a Dependabot PR. The `agent-audit-kit` CLI (or uv) is a runtime prerequisite rather than a package dependency.

<!-- END AUTO-MANAGED -->

<!-- MANUAL -->
## Notes

Add extension-specific notes here. This section is never auto-modified.

<!-- END MANUAL -->

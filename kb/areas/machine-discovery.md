---
owners: [sattyamjjain]
last_verified: 2026-12-12
---
# Machine discovery

Which AI coding clients a project or a machine has, and which of their files AAK reads. `aak discover` lists
them; `aak scan --machine` scans the user's and the machine-wide configs instead of a project; `aak inventory
merge` joins many machines into one fleet table; `aak inspect-ide` gives editor-shaped diagnostics. The
motivating risk is OWASP MCP09, shadow MCP servers nobody listed.

How the code is laid out is in `agent_audit_kit/CLAUDE.md` and the module docstrings of `surfaces.py`,
`discovery.py` and `fleet.py`. This page holds the rulings.

## One table for every client path

Every client file AAK knows is one row of `surfaces.CLIENTS`: its path, scope (project, user, system), the
scanners that read it, whether the client loads it, and the source the path came from. Discovery, the
scanners, the one-file fast path, the pre-commit hook and `aak discover --list-surfaces` all derive from it
([why](../decisions/2026-12-06-one-per-client-surface-table.md)).

Why it exists: on 2026-12-06 `discover` and the scanners disagreed. Discover said Gemini CLI read nothing
while `mcp_config` read `.gemini/settings.json`; `claude_desktop_config.json` bypassed the core MCP rules;
Kiro and Roo paths were not where those clients keep files. The first table PR proved today's discovery output
identical before and after, and only then did anything change. The client count grew from eleven to
twenty-five during the December build (#29, #31, #32, #36).

- A new client path is a row, never a literal in a scanner. `tests/test_surfaces.py` checks each row's readers
  read a probe file, and fails on a new path literal in a scanner.
- A row with no readers but marked for discovery shows in `discover` as not parsed yet (`NOT_YET_SCANNED`).
- `loaded` records whether the client really reads the file: `yes`, `after-trust`, `after-approval`,
  `legacy`, `no` or `unknown`. User-file anchors follow the client's own variables (`CODEX_HOME`,
  `COPILOT_HOME`, `CLAUDE_CONFIG_DIR`, `XDG_CONFIG_HOME`, `APPDATA`, `LOCALAPPDATA`).
- Each module's file kinds are in `scanner_surfaces.SCANNER_SURFACES`. `aak check-file` runs only the modules
  mapped to the checked file's kind, so a missing kind skips a scanner in silence: `check-file` on an
  `AGENTS.md` once skipped the EU AI Act Article 50 check that `aak scan` ran. A new scanner adds its row, or
  `test_every_registered_module_is_declared` fails.

### Which paths go in

- A path goes in only from the client's own docs or a confirmed install. Antigravity CLI's paths wait for its
  own docs; Gemini CLI's stay because people still use it
  ([why](../decisions/2026-12-06-client-paths-from-confirmed-sources.md)). Some rows still rest on secondary
  sources that disagree (Kilo, Kiro hooks, the Gemini skills folder).
- Where a client's docs disagree on whether a file loads, AAK reports at full severity and states the doubt
  ([why](../decisions/2026-12-06-report-and-state-uncertainty-when-client-docs-disagree.md)). Amp's workspace MCP servers are the
  standing case: full severity, row marked `after-approval`
  ([why](../decisions/2026-12-10-amp-workspace-servers-full-severity.md)).
- Roo Code was archived in May 2026. AAK keeps reading its files, because installed copies still read them.
- Codex ignores `notify` and `[profiles.*]` in a project's `.codex/config.toml`, so the settings-helper rule
  judges `notify` in user files only. `.codex/agents/*.toml` is not read, because an agent file cannot override
  the parent's approval or sandbox settings.

### Which MCP config locations count

One list of MCP config locations, read the same way by every scanner
([why](../decisions/2026-11-28-one-mcp-config-list.md)). Claude Code's `.claude/mcp.json` is left out
(`loaded="no"`): Claude Code's docs name only the root `.mcp.json`. The headless-CI checks in
`agent_trust_surface` take only Claude Code's and Cursor's MCP configs, since a headless run loads only its own
client's config, never Windsurf's or Kiro's.

## `aak discover`

- With PATH it lists that project's per-client files. Without PATH it inventories this machine's user and
  system rows for the current OS.
- `--format json` writes the `discover-v1` inventory, which names the host and the user by default.
  `--redact-identity` replaces both with salted hashes and writes home paths as `~/...`
  ([why](../decisions/2026-12-06-discover-names-host-and-user.md)). The salt is a fixed constant shared with
  `aak inventory merge --redact-identity`, so an inventory redacted on the machine and one redacted at merge
  carry the same value. Changing the salt breaks that pairing.
- The JSON's old `count` and `agents` keys are deprecated. They go in 0.9.0, which ships the output as
  `discover-v2` ([why](../decisions/2026-12-10-discover-v2-in-0-9-0.md)). The draft PR #1380 holds that change
  until the 0.9.0 cut. The repo's versioning policy keeps a deprecated surface for two minor releases.

## `aak scan --machine`

- It runs only the scanners that declare `surface_scope`, over the table's user and system rows, the launcher
  caches and the editor extension folders. Paths in its findings are absolute.
- It reads no project, so it refuses PATH, `--stdin`, `--diff`, `--sessions`, `--llm-scan` and `--probe-tls`
  ([why](../decisions/2026-12-06-machine-scan-reads-no-project.md)).
- A project scan reads the user's home only under `--include-user-config`. That one switch also covers host
  state, such as the npx and uv caches and the editor extension folders
  ([why](../decisions/2026-11-01-host-reads-reuse-include-user-config.md)).

## Host versions read from installed apps

Some flaws are in an app no registry carries, so no project declares it and no pin can judge it. AAK reads the
installed release instead. LM Studio was the first host (#1412, 11 Dec), for CVE-2026-133995 (fixed 0.4.16,
CRITICAL) and CVE-2026-119979 (fixed 0.4.22+1, HIGH)
([why](../decisions/2026-12-10-lm-studio-version-under-machine-only.md)).

- It runs only under `--machine` and `--include-user-config`. A project scan reads nothing, even when the same
  files are committed: a copy in a repository says nothing about the machine that scans it.
- It executes nothing: never the app, never `lms`. `lms -v` prints a CLI commit, not the app's version.
- Version locations come only from vendor docs or a confirmed install. On macOS that is the app bundle's
  `Info.plist` (confirmed from third-party readers, not LM Studio's docs). On Windows and Linux only the
  last-launch record is read, because no installer file holding the version was found; the rule says so.
- A version it cannot read is INFO AAK-MCP-HOST-VERSION-001 ("found, version not read"), never a guess. An
  installed 0.4.22 with no build number is judged affected, and its finding says so.
- Both files are capped at 1 MB, and a plist `<integer>` over 64 characters is refused before `plistlib` sees
  it (a 1 MB one took 4.4 s on Python 3.9.6).
- Its advisories sit in a bundled-only data file that `aak update` does not write; see
  [advisory-feeds](advisory-feeds.md). Tests point HOME at fake homes under `tests/fixtures/host_versions/` and
  scan the same trees as a project to prove nothing is reported there.
- VS Code and GitHub Copilot Chat are named as the next hosts: the same scanner, a reader and data rows per
  host. Not built yet.

## Fleet inventory and MDM

- `aak inventory merge` reads `discover-v1` inventories, with each user's `aak scan --machine` report beside
  it, and writes `fleet-v1` JSON, CSV or one HTML page. It checks every input before writing anything, keeps the
  newest inventory per host and user, and opens no connection.
- The MDM scripts under `deploy/mdm/` (Jamf, Kandji, Intune) run AAK as each local user, never as root, and
  fail closed when the binary's SHA-256 does not match `AAK_SHA256`. That value must be filled per release.
  The osquery pack is generated (`make osquery-pack-check`).
- None of it has run in a real Jamf, Kandji or Intune tenant; the macOS root path is untested and the osquery
  queries were checked only against SQLite stubs. Live runs need Sattyam's accounts.

## Per-user files and IDE inspection

- `paths.aak_home()` is the one answer for where AAK keeps per-user files: `AAK_HOME`, else
  `~/.agent-audit-kit`, read each time. Before it, only the feeds honoured `AAK_HOME`, so a CI image that set it
  still scanned with the feeds under HOME. `tests/test_paths.py` fails on a module that joins the directory
  name itself.
- `aak inspect-ide` prints LSP diagnostics for a file (checked as `check-file` does) or a folder (scanned as
  `scan` does); `--serve` runs the stdio language server. The editor extensions are on the
  [integrations](integrations.md) page.

## If you are changing this

- Add a client path as a `surfaces.CLIENTS` row with its source, and run `make surfaces-check`. Do not add a path
  from a blog or a forum without the client's docs or a real install.
- Do not change the `--redact-identity` salt or what `discover` names by default without Sattyam. Both defaults
  still await his confirmation (see open questions).
- Do not remove `count` or `agents` from `discover-v1` before 0.9.0.
- A new host-version reader stays under `--machine` and `--include-user-config`, executes nothing, and emits
  INFO rather than guessing. Ask before reading a location the vendor does not document.
- A new machine-scope scanner declares `surface_scope` and reads the table's rows, never walks the home.

# Discover and scan this machine

Agent clients keep much of their configuration outside any project: Cursor's
`~/.cursor/mcp.json`, Claude Desktop's config under `~/Library/Application Support`
or `%APPDATA%`, Codex's `~/.codex/config.toml`, VS Code's user `mcp.json`, and
machine-wide files an administrator installs (`/etc/codex/hooks.json`,
`/Library/Application Support/ClaudeCode/managed-mcp.json`). Two commands read
them, offline:

- `aak discover` lists every such file it finds, client by client, with a
  versioned JSON inventory for fleet collection.
- `aak scan --machine` scans them with the rules a project scan applies to the
  same kinds of file.

Where each client keeps its files, per OS, is the surface table
(`agent_audit_kit/surfaces.py`, printed by `aak discover --list-surfaces --all-os`
and on the [Agent clients](coverage/clients.md) page). Both commands open only the
paths that table names. Nothing is sent anywhere.

## `aak discover`

```bash
aak discover                  # this machine: every client's user and system files
aak discover ~/code/project   # also that project's own client files
aak discover --format json > inventory.json
aak discover --format json --redact-identity   # for an inventory that leaves the machine
```

The console output groups the files by client. Each found file is printed with its
kind (`mcp`, `settings`, `hooks`, ...), its scope (`project`, `user` or `system`),
its MCP server count and its hook count; a file no scanner reads yet is printed
with `(found; AAK does not read it as <client> config yet)`. The last line names
how many clients AAK looks for on this OS. `aak discover` always exits 0: it is an
inventory, not a gate.

### What is looked for

- Without PATH: every user row (in your home directory, `%APPDATA%`,
  `$XDG_CONFIG_HOME`, `$CODEX_HOME`, `$COPILOT_HOME`, ...) and every system row
  (`/etc/...`, `/Library/Application Support/...`, `%ProgramData%`,
  `%ProgramFiles%\ClaudeCode`) the table lists for this OS.
- With PATH: also the project files `aak discover PATH` listed before (the rows
  with `discover=True`).
- A row with a `*` names at most 500 files, the first in sorted order; a row with
  `**` (a folder of rule files) is walked at most 8 folders deep and stops at the
  same 500 (`HOST_GLOB_MAX_FILES`, `HOST_GLOB_MAX_DEPTH`).
- A system file you may not read (a managed folder without read permission) is
  reported with `parse: "error"` when it can be seen, and skipped when its folder
  cannot be entered. It is never an exception.

## The discover-v2 JSON

`aak discover --format json` writes one document, `schemaVersion: "discover-v2"`,
described by [`schema/discover-v2.schema.json`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/schema/discover-v2.schema.json).
Within v2 keys are only added, never renamed, retyped or removed.

| Key | Meaning |
|---|---|
| `schemaVersion` | `"discover-v2"` |
| `tool` | `{"name": "agent-audit-kit", "version": ...}` |
| `generatedAt` | When, ISO 8601 UTC; `SOURCE_DATE_EPOCH` when that variable is set |
| `host` | `name`, `os` (`darwin`, `linux`, `win32`), `osVersion`, `arch` |
| `user` | `name` (the login name) and `home` |
| `scope` | `machine`, or `project+machine` with PATH |
| `projectRoot` | The project's path, or `null` |
| `summary` | `clients`, `surfaces` (files), `mcpServers`, `hooks` |
| `clients` | Each client with a file found, in the table's order: `id`, `name`, `status` and its `surfaces` |

Each entry of a client's `surfaces`:

| Key | Meaning |
|---|---|
| `kind`, `kinds` | The first kind the table gives the file, and every one (`.claude/settings.json` is `settings` and `hooks`) |
| `scope` | `project`, `user` or `system` |
| `pattern` | The table's pattern, anchor unexpanded (`{appdata}/Claude/claude_desktop_config.json`) |
| `path` | The absolute path in POSIX form |
| `sizeBytes`, `modified` | Size, and modification time in ISO 8601 UTC |
| `parse` | `ok`; `error` (unreadable or not valid in its format); `refused` (a hostile file the capped readers refused); `not-parsed` (a kind the inventory does not open, or a file no scanner reads yet) |
| `scanned` | Whether a scanner reads it: a project file in `aak scan PATH`, a user file under `--include-user-config` or `--machine`, a system file under `--machine` |
| `mcpServers` | For an MCP config: each server's `name`, `transport` (`stdio`, `http`, `sse`, `unknown`), `launcher` (`npx`, `uvx`, `docker`, ...), `package` (the package spec or image the launcher fetches, credentials masked), `host` (a remote server's URL host) and `disabled` |
| `hookCount`, `hookEvents` | For a hook file: its hooks, counted as AAK-HOOK-007 counts them, and the events they run on |

No other value a config holds is written: no environment value, header, argument
other than the package spec, URL path or query, or token.

### discover-v1 and its removed keys

From 0.7.0 through 0.8.x the inventory was `discover-v1`
([`schema/discover-v1.schema.json`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/schema/discover-v1.schema.json)):
the same document plus two keys, `count` and `agents`, kept from the list
`aak discover --format json` wrote before discover-v1, one entry per client with
its project files and its home-directory files under a `<client> (user)` name.
0.7.0 deprecated them and 0.9.0 removed them, after the period the
[versioning policy](trust/versioning.md) sets. A removed key is a change v1 does
not allow, so the document became `discover-v2`: a consumer that read `count`
or `agents` reads `clients` instead and accepts `discover-v2`.
[`aak inventory merge`](fleet.md#aak-inventory-merge) reads both versions, so a
fleet that runs mixed releases merges as before.

### Privacy and `--redact-identity`

The inventory names the host and the user by default: a fleet collecting
inventories from many machines needs them, and the file stays on the machine
unless you send it. `--redact-identity` replaces `host.name` and `user.name` with
`sha256:` and the first 12 hex digits of a salted SHA-256, `user.home` with `~`,
and every path under the home with its `~/` form. The salt is fixed, so one
machine hashes the same way in every inventory and a fleet can still join them;
a short host or user name can still be guessed by hashing candidates, so treat
the hash as a pseudonym, not a secret.

## `aak scan --machine`

```bash
aak scan --machine
aak scan --machine --format json -o machine.json
aak scan --machine --fail-on critical     # exit 1 on a CRITICAL finding
```

`--machine` scans the files `aak discover` lists without PATH instead of a
project, through the scanners that read them: the MCP rules (AAK-MCP-*,
AAK-TRANSPORT-*, AAK-POISON-*, AAK-SUPPLY-001 and the feed rules), the hook rules
(AAK-HOOK-*), the Claude Code, Codex, VS Code and Copilot settings rules, the
instruction rules on the user's `CLAUDE.md` and `AGENTS.md`, the npx and uv
launcher caches and the editor extension folders. The secret rules do not run:
your own credentials sit in your own configs, and every one would be a finding.

- It takes no PATH, and not `--diff`, `--sessions`, `--llm-scan` or `--probe-tls`,
  which judge a project's files, nor `--stdin`, which checks one file; each is a
  usage error (exit 2).
- Every finding's path is absolute. SARIF names each file with a `file:` URI.
- A settings key in your own file is reported one level below its rule's severity,
  as `--include-user-config` reports it, since you may have set it on purpose.
- `.agent-audit-kit.yml` in your home directory is read only when `--config`
  names it.
- The console footer says `Scope: this user's and this machine's agent configs`,
  and `Rules evaluated` counts the rules the scanners that ran name.

`--include-user-config` reads the same user files as part of a project scan
(`aak scan . --include-user-config`); only `--machine` reads the system files.

## Collecting inventories with device management

Run the inventory as each user, not as the device-management agent: an agent
running as root or SYSTEM sees its own home directory, not the developer's.

macOS, a LaunchAgent (`~/Library/LaunchAgents/dev.aak.discover.plist`, loaded per user):

```xml
<plist version="1.0"><dict>
  <key>Label</key><string>dev.aak.discover</string>
  <key>ProgramArguments</key><array>
    <string>/bin/sh</string><string>-c</string>
    <string>aak discover --format json --redact-identity &gt; "$HOME/Library/Logs/aak-inventory.json"</string>
  </array>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>9</integer></dict>
</dict></plist>
```

Linux, a systemd user timer (`~/.config/systemd/user/aak-discover.service` and `.timer`):

```ini
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'aak discover --format json > "%h/.local/state/aak-inventory.json"'

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

Windows, an Intune detection script run in the user's context:

```powershell
aak scan --machine --fail-on critical --format json -o "$env:LOCALAPPDATA\aak-scan.json"
if ($LASTEXITCODE -eq 1) { exit 1 }   # a CRITICAL finding: not compliant
exit 0
```

Ready-made scripts for Jamf Pro, Kandji and Intune, an osquery pack, and `aak inventory merge`
for the collected inventories are on [Fleet inventory](fleet.md).

# Fleet inventory: MDM scripts, osquery and `aak inventory merge`

Three helpers for a fleet of developer machines, all under
[`deploy/`](https://github.com/sattyamjjain/agent-audit-kit/tree/main/deploy):

- MDM scripts for Jamf Pro, Kandji and Microsoft Intune, which run
  [`aak discover`](discover.md) and [`aak scan --machine`](discover.md#aak-scan-machine)
  on each machine and report one line back;
- an osquery pack that lists the agent config files AAK knows on every machine
  osquery already runs on, with AgentAuditKit not installed there;
- `aak inventory merge`, which turns the inventories collected from many machines
  into one table: CSV, a self-contained HTML page, or fleet-v1 JSON.

AgentAuditKit sends nothing anywhere in any of them. Each MDM script reports one
line to its MDM and leaves its files on the machine; the osquery pack's results go
wherever your osquery configuration sends every other query's.

## Install the binary first

The MDM scripts download nothing and install nothing. They run the
[standalone binary](install.md#standalone-binaries) you deploy:

1. Download the archive for each platform and check it as
   [Verify a release](verify.md#the-standalone-binaries) shows: its build
   provenance, and the signed checksums file.
2. Package the unpacked directory (the `aak` executable and its `_internal/`
   directory, kept together) with your MDM's own app deployment:
   - macOS (Jamf, Kandji): to `/Library/Application Support/agent-audit-kit/bin/`,
     owned by root, with no file or directory writable by any other account.
   - Windows (Intune): as a Win32 app to `C:\Program Files\agent-audit-kit\`,
     which only administrators can change.
3. Take the SHA-256 of the installed executable and set it in each script:

   ```bash
   shasum -a 256 "/Library/Application Support/agent-audit-kit/bin/aak"     # macOS: AAK_SHA256
   ```

   ```powershell
   (Get-FileHash "C:\Program Files\agent-audit-kit\aak.exe" -Algorithm SHA256).Hash   # Windows: $AakSha256
   ```

Set it again at each upgrade. Before running anything, every script checks the
binary and fails closed: no binary, an executable that is a link or has another
SHA-256, or an install directory another account could change (on macOS any
file under it, or any directory above it, not owned by root or writable by group
or others; on Windows, write access for Everyone, Authenticated Users, Users or
Interactive) is an error, never a clean result.

## Jamf Pro: extension attribute

[`deploy/mdm/jamf/aak-extension-attribute.sh`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/deploy/mdm/jamf/aak-extension-attribute.sh):
create a computer extension attribute with data type String and input type
Script, and paste the script after setting `AAK_SHA256`.

At each inventory update Jamf runs it as root. It runs AgentAuditKit as each
local account with a UID of 501 or more and a home directory (`sudo -u`, never as
root, so each account's own configs are read with that account's rights):

```bash
aak discover --format json
aak scan --machine --format json --fail-on critical
```

then `aak inventory merge` over all accounts, and reports one of:

```text
<result>3 servers, 1 critical</result>
<result>3 servers, 0 critical, scan incomplete</result>
<result>error: no AgentAuditKit binary at /Library/Application Support/agent-audit-kit/bin/aak</result>
```

A smart group whose criterion is the attribute `like` `error:` finds machines
where it could not run; one with `does not match regex` ` 0 critical$` finds
the rest that need a look.

## Kandji: custom script

[`deploy/mdm/kandji/aak-audit.sh`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/deploy/mdm/kandji/aak-audit.sh)
is the audit script of a custom script library item (no remediation script).
Kandji runs custom scripts as root. It does what the Jamf script does, prints
`AgentAuditKit: 3 servers, 1 critical` to the item's log, and exits 1, which
Kandji shows as an alert, when a scan found a CRITICAL finding or did not finish,
or on any error; 0 otherwise. Run it daily: every run scans each account.

## Microsoft Intune: Remediations

[`deploy/mdm/intune/aak-detect.ps1`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/deploy/mdm/intune/aak-detect.ps1)
and [`aak-remediate.ps1`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/deploy/mdm/intune/aak-remediate.ps1)
make one script package. Settings:

| Setting | Value |
|---|---|
| Run this script using the logged-on credentials | Yes |
| Run script in 64-bit PowerShell | Yes |
| Enforce script signature check | No, unless you sign the scripts yourself |
| Schedule | Daily |

They run in the signed-in user's context because a script run as SYSTEM sees
SYSTEM's profile, not the user's agent configs, and both refuse to run as SYSTEM
or in 32-bit PowerShell. Upload them as UTF-8 without a byte order mark.

- The detection script writes `inventory.json` and `scan.json` to
  `%LOCALAPPDATA%\agent-audit-kit\`, prints `AgentAuditKit: 3 servers, 1 critical`,
  and exits with `aak scan --machine --fail-on critical`'s code: 1 (with issues)
  on a CRITICAL finding or an incomplete scan, 0 otherwise, 1 on any error.
- The remediation script changes no agent config: what to remove or fix is the
  user's decision. It runs the same scan and also writes
  `%LOCALAPPDATA%\agent-audit-kit\report.html`, the scan as one self-contained
  page for the user or the help desk, and exits 0. The detection run that follows
  reports the device with issues until the CRITICAL findings are gone.

In the user's context the result is as trustworthy as the user's own session: a
user can change the environment the scan reads. Use the macOS scripts' model
(root, then each account) where that matters.

## What the scripts leave on the machine

| Platform | Directory | Files |
|---|---|---|
| macOS | `/Library/Application Support/agent-audit-kit/inventory/` (root only) | `users/NAME/inventory.json`, `users/NAME/scan.json`, `host.json` (the merge) |
| Windows | `%LOCALAPPDATA%\agent-audit-kit\` (the user's own) | `inventory.json`, `scan.json`, `report.html` after a remediation |

`inventory.json` is the [discover-v2](discover.md#the-discover-v2-json) inventory
with host and user names; `scan.json` is the json-v1 scan report. To merge a
fleet, collect each machine's directory with your own tooling: one directory per
machine and account, each holding `inventory.json` and `scan.json`.

## `aak inventory merge`

```bash
aak inventory merge fleet/*/ -o fleet.csv
aak inventory merge fleet/*/ -o fleet.html
aak inventory merge fleet/*/ --format json --redact-identity > fleet.json
```

Each PATH is a discover-v2 inventory file (or discover-v1, which releases before
0.9.0 wrote), or a directory holding one as
`inventory.json` and, optionally, that account's `aak scan --machine --format json`
report as `scan.json`. The format comes from `--format`, else from the `-o` name
(`.json`, `.csv`, `.html`), else JSON on stdout.

- One row per host, user, client, file and MCP server; one row for each file that
  declares no server (a hooks or settings file); and one row for each file the
  scan reported findings in that no client row names (a launcher cache), so
  every finding is in a row.
- A machine-wide file (scope `system`) has no user and is listed once per host,
  however many accounts' inventories name it.
- The newest inventory per host and user is kept (by `generatedAt`); older ones
  are counted in `summary.duplicatesDropped`.
- `critical`, `high`, `medium` and `low` count the scan's findings in the file the
  row names. A server's counts are its file's, since the scan report ties a
  finding to a file, not to one server in it. Without a scan report they are
  empty (`null` in JSON, "not scanned" in HTML), never 0. INFO findings are not
  counted.
- `--redact-identity` replaces host and user names with the salted hashes
  [`aak discover --redact-identity`](discover.md#privacy-and-redact-identity)
  writes, and paths under each user's home with `~/...`. An inventory redacted on
  the machine cannot be paired with its scan report (its paths are `~/...`, the
  report's are absolute), so the merge refuses that pair: write inventories
  without it and redact in the merge.
- Every input is checked before anything is written: a file that is not
  discover-v2 or discover-v1, a scan report that is not json-v1 from
  `aak scan --machine`, or a missing or mistyped key stops the merge with exit 2
  and names the file and key.

The CSV columns are fixed, and later ones are only ever appended: `host`, `os`,
`user`, `client`, `client_name`, `scope`, `kind`, `path`, `parse`, `server`,
`transport`, `launcher`, `package`, `remote_host`, `disabled`, `scan`,
`critical`, `high`, `medium`, `low`, `inventory_at`. A cell a spreadsheet would
run as a formula gets a leading `'`, as in `aak scan --format csv`. The JSON is
fleet-v1 ([`schema/fleet-v1.schema.json`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/schema/fleet-v1.schema.json)):
a summary, one entry per host, and the rows with the CSV's values under camelCase
keys. The HTML page loads nothing and runs no script, like `aak scan --format html`.

## osquery pack

[`deploy/osquery/aak-agent-configs.conf`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/deploy/osquery/aak-agent-configs.conf)
is generated from the same per-client table `aak discover` reads
(`make osquery-pack`; `aak discover --list-surfaces --all-os` prints it). Add it
to your osquery configuration as a pack:

```json
{ "packs": { "agent-audit-kit": "/etc/osquery/packs/aak-agent-configs.conf" } }
```

| Query | What it returns |
|---|---|
| `agent_config_files_darwin`, `_linux`, `_windows` | Path, size, mtime and SHA-256 of each client's user and machine-wide config files, every user's home matched by `%` |
| `mcp_processes` | Running processes whose name or command line contains `mcp` |
| `vscode_extensions` | Every user's VS Code family extensions (osquery 5.11.0 and later) |

Its limits:

- Instruction and memory files are left out: they are text a user writes, and
  their paths can name private projects.
- osquery cannot read a user's environment, so a directory moved with
  `APPDATA`, `XDG_CONFIG_HOME`, `CODEX_HOME` or the like is not matched, nor is
  root's home on Linux.
- `mcp_processes` matches a name, not a server: it finds most servers a client
  starts and some processes that are not servers.
- The pack lists files; it judges nothing. Findings need `aak scan --machine`.

## What has been tested

- The macOS scripts run in CI's macOS job as an ordinary account, against the
  real CLI, including each fail-closed case; the root path (`dscl`, `sudo -u`)
  has not run in CI. Every `aak` command line in the four scripts is checked
  against the CLI's own options on every OS.
- The PowerShell scripts run in CI's Windows job only.
- None has run in a Jamf, Kandji or Intune tenant yet.
- The osquery queries are run against SQLite tables shaped like osquery's, not
  by osquery itself.

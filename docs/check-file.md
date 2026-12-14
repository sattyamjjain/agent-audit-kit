# Check one file

`aak check-file PATH` checks one agent file with only the scanners that read its
kind, and `--stdin` checks content that is not written yet under PATH's name. It is
what the in-assistant integrations call before a write lands: an editor buffer, a
proposed edit to `.mcp.json`, a hook file. The [language server](editors.md) checks
each open buffer this way as you type.

```bash
aak check-file .mcp.json
aak check-file .claude/settings.json --format compact
cat proposed.json | aak check-file .cursor/mcp.json --stdin
aak scan . --stdin --as .mcp.json < proposed.json   # the same check, from aak scan
```

A full `aak scan` imports every scanner and walks the whole project; most of a
one-file check's cost would be those imports. A check classifies the path, copies
the file (or the content) to the same place below a private temporary directory,
adds the files it is judged with, and runs only the scanners that read that kind.
Findings carry the path and line a full scan gives them. The temporary directory is
removed when the check ends, and nothing is written in the project.

## Exit codes

The same as `aak scan`: 0 when nothing reaches `--fail-on`, 1 for a finding at or
above it or for an incomplete check (a scanner crashed or refused the file), 2 for an
error (a missing or unreadable file, a symbolic link, content over 2,000,000 bytes, a
path outside `--project-root`, a malformed config). `--fail-on` defaults to the
config's `fail-on`, else `critical`, as for `aak scan`. The [config-gate
hooks](config-gate.md) deny on HIGH as well: they judge an edit before it lands, a scan
judges what is there.

A file AAK does not read prints `PATH is not a file AAK reads (kind: other);
nothing was checked.` and exits 0.

## The project root

With no `--project-root`, the root is the nearest directory above the file that holds
`.agent-audit-kit.yml`, else `.git` (a directory, or the file a worktree has), else the
directory above a client path (`/x/y/.claude/settings.json` gives `/x/y`), else the
file's own directory. The walk stops at your home directory for a file inside it.
The root's `.agent-audit-kit.yml` supplies `rules`, `exclude-rules`, `ignore-paths`,
`severity`, `fail-on`, `max-feed-age` and `include-advisory` where the command line
does not, and its
waivers, baseline and `aak-ignore` comments apply as they do for `aak scan`
(`--no-suppressions` turns them off). A file under an ignored path is not checked.

A file in your home directory is checked as its project twin, the same format at the
same place in a project: `~/.cursor/mcp.json` as `.cursor/mcp.json`,
`~/.claude/settings.json` as `.claude/settings.json`, `$CODEX_HOME/config.toml` as
`.codex/config.toml`. A user file with no project twin, such as `~/.claude.json`, is not
checked; `aak scan --machine` and `--include-user-config` read it ([machine scans](discover.md)).

## What kind of file it is

The kind comes from the per-client surface table ([agent clients and the files AAK
reads](coverage/clients.md)) for client paths, and from a short list of generic names
for the rest (`agent_audit_kit/filekinds.py`).

| Kind | Examples |
|---|---|
| `mcp-config` | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, any `*mcp*.json`, `opencode.json` |
| `agent-settings` | `.claude/settings.json`, `.gemini/settings.json`, `.vscode/settings.json` |
| `codex-config` | `.codex/config.toml` |
| `hooks` | a plugin's `hooks/hooks.json`, `.lsp.json` and `monitors/monitors.json`, `.claude/hooks/*`, `.cursor/hooks.json` |
| `skill` | `SKILL.md` at any depth |
| `instruction` | `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.claude/agents/*.md`, `.claude/commands/*.md` |
| `plugin-manifest`, `marketplace` | `.claude-plugin/plugin.json`, `gemini-extension.json`, `.claude-plugin/marketplace.json` |
| `agent-card`, `server-card` | `.well-known/agent.json`, `.well-known/mcp/server-card.json`, `server.json` |
| `ide-task` | `.vscode/tasks.json`, `.vscode/launch.json` |
| `aak-config` | `.agent-audit-kit.yml`, `.agent-audit-kit/tool-pins.json` |
| `package-manifest`, `lockfile` | `package.json`, `pyproject.toml`, `requirements*.txt`, `go.mod`, `package-lock.json`, `uv.lock` |
| `ci-workflow`, `container` | `.github/workflows/*.yml`, `Dockerfile`, `docker-compose*.yml` |
| `source-python`, `source-js`, ... | `*.py`, `*.ts`, `*.rs`, `*.go`, `*.java`, `*.sh`, `*.sql` |
| `config-file` | any other JSON, YAML or TOML file |
| `other` | everything else: Markdown other than instruction and skill files, plain text |

A file of a known kind that no rule reads where it is, such as Cursor's `.cursor-plugin/plugin.json`
(not read yet) or `.claude/settings.json` below the root (read only at the root), is
reported with `checked: false` and the reason, never as a clean pass.

## The files a check is judged with

Beside the file, a check copies from the real root, when present:

- for every kind: `.agent-audit-kit.yml`, `.gitignore` and the tool pins
  (`.agent-audit-kit/tool-pins.json`, so a changed server is reported as a rug pull);
- for code, manifests, lockfiles, workflows, container and other config files: the
  dependency manifests and lockfiles of the root and of each directory down to the
  file (whether the project declares an MCP SDK, which release the nearest lockfile
  resolves, whether there is a lockfile at all);
- for settings, instruction, hook, skill and pin files: the root MCP server maps and
  Claude Code's project settings (a server allowlist, the servers a subagent inherits);
- for an IDE task file: the task files beside it;
- for a skill, its bundle (the `SKILL.md`'s directory), and for any other file the
  bundle of the nearest skill above it; for a plugin manifest or a plugin's
  `hooks/hooks.json`, `.lsp.json` or `monitors/monitors.json`, the plugin's root: at
  most 200 files, 4 MiB and 4 directory levels, no symbolic link followed. Past those
  caps the check still runs, without the files left out, and a finding that needs one of
  them is missed. A file a plugin manifest names by path for its language servers or
  monitors (`"lspServers": "./servers/lsp.json"`) is a plain JSON file to a check of
  that file alone; check the manifest, which copies the plugin's root with it.

The copy sits in directories named like the last four of the root's own path, since a
few rules read them (a `site-packages` directory, a `ProgramData` path). A root that is
itself inside a client path (`--project-root .claude`, or `.vscode`) is read the way
`aak scan` reads it: `hooks/guard.sh` below it is a Claude Code hook script, and a
plugin's `hooks` directory as the root gets the plugin manifest beside it copied too,
where `aak scan` looks for it. Nothing else above the root is copied.

A rug pull (AAK-RUGPULL-001 to -003) is reported on the pin file, as `aak scan`
reports it: check `.agent-audit-kit/tool-pins.json`, which is judged against the root
MCP configs copied beside it.

## Rules a one-file check does not run

These rules compare the file with files a check does not copy, and another file can
also take a finding away (a guard found elsewhere). A check does not run them, and its
report names the ones the scanners it ran own (`crossFileRulesNotRun` in JSON, a line
in the console). `aak scan` runs them.

| Rule | Why |
|---|---|
| `AAK-COMPOSE-001`, `AAK-COMPOSE-002`, `AAK-COMPOSE-003` | chain the capabilities of every skill and MCP server in the project |
| `AAK-AGENT-COMPOSE-001` | unions the capabilities of every skill in the project |
| `AAK-AGENT-COMPOSE-002` | follows tool arguments across a session transcript and the servers it calls |
| `AAK-TOXICFLOW-001` | pairs a source tool with a sink tool across every MCP server and tool file |
| `AAK-TOOL-NEAR-DUPLICATE-001` | compares tool names across every MCP server the project configures |
| `AAK-HOOK-FAILOPEN-001`, `AAK-HOOK-MISSING-BLOCKS-001` | judge, or look for, the script a hook runs, which can be any file in the project |
| `AAK-ADMT-001` | looks for the developer documentation (a model card) anywhere in the project |
| `AAK-EU-AI-ACT-ART15-LOCALE-001` | looks for per-locale evaluation files anywhere in the project |
| `AAK-DNS-REBIND-001` | stands down when any Python module of the project sets a Host-header allow-list |
| `AAK-MCP-SAMPLING-001` | stands down when a consent or elicitation guard is anywhere in the project |
| `AAK-CLAUDE-WIN-001` | stands down when an ACL-hardening script sits beside the managed settings file |
| `AAK-GUARDRAIL-001` | reads the rails a NeMo Guardrails config keeps in the files beside it |
| `AAK-CUSTOMER-AI-002` | stands down when any MCP config, agent card or Python tool of the project names a handoff to a person |

## Rules a check runs on the file alone

These rules give on the file alone the findings they give in a full scan, and can also
fire because of another file, which a check does not see: a check runs them, and a
finding that needs the other file is missed (`crossFileRulesFileOnly` in JSON, a line in
the console).

| Rule | The other file it reads |
|---|---|
| `AAK-PERM-ASK-BYPASS-001` | the README and scripts, for a launch line that turns bypass mode on |
| `AAK-MCP-HEADER-CLASS-001` | the module that defines the class a request header selects |
| `AAK-MCP-CODEEXEC-SANDBOX-001` | any lockfile in the project, for the sandbox package's release |
| `AAK-MCP-CODEEXEC-SANDBOX-002` | the runner file a sandbox runtime is handed code by |
| `AAK-SHELL-QUOTED-INTERP-001` | the file a tool argument comes from |
| `AAK-PQC-KEX-001`, `AAK-PQC-KEX-003` | version files anywhere in the project, for the runtime's release |
| `AAK-RUNTIME-ADV-004` | `uv.toml`, `pnpm-workspace.yaml` and `.npmrc` in the folders above it, for a setting that changes its severity: a check reports the level the file alone gives |
| `AAK-MCP-GATEWAY-DEPLOY-001` | the Dockerfile a compose service builds its image from, for MCPJungle |

## How it is held to a full scan

`scripts/derive_scanner_surfaces.py --parity` runs `aak scan`'s engine on the root of
every file under `tests/fixtures/` and `examples/`, then a check of each file, and lists
every file whose `(rule, line)` set differs; `--every-root` judges each file under every
directory above it as well, so a fixture is also checked as one file of a larger tree.
Apart from the rules above, the only differences are files a check does not read (kind
`other`): Markdown read by the regulatory, privacy and injection-corpus rules, and plain
text read by the PII rules. `tests/test_scanner_surfaces.py` runs that comparison on the
whole corpus under `AAK_FULL_PARITY=1`, and on every pull request checks, for a sample
of each kind, that the selected scanners find what every scanner finds on the same copy.
The same script proposes `agent_audit_kit/scanner_surfaces.py`, the kinds each scanner
reads, from what each one read in those runs.

`summary.rulesEvaluated` counts the active rule set, not the rules the selected scanners
own.

## Output

`--format console` (the default) prints `PATH (kind, client, N scanners, root R)` and a
line per finding, then how many [advisory findings](cli.md#advisory-findings) it left
out, if any (`--include-advisory` lists them; JSON's `summary.advisoryHidden` and a
compact note say the same). `json` is the [JSON report](reference/json-report.md) with a
`fileCheck` object (path, kind, `checked`, reason, root, scanners, context files, the
rules not run). `sarif` is the same SARIF as `aak scan`. `compact` is the short document
an agent reads (`schema/compact-v1.schema.json`): the worst findings first, at most
`--max-findings` (25 by default), each with a one-sentence fix and its rule page, then
the counts of what was left out.

## Speed

Measured on 2026-12-06 on an Apple M4 (10 cores), warm file cache, bundled feeds:

| Run | Wall time |
|---|---|
| `aak check-file tests/fixtures/check_file/remote_noauth/.mcp.json`, which runs the MCP config kind's modules, load average 3 | 0.19 to 0.23 s |
| the same, load average 30 from other work | 0.41 to 0.64 s |
| `aak scan` of this repository, load average 3 | 112 s (85 s CPU) |

Most of a check is starting Python and importing the CLI (about 0.1 s) and the
scanners of the file's kind; a second check in the same process (the MCP server, the
editor) took about 0.02 s. After `aak update` the cached advisory and
malicious-release feeds are larger than the bundled copies, so a check of a manifest or
an MCP config reads more; measure it on your machine with `time`.

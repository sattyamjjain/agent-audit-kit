# Agent Skills

Three [Agent Skills](https://agentskills.io/specification) let an assistant run
AgentAuditKit for you. Each one runs a pinned release, offline, and reads its
compact JSON:

| Skill | What it does |
|---|---|
| `aak-audit-project` | Scans the project (`aak scan . --format compact --severity medium`) and reports the findings by rule, worst first, with file, line and the one-line fix. |
| `aak-vet-before-install` | Before an MCP server, a launch or install command, a package, a skill or a plugin is added, runs `aak vet` on it and acts on the verdict: `block` stops it, `warn` is raised with the user, `ok` means no entry in the offline feeds. |
| `aak-explain-fix` | Explains a finding's rule (`aak rule show`), re-checks its file (`aak check-file`), previews the automatic fix as a diff (`aak fix --dry-run --diff`), and changes the file only when you agree. |

They live in `integrations/plugin/skills/` in this repository, and
`aak-audit-project/references/reading-results.md` explains every key of the
compact output, the severities and the exit codes.

## Install

The [agent plugin](agent-plugin.md) installs all three, with the MCP server and the
config-gate hooks. To add the skills alone, copy the three directories into the
skills directory your assistant reads, in the project or in your home directory:
`.claude/skills/` for Claude Code, or
`.agents/skills/` or `.cursor/skills/` for clients that read those. From a clone of
this repository:

```bash
cp -R integrations/plugin/skills/aak-* /path/to/project/.claude/skills/
```

`aak integrate HOST --with skills` writes them into the folder each host reads,
pinned to one release ([Put AAK into a project](integrate.md)).

Each skill runs `uvx agent-audit-kit==<release>`, so it needs
[uv](https://docs.astral.sh/uv/). uv downloads that release from PyPI once, on
first use; every run after that is offline. Without uv, a skill uses
`agent-audit-kit` from your PATH when it is the same release, and otherwise tells
you what to install. It never installs anything itself.

## What a skill may run without asking

A skill's `allowed-tools` pre-approves only the commands it runs:

- `aak-audit-project`: the one scan command line above, exactly. Any other flag,
  such as `--live`, `--llm-scan` or `--output`, asks first.
- `aak-vet-before-install`: `aak vet`, which never runs or downloads what it
  judges.
- `aak-explain-fix`: `aak rule show`, `aak check-file` and
  `aak fix --dry-run --diff`. Applying a fix is not pre-approved, so it always
  asks.

Each may also run `agent-audit-kit --version` and read files.

## The MCP server

When the [MCP server](mcp-server.md) is connected, the skills call its tools
(`aak_scan_project`, `aak_vet_install`, `aak_explain_rule`, `aak_check_config`,
`aak_suggest_fix`) instead of running a command. Both give the same results.

## Versions

Every release moves the skills' version pins with the rest of the repository's
(`scripts/sync_repo_metadata.py --write`), and `--check` fails on a pin left on
another release. AAK scans its own skills as part of its test suite, and they
report nothing at any severity.

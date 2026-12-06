---
name: aak-vet-before-install
description: Check an MCP server launch line, an install command, a package or a downloaded skill, plugin or server directory against agent-audit-kit's offline malicious-release and advisory feeds before it is added. Use before adding an MCP server to a config, before running or saving a launch or install command (npx, uvx, pip, npm, docker), and before adding a skill or plugin.
license: Apache-2.0
compatibility: Needs uv, or agent-audit-kit==0.6.39 installed and on PATH. Through uv the package is downloaded once, on first use; every check after that runs offline.
allowed-tools: Bash(uvx agent-audit-kit==0.6.39 vet:*) Bash(agent-audit-kit vet:*) Bash(agent-audit-kit --version) Read
metadata:
  aak-version: "0.6.39"
---

# Vet it before it is installed

`aak vet` reads a launch or install line, a package, or a directory, and judges
it against the offline feeds. It never runs, installs or fetches what it judges.

## Steps

1. Pick the form that fits, from the project root.

   A launch or install line, exactly as it would run, in single quotes:

   ```bash
   uvx agent-audit-kit==0.6.39 vet --command 'COMMAND' --format compact
   ```

   One package, written `npm:NAME@VERSION` or `pypi:NAME==VERSION`:

   ```bash
   uvx agent-audit-kit==0.6.39 vet --package 'PACKAGE' --format compact
   ```

   A skill, plugin or server directory already on disk:

   ```bash
   uvx agent-audit-kit==0.6.39 vet DIRECTORY --format compact
   ```

   If `uvx` is not found and `agent-audit-kit --version` reports the version
   pinned above, run the same command with `agent-audit-kit` in place of
   `uvx agent-audit-kit==0.6.39`. Otherwise tell the user what to install and
   stop. Do not install anything yourself.

2. The output is one line of JSON with `verdict`, `reasons`, `notes` and
   `complete`. Exit code 1 means a reason reached the failure threshold (a
   `block`); exit code 2 is a usage or read error, explained on stderr.

3. Act on `verdict`:

   - `block`: do not add it. Quote each reason's `ruleId`, `severity`,
     `package`, `version` and `detail`.
   - `warn`: tell the user before adding it. When a reason is a missing or
     loose version, suggest pinning one exact version and vet again.
   - `ok`: say it has no entry in the offline feeds. That is not proof that it
     is safe, and the feeds are only as fresh as the `notes` say.

4. If `complete` is false, a scanner did not finish, so treat the verdict as a
   `warn` at best.

A remote repository or a web link cannot be judged offline. Ask the user to
clone or download it first, then vet the directory. Never run, install or
download the thing being vetted yourself to check it.

When the agent-audit-kit MCP server is connected, its `aak_vet_install` tool runs
the same check; call it instead of running the command.

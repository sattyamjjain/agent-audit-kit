# Vet a package or launch command

`aak vet` checks a package, a launch command or a downloaded skill, plugin or
server directory against the offline malicious-release and advisory feeds before
you install it. Nothing is run and nothing is downloaded.

```bash
aak vet --command "npx -y @scope/some-mcp-server@1.4.0"
aak vet --command "pip install some-package==2.1.0"
aak vet --package npm:some-mcp-server@1.4.0
aak vet --package pypi:some-package==2.1.0
aak vet ./downloaded-skill               # a directory: a full scan, no suppressions
```

Give exactly one of a directory, `--command` and `--package`. The MCP server's
`aak_vet_install` tool runs the same check (see [the MCP server](mcp-server.md)).

## What it reads

A command is not matched by a second set of rules. It becomes ordinary files in
a private temporary directory, and the scanners a project scan runs read them:

- a launcher run (npx, bunx, pnpm dlx, yarn dlx, uvx, uv tool run, pipx run, dnx)
  or a `docker run` / `podman run` becomes a server in `.mcp.json`;
- an install verb (pip, pip3 and `python -m pip` install, uv add, uv pip install,
  pipx install; npm, pnpm, yarn and bun add) puts each package in
  `requirements.txt` or `package.json`;
- the command line itself goes into a skill's `SKILL.md`, which the skill install
  rules read.

The findings kept are the supply-chain ones (the malicious-release and advisory
feeds, unpinned launches and images, known-vulnerable pins) and
AAK-SKILL-INSTALL-*, less two that describe the temporary manifest rather than the
package: AAK-SUPPLY-004 (no lockfile) and AAK-SUPPLY-005 (dependency count). The
MCP config rules every launch would trip, such as AAK-MCP-005 and
AAK-MCP-ATTEST-001, are not reasons. Each package and rule is reported once.

A directory is scanned as it is, with no `.agent-audit-kit.yml` waivers, baseline
or `aak-ignore` comments applied: a directory under review cannot waive its own
findings.

## Verdicts and exit codes

| Verdict | When | Exit with the default `--fail-on high` |
|---|---|---|
| `block` | any CRITICAL or HIGH reason | 1 |
| `warn` | a MEDIUM reason, or a scanner that did not finish | 0 |
| `ok` | nothing above LOW | 0 |

`--fail-on critical|high|medium|none` moves the line; a usage or read error exits
2. `ok` means no entry in the offline feeds, not proof of safety. A feed older than
`--max-feed-age` days (3 by default) is called stale in the notes; `aak update`
refreshes both feeds (network).

`--format json` and `--format compact` print the verdict, each reason (rule id,
severity, package, ecosystem, version, the finding's evidence) and the notes.

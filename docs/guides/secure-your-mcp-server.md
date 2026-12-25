# Secure your MCP server

This page is for people who maintain an MCP server. It takes one small server
through five steps: scan its code and the config it ships, pin the launch users
copy, check both on every push, publish a grade badge that anyone can verify,
and see how the [MCP Security Index](https://sattyamjjain.github.io/agent-audit-kit/)
grades a server. Every `aak` command below was run on that server in a new git
repository, and each output block is copied from the run, shortened where it
says so.

## Install

```bash
pip install agent-audit-kit
```

`aak` and `agent-audit-kit` are the same command. A default scan reads files
and makes no network call.

AAK reads Python tool code with Python's own `ast`, so a Python server needs no
extra package. [Taint analysis sources](../reference/taint.md) lists the tool
registrations it recognises (FastMCP, the MCP SDK's `call_tool`, OpenAI Agents,
Pydantic AI, LangChain and others) and how far it follows a parameter. For a
TypeScript or JavaScript server, install the `taint` extra, which adds
tree-sitter:

```bash
pip install "agent-audit-kit[taint]"
```

With it, some rules follow a value through the server's code; without it they
fall back to pattern matching. Each rule's page says what it reads. Rust code
is matched by pattern only.

## Scan the server

The example server has one tool, and the repository ships the config users
copy into their client:

```python
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool()
def search_notes(pattern: str) -> str:
    """Search the notes folder for a pattern."""
    result = subprocess.run(f"grep -rn {pattern} notes/", shell=True, capture_output=True, text=True)
    return result.stdout


if __name__ == "__main__":
    mcp.run()
```

```json
{
  "mcpServers": {
    "notes": {
      "command": "uv",
      "args": ["run", "server.py"]
    }
  }
}
```

```bash
aak scan .
```

```text
  server.py
  AAK-STDIO-001 MCP STDIO command-injection (Ox architectural class)
    Location: server.py:11
...
  AAK-SHELL-QUOTED-INTERP-001 Tool argument interpolated into a shell command, quoting notwithstanding
    Location: server.py:11
...
  AAK-SHELL-DEFAULT-PROFILE-001 Command-executing tool is reachable in the default tool profile
    Location: server.py:11
...
FAILED: 1 finding(s) exceed --fail-on critical threshold:
  AAK-STDIO-001 [CRITICAL] MCP STDIO command-injection (Ox architectural class) -> server.py:11
This run used the default --fail-on critical; pass --fail-on none to report without failing.
```

(Shortened: each finding also prints its evidence, fix, rule page and
references.) The caller's `pattern` reaches a shell. The scan exits 1 because a
CRITICAL finding is open. `aak rule show AAK-STDIO-001` prints the rule's full
text offline.

Pass the pattern as one argument of an argument list, with no shell:

```python
    result = subprocess.run(["grep", "-rn", "--", pattern, "notes/"], capture_output=True, text=True)
```

```bash
aak scan . --fail-on high
```

```text
  .mcp.json
  AAK-MCP-006 MCP server command uses relative path
    Location: .mcp.json:4
    Evidence: Server 'notes' command: uv

  AAK-MCP-ATTEST-001 MCP server admitted without attestation
    Location: .mcp.json:3
```

(Shortened as above.) The three findings on `server.py` are gone. The two
MEDIUM findings on `.mcp.json` remain, and `--fail-on high` passes with them,
exit 0. To accept a finding on purpose, with a reason and an end date, see
[Suppress findings and adopt a baseline](../how-to/suppress-and-baseline.md).

## Pin the launch your users copy

`aak pin` records a SHA-256 of each server's launch (`command`, `args`, `url`,
`type` and the names of its `env` keys) and of each tool definition listed in
the project's MCP config files:

```bash
aak pin .
```

```text
Pinned 0 tool definition(s) to .agent-audit-kit/tool-pins.json
Pinned 1 server launch(es) in the same file
```

It reads the config files, not the code: a tool the server registers with
`@mcp.tool()` is not pinned, which is why this server has 0. Commit
`.agent-audit-kit/tool-pins.json`. `aak verify .` then compares the configs
with it. After the launch in `.mcp.json` was changed to
`"args": ["run", "--with", "notes-helper", "server.py"]`:

```bash
aak verify .
```

```text
1 tool definition change(s) detected:
  CRITICAL: Tool definition changed since last pin -- Server 'notes' launch changed since last pin
```

It exits 1, so a changed install line fails CI until someone runs `aak pin .`
again and commits the new pin file in a reviewed change.

## Check every push

The [GitHub Action](../github-action.md) runs the scan and writes SARIF for
code scanning. The last step runs `verify` from the released image:

```yaml
name: AAK
on: [push, pull_request]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # the SARIF upload
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: sattyamjjain/agent-audit-kit@v0.7.16
        id: scan
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: ${{ steps.scan.outputs.sarif-file }}
      - name: Compare MCP configs with their pins
        run: docker run --rm -v "$PWD:/project" ghcr.io/sattyamjjain/agent-audit-kit:0.7.16 verify /project
```

AAK reports a third-party Action pinned by a tag, its own included
(AAK-GHA-IMMUTABLE-001, MEDIUM). Pin the release's commit instead:
`gh api repos/sattyamjjain/agent-audit-kit/commits/<tag> --jq .sha` prints it,
and `uses: sattyamjjain/agent-audit-kit@<that sha>  # <tag>` clears the
finding. The same goes for the workflow in the next section.

## Publish a badge others can verify

`aak score --badge-json` writes the grade as a
[shields.io endpoint](https://shields.io/badges/endpoint-badge) document, and a
provenance file beside it:

```bash
aak score . --badge-json -o .aak/badge.json
```

```text
Security Score: 90/100  Grade: A

Badge written to .aak/badge.json
Provenance written to .aak/badge-provenance.json
```

`.aak/badge.json`:

```json
{
  "color": "brightgreen",
  "label": "AAK",
  "message": "A · 0.6.39",
  "schemaVersion": 1
}
```

`.aak/badge-provenance.json`:

```json
{
  "aakVersion": "0.6.39",
  "badgeSha256": "d44afeb85133d62b8c8dc3c0a46f4526ed97675a63c2b0e4b4a207dc684e1bd8",
  "commit": "5378bd000479ac05a1e560ef894eb39fe4d70a35",
  "dataFeeds": {
    "knownVulnerabilities": {
      "generatedAt": "2026-12-06T07:58:16Z",
      "origin": "bundled"
    },
    "maliciousReleases": {
      "generatedAt": "2026-12-04T05:14:43Z",
      "origin": "bundled"
    },
    "runtimeAdvisories": {
      "generatedAt": "2026-11-12T06:36:00Z",
      "origin": "bundled"
    }
  },
  "date": "2026-12-06T15:17:47Z",
  "findings": {
    "critical": 0,
    "high": 0,
    "info": 0,
    "low": 0,
    "medium": 2
  },
  "grade": "A",
  "ruleBundleSha256": "ba29548dc1d07d32aedc1db57e537363419735e50e4fa4c110e34eabeab443b4",
  "schema": "agent-audit-kit/badge-provenance/1",
  "score": 90,
  "suppressed": 0
}
```

- `aakVersion` and `ruleBundleSha256` name the release and its rules. The
  digest is the one `aak export-rules` prints, which each release publishes as
  `rules.json.sha256`.
- `commit` is read from the checkout's `.git` files; `aak` runs no `git`.
- `dataFeeds` says when each offline feed was built. A newer advisory feed can
  lower the grade of a project that did not change.
- `suppressed` counts the findings that `aak-ignore` comments and the waivers
  and baseline in `.agent-audit-kit.yml` removed from the grade.
- `advisoryHidden` counts the findings of advisory-tier rules, posture checks
  that fire on nearly every MCP config, which the grade leaves out as
  `aak scan --score` does; `include-advisory: true` in `.agent-audit-kit.yml`, or
  `aak score --include-advisory`, counts them. Nothing else narrows the grade:
  `aak score` runs every rule.
- `badgeSha256` ties the provenance to the badge. Both files come out the same
  on every run for the same commit, release and feeds, except `date`.

A scan whose scanners did not finish exits 1 and writes no badge.

### In CI

This workflow writes both files with the Action's `badge-json` input, attests
them with [`actions/attest`](https://github.com/actions/attest), and pushes
them to an `aak-badge` branch, where shields.io can read them. The repository
has to be public for that.

```yaml
name: AAK badge

on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  badge:
    runs-on: ubuntu-latest
    permissions:
      contents: write       # push the aak-badge branch
      id-token: write       # sign the attestation
      attestations: write   # store the attestation
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: sattyamjjain/agent-audit-kit@v0.7.16
        with:
          fail-on: none
          badge-json: .aak/badge.json
      - uses: actions/attest@v4
        with:
          subject-path: |
            .aak/badge.json
            .aak/badge-provenance.json
      - name: Publish the badge on the aak-badge branch
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          mkdir "$RUNNER_TEMP/badge"
          cp .aak/badge.json .aak/badge-provenance.json "$RUNNER_TEMP/badge/"
          cd "$RUNNER_TEMP/badge"
          git init -q -b aak-badge
          git add badge.json badge-provenance.json
          git -c user.name=github-actions -c user.email=github-actions@users.noreply.github.com \
            commit -q -m "AAK badge for $GITHUB_SHA"
          git push -f "https://x-access-token:${GH_TOKEN}@github.com/${GITHUB_REPOSITORY}.git" aak-badge
```

Each `uses:` of the Action left on a tag is one MEDIUM finding, 5 points off
this repository's own badge, so pin it by commit as above.

Put the badge in your README, with `OWNER/REPO` replaced:

```markdown
[![AAK grade](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/OWNER/REPO/aak-badge/badge.json)](https://github.com/OWNER/REPO/tree/aak-badge)
```

### Verify a badge

Anyone can check a badge with the [GitHub CLI](https://cli.github.com/):

```bash
curl -sSLO https://raw.githubusercontent.com/OWNER/REPO/aak-badge/badge.json
curl -sSLO https://raw.githubusercontent.com/OWNER/REPO/aak-badge/badge-provenance.json
gh attestation verify badge.json -R OWNER/REPO --signer-workflow OWNER/REPO/.github/workflows/aak-badge.yml
gh attestation verify badge-provenance.json -R OWNER/REPO --signer-workflow OWNER/REPO/.github/workflows/aak-badge.yml
```

Then compare two digests by hand: `shasum -a 256 badge.json` with
`badgeSha256`, and the release's published digest with `ruleBundleSha256`:

```bash
gh release download v<aakVersion> -R sattyamjjain/agent-audit-kit -p rules.json.sha256 -O -
```

A passing check shows that a run of that workflow in that repository produced
these exact files. It does not show what the workflow ran: read
`.github/workflows/aak-badge.yml` at the commit in `commit` to see that it runs
AAK and passes nothing else. The grade counts what the repository's own waivers
and baseline leave open, and `suppressed` says how many findings they removed.

## How the MCP Security Index grades

The [Index](https://sattyamjjain.github.io/agent-audit-kit/) is rebuilt each
Monday from public repositories that commit an MCP client config: a GitHub code
search for `mcpServers` in files named `.mcp.json`, `mcp.json`,
`claude_desktop_config.json`, `cline_mcp_settings.json` or `mcp_settings.json`.
It grades each file alone: the file is copied into an empty directory as
`.mcp.json` and scanned, so the server's code is not read.

The score is 100 minus 20 for each CRITICAL finding, 10 for each HIGH, 5 for
each MEDIUM and 2 for each LOW, never below 0. That is the same sum as
`aak score`, but the letters differ:

| Letter | Index | `aak score` and the badge |
|---|---|---|
| A | 90 and above | 90 and above |
| B | 80 to 89 | 75 to 89 |
| C | 70 to 79 | 60 to 74 |
| D | 60 to 69 | 40 to 59 |
| F | below 60 | below 40 |

A score of 78 is a B on the badge and a C on the Index.

To see what the Index counts, score a directory that holds only that file,
named `.mcp.json`:

```bash
mkdir ../index-check && cp .mcp.json ../index-check/ && aak score ../index-check
```

```text
Security Score: 90/100  Grade: A
```

The Index publishes a server's rule ids only 90 days after its maintainer was
told in private, or once a fix is recorded; until then its card shows the
severity totals. A server graded D or F is shown unnamed, with no link to its
repository, until that notice is recorded. The
[disclosure policy](../disclosure-policy.md) has the timeline.

[How the MCP Security Index grades](../explanation/index-method.md) has the
whole method, what a grade does and does not mean, and how to dispute one.

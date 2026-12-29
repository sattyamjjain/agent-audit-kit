# Fix findings with `aak fix`

`aak fix` scans a project and applies the fix recipe of every finding that has
one. A recipe makes one mechanical edit, the same edit every time, which you can
check from its diff. Everything else stays advice in the finding's remediation.

```bash
aak fix . --dry-run --diff          # what the safe fixes would change, as diffs
aak fix .                           # apply the safe fixes
aak fix . --dry-run --diff --unsafe-fixes   # also see the unsafe ones
aak fix . --unsafe-fixes            # apply both
```

## Safe and unsafe fixes

Every recipe has a safety label.

- **safe**: the fix cannot change what runs. The agent, its MCP servers and the
  project's code do the same thing after it as before. Adding `.env` to
  `.gitignore` is safe, and so is moving an exact pin to the patch release on the
  same minor line (`==1.2.21` to `==1.2.22`).
- **unsafe**: the fix can change what runs. A server may stop loading or
  starting, a tool call may be denied, a different release or endpoint may be
  used. Turning `enableAllProjectMcpServers` off is unsafe, and so is pinning
  `npx -y pkg` to a release, or moving a server URL from `http://` to `https://`.

`aak fix` applies safe fixes only. `--unsafe-fixes` applies both. This is the
model ruff uses. The summary says how many unsafe fixes were left out:

```text
Fixed 1 issue(s):
  AAK-SECRET-006: Added .env patterns to .gitignore
Skipped 2 unsafe fix(es): each can change what runs. `aak fix --unsafe-fixes` applies them (add --dry-run --diff to see them first):
  AAK-TRUST-001: Set enableAllProjectMcpServers to false
  AAK-SUPPLY-001: Pinned server 'files' to example-mcp@1.4.2, the release package-lock.json holds
```

Earlier releases applied every fix. If a script relied on that, add
`--unsafe-fixes`.

A version bump is labelled per change. It is safe when every declaration it
rewrites stayed on the fix's minor release line and still does. It is unsafe when
it crosses a minor or major release, or when it leaves the upper bound open
(`==1.2.21` to `>=1.2.22` lets a resolver pick 2.0).

## Options

| Option | What it does |
|---|---|
| `--dry-run` | Plan the fixes and write nothing. |
| `--diff` | With `--dry-run`, print the unified diff of each file the fixes would change. Credential values are masked. |
| `--unsafe-fixes` | Also apply the unsafe fixes. |
| `--format json` | Print every fix as JSON (below). |
| `--rule ID` | Only this rule's fixes. Repeat for more. |
| `--file PATH` | Only findings in this file. Repeat for more. |
| `--cve` | Only the CVE version bumps (`AAK-LANGCHAIN-001`, `-003`, `AAK-LITELLM-CVE-2026-30623-PIN-001`). |
| `--include-user-config` | Let the `npx`/`uvx` pin recipe take a version from this machine's npx and uv caches. Nothing outside the project is written. |

`--format json` prints one document, `fix-v1`:

```json
{
  "schema": "fix-v1",
  "dryRun": true,
  "unsafeFixes": false,
  "skippedUnsafe": 1,
  "fixes": [
    {"ruleId": "AAK-SECRET-006", "file": ".gitignore", "safety": "safe", "status": "planned",
     "description": "Added .env patterns to .gitignore", "diff": "--- a/.gitignore\n+++ b/.gitignore\n..."},
    {"ruleId": "AAK-TRUST-001", "file": ".claude/settings.json", "safety": "unsafe", "status": "skipped",
     "description": "Set enableAllProjectMcpServers to false", "diff": "..."}
  ]
}
```

`status` is `applied`, `planned` (a dry run), `skipped` (unsafe, without
`--unsafe-fixes`) or `unchanged` (the recipe ran and wrote nothing, and
`description` says why). Each fix carries its own diff, cut at 20,000 bytes.

## The recipes

A recipe ships only where the remediation is deterministic and one-line:
exactly one correct edit, which the diff confirms. Every other rule stays
advisory on purpose, because a fix that needs judgement can be wrong without
anyone noticing. [Why AgentAuditKit works the way it does](why.md) covers the wider choice.

| Rule | Safety | What the recipe does |
|---|---|---|
| `AAK-SECRET-006` | safe | Appends `.env` and `.env.*` to the root `.gitignore`, keeping `!` templates last. |
| `AAK-TRUST-001` | unsafe | Sets `enableAllProjectMcpServers` to false. |
| `AAK-TRUST-004` | unsafe | Adds deny rules for a recursive delete, `curl` and `wget` when `permissions.deny` is empty. |
| `AAK-TRUST-007` | unsafe | Adds an empty `enabledMcpjsonServers` allowlist. |
| `AAK-SECRET-007`, `AAK-MCP-003` | unsafe | Replaces a literal secret in a server's `env` with `${KEY}` (`${env:KEY}` in VS Code's `servers`). A key AAK-MCP-003 reports in an argument or a header is left for you to move. |
| `AAK-SUPPLY-001`, `AAK-MCP-007` | unsafe | Pins an `npx`/`uvx` launch to the one release the project's lockfile (or, with `--include-user-config`, the npx or uv cache) holds. |
| `AAK-TRANSPORT-001` | unsafe | Moves a non-loopback `http://` or `ws://` server URL to `https://` or `wss://`. |
| `AAK-LANGGRAPH-TOOLNODE-LIST-REGRESSION-001` | unsafe | Rewrites `ToolNode([...])` to `ToolNode(tools=[...])`. |
| `AAK-LITELLM-CVE-2026-30623-PIN-001` | per change | Moves an exact litellm pin to 1.83.7 in a requirements file or pyproject.toml, and raises a range to it keeping its upper bound. |
| `AAK-FLOWISE-001` | per change | Moves an exact flowise pin in package.json to 3.1.3, and raises a range to it keeping its upper bound; a spec that states no version (`latest`) gets an open floor at 3.1.3. That floor is unsafe: with no version stated there is no pin to keep exact. A flow-config finding names no version and is left as it is. |
| `AAK-LANGCHAIN-001`, `AAK-LANGCHAIN-003`, `AAK-NEO4J-001` | per change | Moves an exact pin to the fix, and raises a range to the fix keeping its upper bound. |
| `AAK-KNOWN-VULN-001` | per change | Moves an exact pin to the lowest release, from the advisory's fix up, that no advisory in the feed lists. |
| CVE pin-table rules (`aak rule list --fixable`) | per change | Raises the declaration the CVE pin table reports to the fixed release of its line. |

### Version bumps

The `AAK-LANGCHAIN-001`, `-003`, `AAK-NEO4J-001`, `AAK-LITELLM-CVE-2026-30623-PIN-001` and
`AAK-FLOWISE-001` recipes, the pin-table recipe and the `AAK-KNOWN-VULN-001` recipe share
one bump policy: an exact pin stays exact and moves to
the fix, never down; a range keeps what it admitted from the fix up; and the fix is
safe only when it stays on one minor release line. So `aak fix --cve` applies a patch
bump such as `langchain-core==1.2.21` to `==1.2.22` with no flag.

The CVE pin-table recipe covers every rule of the pin table whose rows all name a
fixed release and need no launch option (`aak rule list --fixable` lists them). It reads the manifest
the way the rule does, raises the declaration on each affected release line to
that line's fix, and checks the result with the rule before writing. An exact pin
stays exact (`litellm==1.83.0` becomes `litellm==1.84.0`) when the rule's fix
label names that release; otherwise the recipe writes an open floor, which is
unsafe.

The `AAK-KNOWN-VULN-001` recipe moves an exact pin to the fix the offline advisory
feed names. When that release is itself listed by another advisory, it follows
the fixes up to the first release no advisory lists. A range, a release with no
fix and a fix that is not a plain one-to-three-number release are left for you,
with the reason.

Both rewrite requirements files, `pyproject.toml` and `package.json`. A lockfile,
an MCP config launch and a Git reference are left for you to re-lock or re-pin.
A `pyproject.toml` change needs a re-lock to take effect, and the fix says so.

### `npx` and `uvx` pins

The pin takes its version from what is already on the machine, never from the
network and never as a guess:

1. a lockfile beside the MCP config or at the project root that resolves the
   package to one release (`package-lock.json`, `npm-shrinkwrap.json`,
   `pnpm-lock.yaml`, `yarn.lock` for npm; `uv.lock`, `poetry.lock`,
   `Pipfile.lock` for PyPI);
2. with `--include-user-config`, npm's npx cache or uv's tool environments, when
   they hold one release of it.

No version found, or several, means no fix, and the output says which. Only a
package written as its own argument in a plain-JSON server map is rewritten; a
container image, a Git reference, a `dnx` launch or a launch inside a shell
string is left for you.

## Where fixes write

Every fix writes inside the project through one writer. It refuses a symlink, a
FIFO, anything that is not a regular file, and a path that resolves outside the
project, and it checks again at the moment of the write, so a link put in place
after the read is refused too. A file is read whole for a fix, never through a
size cap, so a fix never writes back part of a file. A real run logs what it
changed to `.agent-audit-kit/fix-log.json`.

A config that is not plain JSON (comments, trailing commas) is left as it is,
since writing it back would drop its comments. Where the edited value occurs once,
only that value changes; otherwise the config is written back whole, indented by
two.

## Other ways in

- `aak suggest SARIF --apply-trivial` runs the same fixes, safe ones only unless
  `--unsafe-fixes`.
- `aak suggest SARIF --auto-pr` plans safe fixes only unless `--unsafe-fixes`, and
  still refuses any fix outside its allow-list.
- The MCP server's `aak_suggest_fix` lists every fix with its safety and diff, and
  `aak_apply_fix` applies safe fixes only. An unsafe fix is refused with the
  `aak fix --unsafe-fixes` command that applies it, so the model never makes one.

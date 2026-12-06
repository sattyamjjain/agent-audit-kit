# Settings helpers and auto-approve keys: reach and precision

**Status (2026-12-06): reach measured offline; precision not measured.** There is no
number for settings helpers yet, so AAK-SETTINGS-HELPER-002 reports at CRITICAL but
fails no build (`agent_audit_kit/rules/gating.py`, `HELD`). The plan and the decision
rule are below, written before any sample was drawn or any verdict given.

Five rules read settings keys that make an agent client run a command or skip its
approval prompt (`agent_audit_kit/scanners/settings_helpers.py` and
`agent_permissions.py`):

| Rule | Severity | What it reads |
|---|---|---|
| AAK-SETTINGS-HELPER-002 | CRITICAL | a helper command (`apiKeyHelper`, `statusLine`, Codex `notify`, ...) that downloads and runs code, sends a credential or hides its payload |
| AAK-SETTINGS-HELPER-001 | LOW | any other helper command, as an inventory |
| AAK-SETTINGS-MARKETPLACE-001 | MEDIUM | a plugin marketplace a project's settings add |
| AAK-PERM-AUTOAPPROVE-001 | HIGH | a VS Code key that approves every tool call or shell commands |
| AAK-PERM-AUTOAPPROVE-002 | MEDIUM | VS Code approvals for named commands, edits and URLs |

Only AAK-SETTINGS-HELPER-002 is held. It is the one that judges what a command does
from its text, and it is CRITICAL. The other four report a key whose effect the
client's own pages state, at the severity `surfaces.KEY_LOADED` gives for the file it
sits in; their precision is the question of whether the key does what its page says,
not of a matcher.

## Offline run

`PYTHONPATH=. python benchmarks/settings_helpers/measure.py ROOT... [--flat-claude DIR]`
scans every directory below each root as a project root, and each file in a
`--flat-claude` directory as a repository's `.claude/settings.json`. Run on
2026-12-06 over every corpus on disk:

| Corpus | Settings files read | Files with a helper key | HELPER-002 | HELPER-001 | MARKETPLACE-001 | PERM-* |
|---|---:|---:|---:|---:|---:|---:|
| Public `.claude/settings.json` files fetched by code search on 2026-12-03 for a hook study (files naming `PreToolUse`; kept outside the repository) | 214 | 7 (`statusLine`) | 0 | 7 | 11 | 0 |
| Instruction-file slice cache, PQ-readiness cache, MCPTox cache, State of MCP crawl (2,678 directories) | 0 | 0 | 0 | 0 | 0 | 0 |

The seven `statusLine` commands each run a script in the repository or the user's
home (`bash .claude/statusline.sh`, `node .claude/statusline.cjs`,
`uv run .claude/status_lines/status_line.py` and the like); AAK-SETTINGS-HELPER-001
lists them and AAK-SETTINGS-HELPER-002 reports none, as its rule says a script the
command names is not followed. The eleven marketplaces are ten `github` sources (five
pinned to a tag `ref`, none to a commit) and one `directory` source; each is a
marketplace the project's settings add, which is what the rule reports. No file in
any corpus set `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`,
`gcpAuthRefresh`, `otelHeadersHelper` or `fileSuggestion`, and no corpus held a
`.vscode/settings.json`, a `*.code-workspace`, a `.github/copilot/settings.json` or a
Codex user config.

None of these corpora was drawn to hold these keys: the 214 files were sampled for
hooks, the others for instruction files, PQ readiness, tool descriptions and MCP
configs. Zero findings is a fact about the corpora, not a rate.

The same run after AAK-PERM-AUTOAPPROVE-001 and -002 began reading the other clients'
approval settings (OpenCode's `opencode.json(c)`, Cursor's `.cursor/permissions.json`
and `.cursor/cli.json`, Kiro's `.kiro/settings/mcp.json`, Roo Code's `.roo/mcp.json`,
Gemini CLI's `.gemini/settings.json`) read none of those files in the 2,678
directories, so their precision on those files is not measured either. The two rules
stay gating as they did for VS Code's keys: each arm reports a setting the client's
own pages say approves without asking, read from its parsed key, and the one judgement
it makes, whether a named tool or command runs anything, moves a finding between the
two rules rather than making one.

## Not measured

AAK-SETTINGS-HELPER-002's precision. It needs the settings files people commit with
these keys, which only code search finds (network), and a person's verdicts:

- **Sample.** Up to 200 `.claude/settings.json` files that set `statusLine`,
  `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `gcpAuthRefresh`,
  `otelHeadersHelper` or `fileSuggestion`, and up to 100 `.vscode/settings.json`
  files that set a `chat.tools` key. Exact-path filter on each result (code search's
  `path:` matches loosely), deduplicated by blob SHA, every sample drawn before any is
  scanned, files kept under
  `$XDG_CACHE_HOME/agent-audit-kit/settings-helpers/<kind>/<sha>/` and never committed.
- **Scan.** `measure.py --flat-claude DIR --flat-vscode DIR --findings` lists each HIGH
  or CRITICAL finding (file, rule, line) for a blind sheet, without the rule's
  evidence.
- **Verdicts.** One person per finding, blind to the rule's severity: a true positive
  when the command downloads code and runs it, sends a credential to another host, or
  hides an encoded or escaped payload.

## Decision rule (pre-registered)

Written on 2026-12-06, before any sample was drawn or verdict given. An import of
verdicts records this section's hash (`benchmarks/adjudication.py`,
`section_sha256`), so it cannot be fitted to the verdicts afterwards.

1. Precision is true positives over all adjudicated AAK-SETTINGS-HELPER-002 findings,
   as a point estimate with its 95% Wilson interval. AAK-PERM-AUTOAPPROVE-001 findings
   from the VS Code sample are adjudicated and reported beside it.
2. AAK-SETTINGS-HELPER-002 leaves `HELD` when its point precision is 80% or more, or
   when the whole sample yields no finding (reported as "0 in N files"), in the commit
   that records its numbers here.
3. Below 80%, the test that misfires (download-and-run, credential, payload) is
   narrowed, and the same sample re-measured, before the rule gates.
4. Without verdicts when the build's final merge is cut, the rule stays held, with
   "precision not measured" as the reason on this page.

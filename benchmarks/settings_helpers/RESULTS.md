# Settings helpers and auto-approve keys: reach and precision

**Status (2026-12-20): AI-rated verdicts imported.** On Sattyam's instruction, Claude
Opus 5.5, the AI session that built most of AAK's rules, judged the sheet's 15 rows: the
verdicts are AI-rated, not a person's, and the rater is not independent of the rules it
judges. AAK-SETTINGS-HELPER-002 stays held: its precision is below the 80% bar (Result,
below), so it reports at CRITICAL but fails no build (`agent_audit_kit/rules/gating.py`,
`HELD`) until the test that misfired is narrowed and the same sample re-measured (item 3
of the decision rule). That rule, at the end of this page, was written on 2026-12-06,
before the sample was drawn or any verdict given.

## Result (AI-rated, 2026-12-20)

`verdicts.json` holds the verdicts, imported with `sample.py import-verdicts`, which
recorded the rater and the decision rule's hash. Precision is true positives over the
adjudicated findings, with its 95% Wilson interval; no row was ambiguous.

| Rule | Findings | TP | FP | Ambiguous | Precision (AI-rated) | 95% interval |
|---|---:|---:|---:|---:|---|---|
| AAK-SETTINGS-HELPER-002 | 1 | 0 | 1 | 0 | 0 / 1 = 0.0% | [0.0%, 79.3%] |
| AAK-PERM-AUTOAPPROVE-001 | 14 | 13 | 1 | 0 | 13 / 14 = 92.9% | [68.5%, 98.7%] |

AAK-SETTINGS-HELPER-002's one finding is a `statusLine` command that runs `jq` to print
a coloured context bar, the session's cost and the model's name. The rule's payload test
read the `\u001b[` ANSI colour escapes in it as a hidden payload; nothing in the command
downloads code, runs it or sends a credential. Under item 3 that test is narrowed and the
same sample re-measured before the rule gates; no rule changed with these verdicts, and
the narrowing is a change of its own. With one finding the interval runs from 0% to
79.3%: the sample shows the matcher misfiring once, and says little about its precision
on a larger sample.

AAK-PERM-AUTOAPPROVE-001, reported beside it (item 1): 13 of its 14 findings approve
every tool call or a command that runs anything. Nine are terminal rules for a Python
interpreter, `uvx`, `env`, `bun`, `perl` or `/.*/`; four are `chat.tools.autoApprove`
(three) and `chat.permissions.default` (one), keys only some VS Code releases read from a
workspace, which AAK reports one level lower as legacy keys. The false positive is a
terminal rule approving `node --version`, which runs no code; the same file approves
version checks, test runs and git add and commit, and denies rm, push, curl and installs.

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

## The sample (drawn 2026-12-09)

`sample.py` drew it with `benchmarks/code_search_sample.py`; `manifest.json` pins every
file by repository, commit, git blob SHA and SHA-256, and `sample.json` lists the
findings the sheet holds, keyed by group, repository, path, line and rule with a
SHA-256 of the evidence (no third-party text, no verdict).

- **Search.** GitHub code search (REST, best match, forks excluded): one query per
  helper key for `.claude/settings.json` (`statusLine` two pages, the others one, as
  each returned fewer than 100), and three pages of `chat.tools` for
  `.vscode/settings.json` (`sample.py` `QUERIES`).
- **Selection.** A hit is kept when its path is the group's file at the repository
  root, then deduplicated by blob SHA, one file a repository. Code search matches a key
  loosely (`chat.tools` is two words to it), so every kept file was fetched and kept
  only when it holds a quoted helper key (Claude Code) or a quoted `chat.tools.` key
  (VS Code); the cap (200 and 100) was then taken in an order drawn from a hash of each
  hit (seed `aak-settings-helpers/2026-12-09`). What each cut dropped is in
  `manifest.json` (`dropped`).
- **Pins and cache.** Each file was fetched at the hit's commit and refused unless its
  git blob SHA was the hit's (none was). Contents live only in
  `$XDG_CACHE_HOME/agent-audit-kit/settings-helpers/<group>/<owner>__<repo>/`, never in
  a commit.
- **Scan.** Each repository's file staged alone, through `settings_helpers` and
  `agent_permissions` as a project scan runs them (`measure._scan`). Every
  AAK-SETTINGS-HELPER-002 finding is a sheet row, and every AAK-PERM-AUTOAPPROVE-001
  finding beside it, as the decision rule reports it.

| File | Files pinned | Files with each key | HELPER-002 | HELPER-001 | MARKETPLACE-001 | PERM-AUTOAPPROVE-001 | PERM-AUTOAPPROVE-002 | Sheet rows |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `.claude/settings.json` | 200 | `statusLine` 134, `apiKeyHelper` 41, `fileSuggestion` 17, `awsAuthRefresh` 14, `otelHeadersHelper` 7, `awsCredentialExport` 4, `gcpAuthRefresh` 2 | 1 | 206 | 52 | 0 | 0 | 1 |
| `.vscode/settings.json` | 100 | `chat.tools.terminal.autoApprove` 94, `chat.tools.autoApprove` 5, `chat.tools.global.autoApprove` 3, `chat.tools.edits.autoApprove` 2, `chat.tools.urls.autoApprove` 1 | 0 | 0 | 0 | 14 | 92 | 14 |

AAK-SETTINGS-HELPER-002 raised one finding on the 200 Claude Code files, so its
number, once judged, rests on n = 1; the decision rule below says what that decides.
A larger sample needs more pages of the `statusLine` and `apiKeyHelper` queries (the
`apiKeyHelper` query returned 77 hits in all).

No Copilot or Codex settings file was sampled. In a project the rule reads none of
their helper keys: Copilot does not load `statusLine` from a repository's
`.github/copilot/settings.json`, and Codex ignores `notify`, `model_providers.*.auth`
and `otel.headers_helper` in a project's `.codex/config.toml` (`surfaces.KEY_LOADED`,
loaded `no`), so no such file can carry an AAK-SETTINGS-HELPER-002 finding in a
project scan.

## Commands

```bash
# network, once: search, select, pin (refuses to replace manifest.json without --redraw)
PYTHONPATH=. python benchmarks/settings_helpers/sample.py draw
# network: refill the cache from manifest.json, verifying every SHA-256
PYTHONPATH=. python benchmarks/settings_helpers/sample.py fetch
# offline: re-derive sample.json (--check compares, and says NOT CHECKED without the cache)
PYTHONPATH=. python benchmarks/settings_helpers/sample.py scan --write
# the blind sheet, outside the repository or at a path git ignores
PYTHONPATH=. python benchmarks/settings_helpers/sample.py blind-sheet /outside/helper-002-blind-sheet.csv
# a filled sheet's verdicts into verdicts.json (all or nothing), then the counts
PYTHONPATH=. python benchmarks/settings_helpers/sample.py import-verdicts /outside/helper-002-blind-sheet.csv --rater NAME
PYTHONPATH=. python benchmarks/settings_helpers/sample.py tally
```

The sheet shows the file, the matched line with three lines either side, a link at the
pinned commit and the rule's id and title; not its severity, evidence or message.
Verdicts: one rater per finding. For this sample the rater is Claude Opus 5.5, the AI session
that built most of AAK's rules, rating on Sattyam's instruction of 20 Dec 2026: the verdicts
are AI-rated, not a person's, and not independent of the rules they judge. `true_positive`
when the command downloads code and
runs it, sends a credential to another host, or hides an encoded or escaped payload
(AAK-SETTINGS-HELPER-002), or when the key approves every tool call or shell command
(AAK-PERM-AUTOAPPROVE-001); `false_positive` when it does not; `ambiguous` when the
file does not decide it.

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

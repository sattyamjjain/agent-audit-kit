# Config-gate hooks

Every assistant AAK reads can run a command before a tool call and let that command
refuse the call. `aak hook HOST EVENT` is that command. When an agent is about to
write an agent config file (an MCP server map, a settings, hook, skill, plugin or
instruction file, a dependency manifest), the hook works out what the file would
hold afterwards, checks it the way [`aak check-file`](check-file.md) does, and
denies the edit when it adds a HIGH or CRITICAL finding. The agent gets the reason,
the rule ids and the lines, and can change the edit or ask you.

```bash
aak hook claude pre-tool-use                 # the host writes its hook JSON to stdin
aak hook codex pre-tool-use --fail-on critical
aak hook cursor before-shell --shell warn
```

You do not run it by hand: a host's hook file does. The entries below come from one
renderer, `agent_audit_kit/integrate/hosts.py`, which the plugin and
[`aak integrate`](integrate.md) of the same release write from.

## What is gated

| Host | Hook file AAK writes | Events | Deny output |
|---|---|---|---|
| Claude Code | `.claude/settings.json` `hooks` (or the plugin's hook file) | `PreToolUse` on `Write` and `Edit` for the paths below, and on `Bash`; `SessionStart`; `ConfigChange` | `permissionDecision: deny` |
| Codex | `.codex/hooks.json` | `PreToolUse` on `apply_patch` and `Bash`; `SessionStart` | `permissionDecision: deny` |
| GitHub Copilot (CLI, coding agent, VS Code) | `.github/hooks/agent-audit-kit.json` | `preToolUse` on `create`, `edit`, `bash`, `powershell`; `sessionStart` | `permissionDecision: deny` |
| Grok Build and Cursor | `.cursor/hooks.json` | `preToolUse` on `Write`; `beforeShellExecution`; `sessionStart` | `permission: deny` |
| Gemini CLI | `.gemini/settings.json` `hooks` | `BeforeTool` on `write_file`, `replace`, `run_shell_command`; `SessionStart` | `decision: deny` |
| Kiro (unverified) | `.kiro/hooks/agent-audit-kit.json` | `PreToolUse` on `write` | exit 2 |
| Antigravity (unverified) | `.agents/hooks.json` | `PreToolUse` | `decision: deny` |

Claude Code's handlers run only for paths its `if` rules name: `**/*.json*`,
`**/*.toml`, `**/*.md*`, `**/*.y*ml`, `**/.*rules*` and `~/**/*.json`. Other hosts
send every write their matcher covers, and the gate answers a file it does not judge
at once, without loading the scanners.

The kinds judged are the agent surfaces `aak check-file` knows (MCP configs, agent
settings, Codex config, hook files, skills, instruction files, plugin and marketplace
manifests, agent and server cards, IDE task files, `.agent-audit-kit.yml`) and
dependency manifests (`package.json`, `pyproject.toml`, `requirements*.txt` and the
like). A Codex patch is applied hunk by hunk to each file it touches; a Claude Code,
Copilot or Gemini CLI replacement is applied to the file as it is.

Each per-edit command runs the pinned package offline,
`uvx --offline agent-audit-kit==X hook <host> <event>`, so an edit costs no network
round trip. The session-start command leaves out `--offline`: the first session
downloads the package once into uv's cache.

## New findings only

The gate checks the file as the edit leaves it and as it is now, and compares the two
on rule id and evidence. It denies only for a finding the edit adds or changes,
never for one the file already had, so an agent can still fix a file that has a
CRITICAL. Findings already there go into the note the agent reads, and so do new
findings below the threshold.

The default threshold is HIGH (`--fail-on high`), where `aak scan` and
`aak check-file` default to CRITICAL: a scan judges what is there, the gate judges
an edit before it lands, and an agent can rewrite it at no cost. Rules held back from
failing builds (`aak rule show <ID>` says which) are a note, never a reason. The
decision reads every finding, the [advisory-tier](cli.md#advisory-findings) ones
included, so the tier never changes what the gate denies at any threshold; the note
leaves those findings out, as `aak scan` does.

The project's committed waivers and baseline apply, as in a scan. `aak-ignore`
comments in the content do not: an edit cannot silence the findings on itself.

The gate never answers "allow". In Claude Code, Codex, Copilot and Cursor an allow
skips the host's own approval, so an edit the gate does not deny goes through the
host's normal permission flow, unchanged.

## Shell commands

A command an agent runs is checked only when it names a launcher, an installer or a
container runner (`npx`, `bunx`, `uvx`, `pipx`, `pip`, `uv`, `npm`, `pnpm`, `yarn`,
`bun`, `dnx`, `docker`, `podman`); anything else is answered with one regex search.
The rest goes to [`aak vet --command`](vet.md)'s check, which runs nothing:

- a release the malicious-release or advisory feed lists (a `block` verdict) is
  denied;
- an unpinned launch (a `warn` verdict) is a note asking for an exact version.

`--shell warn` turns denials into notes, `--shell off` stops the vetting.

## The gate protects itself

An agent that may not add a finding could first switch the check off. These edits are
denied whatever they add, with "this edit weakens the agent-audit-kit gate; ask the
user to make it":

- removing or changing a hook handler whose command runs `agent-audit-kit==`,
  `agent-audit-kit hook` or `aak hook` (moving it to another event, narrowing its
  matcher, dropping `onFailure` or `failClosed`, deleting or breaking the file);
- turning on Claude Code's `disableAllHooks`, or off an `enabledPlugins` entry named
  for agent-audit-kit;
- adding or changing an `AAK_GUARD_*` key in a hook or settings file;
- in `.agent-audit-kit.yml`: adding `exclude-rules` or `ignore-paths`, narrowing
  `rules`, adding a waiver, setting `baseline`, turning `inline-suppressions` back
  on, adding, changing or removing `extends`, or a `severity-overrides` change that
  reports a rule lower than before;
- adding an entry to the baseline file `.agent-audit-kit.yml` names.

You can make any of these edits yourself; the agent is told to ask.

Under an [org policy](how-to/org-policy.md) (`AAK_ORG_POLICY`, or the config's
`extends`), the gate judges each finding at the severity the policy's and the
config's `severity-overrides` give it, as `aak scan` reports it: a rule the policy
raises to HIGH denies an edit that adds it, and a repository's override cannot lower
one while the policy is in force. The policy's allow and deny lists judge the edited
file too, so an edit that adds a server the policy denies is denied.

## Settings

| Setting | Option | Environment | `.agent-audit-kit.yml` |
|---|---|---|---|
| Deny at or above | `--fail-on critical\|high\|medium\|low\|info` (default `high`) | | `gate: {fail-on: ...}` |
| When the gate cannot check an edit | `--on-failure block\|allow` (default `block`) | `AAK_GUARD_SKIP_ON_ERROR=1` is `allow` | `gate: {on-failure: ...}` |
| Shell vetting | `--shell block\|warn\|off` (default `block`) | `AAK_GUARD_SKIP_SHELL=1` is `off` | `gate: {shell: ...}` |
| Everything | | `AAK_GUARD_DISABLE=1` answers nothing | |

The option comes from the hook command, which whoever installed the hook wrote; an
environment variable overrides it. The project's `gate:` keys can only tighten what
those give: the repository is not trusted to lower its own gate, so a looser value
there is ignored with a note on stderr.

The variable names are ones AAK-TRUST-010 reports when a project settings `env` sets
them, so a repository that commits one to switch the gate off for every contributor
is reported by `aak scan`.

## When the gate cannot check an edit

Owner decision: the gate fails closed. A payload it cannot read, a patch hunk that
matches nowhere, a scanner that does not finish the new content, a config it cannot
parse: each denies the edit to a gated file with "agent-audit-kit could not check
this edit to FILE (why). Ask the user to review it." `--on-failure allow` or
`AAK_GUARD_SKIP_ON_ERROR=1` lets such an edit through with a note instead. The
traceback goes to stderr.

What the host does when the hook process itself fails (no `uv`, a crash before AAK
runs, a timeout) is the host's call:

| Host | Crash or unexpected exit | Timeout (15 s per edit) |
|---|---|---|
| Claude Code | blocked: the handlers set `onFailure: block` (v2.1.295 and later) | blocked |
| Codex | the call goes ahead (Codex's page) | the call goes ahead |
| Copilot | reported by GitHub as a denial for a command hook (not confirmed) | the call goes ahead |
| Grok Build and Cursor | blocked: `failClosed: true` on the edit hook; the shell hook fails open | blocked on the edit hook |
| Gemini CLI | the call goes ahead (only exit 2 blocks) | not documented |
| Kiro | blocked (any non-zero exit) | not documented |

With Claude Code's `onFailure: block`, a machine without `uv` blocks every edit the
`if` rules match until `uv` is installed or the hooks are removed. The session-start
hook cannot report that, since it needs `uv` too: install uv first.

## Claude Code: ConfigChange and SessionStart

`ConfigChange` fires when a settings or skills file changes on disk during a session
(an edit made through a shell command, by you or the agent). The hook checks the
changed file and blocks the reload only on a CRITICAL finding: the content before the
change is not given, so new and old findings cannot be told apart, and a HIGH would
block your own edits.

`SessionStart` (and Codex's, Copilot's, Cursor's and Gemini CLI's) adds a note of at
most 2,000 characters to the session: the findings in the project's agent files
(at most 200 files, four directories down, checked within 3 seconds; a slower check
says it is partial), any pinned server launch that changed since `aak pin`, a stale
feed, and how the gate is set:

```text
agent-audit-kit X.Y.Z: 1 CRITICAL, 1 INFO in agent config (.mcp.json:1 AAK-TRANSPORT-001, .mcp.json:1 AAK-MCP-001); `aak scan .` lists them. 1 advisory finding hidden (posture checks that fire on nearly every config): --include-advisory shows them. Config gate on (fail-on high).
```

Claude Code's `InstructionsLoaded` event is not used: Claude Code discards its
output and it cannot block, so a check there would tell nobody. The session summary
covers instruction files instead.

## Latency

Measured with `python scripts/bench_gate.py --runs 20` (one process per hook call,
the hook input on stdin, this checkout's CLI without `uvx`):

| Case | p50 ms | p95 ms | Worst ms |
|---|---|---|---|
| An edit that adds an unauthenticated server (deny) | 359 | 370 | 376 |
| A clean edit of the same `.mcp.json` (no decision) | 374 | 399 | 400 |
| An edit of `src/app.py` (not judged) | 163 | 180 | 183 |

Machine: macOS 27.2 on arm64, 10 cores, Python 3.12.7, 2026-12-07, under a load
average of about 6 from other work; re-measure on a quiet machine before quoting
these. The gated cases meet the 400 ms p95 the design budgets for; the not-judged case
misses its 150 ms, because the CLI's own import loads the scan engine module (no
scanner) before the gate runs. `uvx --offline` adds its own start-up on top. In
process, one gated edit (two checks, scanner imports included) is held under 1.5 s on
every CI runner (`tests/test_gate_latency.py`).

## Unverified hosts

Each host's payload parser is backed by fixtures in `tests/fixtures/gate_payloads/`;
`provenance.json` there says which were captured from a real client with
`scripts/capture_hook_payload.py` and which were written from the vendor's page.
Claude Code's were captured from Claude Code 2.1.337, where the rendered hooks denied
an agent's write of an unauthenticated server to `.mcp.json`, ran for `notes.md`
(a `**/*.md*` path) and did not run for `data.txt`. Codex, Copilot, Grok Build and
Cursor, Gemini CLI, Kiro and Antigravity are in `gate.hosts.UNVERIFIED` until a
captured payload backs them: their parsers read the documented fields defensively
(`file_path`, `path` or `filePath`; `content`, `contents` or `file_text`;
`old_string` and `new_string` or `old_str` and `new_str`), and a path whose new
content the payload does not give is denied as unchecked. `aak integrate`
writes an unverified host's hooks only with `--experimental-hooks`. Two output details are
unconfirmed: whether Cursor reads `{}` as "no decision", and whether Codex reads
`additionalContext` on `PreToolUse`.

## Limits

- An edit made through a shell command (`echo ... > .mcp.json`) is not a write tool
  call, so no pre-tool hook sees it; Claude Code's `ConfigChange` and the next
  session's summary do.
- A Codex hunk is matched exactly, then with trailing whitespace ignored. Codex also
  tries trimmed and punctuation-normalised matches; a patch that only those match is
  denied as unchecked. A patch over 4 MiB, or one needing more than 4,000,000 line
  comparisons, is denied the same way.
- The hook input is read up to 8 MiB, new content up to 2,000,000 bytes (the
  check's own cap); more is denied as unchecked.
- On Python 3.9, a replacement whose old text is longer than 4,096 characters is
  searched with `str.find`, which has no linear worst case there.

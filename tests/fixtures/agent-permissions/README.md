# VS Code settings that approve without asking

Fixtures for `agent_audit_kit/scanners/agent_permissions.py` (AAK-PERM-AUTOAPPROVE-001
and -002), read by `tests/test_agent_permissions.py`. Each key was checked on
2026-12-06 against VS Code's pages and, where they leave a scope unstated, its
settings registry:

| Key | Workspace file | User file | Source |
|---|---|---|---|
| `chat.tools.global.autoApprove` | not honoured: registered `APPLICATION_MACHINE` since 1.104 | honoured ("turn on ... in User settings") | https://code.visualstudio.com/docs/agents/run/approvals; `chat.shared.contribution.ts` and VS Code 1.104's `constants.ts` |
| `chat.tools.autoApprove` | honoured by 1.99 to 1.102 (no scope); 1.103 made it `APPLICATION_MACHINE`; 1.104 renamed it | legacy (1.99 to 1.103) | VS Code 1.99.0 to 1.104.0 `chat.contribution.ts` |
| `chat.defaultConfiguration` (`approvals: manual \| assisted \| allowAll`) | not stated by the pages; no scope in the registry | honoured | https://code.visualstudio.com/docs/copilot/reference/copilot-settings |
| `chat.permissions.default` (`default \| autoApprove \| autopilot`) | the deprecated Local harness only, removed February 2027 | same | https://code.visualstudio.com/docs/agents/run/approvals |
| `github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions` | not stated; the extension's manifest declares no scope | honoured | https://code.visualstudio.com/docs/copilot/reference/copilot-settings |
| `chat.tools.terminal.autoApprove` (prefix or `/regex/` keys, `true` or `{approve, matchCommandLine}`) | Copilot sessions read it from User settings only; the Local harness reads a workspace's | honoured | https://code.visualstudio.com/docs/agents/run/approvals |
| `chat.tools.terminal.enableAutoApprove` | false turns the rules off | same | same page |
| `chat.tools.edits.autoApprove` (default approves `**/*` except sensitive files) | `APPLICATION` scope in the current registry; no scope through 1.112 | honoured | registry; https://code.visualstudio.com/docs/copilot/reference/copilot-settings |
| `chat.tools.urls.autoApprove` (default approves two VS Code URLs) | not stated; no scope in the registry | honoured | same |

- `workspace/`: the threat note's probe with its neighbours, in JSONC: the legacy
  key (MEDIUM), `allowAll` (HIGH, scope unstated), terminal rules that run anything
  (MEDIUM) and named ones (LOW), an edit pattern (LOW) and a URL (MEDIUM).
- `global-workspace/`: `chat.tools.global.autoApprove` in a workspace file: nothing.
- `terminal-off/`: terminal rules with `enableAutoApprove` false: nothing.
- `workspace-file/`: a `*.code-workspace` file's `settings`.
- `nested/`: the legacy key written as nested objects.
- `clean/`: approvals left on or restated defaults: nothing.

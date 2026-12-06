# Settings that run a command, and project plugin marketplaces

Fixtures for `agent_audit_kit/scanners/settings_helpers.py` (AAK-SETTINGS-HELPER-001,
AAK-SETTINGS-HELPER-002, AAK-SETTINGS-MARKETPLACE-001), read by
`tests/test_settings_helpers.py`. Each key was checked against the client's own pages
on 2026-12-06:

| Client | Key | What the page says | Page |
|---|---|---|---|
| Claude Code | `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `gcpAuthRefresh`, `otelHeadersHelper` | a shell command line each; scope "Any file" | https://code.claude.com/docs/en/settings-reference |
| Claude Code | `statusLine`, `fileSuggestion` | `{type: "command", command}`; "Any file", off until the folder is trusted ("status line and file suggestion gates") | https://code.claude.com/docs/en/settings-reference |
| Claude Code | `processWrapper`, `sshHostCommands` | scope "User or managed": not honoured in a project file | https://code.claude.com/docs/en/settings-reference |
| Claude Code | helper commands in general | "Hooks in settings files, the `env` block and helper commands such as `apiKeyHelper`" are used when only a parent folder is trusted and in `claude -p` | https://code.claude.com/docs/en/permissions ("What runs before you trust a folder") |
| Claude Code | `extraKnownMarketplaces`, alias `additionalMarketplaces` (v2.1.232+; with both in one file the canonical key wins), `enabledPlugins` | project entries honoured after the workspace trust dialog; a `url` source may carry `headersHelper` | https://code.claude.com/docs/en/settings-reference, https://code.claude.com/docs/en/plugins/host-marketplace |
| Claude Code | a `github` or `git` marketplace source's `ref` | "set `ref` to that commit's full SHA" to pin it (v2.1.324+) | https://code.claude.com/docs/en/plugins/marketplace-reference |
| GitHub Copilot CLI | `statusLine.command` | a user setting (`~/.copilot/settings.json`); a repository's settings take a fixed list of keys and silently ignore the rest | https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference |
| GitHub Copilot CLI | `extraKnownMarketplaces`, `enabledPlugins` | supported in `.github/copilot/settings.json` and `.local.json`; the CLI also reads them from `.claude/settings.json` | same page |
| Codex | `notify`, `model_providers.<id>.auth.command` and `args`, `model_providers.<id>.gateway_oauth.credential_export`, `otel.headers_helper` | Codex "ignores ... `model_providers`, `notify`, ... and `otel` when they appear in a project-local `.codex/config.toml`" | https://learn.chatgpt.com/docs/config-file/config-reference |

- `probe/`: the threat note's probe, `apiKeyHelper` and `statusLine` each a download
  piped into a shell: two AAK-SETTINGS-HELPER-002.
- `script/`: a status line that runs a committed script; the script is not followed,
  so AAK-SETTINGS-HELPER-001 only.
- `vault/`: `apiKeyHelper` fetching a key and running nothing: AAK-SETTINGS-HELPER-001.
- `credential/`, `encoded/`: the credential and encoded-payload tests of
  AAK-SETTINGS-HELPER-002.
- `every-key/`: every Claude Code key read, each a harmless command: one
  AAK-SETTINGS-HELPER-001 per key.
- `user-only/`: `processWrapper` and `sshHostCommands` in a project file, which Claude
  Code ignores there: nothing.
- `marketplace/`, `marketplace-alias/`: AAK-SETTINGS-MARKETPLACE-001's evidence
  (unpinned, pinned, tagged, cleartext, `enabledPlugins`, the alias).
- `copilot/`: Copilot's repository settings: its marketplace is reported, its
  `statusLine` is not.
- `codex-project/`: `notify` and a provider's `auth.command` in a project's
  `.codex/config.toml`, which Codex ignores: nothing.
- `home/`: a user's own Claude Code, Copilot and Codex settings, read with HOME,
  `COPILOT_HOME` and `CODEX_HOME` pointed here under `--include-user-config`: each
  finding one level lower, no marketplace finding.

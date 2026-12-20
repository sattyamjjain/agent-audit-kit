# Environment variables

Every environment variable AAK reads. A scan needs none of them. Names compare
without case, as on Windows, so `https_proxy` is `HTTPS_PROXY`.

**Network** says whether setting the variable makes AAK open a connection, or
its value is sent in one. **Secret** says whether it holds a credential.

The tables on this page are written from `agent_audit_kit/envvars.py`
(`make reference`), and a test fails when the code reads a variable the table
does not list.

<!-- env-vars:begin -->
| Variable | What it does | Network | Secret | Since |
|---|---|---|---|---|
| `AAK_BITBUCKET_TOKEN` | The Bitbucket repository or workspace access token `aak bitbucket-insights` sends, as a bearer token, to `api.bitbucket.org` over HTTPS and nowhere else. Never printed. `--dry-run` needs none. | yes | yes | 0.7.0 |
| `AAK_FETCH_SERVER_CARD_URL` | `aak scan` fetches the MCP server card at this URL and checks it with the server-card rules. `aak check-file`, `aak vet`, the config-gate hooks, `aak mcp serve` and the playground never fetch it. | yes | no | 0.3.46 |
| `AAK_GUARD_DISABLE` | `1`, `true`, `yes` or `on`: the config-gate hooks decide nothing, so every edit and command goes through. | no | no | 0.7.0 |
| `AAK_GUARD_SKIP_ON_ERROR` | `1`, `true`, `yes` or `on`: an edit the config-gate hooks cannot check goes through with a note (`--on-failure allow`). | no | no | 0.7.0 |
| `AAK_GUARD_SKIP_SHELL` | `1`, `true`, `yes` or `on`: the config-gate hooks do not vet shell commands (`--shell off`). | no | no | 0.7.0 |
| `AAK_HOME` | The directory AAK keeps its per-user files in: the feed caches `aak update` writes and every scan reads first, where `aak update --import` installs a bundle and `--export` packs one from, the `aak watch-cve` state and NVD cache, the `aak notify` config, and the proxy's PID file and logs. Read each time a path is needed. Default `~/.agent-audit-kit`. Through 0.6.39 it moved only the `aak watch-cve` files; from 0.7.0 it moves all of them. The playground unsets it for each scan. | no | no | 0.3.10 |
| `AAK_NVD_CACHE` | The file `aak watch-cve` reads NVD entries from. Default `nvd-cache.json` in `AAK_HOME`. | no | no | 0.3.74 |
| `AAK_NVD_KEYWORD` | The keyword `aak watch-cve --online` searches NVD for. Default `mcp`. | yes | no | 0.3.74 |
| `AAK_ORG_POLICY` | The org policy every report runs under (`aak scan` and `aak policy show` when `--org-policy` is not given, check-file, the hooks, the editor, the MCP server, score, notify, report, evidence and diff): a path, or an https URL ending `#sha256=<hex>`, read from the cache or, with `aak scan --allow-policy-fetch`, downloaded. It wins over a config's `extends`. | no | no | 0.7.0 |
| `AAK_TOXIC_FLOW` | Any value but empty, `0`, `false` or `False` turns on AAK-TOXICFLOW-001, which is off by default. | no | no | 0.3.5 |
| `AAK_WEBHOOK_SECRET` | The key the `webhook` notify sink signs its JSON with, when the sink's `secret_env` names no other variable. | yes | yes | 0.7.0 |
| `AAK_WEBHOOK_URL` | `aak watch` posts each pin-drift event to this URL when `--webhook` is not given. | yes | yes | 0.3.2 |
| `ALL_PROXY` | `--probe-tls` says so when it is set (either case): the probe connects directly and does not use it. | no | no | 0.6.39 |
| `ANTHROPIC_API_KEY` | `--llm-scan` with a `claude-*` model sends tool metadata to Anthropic with this key; unset, the LLM scan stops and the run is incomplete. | yes | yes | 0.3.2 |
| `APPDATA` | Windows: the Roaming folder client configs are looked for in (`aak discover`, `--include-user-config`, `--machine`). Default `~\AppData\Roaming`. | no | no | 0.7.0 |
| `BITBUCKET_COMMIT` | Bitbucket Pipelines sets it: the commit `aak bitbucket-insights` posts its report for, in the request path. | yes | no | 0.7.0 |
| `BITBUCKET_REPO_SLUG` | Bitbucket Pipelines sets it: the repository `aak bitbucket-insights` posts to, in the request path. | yes | no | 0.7.0 |
| `BITBUCKET_WORKSPACE` | Bitbucket Pipelines sets it: the workspace `aak bitbucket-insights` posts to, in the request path. | yes | no | 0.7.0 |
| `CLAUDE_CONFIG_DIR` | Claude Code's user config directory, read for its user files. Default `~/.claude`. | no | no | 0.7.0 |
| `CLAUDE_PROJECT_DIR` | `aak mcp serve`'s project root when `--root` is not given (Claude Code sets it for a plugin's server). Default: the working directory. | no | no | 0.6.37 |
| `CODEX_HOME` | Codex's home, read for its user `config.toml` and global `AGENTS.md`. Default `~/.codex`. | no | no | 0.6.33 |
| `COPILOT_HOME` | GitHub Copilot CLI's home, read for its user files. Default `~/.copilot`. | no | no | 0.7.0 |
| `FORCE_COLOR` | Any value: the console report is coloured even when stdout is not a terminal (`NO_COLOR` wins). | no | no | 0.2.0 |
| `GEMINI_API_KEY` | `--llm-scan` with a `gemini-*` model sends tool metadata to Google with this key; unset, the LLM scan stops and the run is incomplete. | yes | yes | 0.3.2 |
| `GH_TOKEN` | `aak update --github-malware` pages GitHub's advisory database with this token when `GITHUB_TOKEN` is unset. | yes | yes | 0.6.28 |
| `GITHUB_ACTIONS` | `true` (GitHub Actions sets it): a SARIF report that keeps suppressed results says that code scanning shows them as open alerts. | no | no | 0.7.0 |
| `GITHUB_REF` | Inside GitHub Actions, for a scan of a directory inside `GITHUB_WORKSPACE` whose checkout is `GITHUB_SHA`'s commit or names none, and names no branch: a branch ref (`refs/heads/...`) is the SARIF `versionControlProvenance` branch. | no | no | 0.7.14 |
| `GITHUB_REPOSITORY` | Inside GitHub Actions, for a scan of a directory inside `GITHUB_WORKSPACE` whose checkout is `GITHUB_SHA`'s commit or names none, and names no `origin` URL: `owner/name`, joined to `GITHUB_SERVER_URL`, is the SARIF `versionControlProvenance` repository URI. | no | no | 0.7.14 |
| `GITHUB_SERVER_URL` | The server `GITHUB_REPOSITORY` is joined to for the SARIF repository URI; `https://github.com` when unset. | no | no | 0.7.14 |
| `GITHUB_SHA` | Inside GitHub Actions, for a scan of a directory inside `GITHUB_WORKSPACE` whose checkout names no commit: the SARIF `versionControlProvenance` revision, when it is a commit id. The other `GITHUB_*` variables describe this commit, so they fill nothing for a checkout of another one. | no | no | 0.7.14 |
| `GITHUB_STEP_SUMMARY` | The file `aak scan` appends a Markdown findings table to inside GitHub Actions (`--no-step-summary` turns it off). | no | no | 0.3.2 |
| `GITHUB_TOKEN` | `aak update --github-malware` pages GitHub's advisory database with this token. | yes | yes | 0.3.81 |
| `GITHUB_WORKSPACE` | The directory GitHub Actions checks out into. The other `GITHUB_*` variables fill the SARIF `versionControlProvenance` only for a scanned directory inside it: another directory is not the workflow's commit. | no | no | 0.7.14 |
| `HOME` | The home directory Python reports on Linux and macOS: the user configs `--include-user-config`, `--machine` and `aak discover` read, and, unless `AAK_HOME` moves them, the feed caches and the notify config in `~/.agent-audit-kit`, are found below it. The playground points it at an empty directory for each scan. | no | no | Python |
| `HTTPS_PROXY` | `--probe-tls` says so when it is set (either case): the probe connects directly and does not use it. | no | no | 0.6.39 |
| `JIRA_API_TOKEN` | The API token of the `jira` notify sink, when the sink's `api_token_env` names no other variable. | yes | yes | 0.7.0 |
| `JIRA_EMAIL` | The account email of the `jira` notify sink, when the sink's `email_env` names no other variable. | yes | no | 0.7.0 |
| `LINEAR_API_KEY` | The API key of the `linear` notify sink, when the sink's `api_key_env` names no other variable. | yes | yes | 0.3.13 |
| `LOCALAPPDATA` | Windows: the Local folder client configs are looked for in, and the default home of the npm and uv caches `--include-user-config` reads. Default `~\AppData\Local`. | no | no | 0.6.31 |
| `NO_COLOR` | Any value: the console report has no colour. | no | no | 0.2.0 |
| `npm_config_cache` | npm's cache directory (any case), where `--include-user-config` reads the packages npx keeps. Default `~/.npm`, or `npm-cache` in `LOCALAPPDATA` on Windows. | no | no | 0.6.31 |
| `NVD_API_KEY` | Sent to NVD with each request of `aak update` and `aak watch-cve --online`, which raises NVD's rate limit; unset, both read without one. | yes | yes | 0.3.74 |
| `OPENAI_API_KEY` | `--llm-scan` with a `gpt-*` model sends tool metadata to OpenAI with this key; unset, the LLM scan stops and the run is incomplete. | yes | yes | 0.3.2 |
| `PATH` | Where AAK finds git, gh and a `--live` server's program. Only its absolute directories are searched; an empty or relative entry is skipped. | no | no | Python |
| `PATHEXT` | On Windows, the extensions a `--live` server's program may carry, as the shell reads them; git and gh are looked up as `.exe` only. | no | no | Python |
| `PD_ROUTING_KEY` | The routing key of the `pagerduty` notify sink, when the sink's `routing_key_env` names no other variable. | yes | yes | 0.3.13 |
| `PLUGIN_ROOT` | Set by an Agent Plugins host for a plugin's server. When `aak mcp serve` starts inside it with no `--root` and no `CLAUDE_PROJECT_DIR`, the project tools refuse instead of scanning the plugin. | no | no | 0.7.0 |
| `ProgramData` | Windows: where machine-wide client configs are looked for (`aak discover`, `--machine`). Default `C:\ProgramData`. | no | no | 0.7.0 |
| `ProgramFiles` | Windows: the folder Claude Code's managed settings sit in. Default `C:\Program Files`. | no | no | 0.7.0 |
| `SLACK_WEBHOOK_URL` | The incoming-webhook URL of the `slack` notify sink, when the sink's `webhook_url_env` names no other variable. | yes | yes | 0.3.13 |
| `SOURCE_DATE_EPOCH` | A whole number of seconds: the timestamp `aak sbom --format cbom`, `aak discover --format json` and `aak evidence create` write, and from 0.7.14 the start and end time `aak scan` writes into its SARIF, JUnit, GitLab SAST and HTML reports, so a rebuild gives the same bytes. | no | no | 0.6.39 |
| `SystemRoot` | On Windows, the folder `taskkill.exe` is started from (its `System32`) when AAK stops a server's process tree; `windir` is the fallback. | no | no | Python |
| `TEAMS_WEBHOOK_URL` | The workflow webhook URL of the `teams` notify sink, when the sink's `webhook_url_env` names no other variable. | yes | yes | 0.7.0 |
| `USERPROFILE` | The home directory Python reports on Windows (see `HOME`). The playground points it at an empty directory for each scan. | no | no | Python |
| `UV_CACHE_DIR` | uv's cache directory, where `--include-user-config` reads the packages uvx keeps. | no | no | 0.6.31 |
| `windir` | On Windows, the fallback for `SystemRoot` when AAK finds `taskkill.exe`. | no | no | Python |
| `XDG_CACHE_HOME` | Linux and macOS: the cache root uv's cache defaults to when `UV_CACHE_DIR` is unset. Default `~/.cache`. | no | no | 0.6.31 |
| `XDG_CONFIG_HOME` | Linux and macOS: the config root client configs under `~/.config` are looked for in. Default `~/.config`. | no | no | 0.7.0 |
<!-- env-vars:end -->

## Reads without a fixed name

In these reads the code does not spell one variable: a config or an option of
yours names it, AAK hands variables on to a server it starts, or it compares
every name:

<!-- env-dynamic:begin -->
- A `jira` sink names the variables with `email_env` and `api_token_env`.
- A `slack`, `pagerduty` or `linear` sink in your notify config names the variable with `webhook_url_env`, `routing_key_env` or `api_key_env`.
- A `teams` sink names the variable with `webhook_url_env`.
- A `webhook` sink names its URL's variable with `url_env` (no default) and its signing key's with `secret_env`.
- `--live` expands `${NAME}` in a server's `env` and headers only for a NAME you pass with `--live-env`.
- `--live` gives each stdio server it starts `PATH`, `HOME`, `USERPROFILE`, `TMPDIR`, `TEMP`, `TMP` and `LANG` from your environment, and on Windows `SYSTEMROOT`, `COMSPEC`, `PATHEXT`, `APPDATA` and `LOCALAPPDATA` too, passing each value on without reading it.
- `--llm-scan` reads the key of the provider `--llm` picks; a local Ollama model needs none.
- npm reads its settings from variables in any case, so every variable is compared with `npm_config_cache` without case.
<!-- env-dynamic:end -->

A notify config is read only from `--config` or `~/.agent-audit-kit/notify.yaml`,
never from the scanned directory, so a repository cannot pick which of your
variables `aak notify` reads ([notifications](../integrations/notify.md)).

## See also

- [Configuration file](configuration.md)
- [CLI reference](../cli.md)

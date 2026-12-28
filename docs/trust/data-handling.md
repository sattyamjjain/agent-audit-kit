# Data handling

What AgentAuditKit reads, what it writes, and what it sends over the network.
A default `aak scan` makes no network connection. Every network use is opt-in
(a flag, a command or an environment variable), with one exception: the GitHub
Action's `update-feeds` input defaults to `'true'`, which downloads the feeds
before the scan. AgentAuditKit has no account, no telemetry and no usage
reporting.

## What a scan reads

- The directory you name (`.` when you name none), except the directories
  `SKIP_DIRS` in `agent_audit_kit/scanners/_helpers.py` lists (`node_modules`,
  `.git`, `dist`, `build`, `.venv` and others) and Claude Code worktrees under
  `.claude/worktrees/`.
- `.agent-audit-kit.yml` in that directory, or the file `--config` names.
- The offline feeds: `malicious_releases.json`, `advisories.json`,
  `vuln_db.json` and `runtime_advisories.json` under `~/.agent-audit-kit/`
  when a copy there parses (`aak update` writes the first three), otherwise
  the copies that ship inside the package. A scan never downloads them.
- With `--include-user-config`, files outside the project: every client's user
  file the surface table lists for this OS (`aak discover --list-surfaces`:
  `~/.claude.json`, `~/.cursor/mcp.json`, Claude Desktop's and VS Code's
  configs, Codex's `config.toml` and `AGENTS.md` under `$CODEX_HOME`, each
  client's user hook files, ...), the npx and uv launcher caches, the editor
  extension folders (`~/.cursor/extensions` and the others the flag's help
  lists), and the version LM Studio records in
  `~/Applications/LM Studio.app/Contents/Info.plist` and
  `~/.lmstudio/.internal/historical-version-info.json`.
- With `--machine`, no project: the same user files and the machine-wide ones the
  table lists (`/etc/...`, `/Library/Application Support/...`, `%ProgramData%`),
  the launcher caches, the extension folders, and LM Studio's version files
  (`/Applications/LM Studio.app/Contents/Info.plist` too), and no other file.
- With `--sessions PATH`, the transcripts at that path.

`aak discover` with no path reads every client's user and machine-wide config
the surface table lists for this OS; with a path it also reads that project's
configs. Its JSON inventory names the host and the user unless
`--redact-identity` is given, and holds no environment value, header, argument
or token from a config ([Discover and scan this machine](../discover.md)). It
stays on the machine unless you send it.

`aak notify` reads its sinks, the names of the environment variables their
credentials and webhook URLs come from, and the Jira site and webhook URL they
post to, from the file `--config` names, else
`~/.agent-audit-kit/notify.yaml`. It never reads a `.aak-notify.yaml` in the
scanned directory unless `--config` names that file
(`resolve_notify_config` in `agent_audit_kit/integrations/notify.py`).

The scanners read files through the size-capped readers in
`agent_audit_kit/scanners/_helpers.py`, and the parsers there refuse input
nested past a fixed depth. A file a reader or parser refuses (a FIFO or device,
a file that outgrows its cap while it is read, input nested too deep) is
reported as an `AAK-INTERNAL-SCANNER-FAIL` finding, and the scan exits 1 as
INCOMPLETE. Some scanners skip a file larger than their own cap without
reading it. The scanners parse files (Python's `ast`, `yaml.safe_load`,
JSON, TOML and regular expressions); they do not import, run or install code
from the scanned directory. Two options run `git` there: `--diff` and
`aak suggest --auto-pr` (see the [threat model](threat-model.md)). One option
starts programs the configs name: `--live` (on `aak scan`, `aak pin` and
`aak verify`) starts each configured stdio MCP server you approve, in a new
temporary directory with a minimal environment, to list its tools; see
[Live enumeration](../live.md).

## What it writes

| Command | Writes |
|---|---|
| `aak scan` | The report to standard output, or to the file `-o` names. `--ci` writes `agent-audit-results.sarif` in the working directory. Inside GitHub Actions it appends a findings table to `$GITHUB_STEP_SUMMARY` (`--no-step-summary` stops that). `--pr-summary-out FILE` and `--create-baseline FILE` write those files. Inside the working directory or the scanned project, a link under any of these names, or a linked directory that leads outside, is refused (exit 2) |
| `aak update` | `vuln_db.json`, `malicious_releases.json` and `advisories.json` under `~/.agent-audit-kit/`, and `registry-repo-cache.json` there when it asked npm and PyPI about a repository (`--registry-lookups`) |
| `aak pin` | `.agent-audit-kit/tool-pins.json` in the project |
| `aak fix`, `aak suggest --apply-trivial` | The fixed files and `.agent-audit-kit/fix-log.json`, inside the project only: `_write_inside_project` in `agent_audit_kit/fix.py` refuses a symlink, a FIFO or a path outside the project. `--dry-run` writes nothing |
| `aak suggest --auto-pr` | A branch and a commit in the project's git repository, pushed to `origin` |
| `aak report` | The file `--output` names, else `aak-compliance-<framework>.pdf` (or `.txt` without reportlab) in the current directory |
| `aak install-precommit` | `.pre-commit-config.yaml` in the project |
| `aak integrate` | The host config files [it names](../integrate.md), the skills and `.agent-audit-kit/integrations.json`, inside the project only, through `_replace_inside_project`; a user's own config file only with `--allow-user-config`. `--dry-run` writes nothing |
| `aak pipelock import` | The file `--output` names, else `.agent-audit-kit.yml` in the current directory |
| `aak proxy` | Its event log (`~/.agent-audit-kit/proxy/<UTC time>-<port>.jsonl`, or the file `--log` names) and `~/.agent-audit-kit/proxy.pid`. Message bodies are logged only with `--log-bodies` |
| `aak watch-cve` | `watch-state.json` (the CVEs already printed) and, with `--online`, `nvd-cache.json`, under `~/.agent-audit-kit/` or `$AAK_HOME` |
| `aak corpus update` | The corpus files, in the installed package's `data/` directory |
| `aak score`, `aak sbom`, `aak vex`, `aak coverage`, `aak export-rules` | The file `-o` (or `--out`) names, else standard output. `aak score --badge-json` writes the badge `-o` names and `NAME-provenance.json` beside it, creating the directory; it reads the commit from the checkout's `.git` files and runs no `git` |

## Secrets in reports

A finding's evidence quotes what the rule matched, and every output repeats it:
the console, JSON, SARIF and the code-scanning alerts built from it, PR
summaries, `aak notify` messages and the advisories `--advisories` opens.
`Finding` masks credential values whenever its evidence is set
(`agent_audit_kit/models.py`, using `agent_audit_kit/redaction.py`): a token in
a URL, a `--api-key` value or an `Authorization` header keeps its shape and
loses its value (`?token=***`, `Bearer ***`). The secret rules print only a
short prefix of the key they found. `--verify-secrets` reads the full key again
from the file, keeps it in memory for the run, and writes it nowhere.

## Network use

One row per way AgentAuditKit opens a connection. `scripts/gen_trust_pages.py`
writes this table from `scripts/network_surfaces.py`, the same list the
[CLI reference](../cli.md)'s Network column comes from, and
`tests/test_trust_pages.py` fails when a module under `agent_audit_kit/`
imports a network library, or runs `gh` or `git push`, without a row here.
"The scanned repository can turn it on" means a file in the scanned directory
(`.agent-audit-kit.yml`) can switch the use on or choose where it goes.

<!-- network-surfaces:begin -->
| Command | Turned on by | Connects to | Sends | Credential read | The scanned repository can turn it on | Notes |
|---|---|---|---|---|---|---|
| `aak scan` | `--verify-secrets` | `api.anthropic.com/v1/models`, `api.openai.com/v1/models`, `api.github.com/user`, `gitlab.com/api/v4/user` | Each Anthropic, OpenAI, GitHub or GitLab key the scan found, in a request header, to the service that issued it. AWS, GCP and OpenAI admin keys are reported without a request | The keys found in the scanned files, read again from the file; none of yours | No | Command line only, or an org policy's `defaults` when `--org-policy` or `AAK_ORG_POLICY` names the policy: the repository holds the keys, so its config cannot have them sent. Use it only on keys you are authorised to test |
| `aak scan` | `--probe-tls` | Each https MCP server and Agent Card host the project names, at most 10, on the port its URL names (443 when none), 5 seconds each, connecting directly | One TLS 1.3 ClientHello with the host name as SNI, and nothing from the project. The handshake is never completed | None | No | Command line only: the repository names the hosts, so its config cannot turn it on |
| `aak scan` | `--llm-scan` | By `--llm`: `claude-*` to `api.anthropic.com/v1/messages`, `gpt-*` to `api.openai.com/v1/chat/completions`, `gemini-*` to `generativelanguage.googleapis.com`, `ollama/<model>` (the default) to `localhost:11434`, which stays on the machine | For each tool: its name, server, description and parameter descriptions; for each skill: its SKILL.md text. At most 100,000 characters per tool, with a fixed system prompt | `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or `GEMINI_API_KEY`, for the provider `--llm` names | No | Command line only, or an org policy's `defaults` when `--org-policy` or `AAK_ORG_POLICY` names the policy; `--llm` has no key anywhere |
| `aak scan` | `--live` | Each https MCP server the configs name, on the address its host resolved to once, 5 seconds to connect and `--live-timeout` seconds (default 20) per server; loopback and, with `--live-allow-private`, private addresses too, never link-local or cloud metadata ones. Each stdio server you approve (`--yes` for all) is started locally, and its launcher may download its package | MCP `server/discover`, `initialize` and the `tools/list`, `prompts/list` and `resources/list` requests, with AgentAuditKit's name and version; never a tool call, and nothing from the project | None: no config header is sent unless every variable it names is given to `--live-env`, and a stdio server gets only `PATH`, `HOME`, the temporary-directory variables and `LANG` | No | Command line only: the repository names the servers, so its config cannot turn it on. Starting a stdio server runs its code; in CI use a disposable container |
| `aak pin` | `--live` | Each https MCP server the configs name, on the address its host resolved to once, 5 seconds to connect and `--live-timeout` seconds (default 20) per server; loopback and, with `--live-allow-private`, private addresses too, never link-local or cloud metadata ones. Each stdio server you approve (`--yes` for all) is started locally, and its launcher may download its package | MCP `server/discover`, `initialize` and the `tools/list`, `prompts/list` and `resources/list` requests, with AgentAuditKit's name and version; never a tool call, and nothing from the project | None: no config header is sent unless every variable it names is given to `--live-env`, and a stdio server gets only `PATH`, `HOME`, the temporary-directory variables and `LANG` | No | Command line only: the repository names the servers, so its config cannot turn it on. Starting a stdio server runs its code; in CI use a disposable container |
| `aak verify` | `--live` | Each https MCP server the configs name, on the address its host resolved to once, 5 seconds to connect and `--live-timeout` seconds (default 20) per server; loopback and, with `--live-allow-private`, private addresses too, never link-local or cloud metadata ones. Each stdio server you approve (`--yes` for all) is started locally, and its launcher may download its package | MCP `server/discover`, `initialize` and the `tools/list`, `prompts/list` and `resources/list` requests, with AgentAuditKit's name and version; never a tool call, and nothing from the project | None: no config header is sent unless every variable it names is given to `--live-env`, and a stdio server gets only `PATH`, `HOME`, the temporary-directory variables and `LANG` | No | Command line only: the repository names the servers, so its config cannot turn it on. Starting a stdio server runs its code; in CI use a disposable container |
| `aak scan` and every command that runs the scanners | `--allow-policy-fetch`, for an org policy named by an https URL that is not in the cache | The host of the policy URL (`--org-policy`, `AAK_ORG_POLICY` or a config's `extends`), on a public address only (never loopback, private, link-local or cloud metadata ones), and at most 3 redirects, each https and checked again; 10 seconds in all | One GET with AgentAuditKit's User-Agent; no cookie, credential or project data | None: a URL with credentials in it is refused; download a private policy yourself and pass its path | No | Command line only. A repository's `extends` may name the URL, so the bytes must match the URL's `#sha256=` pin before they are used; at most 1 MB is read, and the copy is kept in `AAK_HOME/policy-cache/`, which later runs read without the flag |
| `aak scan` | `--advisories OWNER/NAME` | GitHub's API through the `gh` CLI: `POST /repos/OWNER/NAME/security-advisories` | One private draft advisory per CRITICAL finding: rule id, title, severity, category, file and line, description, evidence (redacted) and remediation | `gh`'s own login; AgentAuditKit reads no token | No | `--advisories-dry-run` prints the advisories instead |
| `aak scan` and every command that runs the scanners | `AAK_FETCH_SERVER_CARD_URL` set | `<URL>/.well-known/mcp/server-card.json`: one GET, 15 second timeout | A GET with `Accept: application/json`, and nothing from the project | None | No | Read inside the scanners, so every command that runs them, and the Python API's `run_scan`, makes the same request |
| `aak update` | Always, unless `--import`, or `--export` with `--no-refresh` | `raw.githubusercontent.com` (`agent_audit_kit/data/vuln_db.json` on this repository's `main`); `storage.googleapis.com/osv-vulnerabilities` (OSV's `all.zip` exports for PyPI, npm, crates.io, Go, Maven, NuGet, RubyGems, Packagist and SwiftURL, about 300 MB); `www.cisa.gov` (CISA's Known Exploited Vulnerabilities catalog, `/sites/default/files/feeds/known_exploited_vulnerabilities.json`, one GET of about 2 MB); `services.nvd.nist.gov/rest/json/cves/2.0` (records modified in the last `--nvd-days` days; `--nvd-days 0` skips it) | GET requests with an AgentAuditKit User-Agent; NVD's queries carry only the date window and paging | `NVD_API_KEY` when set, which raises NVD's rate limit | No | Writes the feeds, and the KEV catalog as `kev.json`, into `AAK_HOME` (`~/.agent-audit-kit/` by default); a scan reads them and never fetches. `--export` runs this update first and adds no connection of its own unless `--sign`; `--import` installs a bundle with no connection at all |
| `aak update` | With NVD read (`--nvd-days` above 0), for records of GitHub's CNA that name a repository and no package that maps, and whose CVE OSV does not list; `--registry-lookups 0` skips it | `registry.npmjs.org` (`/<name>` package documents, and `/-/v1/search?text=<repository name>&size=250`) and `pypi.org/pypi/<name>/json`: about three to eight requests a repository, at most 100 repositories an update by default, one request a second | GET requests with an AgentAuditKit User-Agent naming a repository's name or a package's, as GitHub's public advisory record writes them; nothing from the project | None | No | Each repository's answer is kept in `AAK_HOME` (`registry-repo-cache.json`) for 30 days and not asked again meanwhile. Scans never ask |
| `aak update` | `--github-malware` | `api.github.com/advisories`: malware advisories for npm and pip, about 1,200 requests | GET requests | `GITHUB_TOKEN` or `GH_TOKEN`, required | No |  |
| `aak update` | `--sign`, with `--export`; off by default | Sigstore's public services as its trust root names them: the TUF repository (`tuf-repo-cdn.sigstore.dev`), Fulcio (`fulcio.sigstore.dev`) and Rekor (`rekor.sigstore.dev`); and an OIDC provider: the CI job's own (GitHub Actions' token endpoint), else, only when stdin and stdout are a terminal, Sigstore's `oauth2.sigstore.dev` sign-in in a browser | The bundle's SHA-256 and signature, a one-time public key and an OIDC identity token; Rekor publishes the signer's identity. The bundle's contents are never sent | An OIDC identity: the CI job's (`id-token: write` on GitHub Actions), else, in a terminal, your browser sign-in; with neither it exits 2 before connecting to Sigstore | No | Needs the `verify` extra. `--import --signature` checks a signature offline, against the trust root sigstore ships, and connects nowhere |
| `aak corpus update` | Always | The manifest (`public/corpora/manifest.json` on this repository's `main`, at `raw.githubusercontent.com`, or the URL `--manifest` names), then each file it lists | GET requests | None | No | Each file must match the SHA-256 the manifest gives before it is written into the installed package's `data/` directory |
| `aak watch` | `--webhook URL`, or `AAK_WEBHOOK_URL` set | The URL given | On a drift, one JSON POST naming the project path, the number of drift findings and their rule ids | None beyond the URL itself | No |  |
| `aak watch-cve` | `--online` | `services.nvd.nist.gov/rest/json/cves/2.0`: a keyword search (`AAK_NVD_KEYWORD`, default `mcp`) every `--interval-seconds` | GET requests | `NVD_API_KEY` when set | No | Without `--online` it reads its cache in `AAK_HOME` (`~/.agent-audit-kit/` by default) |
| `aak notify` | A `slack`, `pagerduty` or `linear` sink in your notify config, unless `--dry-run` | Slack: the incoming-webhook URL held in the variable `webhook_url_env` names (default `SLACK_WEBHOOK_URL`); PagerDuty: `events.pagerduty.com/v2/enqueue`; Linear: `api.linear.app/graphql` | For each finding at or above a sink's `min_severity`: rule id, title, severity, file and line, evidence (redacted) and remediation; PagerDuty and Linear also get the CVE ids | The routing key and API key in the variables `routing_key_env` and `api_key_env` name in your notify config (default `PD_ROUTING_KEY` and `LINEAR_API_KEY`) | No | The sinks and the variables their credentials and URL come from are read only from the file `--config` names, else `notify.yaml` in `AAK_HOME` (`~/.agent-audit-kit/`). A `.aak-notify.yaml` in the scanned directory is never read unless `--config` names it; alone, it makes `aak notify` exit 2 before scanning |
| `aak notify` | A `jira` sink in your notify config, unless `--dry-run` | The Jira Cloud site in the sink's `base_url` (https only): `GET /rest/api/3/search/jql` for an open issue with the finding's dedup label, then `POST /rest/api/3/issue` | Per finding at or above `min_severity`: a search naming the project key and the label `aak-<16 hex>`; when no open issue has it, an issue with rule id, title, severity, file and line, evidence (redacted), remediation, CVE ids and the rule's page link | Basic auth: the email and API token in the variables `email_env` and `api_token_env` name (default `JIRA_EMAIL` and `JIRA_API_TOKEN`) | No | Read only from your notify config, as for the other sinks; code in `agent_audit_kit/integrations/sinks/jira.py` |
| `aak notify` | A `teams` sink in your notify config, unless `--dry-run` | The Teams Workflows webhook URL held in the variable `webhook_url_env` names (default `TEAMS_WEBHOOK_URL`) | One Adaptive Card per run: for each finding at or above `min_severity`, until the card reaches 24,000 bytes, rule id, title, severity, file and line, and evidence (redacted) and remediation cut at 300 characters | None beyond the URL, whose query carries the workflow's signature | No | Read only from your notify config; code in `agent_audit_kit/integrations/sinks/teams.py` |
| `aak notify` | A `webhook` sink in your notify config, unless `--dry-run` | The sink's `url`, or the URL in the variable its `url_env` names | One POST per run when a finding clears `min_severity`: the json-v1 report (findings at or above that floor, evidence redacted, plus the summary counts), with `X-AAK-Timestamp` and an HMAC-SHA256 signature header | The HMAC key in the variable `secret_env` names (default `AAK_WEBHOOK_SECRET`); it signs the request and is never sent | No | Read only from your notify config; code in `agent_audit_kit/integrations/sinks/webhook.py` |
| `aak bitbucket-insights` | Always, unless `--dry-run` | `api.bitbucket.org` only, over HTTPS on port 443 with the certificate and host name checked, connecting directly (no proxy) and following no redirect: `DELETE` and `PUT` `/2.0/repositories/<workspace>/<repo>/commit/<commit>/reports/<id>`, then `POST` its `/annotations` | From the SARIF file it is given: a report (counts per severity, PASSED or FAILED at `--fail-on`, the scanner's version) and up to 1,000 annotations, 100 per request, each with rule id and title, severity, file and line, the finding's message with its evidence redacted again, and the remediation. At most 12 requests, 10 seconds each | `AAK_BITBUCKET_TOKEN` as a bearer token, never printed; the workspace, repository and commit come from `BITBUCKET_WORKSPACE`, `BITBUCKET_REPO_SLUG` and `BITBUCKET_COMMIT` | No | It reads the SARIF file and the environment only, no config file, so the scanned repository cannot turn it on |
| `aak proxy` | `--target` (`--stdio` relays pipes and opens no connection) | Listens on 127.0.0.1, on the port `--port` names; forwards every request to the `--target` URL | Each request the client sends, unchanged but for the hop-by-hop headers and `Host` | Whatever credentials the client's requests carry pass through | No | Logs to `proxy/` in `AAK_HOME` (`~/.agent-audit-kit/`) unless `--log` names a file; bodies only with `--log-bodies` |
| `aak kill` | Always | `127.0.0.1`, on the port recorded in `proxy.pid` in `AAK_HOME` (`~/.agent-audit-kit/`) | `GET /.aak-proxy/health`, to confirm the process before signalling it | None | No |  |
| `aak suggest` | `--auto-pr` | The project's `origin` remote (`git push`) and GitHub through `gh pr create` | A branch holding the fix commit, and a draft pull request listing the fixes | git's and `gh`'s own logins; AgentAuditKit reads no token | No | `--dry-run` prints the plan instead |
| `aak verify-bundle` | `--signature`, unless `--offline` | Sigstore's TUF repository, `tuf-repo-cdn.sigstore.dev`, to refresh the trust root | TUF metadata requests, and nothing about the file being verified | None | No | `--offline` uses the trust root bundled with sigstore |
| `aak evidence create` | `--sign`; off by default | Sigstore's public services as its trust root names them: the TUF repository (`tuf-repo-cdn.sigstore.dev`), Fulcio (`fulcio.sigstore.dev`) and Rekor (`rekor.sigstore.dev`); and an OIDC provider: the CI job's own (GitHub Actions' token endpoint), else, only when stdin and stdout are a terminal, Sigstore's `oauth2.sigstore.dev` sign-in in a browser | The SHA-256 of the bundle's `manifest.json` and its signature, a one-time public key and an OIDC identity token; Rekor publishes the signer's identity. No file of the bundle is sent | An OIDC identity: the CI job's (`id-token: write` on GitHub Actions), else, in a terminal, your browser sign-in; with neither it exits 2 before connecting to Sigstore | No | Needs the `verify` extra; signs as `aak update --export --sign` does |
| `aak evidence verify` | `--signature`, unless `--offline` | Sigstore's TUF repository, `tuf-repo-cdn.sigstore.dev`, to refresh the trust root | TUF metadata requests, and nothing about the bundle being verified | None | No | `--offline` uses the trust root bundled with sigstore; without `--signature` it reads only the file |
| GitHub Action | `update-feeds`, default `'true'` | As `aak update --nvd-days 0`: `raw.githubusercontent.com`, `storage.googleapis.com/osv-vulnerabilities` (about 300 MB) and `www.cisa.gov` (CISA's KEV catalog, about 2 MB); NVD is not read | GET requests with an AgentAuditKit User-Agent | None | No | On by default. `update-feeds: 'false'` keeps the Action's scan offline; it then reads the feeds bundled in the image |
| GitHub Action | `allow-policy-fetch`, default `'false'` | As `aak scan --allow-policy-fetch`: the host of the `org-policy` URL, on a public address only | One GET with AgentAuditKit's User-Agent | None | No | Off by default; set it only with an `org-policy` URL pinned by `#sha256=` |
| GitHub Action | `comment-on-pr`, default `'true'` | `api.github.com`: the pull request's comments (one list request, then one create or update) | The Markdown summary of the findings, as one sticky comment | `GITHUB_TOKEN`, only when the step's environment sets it | No | Only on `pull_request` events, and only with `GITHUB_TOKEN` in the step's `env` |
| VS Code and Zed extensions | Starting the language server when uv is installed and the `agent-audit-kit` on `PATH` is missing (Zed) or not the extension's version (VS Code) | Through `uvx agent-audit-kit==<extension version>`: the package index uv uses, PyPI unless you configured another (`pypi.org`, `files.pythonhosted.org`), once per release; later starts run from uv's cache | uv's requests for that release of agent-audit-kit and its dependencies; nothing from the project | uv's own index credentials, if you configured any; the extensions read none | No | uv's tool commands read only user and system uv configuration, never a project's `uv.toml` or `pyproject.toml`, so a repository cannot choose the index. In VS Code, the user setting `agent-audit-kit.languageServer.command` avoids the download |
| Agent Skills | An assistant running one of the skills in `integrations/plugin/skills/` when uv is installed: each runs `uvx agent-audit-kit==<skill version>` | Through `uvx agent-audit-kit==<skill version>`: the package index uv uses, PyPI unless you configured another (`pypi.org`, `files.pythonhosted.org`), once per release; later runs use uv's cache | uv's requests for that release of agent-audit-kit and its dependencies; nothing from the project | uv's own index credentials, if you configured any; the skills read none | No | uv's tool commands read only user and system uv configuration, never a project's `uv.toml` or `pyproject.toml`, so a repository cannot choose the index. Without uv, a skill runs the `agent-audit-kit` on `PATH` when it is the skill's release, and downloads nothing |
| `aak Agent plugin` | An assistant with the plugin in `integrations/plugin/` enabled starting its MCP server, language server or session-start hook: each runs `uvx agent-audit-kit==<plugin version>` | Through `uvx agent-audit-kit==<plugin version>`: the package index uv uses, PyPI unless you configured another (`pypi.org`, `files.pythonhosted.org`), once per release; later starts use uv's cache, and the per-edit hooks run `uvx --offline` | uv's requests for that release of agent-audit-kit and its dependencies; nothing from the project | uv's own index credentials, if you configured any; the plugin reads none | No | uv's tool commands read only user and system uv configuration, never a project's `uv.toml` or `pyproject.toml`, so a repository cannot choose the index. The plugin's skills are the Agent Skills row's |
<!-- network-surfaces:end -->

Building the GitHub Action's image downloads too: the Action runs from the
repository's `Dockerfile`, so the runner pulls the pinned `python:3.13-slim`
base image and installs the package and its dependencies from PyPI before
the scan starts. The published image at `ghcr.io/sattyamjjain/agent-audit-kit` is
built the same way in the release workflow.

## Licences of the bundled data

The feeds that ship in the package come from the GitHub Advisory Database, the
PyPI Advisory Database and the Go vulnerability database
([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)), OpenSSF Malicious
Packages (Apache-2.0), the Drupal Advisory Database (MIT), RustSec and CISA's KEV
catalog (CC0), and NVD. AgentAuditKit changed the data: it keeps the fields a scan
needs and drops the rest.
[NOTICE](https://github.com/sattyamjjain/agent-audit-kit/blob/main/NOTICE) credits
each source, links its licence and says what was changed. It ships in the package
and in the container image. This product uses the NVD API but is not endorsed or
certified by the NVD.

## The browser playground

The [playground](../playground/index.html) runs AgentAuditKit in the reader's
browser, in Pyodide, on one file pasted into the page. AgentAuditKit makes no
request there either: `run_snippet` in `agent_audit_kit/playground.py` unsets
`AAK_FETCH_SERVER_CARD_URL` for the scan and reads only the feeds bundled in the
wheel. What is pasted is never sent; it is written to Pyodide's in-memory file
system and scanned there. The page downloads the files below, and its
Content-Security-Policy lets the browser connect only to this site and to
`cdn.jsdelivr.net`. jsDelivr is a third party: like any CDN, it sees the
reader's IP address and browser when the page asks it for Pyodide.

<!-- playground-downloads:begin -->
| File | From | Checked by | When |
|---|---|---|---|
| Pyodide's loader, `pyodide.js` | `cdn.jsdelivr.net/pyodide/v314.0.8/full/` | The page's Subresource Integrity hash, the SHA-256 jsDelivr publishes for that file | When the page opens |
| Pyodide's package list, `pyodide-lock.json` | `cdn.jsdelivr.net/pyodide/v314.0.8/full/` | A SHA-256 the page pins | The first scan |
| Pyodide's runtime: `pyodide.asm.mjs`, `pyodide.asm.wasm`, `python_stdlib.zip` | `cdn.jsdelivr.net/pyodide/v314.0.8/full/` | No hash of the page's own: Pyodide's loader fetches them from its pinned release directory | The first scan |
| PyYAML, as Pyodide builds it | `cdn.jsdelivr.net/pyodide/v314.0.8/full/` | Pyodide, against the SHA-256 in the package list | The first scan |
| `wheel.json` and the AgentAuditKit wheel it names | This site, beside the page (`/docs/playground/`) | The wheel: the SHA-256 in `wheel.json`, written when the site was built | The first scan |
| `examples.json`, the example files | This site, beside the page | None | When an example is asked for |
<!-- playground-downloads:end -->

## Running fully offline

- CLI: run `aak scan` without `--verify-secrets`, `--probe-tls`, `--llm-scan`
  (or with the default local Ollama model) and `--advisories`, and with
  `AAK_FETCH_SERVER_CARD_URL` unset. Run `aak update` on a connected machine
  and copy `~/.agent-audit-kit/` across to get fresher feeds than the
  installed release carries.
- GitHub Action: set `update-feeds: 'false'`. The scan then reads the feeds
  bundled in the image, and names any feed older than its `--max-feed-age`.
- `tests/test_trust_pages.py` runs a default scan over a project full of
  remote server URLs with every socket connection and name lookup trapped, and
  fails if the scan makes one.

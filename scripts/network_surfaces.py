"""Every way AgentAuditKit opens a network connection, in one table.

A default scan is offline, and the opt-in network uses were listed in three
places that nothing compared: the root CLAUDE.md overview, the Network column of
docs/cli.md (a dict in `scripts/gen_cli_reference.py`) and the help text of each
flag. This module is the one list. Two generators read it:

- `scripts/gen_cli_reference.py` writes the Network column of docs/cli.md from
  `COMMAND_NETWORK`, one cell per command;
- `scripts/gen_trust_pages.py` writes the table in docs/trust/data-handling.md
  from `NETWORK_SURFACES`, one row per network use: what turns it on, where it
  connects, what it sends, which credential it reads, and whether a file in the
  scanned repository can turn it on. It writes the page's playground table from
  `PLAYGROUND_DOWNLOADS` too: the files the browser playground's page downloads,
  which the reader's browser fetches and no AgentAuditKit code does.

`tests/test_trust_pages.py` holds the table to the code. It parses every module
under `agent_audit_kit/`, and a module that imports a network library
(`urllib.request`, `http.client`, `socket`, `ssl`, `sigstore`, ...) or runs
`gh` or `git push` must be named by a row's `modules` or by `NOT_NETWORK` with
its reason; a row whose module makes no connection any more fails too. It also
checks each row's flag against the command's options, each Action row against
action.yml, and each row against its command's cell here, so a new network use
cannot reach a release without a row and a cell.

Rows are `typing.NamedTuple`, not dataclasses: tests load scripts by path, and a
dataclass defined in a module that is not in `sys.modules` fails at import.

Usage: imported, never run.
"""

from __future__ import annotations

from typing import NamedTuple

#: The `command` of a row about the GitHub Action rather than a CLI command.
ACTION = "GitHub Action"

#: The `command` of a row about the VS Code and Zed extensions, which start the
#: language server themselves, rather than a CLI command.
EDITORS = "VS Code and Zed extensions"

#: The `command` of a row about the Agent Skills in integrations/plugin/skills/,
#: which an assistant runs, rather than a CLI command.
SKILLS = "Agent Skills"

#: The `command` of a row about the agent plugin in integrations/plugin/, whose MCP,
#: language server and hook entries an assistant starts, rather than a CLI command.
PLUGIN = "Agent plugin"

#: Commands that run the scanners, so `AAK_FETCH_SERVER_CARD_URL` applies to each
#: (`tests/test_trust_pages.py` finds them from their callbacks).
SCANNING_COMMANDS: tuple[str, ...] = (
    "evidence create", "fix", "inspect-ide", "notify", "report", "score", "suggest", "vex",
)


class NetworkSurface(NamedTuple):
    """One network use: a command and the option, variable or input that turns it on."""

    #: The words after `aak` ("scan", "corpus update"), or `ACTION`.
    command: str
    #: What turns it on, as Markdown.
    trigger: str
    #: The option (or, for `ACTION`, the input) that turns it on; "" when the
    #: command always connects or an environment variable does.
    flag: str
    #: The environment variable that turns it on, or "".
    env: str
    #: Where it connects.
    endpoints: str
    #: What goes out.
    sends: str
    #: The credential it reads, or "None".
    auth_used: str
    #: True when a file in the scanned directory can turn it on or choose where it goes.
    repo_settable: bool
    #: Why `repo_settable` is what it is, or what else to know.
    notes: str
    #: The files that make the connection: modules under `agent_audit_kit/`,
    #: `entrypoint.sh` for `ACTION`, the extension sources for `EDITORS`, or the
    #: SKILL.md files for `SKILLS`.
    modules: tuple[str, ...]
    #: Other commands the same use applies to.
    also: tuple[str, ...] = ()


NETWORK_SURFACES: tuple[NetworkSurface, ...] = (
    NetworkSurface(
        command="scan",
        trigger="`--verify-secrets`",
        flag="--verify-secrets",
        env="",
        endpoints=(
            "`api.anthropic.com/v1/models`, `api.openai.com/v1/models`, `api.github.com/user`, "
            "`gitlab.com/api/v4/user`"
        ),
        sends=(
            "Each Anthropic, OpenAI, GitHub or GitLab key the scan found, in a request header, to the "
            "service that issued it. AWS, GCP and OpenAI admin keys are reported without a request"
        ),
        auth_used="The keys found in the scanned files, read again from the file; none of yours",
        repo_settable=False,
        notes=(
            "Command line only, or an org policy's `defaults` when `--org-policy` or `AAK_ORG_POLICY` names the "
            "policy: the repository holds the keys, so its config cannot have them sent. Use it only on keys "
            "you are authorised to test"
        ),
        modules=("agent_audit_kit/verification.py",),
    ),
    NetworkSurface(
        command="scan",
        trigger="`--probe-tls`",
        flag="--probe-tls",
        env="",
        endpoints=(
            "Each https MCP server and Agent Card host the project names, at most 10, on the port its "
            "URL names (443 when none), 5 seconds each, connecting directly"
        ),
        sends=(
            "One TLS 1.3 ClientHello with the host name as SNI, and nothing from the project. The "
            "handshake is never completed"
        ),
        auth_used="None",
        repo_settable=False,
        notes="Command line only: the repository names the hosts, so its config cannot turn it on",
        modules=("agent_audit_kit/pq_probe.py",),
    ),
    NetworkSurface(
        command="scan",
        trigger="`--llm-scan`",
        flag="--llm-scan",
        env="",
        endpoints=(
            "By `--llm`: `claude-*` to `api.anthropic.com/v1/messages`, `gpt-*` to "
            "`api.openai.com/v1/chat/completions`, `gemini-*` to `generativelanguage.googleapis.com`, "
            "`ollama/<model>` (the default) to `localhost:11434`, which stays on the machine"
        ),
        sends=(
            "For each tool: its name, server, description and parameter descriptions; for each skill: "
            "its SKILL.md text. At most 100,000 characters per tool, with a fixed system prompt"
        ),
        auth_used="`ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or `GEMINI_API_KEY`, for the provider `--llm` names",
        repo_settable=False,
        notes=(
            "Command line only, or an org policy's `defaults` when `--org-policy` or `AAK_ORG_POLICY` names the "
            "policy; `--llm` has no key anywhere"
        ),
        modules=("agent_audit_kit/llm_scan.py",),
    ),
    *(
        NetworkSurface(
            command=_live_command,
            trigger="`--live`",
            flag="--live",
            env="",
            endpoints=(
                "Each https MCP server the configs name, on the address its host resolved to once, 5 seconds "
                "to connect and `--live-timeout` seconds (default 20) per server; loopback and, with "
                "`--live-allow-private`, private addresses too, never link-local or cloud metadata ones. "
                "Each stdio server you approve (`--yes` for all) is started locally, and its launcher may "
                "download its package"
            ),
            sends=(
                "MCP `server/discover`, `initialize` and the `tools/list`, `prompts/list` and "
                "`resources/list` requests, with AgentAuditKit's name and version; never a tool call, and "
                "nothing from the project"
            ),
            auth_used=(
                "None: no config header is sent unless every variable it names is given to `--live-env`, "
                "and a stdio server gets only `PATH`, `HOME`, the temporary-directory variables and `LANG`"
            ),
            repo_settable=False,
            notes=(
                "Command line only: the repository names the servers, so its config cannot turn it on. "
                "Starting a stdio server runs its code; in CI use a disposable container"
            ),
            modules=("agent_audit_kit/live/http.py",),
        )
        for _live_command in ("scan", "pin", "verify")
    ),
    NetworkSurface(
        command="scan",
        trigger="`--allow-policy-fetch`, for an org policy named by an https URL that is not in the cache",
        flag="--allow-policy-fetch",
        env="",
        endpoints=(
            "The host of the policy URL (`--org-policy`, `AAK_ORG_POLICY` or a config's `extends`), on a "
            "public address only (never loopback, private, link-local or cloud metadata ones), and at most "
            "3 redirects, each https and checked again; 10 seconds in all"
        ),
        sends="One GET with AgentAuditKit's User-Agent; no cookie, credential or project data",
        auth_used="None: a URL with credentials in it is refused; download a private policy yourself and pass its path",
        repo_settable=False,
        notes=(
            "Command line only. A repository's `extends` may name the URL, so the bytes must match the URL's "
            "`#sha256=` pin before they are used; at most 1 MB is read, and the copy is kept in "
            "`AAK_HOME/policy-cache/`, which later runs read without the flag"
        ),
        modules=("agent_audit_kit/policy/fetch.py",),
        also=("policy show",),
    ),
    NetworkSurface(
        command="scan",
        trigger="`--advisories OWNER/NAME`",
        flag="--advisories",
        env="",
        endpoints="GitHub's API through the `gh` CLI: `POST /repos/OWNER/NAME/security-advisories`",
        sends=(
            "One private draft advisory per CRITICAL finding: rule id, title, severity, category, file and line, "
            "description, evidence (redacted) and remediation"
        ),
        auth_used="`gh`'s own login; AgentAuditKit reads no token",
        repo_settable=False,
        notes="`--advisories-dry-run` prints the advisories instead",
        modules=("agent_audit_kit/advisories.py",),
    ),
    NetworkSurface(
        command="scan",
        trigger="`AAK_FETCH_SERVER_CARD_URL` set",
        flag="",
        env="AAK_FETCH_SERVER_CARD_URL",
        endpoints="`<URL>/.well-known/mcp/server-card.json`: one GET, 15 second timeout",
        sends="A GET with `Accept: application/json`, and nothing from the project",
        auth_used="None",
        repo_settable=False,
        notes=(
            "Read inside the scanners, so every command that runs them, and the Python API's "
            "`run_scan`, makes the same request"
        ),
        modules=("agent_audit_kit/scanners/mcp_server_card.py",),
        also=SCANNING_COMMANDS,
    ),
    NetworkSurface(
        command="update",
        trigger="Always, unless `--import`, or `--export` with `--no-refresh`",
        flag="",
        env="",
        endpoints=(
            "`raw.githubusercontent.com` (`agent_audit_kit/data/vuln_db.json` on this repository's "
            "`main`); `storage.googleapis.com/osv-vulnerabilities` (OSV's `all.zip` exports for PyPI, "
            "npm, crates.io, Go, Maven, NuGet, RubyGems, Packagist and SwiftURL, about 300 MB); "
            "`www.cisa.gov` (CISA's Known Exploited Vulnerabilities catalog, "
            "`/sites/default/files/feeds/known_exploited_vulnerabilities.json`, one GET of about 2 MB); "
            "`services.nvd.nist.gov/rest/json/cves/2.0` (records "
            "modified in the last `--nvd-days` days; `--nvd-days 0` skips it)"
        ),
        sends="GET requests with an AgentAuditKit User-Agent; NVD's queries carry only the date window and paging",
        auth_used="`NVD_API_KEY` when set, which raises NVD's rate limit",
        repo_settable=False,
        notes=(
            "Writes the feeds, and the KEV catalog as `kev.json`, into `AAK_HOME` (`~/.agent-audit-kit/` by "
            "default); a scan reads them and never fetches. `--export` runs this update first and adds no "
            "connection of its own unless `--sign`; `--import` installs a bundle with no connection at all"
        ),
        modules=(
            "agent_audit_kit/vuln_db.py",
            "agent_audit_kit/malicious_feed.py",
            "agent_audit_kit/advisory_feed.py",
            "agent_audit_kit/nvd_feed.py",
        ),
    ),
    NetworkSurface(
        command="update",
        trigger=(
            "With NVD read (`--nvd-days` above 0), for records of GitHub's CNA that name a repository and no "
            "package that maps, and whose CVE OSV does not list; `--registry-lookups 0` skips it"
        ),
        flag="--registry-lookups",
        env="",
        endpoints=(
            "`registry.npmjs.org` (`/<name>` package documents, and `/-/v1/search?text=<repository name>&size=250`) "
            "and `pypi.org/pypi/<name>/json`: about three to eight requests a repository, at most 100 "
            "repositories an update by default, one request a second"
        ),
        sends=(
            "GET requests with an AgentAuditKit User-Agent naming a repository's name or a package's, as "
            "GitHub's public advisory record writes them; nothing from the project"
        ),
        auth_used="None",
        repo_settable=False,
        notes=(
            "Each repository's answer is kept in `AAK_HOME` (`registry-repo-cache.json`) for 30 days and not "
            "asked again meanwhile. Scans never ask"
        ),
        modules=("agent_audit_kit/nvd_feed.py",),
    ),
    NetworkSurface(
        command="update",
        trigger="`--github-malware`",
        flag="--github-malware",
        env="",
        endpoints="`api.github.com/advisories`: malware advisories for npm and pip, about 1,200 requests",
        sends="GET requests",
        auth_used="`GITHUB_TOKEN` or `GH_TOKEN`, required",
        repo_settable=False,
        notes="",
        modules=("agent_audit_kit/malicious_feed.py",),
    ),
    NetworkSurface(
        command="update",
        trigger="`--sign`, with `--export`; off by default",
        flag="--sign",
        env="",
        endpoints=(
            "Sigstore's public services as its trust root names them: the TUF repository "
            "(`tuf-repo-cdn.sigstore.dev`), Fulcio (`fulcio.sigstore.dev`) and Rekor (`rekor.sigstore.dev`); "
            "and an OIDC provider: the CI job's own (GitHub Actions' token endpoint), else, only when stdin and stdout "
            "are a terminal, Sigstore's `oauth2.sigstore.dev` sign-in in a browser"
        ),
        sends=(
            "The bundle's SHA-256 and signature, a one-time public key and an OIDC identity token; Rekor "
            "publishes the signer's identity. The bundle's contents are never sent"
        ),
        auth_used=(
            "An OIDC identity: the CI job's (`id-token: write` on GitHub Actions), else, in a terminal, your "
            "browser sign-in; with neither it exits 2 before connecting to Sigstore"
        ),
        repo_settable=False,
        notes=(
            "Needs the `verify` extra. `--import --signature` checks a signature offline, against the trust "
            "root sigstore ships, and connects nowhere"
        ),
        modules=("agent_audit_kit/feed_bundle.py",),
    ),
    NetworkSurface(
        command="corpus update",
        trigger="Always",
        flag="",
        env="",
        endpoints=(
            "The manifest (`public/corpora/manifest.json` on this repository's `main`, at "
            "`raw.githubusercontent.com`, or the URL `--manifest` names), then each file it lists"
        ),
        sends="GET requests",
        auth_used="None",
        repo_settable=False,
        notes=(
            "Each file must match the SHA-256 the manifest gives before it is written into the "
            "installed package's `data/` directory"
        ),
        modules=("agent_audit_kit/corpus/manifest.py",),
    ),
    NetworkSurface(
        command="watch",
        trigger="`--webhook URL`, or `AAK_WEBHOOK_URL` set",
        flag="--webhook",
        env="AAK_WEBHOOK_URL",
        endpoints="The URL given",
        sends="On a drift, one JSON POST naming the project path, the number of drift findings and their rule ids",
        auth_used="None beyond the URL itself",
        repo_settable=False,
        notes="",
        modules=("agent_audit_kit/watch.py",),
    ),
    NetworkSurface(
        command="watch-cve",
        trigger="`--online`",
        flag="--online",
        env="",
        endpoints=(
            "`services.nvd.nist.gov/rest/json/cves/2.0`: a keyword search (`AAK_NVD_KEYWORD`, default "
            "`mcp`) every `--interval-seconds`"
        ),
        sends="GET requests",
        auth_used="`NVD_API_KEY` when set",
        repo_settable=False,
        notes="Without `--online` it reads its cache in `AAK_HOME` (`~/.agent-audit-kit/` by default)",
        modules=("agent_audit_kit/feeds/__init__.py",),
    ),
    NetworkSurface(
        command="notify",
        trigger="A `slack`, `pagerduty` or `linear` sink in your notify config, unless `--dry-run`",
        flag="",
        env="",
        endpoints=(
            "Slack: the incoming-webhook URL held in the variable `webhook_url_env` names (default "
            "`SLACK_WEBHOOK_URL`); PagerDuty: `events.pagerduty.com/v2/enqueue`; Linear: "
            "`api.linear.app/graphql`"
        ),
        sends=(
            "For each finding at or above a sink's `min_severity`: rule id, title, severity, file and "
            "line, evidence (redacted) and remediation; PagerDuty and Linear also get the CVE ids"
        ),
        auth_used=(
            "The routing key and API key in the variables `routing_key_env` and `api_key_env` name "
            "in your notify config (default `PD_ROUTING_KEY` and `LINEAR_API_KEY`)"
        ),
        repo_settable=False,
        notes=(
            "The sinks and the variables their credentials and URL come from are read only from the "
            "file `--config` names, else `notify.yaml` in `AAK_HOME` (`~/.agent-audit-kit/`). A `.aak-notify.yaml` in the "
            "scanned directory is never read unless `--config` names it; alone, it makes `aak notify` "
            "exit 2 before scanning"
        ),
        modules=("agent_audit_kit/integrations/notify.py",),
    ),
    NetworkSurface(
        command="notify",
        trigger="A `jira` sink in your notify config, unless `--dry-run`",
        flag="",
        env="",
        endpoints=(
            "The Jira Cloud site in the sink's `base_url` (https only): `GET /rest/api/3/search/jql` "
            "for an open issue with the finding's dedup label, then `POST /rest/api/3/issue`"
        ),
        sends=(
            "Per finding at or above `min_severity`: a search naming the project key and the label "
            "`aak-<16 hex>`; when no open issue has it, an issue with rule id, title, severity, file and "
            "line, evidence (redacted), remediation, CVE ids and the rule's page link"
        ),
        auth_used=(
            "Basic auth: the email and API token in the variables `email_env` and `api_token_env` name "
            "(default `JIRA_EMAIL` and `JIRA_API_TOKEN`)"
        ),
        repo_settable=False,
        notes="Read only from your notify config, as for the other sinks; code in `agent_audit_kit/integrations/sinks/jira.py`",
        modules=("agent_audit_kit/integrations/notify.py",),
    ),
    NetworkSurface(
        command="notify",
        trigger="A `teams` sink in your notify config, unless `--dry-run`",
        flag="",
        env="",
        endpoints=(
            "The Teams Workflows webhook URL held in the variable `webhook_url_env` names (default "
            "`TEAMS_WEBHOOK_URL`)"
        ),
        sends=(
            "One Adaptive Card per run: for each finding at or above `min_severity`, until the card "
            "reaches 24,000 bytes, rule id, title, severity, file and line, and evidence (redacted) and "
            "remediation cut at 300 characters"
        ),
        auth_used="None beyond the URL, whose query carries the workflow's signature",
        repo_settable=False,
        notes="Read only from your notify config; code in `agent_audit_kit/integrations/sinks/teams.py`",
        modules=("agent_audit_kit/integrations/notify.py",),
    ),
    NetworkSurface(
        command="notify",
        trigger="A `webhook` sink in your notify config, unless `--dry-run`",
        flag="",
        env="",
        endpoints="The sink's `url`, or the URL in the variable its `url_env` names",
        sends=(
            "One POST per run when a finding clears `min_severity`: the json-v1 report (findings at "
            "or above that floor, evidence redacted, plus the summary counts), with `X-AAK-Timestamp` "
            "and an HMAC-SHA256 signature header"
        ),
        auth_used=(
            "The HMAC key in the variable `secret_env` names (default `AAK_WEBHOOK_SECRET`); it signs the "
            "request and is never sent"
        ),
        repo_settable=False,
        notes="Read only from your notify config; code in `agent_audit_kit/integrations/sinks/webhook.py`",
        modules=("agent_audit_kit/integrations/notify.py",),
    ),
    NetworkSurface(
        command="bitbucket-insights",
        trigger="Always, unless `--dry-run`",
        flag="",
        env="",
        endpoints=(
            "`api.bitbucket.org` only, over HTTPS on port 443 with the certificate and host name checked, "
            "connecting directly (no proxy) and following no redirect: `DELETE` and `PUT` "
            "`/2.0/repositories/<workspace>/<repo>/commit/<commit>/reports/<id>`, then `POST` its `/annotations`"
        ),
        sends=(
            "From the SARIF file it is given: a report (counts per severity, PASSED or FAILED at `--fail-on`, "
            "the scanner's version) and up to 1,000 annotations, 100 per request, each with rule id and title, "
            "severity, file and line, the finding's message with its evidence redacted again, and the "
            "remediation. At most 12 requests, 10 seconds each"
        ),
        auth_used=(
            "`AAK_BITBUCKET_TOKEN` as a bearer token, never printed; the workspace, repository and commit come "
            "from `BITBUCKET_WORKSPACE`, `BITBUCKET_REPO_SLUG` and `BITBUCKET_COMMIT`"
        ),
        repo_settable=False,
        notes="It reads the SARIF file and the environment only, no config file, so the scanned repository cannot turn it on",
        modules=("agent_audit_kit/commands/bitbucket_insights.py",),
    ),
    NetworkSurface(
        command="proxy",
        trigger="`--target` (`--stdio` relays pipes and opens no connection)",
        flag="--target",
        env="",
        endpoints="Listens on 127.0.0.1, on the port `--port` names; forwards every request to the `--target` URL",
        sends="Each request the client sends, unchanged but for the hop-by-hop headers and `Host`",
        auth_used="Whatever credentials the client's requests carry pass through",
        repo_settable=False,
        notes="Logs to `proxy/` in `AAK_HOME` (`~/.agent-audit-kit/`) unless `--log` names a file; bodies only with `--log-bodies`",
        modules=("agent_audit_kit/proxy/http_proxy.py",),
    ),
    NetworkSurface(
        command="kill",
        trigger="Always",
        flag="",
        env="",
        endpoints="`127.0.0.1`, on the port recorded in `proxy.pid` in `AAK_HOME` (`~/.agent-audit-kit/`)",
        sends="`GET /.aak-proxy/health`, to confirm the process before signalling it",
        auth_used="None",
        repo_settable=False,
        notes="",
        modules=("agent_audit_kit/commands/proxy.py",),
    ),
    NetworkSurface(
        command="suggest",
        trigger="`--auto-pr`",
        flag="--auto-pr",
        env="",
        endpoints="The project's `origin` remote (`git push`) and GitHub through `gh pr create`",
        sends="A branch holding the fix commit, and a draft pull request listing the fixes",
        auth_used="git's and `gh`'s own logins; AgentAuditKit reads no token",
        repo_settable=False,
        notes="`--dry-run` prints the plan instead",
        modules=("agent_audit_kit/autopr.py",),
    ),
    NetworkSurface(
        command="verify-bundle",
        trigger="`--signature`, unless `--offline`",
        flag="--signature",
        env="",
        endpoints="Sigstore's TUF repository, `tuf-repo-cdn.sigstore.dev`, to refresh the trust root",
        sends="TUF metadata requests, and nothing about the file being verified",
        auth_used="None",
        repo_settable=False,
        notes="`--offline` uses the trust root bundled with sigstore",
        modules=("agent_audit_kit/bundle.py",),
    ),
    NetworkSurface(
        command="evidence create",
        trigger="`--sign`; off by default",
        flag="--sign",
        env="",
        endpoints=(
            "Sigstore's public services as its trust root names them: the TUF repository "
            "(`tuf-repo-cdn.sigstore.dev`), Fulcio (`fulcio.sigstore.dev`) and Rekor (`rekor.sigstore.dev`); "
            "and an OIDC provider: the CI job's own (GitHub Actions' token endpoint), else, only when stdin and stdout "
            "are a terminal, Sigstore's `oauth2.sigstore.dev` sign-in in a browser"
        ),
        sends=(
            "The SHA-256 of the bundle's `manifest.json` and its signature, a one-time public key and an OIDC "
            "identity token; Rekor publishes the signer's identity. No file of the bundle is sent"
        ),
        auth_used=(
            "An OIDC identity: the CI job's (`id-token: write` on GitHub Actions), else, in a terminal, your "
            "browser sign-in; with neither it exits 2 before connecting to Sigstore"
        ),
        repo_settable=False,
        notes="Needs the `verify` extra; signs as `aak update --export --sign` does",
        modules=("agent_audit_kit/feed_bundle.py",),
    ),
    NetworkSurface(
        command="evidence verify",
        trigger="`--signature`, unless `--offline`",
        flag="--signature",
        env="",
        endpoints="Sigstore's TUF repository, `tuf-repo-cdn.sigstore.dev`, to refresh the trust root",
        sends="TUF metadata requests, and nothing about the bundle being verified",
        auth_used="None",
        repo_settable=False,
        notes="`--offline` uses the trust root bundled with sigstore; without `--signature` it reads only the file",
        modules=("agent_audit_kit/bundle.py",),
    ),
    NetworkSurface(
        command=ACTION,
        trigger="`update-feeds`, default `'true'`",
        flag="update-feeds",
        env="",
        endpoints=(
            "As `aak update --nvd-days 0`: `raw.githubusercontent.com`, "
            "`storage.googleapis.com/osv-vulnerabilities` (about 300 MB) and `www.cisa.gov` (CISA's KEV "
            "catalog, about 2 MB); NVD is not read"
        ),
        sends="GET requests with an AgentAuditKit User-Agent",
        auth_used="None",
        repo_settable=False,
        notes=(
            "On by default. `update-feeds: 'false'` keeps the Action's scan offline; it then reads the "
            "feeds bundled in the image"
        ),
        modules=("entrypoint.sh",),
    ),
    NetworkSurface(
        command=ACTION,
        trigger="`allow-policy-fetch`, default `'false'`",
        flag="allow-policy-fetch",
        env="",
        endpoints="As `aak scan --allow-policy-fetch`: the host of the `org-policy` URL, on a public address only",
        sends="One GET with AgentAuditKit's User-Agent",
        auth_used="None",
        repo_settable=False,
        notes="Off by default; set it only with an `org-policy` URL pinned by `#sha256=`",
        modules=("entrypoint.sh",),
    ),
    NetworkSurface(
        command=ACTION,
        trigger="`comment-on-pr`, default `'true'`",
        flag="comment-on-pr",
        env="",
        endpoints="`api.github.com`: the pull request's comments (one list request, then one create or update)",
        sends="The Markdown summary of the findings, as one sticky comment",
        auth_used="`GITHUB_TOKEN`, only when the step's environment sets it",
        repo_settable=False,
        notes="Only on `pull_request` events, and only with `GITHUB_TOKEN` in the step's `env`",
        modules=("entrypoint.sh",),
    ),
    NetworkSurface(
        command=EDITORS,
        trigger=(
            "Starting the language server when uv is installed and the `agent-audit-kit` on `PATH` is "
            "missing (Zed) or not the extension's version (VS Code)"
        ),
        flag="",
        env="",
        endpoints=(
            "Through `uvx agent-audit-kit==<extension version>`: the package index uv uses, PyPI unless "
            "you configured another (`pypi.org`, `files.pythonhosted.org`), once per release; later "
            "starts run from uv's cache"
        ),
        sends="uv's requests for that release of agent-audit-kit and its dependencies; nothing from the project",
        auth_used="uv's own index credentials, if you configured any; the extensions read none",
        repo_settable=False,
        notes=(
            "uv's tool commands read only user and system uv configuration, never a project's `uv.toml` "
            "or `pyproject.toml`, so a repository cannot choose the index. In VS Code, the user setting "
            "`agent-audit-kit.languageServer.command` avoids the download"
        ),
        modules=("vscode-extension/src/serverCommand.ts", "editors/zed/src/lib.rs"),
    ),
    NetworkSurface(
        command=SKILLS,
        trigger=(
            "An assistant running one of the skills in `integrations/plugin/skills/` when uv is installed: "
            "each runs `uvx agent-audit-kit==<skill version>`"
        ),
        flag="",
        env="",
        endpoints=(
            "Through `uvx agent-audit-kit==<skill version>`: the package index uv uses, PyPI unless you "
            "configured another (`pypi.org`, `files.pythonhosted.org`), once per release; later runs use "
            "uv's cache"
        ),
        sends="uv's requests for that release of agent-audit-kit and its dependencies; nothing from the project",
        auth_used="uv's own index credentials, if you configured any; the skills read none",
        repo_settable=False,
        notes=(
            "uv's tool commands read only user and system uv configuration, never a project's `uv.toml` "
            "or `pyproject.toml`, so a repository cannot choose the index. Without uv, a skill runs the "
            "`agent-audit-kit` on `PATH` when it is the skill's release, and downloads nothing"
        ),
        modules=(
            "integrations/plugin/skills/aak-audit-project/SKILL.md",
            "integrations/plugin/skills/aak-explain-fix/SKILL.md",
            "integrations/plugin/skills/aak-vet-before-install/SKILL.md",
        ),
    ),
    NetworkSurface(
        command=PLUGIN,
        trigger=(
            "An assistant with the plugin in `integrations/plugin/` enabled starting its MCP server, "
            "language server or session-start hook: each runs `uvx agent-audit-kit==<plugin version>`"
        ),
        flag="",
        env="",
        endpoints=(
            "Through `uvx agent-audit-kit==<plugin version>`: the package index uv uses, PyPI unless you "
            "configured another (`pypi.org`, `files.pythonhosted.org`), once per release; later starts use "
            "uv's cache, and the per-edit hooks run `uvx --offline`"
        ),
        sends="uv's requests for that release of agent-audit-kit and its dependencies; nothing from the project",
        auth_used="uv's own index credentials, if you configured any; the plugin reads none",
        repo_settable=False,
        notes=(
            "uv's tool commands read only user and system uv configuration, never a project's `uv.toml` "
            "or `pyproject.toml`, so a repository cannot choose the index. The plugin's skills are the "
            "Agent Skills row's"
        ),
        modules=(
            "integrations/plugin/.lsp.json",
            "integrations/plugin/.mcp.json",
            "integrations/plugin/com.github.copilot/hooks/hooks.json",
            "integrations/plugin/gemini-extension.json",
            "integrations/plugin/hosts/claude/hooks.json",
            "integrations/plugin/hosts/codex/hooks.json",
            "integrations/plugin/hosts/cursor/hooks.json",
            "integrations/plugin/mcp.json",
        ),
    ),
)

#: When each command connects to anything, keyed by the words after `aak`: the
#: Network column of docs/cli.md. "No" means it never does. A cell that is not
#: "No" names the flag or variable of every row for its command.
COMMAND_NETWORK: dict[str, str] = {
    "bitbucket-insights": (
        "Always, unless `--dry-run`: `api.bitbucket.org` over HTTPS, with the token in `AAK_BITBUCKET_TOKEN`"
    ),
    "check-file": "No (it never fetches the card `AAK_FETCH_SERVER_CARD_URL` names)",
    "corpus update": "Always: the corpus manifest from this repository on GitHub, and the files it lists",
    "coverage": "No",
    "diff": "No",
    "discover": "No (it reads local files only, the machine-wide inventory included)",
    "evidence create": (
        "Only with `--sign` (Sigstore and an OIDC sign-in) or `AAK_FETCH_SERVER_CARD_URL` set, which its scan "
        "reads as `aak scan` does; an org policy's `verify-secrets` and `llm-scan` are not run"
    ),
    "evidence verify": "Only with `--signature`, unless `--offline`",
    "export-rules": "No",
    "fix": "Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does",
    "inspect-ide": (
        "Only for a directory PATH with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` "
        "does; a file PATH and `--serve` check one file as `aak check-file` does and never fetch the card "
        "(`--serve` speaks LSP over stdin and stdout)"
    ),
    "hook": (
        "No (it reads the hook input on stdin and the files it names, runs nothing a payload names and never "
        "fetches the card `AAK_FETCH_SERVER_CARD_URL` names; the session-start hook AAK writes runs `uvx` "
        "without `--offline`, which downloads the package once)"
    ),
    "install-precommit": "No",
    "inventory merge": "No (it reads the inventory and scan files given)",
    "integrate": (
        "No (it writes project files; the MCP entry and the hooks it writes run `uvx`, which downloads "
        "the pinned package once)"
    ),
    "kill": "Only to 127.0.0.1, to ask the recorded proxy for its PID before signalling it",
    "mcp serve": (
        "No (it speaks MCP over stdin and stdout, starts no configured server and never fetches the card "
        "`AAK_FETCH_SERVER_CARD_URL` names)"
    ),
    "mcp tools": "No",
    "notify": (
        "To the sinks in your notify config (`--config`, else `notify.yaml` in `AAK_HOME`), "
        "unless `--dry-run`; its scan also reads `AAK_FETCH_SERVER_CARD_URL`"
    ),
    "parity": "No",
    "pin": "Only with `--live`, which lists the configured MCP servers (stdio ones after your approval)",
    "pipelock import": "No",
    "policy show": (
        "Only with `--allow-policy-fetch`, for an org policy URL that is not in the cache (one GET to that host)"
    ),
    "policy validate": "No (it reads a local file)",
    "proxy": "With `--target`: listens on 127.0.0.1 `--port` and forwards each request to it; `--stdio` connects nowhere",
    "report": "Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does",
    "rule lint": "No",
    "rule list": "No",
    "rule show": "No",
    "rule test": "No",
    "rule validate": "No",
    "sbom": "No",
    "scan": (
        "Only with `--verify-secrets`, `--probe-tls`, `--llm-scan` (a local Ollama model stays on "
        "the machine), `--advisories`, `--live` (which also starts the stdio servers you approve), "
        "`--allow-policy-fetch` (an org policy URL not in the cache), or "
        "`AAK_FETCH_SERVER_CARD_URL` set; --machine and --include-user-config read local files only"
    ),
    "scanners": "No",
    "score": "Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does",
    "suggest": (
        "Only with `--auto-pr`, which pushes a branch and opens a draft PR through `gh`; a scan for "
        "`--apply-trivial` or `--auto-pr` also reads `AAK_FETCH_SERVER_CARD_URL`"
    ),
    "update": (
        "Always, unless `--import` or `--export` with `--no-refresh`: the vulnerability database from this "
        "repository on GitHub, OSV's exports, CISA's KEV catalog, NVD (`--nvd-days 0` skips it), npm's registry "
        "and PyPI for "
        "the repositories GitHub's CNA names with no package (at most `--registry-lookups` of them, 100 by "
        "default; 0 skips them), and GitHub's advisory API with `--github-malware`; Sigstore and an OIDC "
        "sign-in with `--sign`"
    ),
    "verify": "Only with `--live`, which lists the configured MCP servers (stdio ones after your approval)",
    "verify-bundle": "Only with `--signature`, unless `--offline`",
    "vet": "No (it reads the offline feeds, runs nothing it checks and never fetches the card `AAK_FETCH_SERVER_CARD_URL` names)",
    "vex": "Only with `AAK_FETCH_SERVER_CARD_URL` set, which its scan reads as `aak scan` does",
    "watch": "Only with `--webhook` or `AAK_WEBHOOK_URL` set, to post a drift",
    "watch-cve": "Only with `--online` (NVD)",
}

#: Modules that import a network library but are not a network use of AAK's own,
#: each with the reason. `tests/test_trust_pages.py` fails on an entry that no
#: longer imports one.
NOT_NETWORK: dict[str, str] = {
    "agent_audit_kit/sanitizers/crewai.py": (
        "A runtime guard that user code imports and calls; it resolves the host name its caller "
        "passes, to refuse a private address. No AgentAuditKit command calls it."
    ),
}


#: The Pyodide release the browser playground (docs/playground/) loads. index.html and
#: playground.js pin the same one, with its hashes; tests/test_playground.py holds the three
#: together and scripts/playground_check.mjs runs AgentAuditKit in it.
PLAYGROUND_PYODIDE_VERSION = "314.0.8"

_PYODIDE_DIR = f"`cdn.jsdelivr.net/pyodide/v{PLAYGROUND_PYODIDE_VERSION}/full/`"


class BrowserDownload(NamedTuple):
    """One file the playground page downloads. The reader's browser makes the request, not AgentAuditKit."""

    #: What the file is, as Markdown.
    what: str
    #: Where it comes from.
    source: str
    #: What checks it before it is used.
    checked_by: str
    #: When the page asks for it.
    when: str


PLAYGROUND_DOWNLOADS: tuple[BrowserDownload, ...] = (
    BrowserDownload(
        what="Pyodide's loader, `pyodide.js`",
        source=_PYODIDE_DIR,
        checked_by="The page's Subresource Integrity hash, the SHA-256 jsDelivr publishes for that file",
        when="When the page opens",
    ),
    BrowserDownload(
        what="Pyodide's package list, `pyodide-lock.json`",
        source=_PYODIDE_DIR,
        checked_by="A SHA-256 the page pins",
        when="The first scan",
    ),
    BrowserDownload(
        what="Pyodide's runtime: `pyodide.asm.mjs`, `pyodide.asm.wasm`, `python_stdlib.zip`",
        source=_PYODIDE_DIR,
        checked_by="No hash of the page's own: Pyodide's loader fetches them from its pinned release directory",
        when="The first scan",
    ),
    BrowserDownload(
        what="PyYAML, as Pyodide builds it",
        source=_PYODIDE_DIR,
        checked_by="Pyodide, against the SHA-256 in the package list",
        when="The first scan",
    ),
    BrowserDownload(
        what="`wheel.json` and the AgentAuditKit wheel it names",
        source="This site, beside the page (`/docs/playground/`)",
        checked_by="The wheel: the SHA-256 in `wheel.json`, written when the site was built",
        when="The first scan",
    ),
    BrowserDownload(
        what="`examples.json`, the example files",
        source="This site, beside the page",
        checked_by="None",
        when="When an example is asked for",
    ),
)


def render_playground_table() -> str:
    """The data-handling page's playground table, one row per file the page downloads."""
    head = ["| File | From | Checked by | When |", "|---|---|---|---|"]
    rows = [
        f"| {_cell(row.what)} | {_cell(row.source)} | {_cell(row.checked_by)} | {_cell(row.when)} |"
        for row in PLAYGROUND_DOWNLOADS
    ]
    return "\n".join(head + rows)


def surfaces_for(command: str) -> list[NetworkSurface]:
    """The rows that apply to `command`, its own and those that list it in `also`."""
    return [row for row in NETWORK_SURFACES if row.command == command or command in row.also]


def _cell(text: str) -> str:
    """One table cell: no pipe (it would split the cell) and no line break."""
    if "|" in text:
        raise ValueError(f"a network-surface field holds a pipe, which would split its table cell: {text}")
    return " ".join(text.split())


def render_table() -> str:
    """The data-handling page's table, one row per network use."""
    head = [
        "| Command | Turned on by | Connects to | Sends | Credential read "
        "| The scanned repository can turn it on | Notes |",
        "|---|---|---|---|---|---|---|",
    ]
    rows = []
    for row in NETWORK_SURFACES:
        command = row.command if row.command in (ACTION, EDITORS, SKILLS) else f"`aak {row.command}`"
        if row.also:
            command += " and every command that runs the scanners"
        settable = "Yes" if row.repo_settable else "No"
        rows.append(
            f"| {_cell(command)} | {_cell(row.trigger)} | {_cell(row.endpoints)} | {_cell(row.sends)} "
            f"| {_cell(row.auth_used)} | {settable} | {_cell(row.notes)} |"
        )
    return "\n".join(head + rows)

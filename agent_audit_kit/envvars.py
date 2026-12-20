"""Every environment variable AAK reads, in one table.

Variables were read in some thirty places with no list, so no page could say
which ones exist, which make AAK open a connection and which hold a credential.
`ENV_VARS` is that list; `docs/reference/environment.md` is written from it by
`scripts/gen_reference.py`, and `make reference-check` fails when the page
differs.

`tests/test_envvars_registry.py` keeps the table true. It walks the syntax tree
of every module under `agent_audit_kit/` and works out each name read from the
environment: `os.environ.get("X")`, `os.getenv("X")`, `os.environ["X"]`, `"X" in
os.environ`, a module constant or a tuple iterated into one of those, a mapping
parameter that stands for the environment, and helpers such as
`surfaces._env(env, "APPDATA")` or `notify.env_value(..., "JIRA_EMAIL")` that
pass a name on. It fails on a name read with no row here, on a row whose
`read_by` differs from the modules that read it (so a row nothing reads any more
fails too), and on a read whose name the walk cannot work out unless
`DYNAMIC_READS` says where that name comes from.

The module imports nothing from the package, so the gate, the docs generator and
a policy loader can read it before anything heavy loads.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["DYNAMIC_READS", "DynamicRead", "ENV_VARS", "EnvVar", "UNRELEASED", "get"]

#: The `since` of a variable or config key added on the unreleased stack: the
#: release that will ship it. The release cut changes this one value if the
#: version it tags differs.
UNRELEASED = "0.7.0"


@dataclass(frozen=True)
class EnvVar:
    """One environment variable AAK reads.

    Attributes:
        name: The variable as AAK spells it. Names compare case-insensitively
            (Windows does; `https_proxy` and `HTTPS_PROXY` are one setting), so
            one row covers both spellings.
        purpose: What setting it changes, for the reference page.
        read_by: The modules that read it by name (dotted), sorted. Exactly the
            modules the registry test finds, so it moves with the code.
        network: Setting it makes AAK open a connection, or its value is sent
            in one.
        secret: It holds a credential (a key, a token, or a URL that is one).
        since: The first release that read it ("" when Python, not AAK, reads it).
    """

    name: str
    purpose: str
    read_by: tuple[str, ...]
    network: bool = False
    secret: bool = False
    since: str = ""


@dataclass(frozen=True)
class DynamicRead:
    """A read whose variable name the code does not fix.

    Attributes:
        module: The module that reads it (dotted).
        function: The function that reads it (its qualified name).
        names: The variables it reads when nothing names another, each an
            `ENV_VARS` row; empty when there is no default.
        how: Where the name comes from, for the reference page.
    """

    module: str
    function: str
    names: tuple[str, ...]
    how: str


_GATE = ("agent_audit_kit.gate.settings",)
_SURFACES = ("agent_audit_kit.surfaces",)
_LLM = ("agent_audit_kit.llm_scan",)
_PROBE = ("agent_audit_kit.pq_probe",)
_PLAYGROUND = ("agent_audit_kit.playground",)
_VCS = ("agent_audit_kit.vcs",)
_BITBUCKET = ("agent_audit_kit.commands.bitbucket_insights",)
_ON_WORDS = "`1`, `true`, `yes` or `on`"

ENV_VARS: tuple[EnvVar, ...] = (
    EnvVar(
        "AAK_BITBUCKET_TOKEN",
        "The Bitbucket repository or workspace access token `aak bitbucket-insights` sends, as a bearer token, "
        "to `api.bitbucket.org` over HTTPS and nowhere else. Never printed. `--dry-run` needs none.",
        _BITBUCKET, network=True, secret=True, since=UNRELEASED,
    ),
    EnvVar(
        "AAK_FETCH_SERVER_CARD_URL",
        "`aak scan` fetches the MCP server card at this URL and checks it with the server-card rules. "
        "`aak check-file`, `aak vet`, the config-gate hooks, `aak mcp serve` and the playground never fetch it.",
        ("agent_audit_kit.playground", "agent_audit_kit.scanners.mcp_server_card"), network=True, since="0.3.46",
    ),
    EnvVar(
        "AAK_GUARD_DISABLE",
        f"{_ON_WORDS}: the config-gate hooks decide nothing, so every edit and command goes through.",
        _GATE, since=UNRELEASED,
    ),
    EnvVar(
        "AAK_GUARD_SKIP_ON_ERROR",
        f"{_ON_WORDS}: an edit the config-gate hooks cannot check goes through with a note (`--on-failure allow`).",
        _GATE, since=UNRELEASED,
    ),
    EnvVar(
        "AAK_GUARD_SKIP_SHELL",
        f"{_ON_WORDS}: the config-gate hooks do not vet shell commands (`--shell off`).",
        _GATE, since=UNRELEASED,
    ),
    EnvVar(
        "AAK_HOME",
        "The directory AAK keeps its per-user files in: the feed caches `aak update` writes and every scan "
        "reads first, where `aak update --import` installs a bundle and `--export` packs one from, the "
        "`aak watch-cve` state and NVD cache, the `aak notify` config, and the proxy's PID file and logs. "
        f"Read each time a path is needed. Default `~/.agent-audit-kit`. Through 0.6.39 it moved only the "
        f"`aak watch-cve` files; from {UNRELEASED} it moves all of them. The playground unsets it for each scan.",
        ("agent_audit_kit.paths", "agent_audit_kit.playground"), since="0.3.10",
    ),
    EnvVar(
        "AAK_NVD_CACHE",
        "The file `aak watch-cve` reads NVD entries from. Default `nvd-cache.json` in `AAK_HOME`.",
        ("agent_audit_kit.feeds",), since="0.3.74",
    ),
    EnvVar(
        "AAK_NVD_KEYWORD",
        "The keyword `aak watch-cve --online` searches NVD for. Default `mcp`.",
        ("agent_audit_kit.feeds",), network=True, since="0.3.74",
    ),
    EnvVar(
        "AAK_ORG_POLICY",
        "The org policy every report runs under (`aak scan` and `aak policy show` when `--org-policy` is not "
        "given, check-file, the hooks, the editor, the MCP server, score, notify, report, evidence and diff): a "
        "path, or an https URL ending `#sha256=<hex>`, read from the cache or, with `aak scan "
        "--allow-policy-fetch`, downloaded. It wins over a config's `extends`.",
        ("agent_audit_kit.policy.source",), since=UNRELEASED,
    ),
    EnvVar(
        "AAK_TOXIC_FLOW",
        "Any value but empty, `0`, `false` or `False` turns on AAK-TOXICFLOW-001, which is off by default.",
        ("agent_audit_kit.scanners.toxic_flow",), since="0.3.5",
    ),
    EnvVar(
        "AAK_WEBHOOK_SECRET",
        "The key the `webhook` notify sink signs its JSON with, when the sink's `secret_env` names no other "
        "variable.",
        ("agent_audit_kit.integrations.sinks.webhook",), network=True, secret=True, since=UNRELEASED,
    ),
    EnvVar(
        "AAK_WEBHOOK_URL",
        "`aak watch` posts each pin-drift event to this URL when `--webhook` is not given.",
        ("agent_audit_kit.watch",), network=True, secret=True, since="0.3.2",
    ),
    EnvVar(
        "ALL_PROXY",
        "`--probe-tls` says so when it is set (either case): the probe connects directly and does not use it.",
        _PROBE, since="0.6.39",
    ),
    EnvVar(
        "ANTHROPIC_API_KEY",
        "`--llm-scan` with a `claude-*` model sends tool metadata to Anthropic with this key; unset, the LLM "
        "scan stops and the run is incomplete.",
        _LLM, network=True, secret=True, since="0.3.2",
    ),
    EnvVar(
        "APPDATA",
        "Windows: the Roaming folder client configs are looked for in (`aak discover`, `--include-user-config`, "
        "`--machine`). Default `~\\AppData\\Roaming`.",
        _SURFACES, since=UNRELEASED,
    ),
    EnvVar(
        "BITBUCKET_COMMIT",
        "Bitbucket Pipelines sets it: the commit `aak bitbucket-insights` posts its report for, in the request path.",
        _BITBUCKET, network=True, since=UNRELEASED,
    ),
    EnvVar(
        "BITBUCKET_REPO_SLUG",
        "Bitbucket Pipelines sets it: the repository `aak bitbucket-insights` posts to, in the request path.",
        _BITBUCKET, network=True, since=UNRELEASED,
    ),
    EnvVar(
        "BITBUCKET_WORKSPACE",
        "Bitbucket Pipelines sets it: the workspace `aak bitbucket-insights` posts to, in the request path.",
        _BITBUCKET, network=True, since=UNRELEASED,
    ),
    EnvVar(
        "CLAUDE_CONFIG_DIR",
        "Claude Code's user config directory, read for its user files. Default `~/.claude`.",
        _SURFACES, since=UNRELEASED,
    ),
    EnvVar(
        "CLAUDE_PROJECT_DIR",
        "`aak mcp serve`'s project root when `--root` is not given (Claude Code sets it for a plugin's server). "
        "Default: the working directory.",
        ("agent_audit_kit.mcp_server",), since="0.6.37",
    ),
    EnvVar(
        "CODEX_HOME",
        "Codex's home, read for its user `config.toml` and global `AGENTS.md`. Default `~/.codex`.",
        ("agent_audit_kit.scanners._helpers", "agent_audit_kit.surfaces"), since="0.6.33",
    ),
    EnvVar(
        "COPILOT_HOME",
        "GitHub Copilot CLI's home, read for its user files. Default `~/.copilot`.",
        _SURFACES, since=UNRELEASED,
    ),
    EnvVar(
        "FORCE_COLOR",
        "Any value: the console report is coloured even when stdout is not a terminal (`NO_COLOR` wins).",
        ("agent_audit_kit.output.console",), since="0.2.0",
    ),
    EnvVar(
        "GEMINI_API_KEY",
        "`--llm-scan` with a `gemini-*` model sends tool metadata to Google with this key; unset, the LLM scan "
        "stops and the run is incomplete.",
        _LLM, network=True, secret=True, since="0.3.2",
    ),
    EnvVar(
        "GH_TOKEN",
        "`aak update --github-malware` pages GitHub's advisory database with this token when `GITHUB_TOKEN` "
        "is unset.",
        ("agent_audit_kit.commands.update",), network=True, secret=True, since="0.6.28",
    ),
    EnvVar(
        "GITHUB_ACTIONS",
        "`true` (GitHub Actions sets it): a SARIF report that keeps suppressed results says that code scanning "
        "shows them as open alerts.",
        ("agent_audit_kit.commands._suppress",), since=UNRELEASED,
    ),
    EnvVar(
        "GITHUB_REF",
        "Inside GitHub Actions, for a scan of a directory inside `GITHUB_WORKSPACE` whose checkout is "
        "`GITHUB_SHA`'s commit or names none, and names no branch: a branch ref (`refs/heads/...`) is the SARIF "
        "`versionControlProvenance` branch.",
        _VCS, since="0.7.14",
    ),
    EnvVar(
        "GITHUB_REPOSITORY",
        "Inside GitHub Actions, for a scan of a directory inside `GITHUB_WORKSPACE` whose checkout is "
        "`GITHUB_SHA`'s commit or names none, and names no `origin` URL: `owner/name`, joined to "
        "`GITHUB_SERVER_URL`, is the SARIF `versionControlProvenance` repository URI.",
        _VCS, since="0.7.14",
    ),
    EnvVar(
        "GITHUB_SERVER_URL",
        "The server `GITHUB_REPOSITORY` is joined to for the SARIF repository URI; `https://github.com` when "
        "unset.",
        _VCS, since="0.7.14",
    ),
    EnvVar(
        "GITHUB_SHA",
        "Inside GitHub Actions, for a scan of a directory inside `GITHUB_WORKSPACE` whose checkout names no "
        "commit: the SARIF `versionControlProvenance` revision, when it is a commit id. The other `GITHUB_*` "
        "variables describe this commit, so they fill nothing for a checkout of another one.",
        _VCS, since="0.7.14",
    ),
    EnvVar(
        "GITHUB_STEP_SUMMARY",
        "The file `aak scan` appends a Markdown findings table to inside GitHub Actions (`--no-step-summary` "
        "turns it off).",
        ("agent_audit_kit.output.pr_summary",), since="0.3.2",
    ),
    EnvVar(
        "GITHUB_TOKEN",
        "`aak update --github-malware` pages GitHub's advisory database with this token.",
        ("agent_audit_kit.commands.update",), network=True, secret=True, since="0.3.81",
    ),
    EnvVar(
        "GITHUB_WORKSPACE",
        "The directory GitHub Actions checks out into. The other `GITHUB_*` variables fill the SARIF "
        "`versionControlProvenance` only for a scanned directory inside it: another directory is not the "
        "workflow's commit.",
        _VCS, since="0.7.14",
    ),
    EnvVar(
        "HOME",
        "The home directory Python reports on Linux and macOS: the user configs `--include-user-config`, "
        "`--machine` and `aak discover` read, and, unless `AAK_HOME` moves them, the feed caches and the "
        "notify config in `~/.agent-audit-kit`, are found below it. The playground points it at an empty "
        "directory for each scan.",
        _PLAYGROUND,
    ),
    EnvVar(
        "HTTPS_PROXY",
        "`--probe-tls` says so when it is set (either case): the probe connects directly and does not use it.",
        _PROBE, since="0.6.39",
    ),
    EnvVar(
        "JIRA_API_TOKEN",
        "The API token of the `jira` notify sink, when the sink's `api_token_env` names no other variable.",
        ("agent_audit_kit.integrations.sinks.jira",), network=True, secret=True, since=UNRELEASED,
    ),
    EnvVar(
        "JIRA_EMAIL",
        "The account email of the `jira` notify sink, when the sink's `email_env` names no other variable.",
        ("agent_audit_kit.integrations.sinks.jira",), network=True, since=UNRELEASED,
    ),
    EnvVar(
        "LINEAR_API_KEY",
        "The API key of the `linear` notify sink, when the sink's `api_key_env` names no other variable.",
        ("agent_audit_kit.integrations.notify",), network=True, secret=True, since="0.3.13",
    ),
    EnvVar(
        "LOCALAPPDATA",
        "Windows: the Local folder client configs are looked for in, and the default home of the npm and uv "
        "caches `--include-user-config` reads. Default `~\\AppData\\Local`.",
        ("agent_audit_kit.scanners._launcher_caches", "agent_audit_kit.surfaces"), since="0.6.31",
    ),
    EnvVar(
        "NO_COLOR",
        "Any value: the console report has no colour.",
        ("agent_audit_kit.output.console",), since="0.2.0",
    ),
    EnvVar(
        "npm_config_cache",
        "npm's cache directory (any case), where `--include-user-config` reads the packages npx keeps. Default "
        "`~/.npm`, or `npm-cache` in `LOCALAPPDATA` on Windows.",
        ("agent_audit_kit.scanners._launcher_caches",), since="0.6.31",
    ),
    EnvVar(
        "NVD_API_KEY",
        "Sent to NVD with each request of `aak update` and `aak watch-cve --online`, which raises NVD's rate "
        "limit; unset, both read without one.",
        ("agent_audit_kit.commands.update", "agent_audit_kit.feeds"), network=True, secret=True, since="0.3.74",
    ),
    EnvVar(
        "OPENAI_API_KEY",
        "`--llm-scan` with a `gpt-*` model sends tool metadata to OpenAI with this key; unset, the LLM scan "
        "stops and the run is incomplete.",
        _LLM, network=True, secret=True, since="0.3.2",
    ),
    EnvVar(
        "PATH",
        "Where AAK finds git, gh and a `--live` server's program. Only its absolute directories are "
        "searched; an empty or relative entry is skipped.",
        ("agent_audit_kit._programs",),
    ),
    EnvVar(
        "PATHEXT",
        "On Windows, the extensions a `--live` server's program may carry, as the shell reads them; git "
        "and gh are looked up as `.exe` only.",
        ("agent_audit_kit._programs",),
    ),
    EnvVar(
        "PD_ROUTING_KEY",
        "The routing key of the `pagerduty` notify sink, when the sink's `routing_key_env` names no other "
        "variable.",
        ("agent_audit_kit.integrations.notify",), network=True, secret=True, since="0.3.13",
    ),
    EnvVar(
        "PLUGIN_ROOT",
        "Set by an Agent Plugins host for a plugin's server. When `aak mcp serve` starts inside it with no "
        "`--root` and no `CLAUDE_PROJECT_DIR`, the project tools refuse instead of scanning the plugin.",
        ("agent_audit_kit.mcp_server",), since=UNRELEASED,
    ),
    EnvVar(
        "ProgramData",
        "Windows: where machine-wide client configs are looked for (`aak discover`, `--machine`). Default "
        "`C:\\ProgramData`.",
        _SURFACES, since=UNRELEASED,
    ),
    EnvVar(
        "ProgramFiles",
        "Windows: the folder Claude Code's managed settings sit in. Default `C:\\Program Files`.",
        _SURFACES, since=UNRELEASED,
    ),
    EnvVar(
        "SLACK_WEBHOOK_URL",
        "The incoming-webhook URL of the `slack` notify sink, when the sink's `webhook_url_env` names no other "
        "variable.",
        ("agent_audit_kit.integrations.notify",), network=True, secret=True, since="0.3.13",
    ),
    EnvVar(
        "SOURCE_DATE_EPOCH",
        "A whole number of seconds: the timestamp `aak sbom --format cbom`, `aak discover --format json` and "
        "`aak evidence create` write, and from 0.7.14 the start and end time `aak scan` writes into its SARIF, "
        "JUnit, GitLab SAST and HTML reports, so a rebuild gives the same bytes.",
        ("agent_audit_kit.commands.scan", "agent_audit_kit.discovery", "agent_audit_kit.evidence",
         "agent_audit_kit.output.cbom"), since="0.6.39",
    ),
    EnvVar(
        "SystemRoot",
        "On Windows, the folder `taskkill.exe` is started from (its `System32`) when AAK stops a server's "
        "process tree; `windir` is the fallback.",
        ("agent_audit_kit.mcp_wire.process",),
    ),
    EnvVar(
        "TEAMS_WEBHOOK_URL",
        "The workflow webhook URL of the `teams` notify sink, when the sink's `webhook_url_env` names no other "
        "variable.",
        ("agent_audit_kit.integrations.sinks.teams",), network=True, secret=True, since=UNRELEASED,
    ),
    EnvVar(
        "USERPROFILE",
        "The home directory Python reports on Windows (see `HOME`). The playground points it at an empty "
        "directory for each scan.",
        _PLAYGROUND,
    ),
    EnvVar(
        "UV_CACHE_DIR",
        "uv's cache directory, where `--include-user-config` reads the packages uvx keeps.",
        ("agent_audit_kit.scanners._launcher_caches",), since="0.6.31",
    ),
    EnvVar(
        "windir",
        "On Windows, the fallback for `SystemRoot` when AAK finds `taskkill.exe`.",
        ("agent_audit_kit.mcp_wire.process",),
    ),
    EnvVar(
        "XDG_CACHE_HOME",
        "Linux and macOS: the cache root uv's cache defaults to when `UV_CACHE_DIR` is unset. Default "
        "`~/.cache`.",
        ("agent_audit_kit.scanners._launcher_caches",), since="0.6.31",
    ),
    EnvVar(
        "XDG_CONFIG_HOME",
        "Linux and macOS: the config root client configs under `~/.config` are looked for in. Default "
        "`~/.config`.",
        _SURFACES, since=UNRELEASED,
    ),
)

DYNAMIC_READS: tuple[DynamicRead, ...] = (
    DynamicRead(
        "agent_audit_kit.integrations.notify", "load_notify_config",
        ("LINEAR_API_KEY", "PD_ROUTING_KEY", "SLACK_WEBHOOK_URL"),
        "A `slack`, `pagerduty` or `linear` sink in your notify config names the variable with "
        "`webhook_url_env`, `routing_key_env` or `api_key_env`.",
    ),
    DynamicRead(
        "agent_audit_kit.integrations.sinks.jira", "jira_from_config",
        ("JIRA_API_TOKEN", "JIRA_EMAIL"),
        "A `jira` sink names the variables with `email_env` and `api_token_env`.",
    ),
    DynamicRead(
        "agent_audit_kit.integrations.sinks.teams", "teams_from_config",
        ("TEAMS_WEBHOOK_URL",),
        "A `teams` sink names the variable with `webhook_url_env`.",
    ),
    DynamicRead(
        "agent_audit_kit.integrations.sinks.webhook", "webhook_from_config",
        ("AAK_WEBHOOK_SECRET",),
        "A `webhook` sink names its URL's variable with `url_env` (no default) and its signing key's with "
        "`secret_env`.",
    ),
    DynamicRead(
        "agent_audit_kit.live.inventory", "_expand",
        (),
        "`--live` expands `${NAME}` in a server's `env` and headers only for a NAME you pass with `--live-env`.",
    ),
    DynamicRead(
        "agent_audit_kit.live.inventory", "stdio_env",
        (),
        "`--live` gives each stdio server it starts `PATH`, `HOME`, `USERPROFILE`, `TMPDIR`, `TEMP`, `TMP` and "
        "`LANG` from your environment, and on Windows `SYSTEMROOT`, `COMSPEC`, `PATHEXT`, `APPDATA` and "
        "`LOCALAPPDATA` too, passing each value on without reading it.",
    ),
    DynamicRead(
        "agent_audit_kit.llm_scan", "run_llm_scan",
        ("ANTHROPIC_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY"),
        "`--llm-scan` reads the key of the provider `--llm` picks; a local Ollama model needs none.",
    ),
    DynamicRead(
        "agent_audit_kit.scanners._launcher_caches", "npm_cache_dir",
        ("npm_config_cache",),
        "npm reads its settings from variables in any case, so every variable is compared with "
        "`npm_config_cache` without case.",
    ),
)

_BY_NAME = {var.name.casefold(): var for var in ENV_VARS}


def get(name: str) -> EnvVar:
    """The row for `name`, compared without case.

    Raises:
        KeyError: no row names it.
    """
    return _BY_NAME[name.casefold()]

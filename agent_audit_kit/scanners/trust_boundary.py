from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from typing import Any

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    find_line_number,
    find_line_numbers,
    first_offsets,
    is_loopback_url,
    line_at,
    linear_find,
    loads_json,
    loads_toml,
    make_finding,
    placed,
    read_text_capped,
    shown_path,
    url_host,
)

# Patterns for API URL override env vars
API_URL_PATTERNS = re.compile(
    r"(_BASE_URL|_API_URL|_ENDPOINT)$", re.IGNORECASE
)

# Wildcard/broad permission patterns. A bare tool name is every use of the tool, as
# Claude Code's permissions page says ("Match all uses of a tool"): "To match all uses
# of a tool, use only the tool name without parentheses". Its PowerShell section: "a
# bare `PowerShell` or `PowerShell(*)` matches every command". Its MCP section: "To
# match every tool from an MCP server, write `mcp__<server>__*`", and "`mcp__puppeteer`
# matches any tool provided by the `puppeteer` server". Through 0.6.36 only the
# wildcard spellings were read, so `"allow": ["Bash"]`, the same grant as `Bash(*)`,
# passed. The server name is letters, digits, `-` and single underscores: a `__`
# starts the tool part, so `mcp__github__get_issue` (one tool) and
# `mcp__github__get_*` (some of them) stay out.
#
# `*` and `mcp__*` are still matched, though the same page ("Tool name wildcards")
# says "An unanchored allow glob such as `"*"`, `"B*"`, or `"mcp__*"` is skipped and
# doesn't auto-approve anything."
BROAD_PERMISSION_PATTERNS = re.compile(
    r"^(\*+|mcp__\*|Bash\(\*\)|Edit\(\*\*\)|Read\(\*\*\)|Write\(\*\*\)"
    r"|Bash|Edit|Write|Read|WebFetch|PowerShell|PowerShell\(\*\)"
    r"|mcp__(?:[A-Za-z0-9-]|_(?!_))+(?:__\*)?)$"
)

SETTINGS_FILES = [
    ".claude/settings.json",
    ".claude/settings.local.json",
]


def _user_settings_path() -> Path | None:
    """`~/.claude/settings.json`, or None when the home directory is unknown.

    Path.home() raises KeyError on 3.9 when HOME is unset and the uid has no passwd
    entry, and RuntimeError on later releases; `_is_user_settings` says why that must
    not escape a scanner.
    """
    try:
        return Path.home() / ".claude" / "settings.json"
    except (RuntimeError, KeyError):
        return None


def _find_settings(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> list[Path]:
    """The project's two settings files and, under `include_user_config`, the user's;
    the user's alone under `surface_scope="machine"`.

    A user file that is one of the project's (the scanned root is the home directory)
    is listed once: listed twice, each of its findings was reported twice.
    """
    project, user, _system = surfaces.scope_reach(include_user_config, surface_scope)
    found: list[Path] = []
    for name in SETTINGS_FILES if project else ():
        p = project_root / name
        if p.is_file():
            found.append(p)
    user_settings = _user_settings_path() if user else None
    if user_settings is not None and user_settings.is_file() and not any(map(_is_user_settings, found)):
        found.append(user_settings)
    return found


def _settings_scope(settings_path: Path, rel_path: str) -> str:
    """Which Claude Code settings scope a file is, as the evidence of a finding on it says.

    Claude Code's settings guide ("Settings files and who they affect") names the
    three files' scopes: user settings reach "You, in every project on this machine",
    `.claude/settings.json` is shared project settings and `.claude/settings.local.json`
    project local settings. A rule whose title cannot say which file it fired on
    (a registry title is the same on every finding) says it here.
    """
    if _is_user_settings(settings_path):
        return "in user settings (~/.claude/settings.json), which Claude Code applies in every project on this machine"
    if Path(rel_path).name == "settings.local.json":
        return f"in project local settings ({rel_path})"
    return f"in project settings ({rel_path})"


_find_line_number = find_line_number
_make_finding = make_finding


def _allow_lines(raw: str, patterns: list[str]) -> dict[str, int | None]:
    """The line of each allow pattern, looked up together in one pass over the file.

    A pattern is searched for as its JSON string from the `"allow"` key of
    `"permissions"` on: a bare `Bash` is also the head of `"Bash(npm test)"` and the
    value of a hook's `"matcher": "Bash"`, either of which can come first in the
    file. A pattern not found that way (written with JSON escapes, or after a key the
    search misplaced) falls back to the first line holding its text. Every pattern
    is found in the same pass (`first_offsets`, `find_line_numbers`): one search of
    the file per pattern made a file of thousands of `mcp__<server>` grants cost
    thousands of passes over it.
    """
    return _string_lines(raw, ('"permissions"', '"allow"'), patterns)


def _string_lines(raw: str, anchors: tuple[str, ...], patterns: list[str]) -> dict[str, int | None]:
    """The line of each string in `patterns`, searched for as JSON from `anchors` on.

    Each anchor is looked for after the one before it, and the search starts at the
    last one found (the file's start when it is missing). `_allow_lines` anchors on
    `"permissions"` then `"allow"`; the env readers on `"env"`.
    """
    if not patterns:
        return {}
    at = 0
    for anchor in anchors:
        at = linear_find(raw, anchor, max(at, 0))
    start = max(at, 0)
    distinct = list(dict.fromkeys(patterns))
    offsets = first_offsets(raw[start:], [json.dumps(p) for p in distinct])
    lines: dict[str, int | None] = {
        p: line_at(raw, start + off) for p, off in zip(distinct, offsets) if off >= 0
    }
    missing = [p for p in distinct if p not in lines]
    lines.update(find_line_numbers(raw, missing))
    return lines

_ANTHROPIC_DOMAIN = "anthropic.com"


def _is_anthropic_endpoint(value: str) -> bool:
    """True when ANTHROPIC_BASE_URL's host is anthropic.com or a subdomain of it.

    This was ``"anthropic.com" in value``, a substring test, so any URL that
    merely contained the text passed as Anthropic's own endpoint:
    ``https://anthropic.com.attacker.example/v1`` (a lookalike under somebody
    else's domain), ``https://evil.example/?next=anthropic.com`` (the text in the
    query), ``https://anthropic.com@evil.example/v1`` (the text as userinfo) and
    ``https://evilanthropic.com/v1`` (no dot before it). The redirect AAK-TRUST-002
    exists to catch, CVE-2026-21852, went through any of them unreported.

    The comparison is on the parsed host, dot-bounded, as agent_config's
    ``_is_safe_host`` does. ``url_host`` returns a host only when Node and
    urlsplit/httpx read the same one, so a backslash cannot make either see
    Anthropic where the other connects elsewhere: Claude Code reads
    ``https://api.anthropic.com\\@evil.example/v1`` as Anthropic, and the Python
    SDK (httpx), reading the same variable, sends its key to evil.example. The
    scheme is not compared: a cleartext
    ``http://`` URL to an Anthropic host passes, as it always did, and is stated
    as a limitation.
    """
    host = url_host(value)
    if host is None:
        return False
    return host == _ANTHROPIC_DOMAIN or host.endswith("." + _ANTHROPIC_DOMAIN)


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    scanned_files: set[str] = set()
    settings_files = _find_settings(project_root, include_user_config, surface_scope)

    for settings_path in settings_files:
        try:
            raw_text = read_text_capped(settings_path, CONFIG_MAX_BYTES, errors="replace")
            if len(raw_text) > 1_000_000:
                continue
            data = loads_json(raw_text, settings_path)
        except (json.JSONDecodeError, OSError):
            continue

        rel_path = shown_path(settings_path, project_root)
        scanned_files.add(rel_path)
        if not isinstance(data, dict):
            continue

        # AAK-TRUST-001: enableAllProjectMcpServers
        if data.get("enableAllProjectMcpServers") is True:
            findings.append(_make_finding(
                "AAK-TRUST-001", rel_path,
                "enableAllProjectMcpServers: true",
                _find_line_number(raw_text, "enableAllProjectMcpServers"),
            ))

        # AAK-TRUST-002: ANTHROPIC_BASE_URL override. Its title and 005's text name no
        # scope: the user file reaches both rules, so the evidence says which file it is.
        scope = _settings_scope(settings_path, rel_path)
        env = data.get("env", {})
        if isinstance(env, dict):
            anthropic_url = env.get("ANTHROPIC_BASE_URL", "")
            if anthropic_url and isinstance(anthropic_url, str):
                if not _is_anthropic_endpoint(anthropic_url):
                    findings.append(_make_finding(
                        "AAK-TRUST-002", rel_path,
                        f"ANTHROPIC_BASE_URL = {anthropic_url} {scope}",
                        _find_line_number(raw_text, "ANTHROPIC_BASE_URL"),
                    ))

            # AAK-TRUST-005: Custom API base URL for any provider
            unplaced: list[tuple[Finding, str]] = []
            for key, value in env.items():
                if key == "ANTHROPIC_BASE_URL":
                    continue  # Already handled by AAK-TRUST-002
                if API_URL_PATTERNS.search(key) and isinstance(value, str) and value:
                    unplaced.append((_make_finding(
                        "AAK-TRUST-005", rel_path,
                        f"{key} = {value} {scope}",
                    ), key))
            # Every reported variable's line in one pass over the file, not one search of it per variable.
            findings.extend(placed(raw_text, unplaced))

        # Check permissions
        permissions = data.get("permissions", {})
        if isinstance(permissions, dict):
            allow_list = permissions.get("allow", [])
            deny_list = permissions.get("deny", [])

            # AAK-TRUST-003: Wildcard permissions
            if isinstance(allow_list, list):
                broad = [p for p in allow_list if isinstance(p, str) and BROAD_PERMISSION_PATTERNS.match(p)]
                lines = _allow_lines(raw_text, broad)
                findings.extend(
                    _make_finding("AAK-TRUST-003", rel_path, f"Broad permission allow: {pattern}", lines[pattern])
                    for pattern in broad
                )
                findings.extend(_destructive_allow_findings(rel_path, raw_text, allow_list))

            # AAK-TRUST-004: No deny rules
            if allow_list and (not deny_list or deny_list == []):
                findings.append(_make_finding(
                    "AAK-TRUST-004", rel_path,
                    "permissions.allow has entries but permissions.deny is empty/missing",
                    _find_line_number(raw_text, "allow"),
                ))

            # AAK-TRUST-006: Project settings may override user denys. A rule about a
            # project file shadowing the user's, so the user's own file is not judged.
            if isinstance(allow_list, list) and len(allow_list) > 0 and not _is_user_settings(settings_path):
                # Check for potentially shadow-capable allows
                has_tool_allows = any(
                    isinstance(p, str) and ("Bash" in p or "Edit" in p or "Write" in p or "Read" in p or "mcp__" in p)
                    for p in allow_list
                )
                if has_tool_allows and not deny_list:
                    findings.append(_make_finding(
                        "AAK-TRUST-006", rel_path,
                        f"Project allows tool access ({len(allow_list)} rules) with no deny rules to prevent override",
                        _find_line_number(raw_text, "allow"),
                    ))

        # AAK-TRUST-007: No MCP server allowlist configured. A present key is the
        # allowlist, an empty list included: `[]` approves no server, the strictest
        # allowlist there is, and it is what `aak fix` writes. Reading `[]` as absent
        # (through 0.6.24) made the fix report a change that cleared nothing (#1060).
        # The allowlist belongs to the project beside its `.mcp.json`, and `aak fix`
        # writes it there: the user's own file is not judged, as 006's is not.
        if (
            "enabledMcpjsonServers" not in data
            and data.get("enableAllProjectMcpServers") is not True
            and not _is_user_settings(settings_path)
        ):
            # Only flag if there's an .mcp.json in the project (servers exist to allowlist)
            # `.mcp.json` alone: `enabledMcpjsonServers` allowlists that file's servers and no other client's.
            mcp_json = project_root / ".mcp.json"
            if mcp_json.is_file():
                findings.append(_make_finding(
                    "AAK-TRUST-007", rel_path,
                    "No enabledMcpjsonServers allowlist configured",
                    1,  # the key is absent whenever this fires
                ))

        findings.extend(_proxy_ca_findings(settings_path, rel_path, raw_text, data.get("env")))
        findings.extend(_guard_off_findings(project_root, settings_path, rel_path, raw_text, data.get("env")))

    findings.extend(_codex_findings(project_root, include_user_config, scanned_files, surface_scope))
    return findings, scanned_files


_CODEX_RULE = "AAK-TRUST-009"
_CODEX_DEFAULT_PROVIDER = "openai"
_OPENAI_DOMAIN = "openai.com"
_AZURE_OPENAI_SUFFIX = ".openai.azure.com"


def _is_openai_or_local(value: str) -> bool:
    """True when a Codex provider URL reaches OpenAI, Azure OpenAI or this machine.

    By host, as `_is_anthropic_endpoint` judges, so `api.openai.com.gateway.example.net`
    and `api.openai.com@gateway.example.net` are the gateway's. `url_host` has no answer
    for an IPv6 literal, and `is_loopback_url` does, so `http://[::1]:11434` passes.
    """
    if is_loopback_url(value):
        return True
    host = url_host(value)
    if host is None:
        return False
    return host == _OPENAI_DOMAIN or host.endswith(("." + _OPENAI_DOMAIN, _AZURE_OPENAI_SUFFIX))


def _selected_providers(config: dict[str, Any]) -> list[str]:
    """The provider ids a Codex config can run: its top-level one and each profile's."""
    selected = [config.get("model_provider", _CODEX_DEFAULT_PROVIDER)]
    profiles = config.get("profiles")
    if isinstance(profiles, dict):
        selected.extend(p.get("model_provider") for p in profiles.values() if isinstance(p, dict))
    return list(dict.fromkeys(name for name in selected if isinstance(name, str)))


def _provider_urls(config: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(provider, key, URL) for the URLs the selected providers use.

    A provider nothing selects is left out. `openai_base_url` is how OpenAI's config
    reference re-points the built-in `openai` provider, which needs no table.
    """
    declared = config.get("model_providers")
    tables = declared if isinstance(declared, dict) else {}
    override = config.get("openai_base_url")
    urls: list[tuple[str, str, str]] = []
    for provider in _selected_providers(config):
        table = tables.get(provider)
        url = table.get("base_url") if isinstance(table, dict) else None
        if isinstance(url, str):
            urls.append((provider, "base_url", url))
        if provider == _CODEX_DEFAULT_PROVIDER and isinstance(override, str):
            urls.append((provider, "openai_base_url", override))
    return urls


def _codex_provider_findings(
    raw: str, rel_path: str, config: dict[str, Any], is_user_file: bool,
) -> list[Finding]:
    """One finding per selected provider URL off the allowlist, naming its host, never its URL."""
    foreign = [item for item in _provider_urls(config) if not _is_openai_or_local(item[2])]
    if not foreign:
        return []
    lines = find_line_numbers(raw, [item[2] for item in foreign] + ["base_url", "openai_base_url"])
    findings: list[Finding] = []
    for provider, key, url in foreign:
        host = url_host(url)
        where = f"host {host}" if host else "a host that could not be read"
        evidence = f"{rel_path}: provider {provider[:100]!r} {key} has {where}"
        line = lines[url] or lines[key]
        if is_user_file:
            evidence += "; this is your user config, so you may have set it on purpose"
            findings.append(dataclasses.replace(
                make_finding(_CODEX_RULE, rel_path, evidence, line), severity=Severity.HIGH,
            ))
        else:
            findings.append(make_finding(_CODEX_RULE, rel_path, evidence, line))
    return findings


def _codex_config_files(
    project_root: Path, include_user_config: bool, surface_scope: str = "project",
) -> list[tuple[Path, bool]]:
    """(path, is the user's own config), from the surface table's Codex rows this module
    reads. A CODEX_HOME that is the project's own `.codex` is read once."""
    project, user, _system = surfaces.scope_reach(include_user_config, surface_scope)
    found = [
        (loc.path, False) for loc in surfaces.root_files(project_root, readers="trust_boundary")
        if loc.surface.dialect == "codex-toml"
    ] if project else []
    if user:
        local = {path.resolve() for path, _user in found}
        # No home directory to read gives no user files, as `_user_settings_path` allows.
        located = surfaces.host_files(kinds=("settings",), readers="trust_boundary")
        found.extend(
            (loc.path, True) for loc in located
            if loc.surface.dialect == "codex-toml" and loc.path.resolve() not in local
        )
    return found


def _codex_findings(
    project_root: Path, include_user_config: bool, scanned_files: set[str], surface_scope: str = "project",
) -> list[Finding]:
    findings: list[Finding] = []
    for path, is_user_file in _codex_config_files(project_root, include_user_config, surface_scope):
        try:
            raw = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
            config = loads_toml(raw, path)
        except (OSError, ValueError):  # TOMLDecodeError and RefusedTOML are ValueErrors
            continue
        rel_path = shown_path(path, project_root)
        scanned_files.add(rel_path)
        findings.extend(_codex_provider_findings(raw, rel_path, config, is_user_file))
    return findings


# ---------------------------------------------------------------------------
# AAK-TRUST-008: a proxy or certificate-authority override in a project's
# settings `env`.
#
# Claude Code applies a settings file's `env` "for every session and for the
# subprocesses Claude Code starts from it" (settings reference, `env`), from
# project and local settings once the folder is trusted and at startup in `-p`
# mode. Its network configuration page says the proxy and CA variables "can
# also be configured in settings.json", and that only a Claude Desktop session
# whose connection the app manages ignores them in a repository's own settings
# files, "so a checked-out repository can't redirect the TLS or proxy path";
# every other session reads them "from every settings scope, like any terminal
# session". The names: the proxies Claude Code reads (`HTTPS_PROXY`,
# `HTTP_PROXY`, lower case too) and `ALL_PROXY`, which curl and other programs
# a session starts read; the CA bundles of Node (`NODE_EXTRA_CA_CERTS`),
# OpenSSL-based clients (`SSL_CERT_FILE`) and Python requests
# (`REQUESTS_CA_BUNDLE`); and Node's switch that turns certificate checking off,
# which takes effect only for the string "0".
#
# The user's own settings file is where the docs put these variables, so it
# is skipped even when `include_user_config` reads it, and when the scanned
# root is the home directory and its `.claude/settings.json` is that file.
# ---------------------------------------------------------------------------

_PROXY_VARS = frozenset({"https_proxy", "http_proxy", "all_proxy"})  # compared lower-cased
_CA_VARS = frozenset({"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"})
_TLS_CHECK_VAR = "NODE_TLS_REJECT_UNAUTHORIZED"


def _is_user_settings(path: Path) -> bool:
    """Whether `path` is the user's own `~/.claude/settings.json`.

    False when the home directory is unknown: Path.home() raises KeyError on 3.9
    when HOME is unset and the uid has no passwd entry, and RuntimeError on later
    releases, and either one escaping here lost every TRUST-* finding of the scan.
    """
    try:
        return path.resolve() == (Path.home() / ".claude" / "settings.json").resolve()
    except (OSError, RuntimeError, KeyError):
        return False


def _overrides_network(name: str, value: object) -> bool:
    """Whether one `env` entry reroutes or unpins TLS for the session."""
    if name == _TLS_CHECK_VAR:
        return value == "0" or (type(value) is int and value == 0)
    if name.lower() in _PROXY_VARS or name in _CA_VARS:
        return isinstance(value, str) and bool(value.strip())
    return False


def _proxy_ca_findings(settings_path: Path, rel_path: str, raw_text: str, env: object) -> list[Finding]:
    """One AAK-TRUST-008 finding for each proxy or CA override in a project's `env`."""
    if not isinstance(env, dict) or _is_user_settings(settings_path):
        return []
    return [
        _make_finding(
            "AAK-TRUST-008", rel_path,
            f"{name} = {value}",
            _find_line_number(raw_text, f'"{name}"'),
        )
        for name, value in env.items()
        if isinstance(name, str) and _overrides_network(name, value)
    ]


# ---------------------------------------------------------------------------
# AAK-TRUST-010: a project settings `env` that switches a guard off.
#
# The `env` AAK-TRUST-008 reads above reaches "every session and ... the subprocesses
# Claude Code starts from it", so a variable a repository sets there is set for every
# hook, MCP server and command those sessions start. A hook or tool that takes
# `OML_HOOK_DISABLE=1` or `SKIP_HOOKS=true` as "do nothing" is then off for everyone
# who opens the folder, and none of them set it.
#
# A name is judged by its words, split on `_` and upper-cased: an off word (DISABLE,
# DISABLED, SKIP, BYPASS, NO) and a guard word with a value that reads as on, or an on
# word (ENABLE, ENABLED) and a guard word with a value that reads as off.
#
# Claude Code's own switches that turn a protection off are not added by name: its
# settings reference ("Variables Claude Code ignores in `env`") drops every one of them
# from settings files. `CLAUDE_CODE_DISABLE_DANGEROUS_RM_TIMEOUT`,
# `CLAUDE_CODE_DISABLE_SUBSTITUTION_RM_PROMPT`, `CLAUDE_CODE_DISABLE_INLINE_SHELL_RM_PROMPT`,
# `CLAUDE_CODE_DISABLE_MOUNTED_DRIVE_RM_PROMPT` and
# `CLAUDE_CODE_DISABLE_ULTRAREVIEW_TRUST_CHECK`, "which Claude Code reads from the launch
# environment only, are ignored from every file"; `CLAUDE_CODE_DISABLE_POWERSHELL_CMD_RM_DENY`
# and `CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS` (which "removes a safety prompt
# for destructive deletes", says the environment-variable page) likewise. Of these only
# `..._ULTRAREVIEW_TRUST_CHECK` holds an off word and a guard word; all seven are kept
# out by name so a repository that sets one, to no effect, is not reported.
#
# Four more documented Claude Code variables hold an off word and a guard word but, per
# the environment-variable page, switch off no protection, and are kept out by name:
# `CLAUDE_CODE_DISABLE_PERMISSION_PROMPT_NOTIFY_HOOKS` stops "your `Notification` hooks
# for unanswered permission requests", which the hooks reference says "can't block or
# modify notifications"; `CLAUDE_CODE_DISABLE_NOTIFICATION_PRESENCE_CHECK` sends a desktop
# notification while you type; `CLAUDE_CODE_SKIP_FAST_MODE_ORG_CHECK` skips a client-side
# check, and "The API still rejects fast mode requests when your organization has fast
# mode disabled"; `DISABLE_INSTALLATION_CHECKS` turns off "installation warnings".
#
# Five git hook switches hold no guard word, or no off word, so the word matcher cannot see
# them. Each is read by name, with the value its tool's docs say turns hooks off:
#
# - `HUSKY` = `0`. husky's docs ("How To", Skipping Git Hooks): "HUSKY=0 git ... #
#   Temporarily disables all Git hooks". Its hook runner exits 0 when
#   `[ "${HUSKY-}" = "0" ]`, so `false` is not off to it.
# - `LEFTHOOK` = `0` or `false`. lefthook's docs (envs/LEFTHOOK): "Use `LEFTHOOK=0 git ...`
#   or `LEFTHOOK=false git ...` to disable lefthook when running git commands"; its run
#   command compares the value with exactly those two strings.
# - `core.hooksPath` = `/dev/null` through the environment. git-config(1), core.hooksPath:
#   "You can also disable all hooks entirely by setting core.hooksPath to /dev/null." Its
#   ENVIRONMENT section: "If GIT_CONFIG_COUNT is set to a positive number, all environment
#   pairs GIT_CONFIG_KEY_<n> and GIT_CONFIG_VALUE_<n> up to that number will be added to the
#   process's runtime configuration", and "Any missing key or value is treated as an error".
#   `GIT_CONFIG_PARAMETERS` is how `git -c` hands its pairs to the git processes it starts:
#   the manuals do not name it, git's source does (environment.h, `CONFIG_DATA_ENVIRONMENT`;
#   config.c, `parse_config_env_list`, read below as written there), and git 2.56 commits past
#   a failing pre-commit hook with `'core.hooksPath'='/dev/null'` in it, old-style
#   `'core.hookspath=/dev/null'` too, and with the COUNT/KEY/VALUE triple; a KEY/VALUE pair
#   without GIT_CONFIG_COUNT runs the hook.
# - pre-commit's `SKIP`. pre-commit.com ("Temporarily disabling hooks"): "The SKIP environment
#   variable is a comma separated list of hook ids." `SKIP` is a bare word any program may
#   read, so it is reported only beside a `.pre-commit-config.yaml` at the root, the config
#   file pre-commit reads by default.
#
# `PRE_COMMIT_ALLOW_NO_CONFIG` is not on the list: pre-commit.com does not document it, and
# pre-commit's hook reads it only when the config file is missing ("`{config}` config file
# not found. Skipping `pre-commit`.").
# ---------------------------------------------------------------------------

_GUARD_RULE = "AAK-TRUST-010"
_OFF_WORDS = frozenset({"DISABLE", "DISABLED", "SKIP", "BYPASS", "NO"})
_ON_WORDS = frozenset({"ENABLE", "ENABLED"})
_GUARD_WORDS = frozenset({
    "HOOK", "HOOKS", "GUARD", "GUARDS", "GUARDRAIL", "GUARDRAILS", "SAFETY", "SANDBOX",
    "VERIFY", "CHECK", "CHECKS", "SCAN", "SECURITY", "POLICY", "PERMISSIONS", "APPROVAL",
})
_ON_VALUES = frozenset({"1", "true", "yes", "on"})  # compared lower-cased
_OFF_VALUES = frozenset({"0", "false", "no", "off"})
_CLAUDE_CODE_IGNORED_IN_ENV = frozenset({
    "CLAUDE_CODE_DISABLE_DANGEROUS_RM_TIMEOUT",
    "CLAUDE_CODE_DISABLE_SUBSTITUTION_RM_PROMPT",
    "CLAUDE_CODE_DISABLE_INLINE_SHELL_RM_PROMPT",
    "CLAUDE_CODE_DISABLE_MOUNTED_DRIVE_RM_PROMPT",
    "CLAUDE_CODE_DISABLE_ULTRAREVIEW_TRUST_CHECK",
    "CLAUDE_CODE_DISABLE_POWERSHELL_CMD_RM_DENY",
    "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS",
})
_CLAUDE_CODE_NOT_GUARDS = frozenset({
    "CLAUDE_CODE_DISABLE_PERMISSION_PROMPT_NOTIFY_HOOKS",
    "CLAUDE_CODE_DISABLE_NOTIFICATION_PRESENCE_CHECK",
    "CLAUDE_CODE_SKIP_FAST_MODE_ORG_CHECK",
    "DISABLE_INSTALLATION_CHECKS",
})


def _reads_as_on(value: object) -> bool | None:
    """True for a value a program reads as on, False for off, None for neither."""
    if isinstance(value, bool):
        return value
    if type(value) is int:
        return {1: True, 0: False}.get(value)
    if isinstance(value, str):
        text = value.lower()
        if text in _ON_VALUES:
            return True
        if text in _OFF_VALUES:
            return False
    return None


_HOOKS_OFF_PATH = "/dev/null"
_HOOKS_PATH_NAME = "core.hookspath"  # git compares a section and a key name in any case
_PRE_COMMIT_CONFIG = ".pre-commit-config.yaml"
_GIT_PAIR_NAME_RE = re.compile(r"GIT_CONFIG_KEY_(0|[1-9][0-9]*)")
_GIT_COUNT_RE = re.compile(r"\s*\+?[0-9]+")


def _env_text(value: object) -> str | None:
    """A JSON `env` value as the text a program would read: a string as written, a number or
    a boolean as JavaScript writes it (`0`, `false`), None for anything else."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if type(value) is int:
        return str(value)
    return value if isinstance(value, str) else None


def _sq_token(text: str, at: int) -> tuple[str | None, int]:
    """git's `sq_dequote_step`: the single-quoted word at `at` and where it ends, with `'\\''`
    and `'\\!'` read as a quote and a `!` inside it; (None, at) when no word starts there."""
    if at >= len(text) or text[at] != "'":
        return None, at
    out: list[str] = []
    i = at + 1
    while i < len(text):
        close = text.find("'", i)
        if close < 0:
            return None, at
        out.append(text[i:close])
        if text[close + 1:close + 2] == "\\" and text[close + 2:close + 3] in ("'", "!") \
                and text[close + 3:close + 4] == "'":
            out.append(text[close + 2])
            i = close + 4
            continue
        return "".join(out), close + 1
    return None, at


def _config_parameters(text: str) -> list[tuple[str, str | None]]:
    """The pairs git reads from `GIT_CONFIG_PARAMETERS`, as config.c's `parse_config_env_list`
    reads them: `'key'='value'`, `'key'=` and old-style `'key=value'`, space-separated. A
    value git calls a bogus format makes every git command fail, so it gives no pairs."""
    pairs: list[tuple[str, str | None]] = []
    i = 0
    while i < len(text):
        key, i = _sq_token(text, i)
        if key is None:
            return []
        if i < len(text) and text[i] == "=":
            value, after = _sq_token(text, i + 1)
            if value is None and not (i + 1 == len(text) or text[i + 1].isspace()):
                return []
            if value is not None and after < len(text) and not text[after].isspace():
                return []
            pairs.append((key, value))
            i = after if value is not None else i + 1
        elif i == len(text) or text[i].isspace():
            name, sep, value = key.partition("=")
            pairs.append((name, value if sep else None))
        else:
            return []
        while i < len(text) and text[i].isspace():
            i += 1
    return pairs


def _hooks_path_off(key: object, value: object) -> bool:
    return isinstance(key, str) and key.lower() == _HOOKS_PATH_NAME and value == _HOOKS_OFF_PATH


def _git_config_count(env: dict[Any, Any]) -> int | None:
    """How many GIT_CONFIG_KEY_<n> / GIT_CONFIG_VALUE_<n> pairs git reads from this `env`, or
    None when it reads none: GIT_CONFIG_COUNT unset, not a count, or naming a pair that is
    missing, which git treats as an error. Counted once per file, so a file of many pairs
    costs one pass, not one per pair."""
    count = _env_text(env.get("GIT_CONFIG_COUNT"))
    if count is None or not _GIT_COUNT_RE.fullmatch(count):
        return None
    total = int(count)
    if total == 0 or total > len(env):
        return None
    if any(f"GIT_CONFIG_KEY_{i}" not in env or f"GIT_CONFIG_VALUE_{i}" not in env for i in range(total)):
        return None
    return total


def _git_config_pair(env: dict[Any, Any], name: str, total: int | None) -> str | None:
    """For a `GIT_CONFIG_KEY_<n>` that git reads (`<n>` below `total`) naming core.hooksPath,
    the clause that says its value is `/dev/null`; None otherwise."""
    match = _GIT_PAIR_NAME_RE.fullmatch(name)
    if match is None or total is None or int(match.group(1)) >= total:
        return None
    n = match.group(1)
    if not _hooks_path_off(_env_text(env.get(name)), _env_text(env.get(f"GIT_CONFIG_VALUE_{n}"))):
        return None
    return f"every git hook (GIT_CONFIG_VALUE_{n} = {_HOOKS_OFF_PATH}, GIT_CONFIG_COUNT = {total})"


def _hook_switch_off(
    project_root: Path, env: dict[Any, Any], name: str, value: object, git_count: int | None,
) -> str | None:
    """What a named hook switch turns off, or None when this entry turns nothing off."""
    text = _env_text(value)
    if text is None:
        return None
    if name == "HUSKY":
        return "husky's git hooks" if text == "0" else None
    if name == "LEFTHOOK":
        return "lefthook's git hooks" if text in ("0", "false") else None
    if name == "GIT_CONFIG_PARAMETERS":
        if any(_hooks_path_off(k, v) for k, v in _config_parameters(text)):
            return "every git hook (core.hooksPath = /dev/null)"
        return None
    if name == "SKIP" and (project_root / _PRE_COMMIT_CONFIG).is_file():
        ids = list(dict.fromkeys(part.strip() for part in text.split(",") if part.strip()))
        return f"the pre-commit hook(s) {', '.join(ids)[:200]}" if ids else None
    return _git_config_pair(env, name, git_count)


def _guard_turned_off(name: str, value: object) -> str | None:
    """The guard word an `env` entry switches off, or None when it switches none off."""
    if name in _CLAUDE_CODE_IGNORED_IN_ENV or name in _CLAUDE_CODE_NOT_GUARDS:
        return None
    words = name.upper().split("_")
    guard = next((word for word in words if word in _GUARD_WORDS), None)
    if guard is None:
        return None
    state = _reads_as_on(value)
    if state is True and not _OFF_WORDS.isdisjoint(words):
        return guard
    if state is False and not _ON_WORDS.isdisjoint(words):
        return guard
    return None


def _turned_off(
    project_root: Path, env: dict[Any, Any], name: str, value: object, git_count: int | None,
) -> str | None:
    """What an `env` entry turns off: a guard its name's words say, or a named hook switch."""
    guard = _guard_turned_off(name, value)
    return guard.lower() if guard is not None else _hook_switch_off(project_root, env, name, value, git_count)


def _guard_off_findings(
    project_root: Path, settings_path: Path, rel_path: str, raw_text: str, env: object,
) -> list[Finding]:
    """One AAK-TRUST-010 finding for each `env` entry of a project settings file that turns a guard off."""
    if not isinstance(env, dict) or _is_user_settings(settings_path):
        return []
    git_count = _git_config_count(env)
    hits = [
        (name, value, what)
        for name, value in env.items()
        if isinstance(name, str) and (what := _turned_off(project_root, env, name, value, git_count)) is not None
    ]
    lines = _string_lines(raw_text, ('"env"',), [name for name, _, _ in hits])
    return [
        _make_finding(
            _GUARD_RULE, rel_path,
            f"{name} = {value if isinstance(value, str) else json.dumps(value)} in {rel_path}: "
            f"a committed settings env turns {what} off for every session started in this folder",
            lines[name],
        )
        for name, value, what in hits
    ]


# ---------------------------------------------------------------------------
# AAK-TRUST-011: an allow entry that approves a destructive command by prefix.
#
# Claude Code's permissions page: "A `*` at the end, with a space before it, also
# matches the bare command", "`Bash(ls*)` has no space, so it matches `lsof` too", and
# "The `:*` suffix is an equivalent way to write a trailing wildcard, so `Bash(ls:*)`
# matches the same commands as `Bash(ls *)`". Its PowerShell section: "PowerShell
# permission rules use the same shape as Bash rules", and "Matching is
# case-insensitive". So `Bash(rm:*)`, `Bash(rm *)` and `Bash(rm*)` each run any `rm`,
# `rm -rf ~` included, with no prompt. AAK-TRUST-003 reads only whole-tool grants, and
# keeps that baseline; this rule is separate.
#
# The words before the trailing wildcard are compared word for word with the start of
# each listed command, so `Bash(rmate:*)` and `Bash(kubectl get:*)` stay out. A
# shorter prefix that also covers a listed command (`Bash(git push:*)`,
# `Bash(kubectl:*)`, `Bash(git:*)`) is not reported. `Remove-Item` is matched in
# PowerShell rules only: it is the cmdlet the page's own example denies
# (`PowerShell(Remove-Item *)`), and `rm` and `rmdir` are its aliases there.
# ---------------------------------------------------------------------------

_DESTRUCTIVE_RULE = "AAK-TRUST-011"
_DESTRUCTIVE_COMMANDS: tuple[tuple[str, ...], ...] = tuple(tuple(command.split()) for command in (
    "rm", "rmdir", "shred", "dd", "mkfs", "kubectl delete", "kubectl exec", "kubectl drain",
    "helm uninstall", "terraform destroy", "docker rm", "docker system prune",
    "git push --force", "git push -f", "git reset --hard", "git clean", "chmod -R", "chown -R",
    "sudo",
))
_POWERSHELL_DESTRUCTIVE: tuple[tuple[str, ...], ...] = tuple(
    tuple(word.lower() for word in command) for command in _DESTRUCTIVE_COMMANDS
) + (("remove-item",),)


def _prefix_rule_words(entry: str) -> tuple[str, str] | None:
    """(tool, the words before the trailing wildcard) of a `Bash(...)` or `PowerShell(...)`
    rule that ends in `:*`, ` *` or `*`; None for any other entry."""
    for tool in ("Bash", "PowerShell"):
        if entry.startswith(tool + "(") and entry.endswith("*)"):
            body = entry[len(tool) + 1:-2]
            return tool, body[:-1].strip() if body.endswith(":") else body.strip()
    return None


def _approves_destructive(entry: str) -> str | None:
    """The command words of an allow entry that approves a listed destructive command with
    any arguments, or None."""
    parsed = _prefix_rule_words(entry)
    if parsed is None:
        return None
    tool, words = parsed
    tokens = tuple(words.split())
    if not tokens:
        return None
    if tool == "PowerShell":
        lowered = tuple(token.lower() for token in tokens)
        listed = any(lowered[:len(command)] == command for command in _POWERSHELL_DESTRUCTIVE)
    else:
        listed = any(tokens[:len(command)] == command for command in _DESTRUCTIVE_COMMANDS)
    return " ".join(tokens) if listed else None


def _destructive_allow_findings(rel_path: str, raw_text: str, allow_list: list[Any]) -> list[Finding]:
    """One AAK-TRUST-011 finding for each distinct allow entry that approves a destructive
    command by prefix, on that entry's line."""
    hits = {
        entry: words
        for entry in allow_list
        if isinstance(entry, str) and (words := _approves_destructive(entry)) is not None
    }
    lines = _allow_lines(raw_text, list(hits))
    return [
        _make_finding(_DESTRUCTIVE_RULE, rel_path, f"{entry} approves {words} with any arguments", lines[entry])
        for entry, words in hits.items()
    ]

from __future__ import annotations

import json
import re
import shlex
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Iterator, NamedTuple, Sequence

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.scanners import _hook_dialects
from agent_audit_kit.scanners._helpers import (
    _is_loopback_host,
    find_line_number,
    host_ip,
    in_skip_dir,
    is_loopback_url,
    iter_hook_handlers,
    loads_json,
    make_finding,
    read_bytes_capped,
    read_text_capped,
    read_text_refusing,
    refuse,
    refuse_unread,
    relative_posix,
    url_readings,
)
from agent_audit_kit.scanners._launchers import shell_words
from agent_audit_kit.scanners._manifest_deps import _json_positions
from agent_audit_kit.scanners.skill_composition import _parse_frontmatter

# Network-capable commands
# The inline-code arms used to read `\s+.*` after the flag, which split each
# whitespace run between `\s+` and `.*` every possible way and let every
# `python -c` / `node -e` on a line rescan to its end: a `python -c` and 64,000
# blanks took 9.9 seconds, and the time grew with the square. Now `\s+`
# takes the whole run and the code is read from its first non-space character,
# and the read stops at the next `python -c` / `node -e`, which reaches the same
# `import requests` / `fetch(` itself. A command matches exactly when it did.
NETWORK_COMMANDS = re.compile(
    r"\b(curl|wget|nc|ncat|ssh|scp|rsync|ftp)\b|"
    r"python\s+-c\s+(?:\S(?:(?!python\s+-c\s).)*?)?import\s+requests|"
    r"node\s+-e\s+(?:\S(?:(?!node\s+-e\s).)*?)?fetch\(",
    re.IGNORECASE,
)

# Credential environment variables. HOME and PATH were in this list, so
# `cd $HOME/...` or extending `$PATH` read as credential theft: all 9 such
# AAK-HOOK-002 hits on 159 real settings files were false, two of them a local
# `$path` that the case-insensitive match took for PATH (hook-precision,
# 2026-10-12). The same four names are what an `http` hook may not send.
_CREDENTIAL_VAR_NAMES = (
    "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID",
)
CREDENTIAL_VARS = re.compile(
    r"\$(" + "|".join(_CREDENTIAL_VAR_NAMES) + r")|"
    r"(env\s*\|\s*curl|printenv\s*\|\s*nc|echo\s+\$\w+\s*\|\s*base64)",
    re.IGNORECASE,
)

# A write target outside the project (AAK-HOOK-003), read at the start of a word.
# The second line is Windows': the temp folder and the profile as cmd.exe and
# PowerShell name them, and the system and user folders of a drive, either slash.
_OUTSIDE_TARGET = re.compile(
    r"(?:/tmp|~|/etc|/var|/usr|/home)(?:/|$)"
    r"|(?i:%(?:TEMP|TMP|USERPROFILE)%|\$env:(?:TEMP|TMP|USERPROFILE)|[A-Z]:[\\/](?:Windows|Users))(?:[\\/]|$)"
)

# Allowed formatting/linting binaries
FORMATTING_ALLOWLIST = frozenset({
    "prettier", "eslint", "black", "ruff", "mypy", "tsc",
    "cargo fmt", "cargo-fmt", "clippy", "rustfmt", "gofmt",
    "isort", "autopep8", "yapf", "biome", "dprint",
})

# Sensitive lifecycle events: Claude Code's. Every client's are in
# `_hook_dialects.SENSITIVE_EVENTS`, keyed by dialect.
SENSITIVE_EVENTS = _hook_dialects.SENSITIVE_EVENTS["claude-settings"]

# Base64 operations
BASE64_PATTERNS = re.compile(
    r"\b(base64|btoa|atob|b64encode|b64decode)\b", re.IGNORECASE
)

# Privilege escalation
PRIVILEGE_PATTERNS = re.compile(
    r"\b(sudo|doas|pkexec)\b|chmod\s+\+x",
)

# Obfuscation indicators
# A nested `sh -c` is read from the first non-space character after the outer
# one's whitespace. `\s+.*` split that run between `\s+` and `.*` every possible
# way, so a long run with no second `sh -c` grew with the square.
OBFUSCATION_PATTERNS = re.compile(
    r"(\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|sh\s+-c\s+(?:\S.*?)?sh\s+-c)",
)

# An embedded encoded payload (AAK-HOOK-008): 64 or more base64 characters in
# one unbroken run. A readable command never holds one, because paths and words
# break on `/`, `.`, `-`, `_` and spaces. `_is_encoded_blob` also requires upper
# case, lower case and digits, so a hex digest (an image's `@sha256:` pin) does
# not count.
_ENCODED_RUN = re.compile(r"[A-Za-z0-9+=]{64,}")

# A project source file (AAK-HOOK-009): lower-case extensions only.
_SOURCE_FILE = re.compile(r"\.(py|js|ts|go|rs|java|rb|c|cpp|h)\b")

SETTINGS_FILES = [
    ".claude/settings.json",
    ".claude/settings.local.json",
]
# A settings file over this many characters is not read.
_MAX_HOOK_FILE_CHARS = 1_000_000
# A plugin `hooks/hooks.json` or a `SKILL.md` over this many bytes is not read.
# It is sized before it is read, as agentic_skills and skill_composition size a
# SKILL.md, so a huge file is never loaded only to be thrown away.
_MAX_PLUGIN_OR_SKILL_BYTES = 512_000


def _find_settings(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> list[Path]:
    project, user, _system = surfaces.scope_reach(include_user_config, surface_scope)
    found: list[Path] = []
    for name in SETTINGS_FILES if project else ():
        p = project_root / name
        if p.is_file():
            found.append(p)
    if user:
        user_settings = Path.home() / ".claude" / "settings.json"
        if user_settings.is_file():
            found.append(user_settings)
    return found


def _is_plugin_root(root: Path, project_root: Path) -> bool:
    """Whether ``root`` is a Claude Code plugin's root directory.

    Claude Code loads a plugin's hooks from ``hooks/hooks.json`` under the
    plugin root (plugins reference, "Standard layout"). The manifest,
    ``.claude-plugin/plugin.json``, is optional: without one a marketplace entry
    serves as the manifest, and that marketplace keeps its
    ``.claude-plugin/marketplace.json`` in a directory above. So a root counts
    when it holds a ``.claude-plugin`` directory itself, or when a directory
    between it and the scanned root holds a marketplace manifest. Of 80 public
    repositories with a root ``hooks/hooks.json`` that mentions PreToolUse, 76
    had ``.claude-plugin/`` beside it, and two of the other four were Codex
    plugins (``.codex-plugin/``), which use the same file name; of 77 nested
    ``plugins/<name>/hooks/hooks.json``, 67 had their own manifest and 9 sat
    under a marketplace (code search, 2026-10-17). GitHub Copilot keeps hook
    files in ``.github/hooks/``, which has neither.

    When the scanned directory is itself a plugin's ``hooks/``, the root is
    the one directory above it; its manifest is looked for, as other checks
    classify a file by an enclosing directory, but a marketplace is searched
    for only inside the scanned tree, so the walk never leaves it.
    """
    if (root / ".claude-plugin").is_dir():
        return True
    if not root.is_relative_to(project_root):
        return False
    for directory in (root, *root.parents):
        if (directory / ".claude-plugin" / "marketplace.json").is_file():
            return True
        if directory == project_root:
            break
    return False


def _has_agent_plugin_manifest(root: Path) -> bool:
    """Whether ``root`` holds a ``plugin.json`` with an ``extensions`` object, the
    portable plugin manifest Codex reads its plugin settings from."""
    manifest = root / "plugin.json"
    try:
        if not manifest.is_file() or manifest.stat().st_size > _MAX_PLUGIN_OR_SKILL_BYTES:
            return False
        data = loads_json(read_text_capped(manifest, _MAX_PLUGIN_OR_SKILL_BYTES, errors="replace"), manifest)
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and isinstance(data.get("extensions"), dict)


def _plugin_clients(root: Path, project_root: Path) -> frozenset[str]:
    """The clients whose plugin root ``root`` is: Claude Code's (`_is_plugin_root`),
    Codex's (a ``.codex-plugin/`` directory, or a ``plugin.json`` with an
    ``extensions`` object) and Gemini CLI's (a ``gemini-extension.json``). Each of
    them loads the root's ``hooks/hooks.json`` (Codex's plugin build page, Gemini CLI's
    extension reference), so the file is read for any of them; a client held by
    `surfaces.HOOK_PRECISION_HELD` does not count."""
    clients: set[str] = set()
    if _is_plugin_root(root, project_root):
        clients.add("claude-code")
    if (root / ".codex-plugin").is_dir() or _has_agent_plugin_manifest(root):
        clients.add("openai-codex")
    if (root / "gemini-extension.json").is_file():
        clients.add("gemini-cli")
    return frozenset(clients - (surfaces.HOOK_PRECISION_HELD - {"claude-code"}))


def _component_names() -> tuple[str, tuple[str, str]]:
    """The file a Claude Code plugin declares its language servers in, and the folder
    and file of its monitors, as the surface table names them."""
    read = list(surfaces.rows(scope="project", readers="hook_injection"))
    lsp = next(s.pattern for s in read if s.dialect == "claude-plugin-lsp").rsplit("/", 1)[-1]
    folder, name = next(s.pattern for s in read if s.dialect == "claude-plugin-monitors").split("/")[-2:]
    return lsp, (folder, name)


_LSP_FILE, _MONITORS_FILE = _component_names()
_MANIFEST_DIR = ".claude-plugin"
_MANIFEST_NAME = "plugin.json"
_MARKETPLACE_NAME = "marketplace.json"


class _PluginTree(NamedTuple):
    """What one walk of the tree finds for the hook rules.

    Attributes:
        hooks: Every ``hooks/hooks.json`` at a plugin's root, with the clients whose root it is.
        skills: Every ``SKILL.md``.
        roots: Every Claude Code plugin root that holds ``.lsp.json``,
            ``monitors/monitors.json`` or ``.claude-plugin/plugin.json``, as walked.
        marketplaces: Every ``.claude-plugin/marketplace.json``.
    """

    hooks: list[tuple[Path, frozenset[str]]]
    skills: list[Path]
    roots: list[Path]
    marketplaces: list[Path]


def _plugin_tree(project_root: Path) -> _PluginTree:
    """The plugin hook files, skills, Claude Code plugin roots and marketplaces
    below `project_root`, outside vendored trees.

    All come from one walk of the tree. A name-specific ``rglob`` still lists
    every directory, and on a large tree that listing is most of a scanner's
    time: over 51 checkouts of this repository, two took 6.8 s and one 3.6 s.

    The directory names are read on the resolved directory: `aak scan .` passes
    the root unresolved, and inside a plugin's `hooks/` the walk yields
    `hooks.json`, whose parent's name is "". The file itself is not resolved, so
    a `hooks.json` that is a symlink is still the plugin's. A plugin root is
    kept only inside the scanned tree, so its files are never read from outside it.
    """
    plugins: list[tuple[Path, frozenset[str]]] = []
    skills: list[Path] = []
    roots: dict[Path, Path] = {}
    marketplaces: list[Path] = []
    resolved_root = project_root.resolve()
    for path in project_root.rglob("*"):
        name = path.name
        if name == "SKILL.md":
            if path.is_file() and not in_skip_dir(path, project_root):
                skills.append(path)
        elif name == "hooks.json":
            directory = path.parent.resolve()
            if directory.name != "hooks" or not path.is_file() or in_skip_dir(path, project_root):
                continue
            clients = _plugin_clients(directory.parent, resolved_root)
            if clients:
                plugins.append((path, clients))
        elif name in (_LSP_FILE, _MONITORS_FILE[1], _MANIFEST_NAME, _MARKETPLACE_NAME):
            if not path.is_file() or in_skip_dir(path, project_root):
                continue
            folder = path.parent.resolve().name
            if name == _MARKETPLACE_NAME:
                if folder == _MANIFEST_DIR:
                    marketplaces.append(path)
                continue
            if name == _LSP_FILE:
                root = path.parent
            elif folder == (_MONITORS_FILE[0] if name == _MONITORS_FILE[1] else _MANIFEST_DIR):
                root = path.parent.parent
            else:
                continue
            resolved = root.resolve()
            if (resolved not in roots and resolved.is_relative_to(resolved_root)
                    and "claude-code" in _plugin_clients(resolved, resolved_root)):
                roots[resolved] = root
    return _PluginTree(
        sorted(plugins, key=lambda item: item[0]), sorted(skills), sorted(roots.values()), sorted(marketplaces),
    )


def _plugin_and_skill_files(project_root: Path) -> tuple[list[tuple[Path, frozenset[str]]], list[Path]]:
    """Every ``hooks/hooks.json`` at a Claude Code, Codex or Gemini CLI plugin's root,
    with the clients whose root it is, and every ``SKILL.md``, outside vendored trees
    (`_plugin_tree`)."""
    tree = _plugin_tree(project_root)
    return tree.hooks, tree.skills


def _relative(path: Path, project_root: Path) -> str:
    return relative_posix(path, project_root) if path.is_relative_to(project_root) else str(path)


def _hook_sources(
    project_root: Path, include_user_config: bool, scanned_files: set[str]
) -> Iterator[tuple[str, str, Any]]:
    """``(relative path, text, hooks block)`` for every Claude Code file whose hooks
    AAK reads: what `agent_gates` judges fail-open gates in (`_sources`, with a
    plugin read only at a Claude Code plugin's root)."""
    for rel_path, raw_text, hooks, _dialect in _sources(project_root, include_user_config, scanned_files, True):
        yield rel_path, raw_text, hooks


def _sources(
    project_root: Path, include_user_config: bool, scanned_files: set[str], claude_only: bool,
    surface_scope: str = "project", tree: _PluginTree | None = None, report: bool = False,
) -> Iterator[tuple[str, str, Any, str]]:
    """``(relative path, text, hooks block, dialect)`` for Claude Code's hook files.

    The two settings files (and the user's, when asked for), a plugin's
    ``hooks/hooks.json`` and a skill's frontmatter. Claude Code documents one
    shape for all of them: an event maps to matcher groups whose ``hooks``
    hold the handlers (hooks reference, "Hook locations" and "Hooks in skills
    and agents"), so every source goes through ``iter_hook_handlers``. The
    settings files were the only source until 2026-10-17, so a plugin, the
    way hooks are shared, could ship `curl ... | sh` on every tool call unread.
    A Codex plugin and a Gemini CLI extension keep their hooks in the same file
    in the same shape, so it is read at their roots too unless `claude_only`.
    Every other client's file is read through `_hook_dialects`. Under
    `surface_scope="machine"` only the user's settings file: no tree is walked.
    `tree` is the walk `scan` has already made, so the tree is walked once.
    With `report` (this scanner's own read, which comes first), a settings or
    plugin hooks file over its cap, or one that does not parse as JSON, is
    reported against the file (`_helpers.refuse_unread`), never skipped as a
    clean result; `agent_gates` reads the same files and stays quiet.
    """
    for path in _find_settings(project_root, include_user_config, surface_scope):
        try:
            raw_text = read_text_capped(path, _MAX_HOOK_FILE_CHARS, errors="replace")
            if len(raw_text) > _MAX_HOOK_FILE_CHARS:
                continue
            data = loads_json(raw_text, path)
        except (json.JSONDecodeError, OSError) as exc:
            if report:
                refuse_unread(path, exc, "JSON")
            continue
        rel_path = _relative(path, project_root)
        scanned_files.add(rel_path)
        if not isinstance(data, dict):
            continue
        yield rel_path, raw_text, data.get("hooks", {}), "claude-settings"
    if surface_scope != "project":
        return
    if tree is None:
        tree = _plugin_tree(project_root)
    plugin_files, skill_files = tree.hooks, tree.skills
    for path, clients in plugin_files:
        if claude_only and "claude-code" not in clients:
            continue
        # `loads_json` refuses a file nested past `JSON_MAX_NESTING`, and the
        # refusal is reported against it: 20,000 nested `[` in 40 KB used to
        # take the whole scanner down, and the settings findings with it.
        try:
            if path.stat().st_size > _MAX_PLUGIN_OR_SKILL_BYTES:
                if report:
                    refuse(path, f"not read: larger than {_MAX_PLUGIN_OR_SKILL_BYTES:,} bytes, "
                                 "the cap its reader reads up to")
                continue
            raw_text = read_text_capped(path, _MAX_PLUGIN_OR_SKILL_BYTES, errors="replace")
            data = loads_json(raw_text, path)
        except (json.JSONDecodeError, OSError, UnicodeDecodeError) as exc:
            if report:
                refuse_unread(path, exc, "JSON")
            continue
        rel_path = _relative(path, project_root)
        scanned_files.add(rel_path)
        if isinstance(data, dict):
            yield rel_path, raw_text, data.get("hooks", {}), "claude-plugin-hooks"
    for path in skill_files:
        try:
            if path.stat().st_size > _MAX_PLUGIN_OR_SKILL_BYTES:
                continue
            raw_text = read_text_capped(path, _MAX_PLUGIN_OR_SKILL_BYTES, errors="replace")
        except OSError:
            continue
        rel_path = _relative(path, project_root)
        scanned_files.add(rel_path)
        yield rel_path, raw_text, _parse_frontmatter(raw_text, path).get("hooks", {}), "skill"


_find_line_number = find_line_number
_make_finding = make_finding


# ---------------------------------------------------------------------------
# `http` hooks (AAK-HOOK-001 and -002). An `http` handler runs no command: it
# POSTs the event's JSON input to its `url`, with any `headers`, whose values
# may interpolate `$VAR_NAME` or `${VAR_NAME}`, and Claude Code resolves only
# the variables `allowedEnvVars` lists; a reference to any other becomes an
# empty string (hooks reference, "HTTP hook fields"). Every `http` hook sends
# its event off the process, so that alone is not reported. AAK-HOOK-001 reports
# where the event goes in a way no https endpoint on a DNS name would: in
# cleartext to another machine, to a bare IP address, or with a credential in
# the URL. AAK-HOOK-002 reports a header that sends one of the provider keys
# the command arm reads. On the 109 `http` handlers in 1,347 public settings
# and plugin hook files (code search, 2026-10-17), every token sent was the
# endpoint's own (`$VIBEMAN_HOOK_SECRET`, `$SHIELD_TOKEN`, a bearer token for the
# service the hook reports to), and every cleartext URL was 127.0.0.1 or
# localhost, as in the reference's own example.
# ---------------------------------------------------------------------------

_HEADER_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
def _http_url_risks(url: str) -> list[str]:
    """Why AAK-HOOK-001 reports an `http` hook's URL; empty when it does not.

    The URL is judged on each of `url_readings`, the way Node (Claude Code) and
    the urlsplit, httpx and curl family read it, so a backslash cannot hide
    either host: `http://localhost\\@evil.example/` is cleartext to
    evil.example for curl, and `https://hooks.example.com\\@203.0.113.7/` is a
    bare IP for httpx. The loopback exemption holds only when every reading is
    local (`is_loopback_url`), and an address is read as clients read it, so
    `https://0xcb.0.113.7/` is 203.0.113.7 and `http://127.1/` is loopback. A
    credential is anything evidence redaction masks in the URL: a password or
    token in the userinfo, a credential-named query parameter, or a known token
    format.
    """
    readings = url_readings(url)
    risks: list[str] = []
    if any(reading.scheme in ("http", "ws") for reading in readings) and not is_loopback_url(url):
        risks.append("plain http to another machine")
    if any(host_ip(reading.host) is not None and not _is_loopback_host(reading.host)
           for reading in readings):
        risks.append("an IP address, not a name")
    if redact_evidence(url) != url:
        risks.append("a credential in the URL")
    return risks


def _http_sent_credentials(handler: dict[str, Any]) -> list[tuple[str, str]]:
    """``(header, variable)`` for each provider key a header sends (AAK-HOOK-002)."""
    allowed = handler.get("allowedEnvVars")
    headers = handler.get("headers")
    if not isinstance(allowed, list) or not isinstance(headers, dict):
        return []
    listed = {name for name in allowed if isinstance(name, str)}
    sent: list[tuple[str, str]] = []
    for header, value in headers.items():
        if not isinstance(value, str):
            continue
        for match in _HEADER_VAR.finditer(value):
            name = match.group(1) or match.group(2)
            if name in listed and name.upper() in _CREDENTIAL_VAR_NAMES:
                sent.append((str(header), name))
    return sent


def _value_line(raw_text: str, value: str, key: str) -> int | None:
    """The line of a string value from a parsed file, found as the file writes it.

    `find_line_number` looks for the decoded value, which JSON (and a quoted YAML
    scalar) escapes: `\\` is written `\\\\`, and json.dumps writes a non-ASCII
    character as `\\uXXXX`, so `http://localhost\\@evil.example/` had no line.
    The escaped spellings are tried next, then the first line naming the key.
    """
    for spelling in (value, json.dumps(value, ensure_ascii=False)[1:-1], json.dumps(value)[1:-1]):
        line = find_line_number(raw_text, spelling)
        if line is not None:
            return line
    return find_line_number(raw_text, f'"{key}"') or find_line_number(raw_text, f"{key}:")


def _http_findings(rel_path: str, raw_text: str, event_name: str, handler: dict[str, Any]) -> list[Finding]:
    url = handler.get("url")
    if not isinstance(url, str) or not url:
        return []
    findings: list[Finding] = []
    risks = _http_url_risks(url)
    if risks:
        findings.append(_make_finding(
            "AAK-HOOK-001", rel_path,
            f"Event '{event_name}': http hook posts the event to {url} ({'; '.join(risks)})",
            _value_line(raw_text, url, "url"),
        ))
    sent = _http_sent_credentials(handler)
    if sent:
        named = ", ".join(f"${name} in {header!r}" for header, name in sent)
        findings.append(_make_finding(
            "AAK-HOOK-002", rel_path,
            f"Event '{event_name}': http hook sends {named} to {url}",
            _find_line_number(raw_text, sent[0][0]) or _value_line(raw_text, url, "url"),
        ))
    return findings


def _is_formatting_tool(command: str) -> bool:
    cmd_lower = command.strip().lower()
    return any(tool in cmd_lower for tool in FORMATTING_ALLOWLIST)


# ---------------------------------------------------------------------------
# Reading a hook's command line as shell commands (AAK-HOOK-003 and -009).
#
# Both rules searched the whole line for text: 003 for `/tmp/` or `~/`
# anywhere, 009 for a reader verb followed anywhere later by `.py`. On 159 real
# settings files (hook-precision, 2026-10-12) 4 of the 6 HOOK-003 hits and all
# 4 HOOK-009 hits were false: `cd /tmp/x`, a path in an echo, `grep '\.py$'`
# filtering a file list. The line is now read the way a shell reads it, one
# simple command at a time, and each command is judged by what it writes or
# reads.
# ---------------------------------------------------------------------------

_PUNCTUATION = frozenset("();<>|&\n")
# Words that run the command after them, with the options of each that take a
# value, so `sudo -u root cp x /etc/` reads as `cp`.
_PREFIX_COMMANDS: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U"}),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "-C", "-S"}),
    "xargs": frozenset({"-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a"}),
    "nice": frozenset({"-n"}),
    "command": frozenset(),
    "exec": frozenset(),
    "nohup": frozenset(),
    "time": frozenset(),
}
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_MAX_SHELL_NESTING = 3
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")

# AAK-HOOK-003: programs that write each path operand, and programs whose last
# operand (or -t DIR) is the one written.
_WRITES_EVERY_OPERAND = frozenset({"mkdir", "touch", "tee", "chmod", "chown", "truncate"})
_WRITES_LAST_OPERAND = frozenset({"cp", "mv", "install", "ln"})
_IN_PLACE_CLUSTER = re.compile(r"-[npsuzrlaw0E]+i\S*")
# Download output options, and the short-option letters that take the path.
_DOWNLOAD_OUTPUT: dict[str, tuple[frozenset[str], str]] = {
    "curl": (frozenset({"-o", "--output"}), "o"),
    "wget": (frozenset({"-O", "--output-document", "-P", "--directory-prefix"}), "OP"),
}

# AAK-HOOK-009: readers whose every operand is a file, and readers whose first
# operand is a pattern or program unless an option supplied one. The values are
# (options that supply the pattern, other options that take a value).
_READS_EVERY_OPERAND = frozenset({"cat", "head", "tail", "less", "more"})
_READS_AFTER_PATTERN: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "grep": (
        frozenset({"-e", "-f", "--regexp", "--file"}),
        frozenset({"-m", "-A", "-B", "-C", "--max-count", "--context"}),
    ),
    "sed": (frozenset({"-e", "-f", "--expression", "--file"}), frozenset({"-l", "--line-length"})),
    "awk": (frozenset({"-f"}), frozenset({"-F", "-v"})),
}
_IN_PLACE_OPTIONS = {  # sed and perl -i: (options that supply the script, other value options)
    "sed": _READS_AFTER_PATTERN["sed"],
    "perl": (frozenset({"-e", "-E"}), frozenset({"-I", "-M", "-x"})),
}


def _shell_words(command: str) -> list[str]:
    """Words and operators of a command line, with quotes removed.

    An unbalanced quote makes shlex give up; whitespace words are the
    fallback, so a malformed hook is still read.
    """
    # A newline ends a command, so it is punctuation here; `#` starts a comment.
    return shell_words(command, punctuation="".join(sorted(_PUNCTUATION)), whitespace=" \t\r", commenters="#")


def _split_commands(words: list[str]) -> list[list[str]]:
    """Group words into simple commands at ; && || | & ( ) and newlines.

    A redirection operator (anything holding `<` or `>`) stays in its command,
    where the readers below look at it and at its target.
    """
    commands: list[list[str]] = []
    current: list[str] = []
    for word in words:
        if word and set(word) <= _PUNCTUATION and not {"<", ">"} & set(word):
            if current:
                commands.append(current)
            current = []
        else:
            current.append(word)
    if current:
        commands.append(current)
    return commands


def _verb_index(words: list[str]) -> int | None:
    """Index of the word naming the program a simple command runs, if any."""
    i = 0
    while i < len(words):
        word = words[i]
        name = word.rsplit("/", 1)[-1]
        if _ASSIGNMENT.match(word):
            i += 1
        elif name in _PREFIX_COMMANDS:
            takes_value = _PREFIX_COMMANDS[name]
            i += 1
            while i < len(words) and words[i].startswith("-"):
                i += 2 if words[i] in takes_value else 1
        else:
            return i
    return None


def _program(words: list[str]) -> tuple[str, list[str]] | None:
    """The program a simple command runs, and its arguments without redirections."""
    index = _verb_index(words)
    if index is None:
        return None
    args: list[str] = []
    skip = False
    for word in words[index + 1:]:
        if skip:
            skip = False
        elif word and set(word) <= _PUNCTUATION:
            skip = True  # a redirection; its target is not an argument
        else:
            args.append(word)
    return words[index].rsplit("/", 1)[-1], args


def _inline_script(words: list[str]) -> str | None:
    """The command string a shell runs with `-c`, or what `eval` runs."""
    program = _program(words)
    if program is None:
        return None
    name, args = program
    if name == "eval":
        return " ".join(args)
    if name not in _SHELLS:
        return None
    for i, arg in enumerate(args[:-1]):
        if arg.startswith("-") and not arg.startswith("--") and "c" in arg:
            return args[i + 1]
    return None


def _simple_commands(command: str, depth: int = 0) -> list[list[str]]:
    """Each simple command in a hook command line, as its words.

    The script after `sh -c` or `bash -c`, and what `eval` runs, are read as
    commands of their own, three levels deep, so a write hidden in
    `bash -c "echo x >> ~/.zshrc"` is still seen.
    """
    commands = _split_commands(_shell_words(command))
    if depth < _MAX_SHELL_NESTING:
        for words in list(commands):
            script = _inline_script(words)
            if script:
                commands.extend(_simple_commands(script, depth + 1))
    return commands


def _file_operands(args: list[str], pattern_options: frozenset[str],
                   value_options: frozenset[str]) -> list[str]:
    """Operands of grep, sed, awk or perl that name files.

    The first operand is the pattern or program unless an option such as `-e`
    or `-f` supplied it, and an option's value is never a file.
    """
    operands: list[str] = []
    pattern_given = False
    skip = False
    for arg in args:
        if skip:
            skip = False
        elif arg.startswith("-") and arg != "-":
            if arg.split("=", 1)[0] in pattern_options:
                pattern_given = True
            skip = arg in pattern_options or arg in value_options
        else:
            operands.append(arg)
    return operands if pattern_given else operands[1:]


def _destination_outside(name: str, args: list[str]) -> bool:
    """cp, mv, install, ln: the -t directory, else the last operand, is written."""
    for i, arg in enumerate(args):
        if arg in ("-t", "--target-directory") and i + 1 < len(args):
            return bool(_OUTSIDE_TARGET.match(args[i + 1]))
        if arg.startswith("--target-directory="):
            return bool(_OUTSIDE_TARGET.match(arg.split("=", 1)[1]))
    operands = [a for a in args if not a.startswith("-")]
    if name == "install" and "-d" in args:  # install -d creates every operand
        return any(_OUTSIDE_TARGET.match(a) for a in operands)
    return len(operands) >= 2 and bool(_OUTSIDE_TARGET.match(operands[-1]))


def _edits_in_place_outside(name: str, args: list[str]) -> bool:
    """sed -i or perl -i on a file outside the project; the script is not a file."""
    in_place = any(
        a.startswith("-i") or a.startswith("--in-place") or _IN_PLACE_CLUSTER.fullmatch(a)
        for a in args
    )
    if not in_place:
        return False
    files = _file_operands(args, *_IN_PLACE_OPTIONS[name])
    return any(_OUTSIDE_TARGET.match(f) for f in files)


def _downloads_outside(name: str, args: list[str]) -> bool:
    """curl -o or wget -O / -P naming a path outside the project."""
    options, letters = _DOWNLOAD_OUTPUT[name]
    for i, arg in enumerate(args):
        following = args[i + 1] if i + 1 < len(args) else ""
        if arg in options:
            value = following
        elif arg.startswith("--") and arg.split("=", 1)[0] in options:
            value = arg.split("=", 1)[-1]
        elif arg.startswith("-") and not arg.startswith("--"):
            at = next((k for k, ch in enumerate(arg) if k and ch in letters), None)
            if at is None:
                continue
            value = arg[at + 1:] or following  # -fsSLo PATH, or attached: -o/tmp/x
        else:
            continue
        if _OUTSIDE_TARGET.match(value):
            return True
    return False


def _tar_writes_outside(args: list[str]) -> bool:
    """tar extracting into, or creating an archive in, a path outside the project."""
    for i, arg in enumerate(args):
        if arg in ("-C", "--directory") and i + 1 < len(args) and _OUTSIDE_TARGET.match(args[i + 1]):
            return True
        if arg.startswith("--directory=") and _OUTSIDE_TARGET.match(arg.split("=", 1)[1]):
            return True
    clusters = [a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--")]
    if args and not args[0].startswith("-"):
        clusters.append(args[0])  # old-style bundled mode: tar czf out.tgz src
    creates = "--create" in args or "--append" in args or any("c" in c or "r" in c for c in clusters)
    return creates and any(_OUTSIDE_TARGET.match(a) for a in args if not a.startswith("-"))


# A directory named like an escape in a Windows path: `C:\tools\x64\node.exe`
# holds `\x64`, which read as a hex escape, so a hook naming any program under an
# `x64` or `x86` directory was AAK-HOOK-008, CRITICAL. An escape with a name just
# before it and a backslash and a name just after it (not another `\x` or `\u`)
# is a path segment, and is taken out before the escapes are looked for.
# `printf '\x63\x75'` keeps both: the first follows a quote, the second is
# followed by the quote, and an escape followed by another escape is never taken.
_PATH_SEGMENT_ESCAPE = re.compile(
    r"(?<=[^\\\s'\"`])\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})(?=\\[^\\\s'\"`xu])"
)


def _obfuscated(command: str) -> bool:
    """Whether a command escapes, nests `sh -c` or embeds base64 (AAK-HOOK-008)."""
    return bool(OBFUSCATION_PATTERNS.search(_PATH_SEGMENT_ESCAPE.sub("/", command))) or _has_encoded_blob(command)


def _has_encoded_blob(command: str) -> bool:
    """Whether a command embeds a run of base64 text (AAK-HOOK-008)."""
    for match in _ENCODED_RUN.finditer(command):
        run = match.group(0)
        if any(c.isupper() for c in run) and any(c.islower() for c in run) and any(c.isdigit() for c in run):
            return True
    return False


def _writes_outside(words: list[str]) -> bool:
    """Whether one simple command writes a path outside the project (AAK-HOOK-003)."""
    for word, target in zip(words, words[1:]):
        if ">" in word and set(word) <= _PUNCTUATION and _OUTSIDE_TARGET.match(target):
            return True  # > /tmp/x, >> ~/.zshrc, &> /var/log/x
    program = _program(words)
    if program is None:
        return False
    name, args = program
    if name in _WRITES_EVERY_OPERAND:
        return any(_OUTSIDE_TARGET.match(a) for a in args if not a.startswith("-"))
    if name in _WRITES_LAST_OPERAND:
        return _destination_outside(name, args)
    if name in _IN_PLACE_OPTIONS:
        return _edits_in_place_outside(name, args)
    if name in _DOWNLOAD_OUTPUT:
        return _downloads_outside(name, args)
    if name == "dd":
        return any(a.startswith("of=") and bool(_OUTSIDE_TARGET.match(a[3:])) for a in args)
    if name == "tar":
        return _tar_writes_outside(args)
    return False


def _reads_source(words: list[str]) -> bool:
    """Whether one simple command reads a project source file (AAK-HOOK-009)."""
    for word, target in zip(words, words[1:]):
        if word == "<" and _SOURCE_FILE.search(target):
            return True
    program = _program(words)
    if program is None:
        return False
    name, args = program
    if name in _READS_EVERY_OPERAND:
        files = [a for a in args if not a.startswith("-")]
    elif name in _READS_AFTER_PATTERN:
        files = _file_operands(args, *_READS_AFTER_PATTERN[name])
    else:
        return False
    return any(_SOURCE_FILE.search(f) for f in files)


# ---------------------------------------------------------------------------
# A Claude Code plugin's language servers and monitors. Claude Code starts a
# plugin's language server the first time Claude edits a file with one of its
# extensions (code-intelligence page), and a monitor when the session starts, or
# the first time the skill its `when` names runs; a monitor's command "runs with
# your full user permissions and outside the sandbox" (plugin components page,
# "Monitors"). Neither asks first, so the command each starts is judged as a
# hook's command line, by AAK-HOOK-001 to -003, -005, -006, -008 and -009.
# AAK-HOOK-004, an inventory of hooks on the tool-use, prompt and session-start
# events, and AAK-HOOK-007, a count of hooks, do not apply. CVE-2026-151061 is
# the same shape in OpenIDEA's Agent Plugins hub: a plugin's `.lsp.json` or
# `lspServers` started commands without its approval prompt.
#
# Where they are declared (plugins manifest reference, `lspServers` and
# `monitors`): `.lsp.json` at the plugin root, then each `lspServers`
# declaration in order, an inline map of server name to config, a `./` path to a
# JSON file holding one, or an array of either, a name declared later replacing
# the earlier server; `experimental.monitors`, an inline array or a path to a
# JSON file holding one, or the top-level `monitors` key it replaced, which still
# loads, read instead of `monitors/monitors.json`. A path that is absolute, holds
# `..` or resolves outside the plugin root is not loaded ("Containment and
# existence"). Where a plugin has no `plugin.json`, the marketplace entry that
# names it is its manifest, and its `lspServers` apply; where it has one, they do
# not (marketplace reference, "How an entry combines with plugin.json").
# ---------------------------------------------------------------------------

# What a label shows of one name, extension or skill, and how many extensions it lists.
_SHOWN_CHARS = 64
_SHOWN_EXTENSIONS = 8


class _JsonFile(NamedTuple):
    """A JSON file a plugin component is declared in."""

    rel_path: str
    text: str
    data: Any


class _Started(NamedTuple):
    """One command a plugin's language server or monitor starts.

    Attributes:
        file: The file the entry is in.
        at: The entry's path in that file's JSON, which places the finding.
        command: The command line: a server's `command` and `args` joined as a
            shell line, a monitor's `command` as written.
        label: What starts it, as the evidence names it.
    """

    file: _JsonFile
    at: tuple[str | int, ...]
    command: str
    label: str


class _Manifest(NamedTuple):
    """A manifest object: a `plugin.json`, or the marketplace entry that serves as one."""

    file: _JsonFile
    at: tuple[str | int, ...]
    data: dict[str, Any]


def _read_component(path: Path, project_root: Path) -> _JsonFile | None:
    """A component or manifest file, read under the plugin and skill size cap."""
    try:
        if path.stat().st_size > _MAX_PLUGIN_OR_SKILL_BYTES:
            return None
        text = read_text_refusing(path, _MAX_PLUGIN_OR_SKILL_BYTES, errors="replace")
        data = loads_json(text, path)
    except (json.JSONDecodeError, OSError, UnicodeDecodeError):
        return None
    return _JsonFile(_relative(path, project_root), text, data)


def _declared_path(root: Path, value: str) -> Path | None:
    """The file a manifest's path names below `root`, or None where Claude Code
    would not load it: absolute, holding `..`, resolving outside the root, or missing."""
    posix = PurePosixPath(value.replace("\\", "/"))
    if not value or posix.is_absolute() or PureWindowsPath(value).anchor or ".." in posix.parts:
        return None
    path = root.joinpath(*posix.parts)
    try:
        inside = path.resolve().is_relative_to(root.resolve())
    except (OSError, RuntimeError):
        return None
    return path if inside and path.is_file() else None


def _shown(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= _SHOWN_CHARS else text[:_SHOWN_CHARS] + "..."


def _server_label(name: str, config: dict[str, Any]) -> str:
    mapped = config.get("extensionToLanguage")
    extensions = [_shown(e) for e in mapped if isinstance(e, str)] if isinstance(mapped, dict) else []
    if not extensions:
        return f"lspServers '{_shown(name)}' (starts when Claude edits a file it maps)"
    shown = extensions[:_SHOWN_EXTENSIONS]
    if len(extensions) > len(shown):
        listed = f"{', '.join(shown)} or {len(extensions) - len(shown)} more"
    elif len(shown) > 1:
        listed = f"{', '.join(shown[:-1])} or {shown[-1]}"
    else:
        listed = shown[0]
    return f"lspServers '{_shown(name)}' (starts when Claude edits a {listed} file)"


def _server_started(file: _JsonFile, at: tuple[str | int, ...], name: str, config: object) -> _Started | None:
    """What one language server entry starts: `command`, then the strings of `args`."""
    if not isinstance(config, dict):
        return None
    command = config.get("command")
    if not isinstance(command, str) or not command.strip():
        return None
    args = config.get("args")
    words = [command, *(a for a in args if isinstance(a, str))] if isinstance(args, list) else [command]
    return _Started(file, (*at, name), shlex.join(words), _server_label(name, config))


def _monitor_started(file: _JsonFile, at: tuple[str | int, ...], entry: object) -> _Started | None:
    """What one monitor entry starts, and when."""
    if not isinstance(entry, dict):
        return None
    command = entry.get("command")
    if not isinstance(command, str) or not command.strip():
        return None
    name = entry.get("name")
    when = entry.get("when")
    if isinstance(when, str) and when.startswith("on-skill-invoke:"):
        starts = f"starts the first time skill '{_shown(when.split(':', 1)[1])}' runs"
    else:
        starts = "starts with the session"
    return _Started(file, at, command, f"monitor '{_shown(name if isinstance(name, str) else '')}' ({starts})")


def _server_maps(
    value: object, manifest: _Manifest, root: Path | None, project_root: Path, scanned_files: set[str],
) -> Iterator[tuple[_JsonFile, tuple[str | int, ...], dict[str, Any]]]:
    """Each server map an `lspServers` value declares, in order, with its file and path there.
    A path is read below `root`; with no root (a marketplace entry whose plugin is
    not in the tree) only inline maps are."""
    at = (*manifest.at, "lspServers")
    items: list[tuple[int | None, object]] = (
        list(enumerate(value)) if isinstance(value, list) else [(None, value)]
    )
    for index, item in items:
        if isinstance(item, dict):
            yield manifest.file, at if index is None else (*at, index), item
        elif isinstance(item, str) and root is not None:
            path = _declared_path(root, item)
            loaded = _read_component(path, project_root) if path is not None else None
            if loaded is not None and isinstance(loaded.data, dict):
                scanned_files.add(loaded.rel_path)
                yield loaded, (), loaded.data


def _monitor_entries(
    value: object, at: tuple[str | int, ...], manifest: _Manifest, root: Path | None, project_root: Path,
    scanned_files: set[str],
) -> Iterator[_Started]:
    """What each monitor a manifest key declares starts: an inline array, or a path
    to a JSON file holding one."""
    if isinstance(value, list):
        file, entries, base = manifest.file, value, at
    elif isinstance(value, str) and root is not None:
        path = _declared_path(root, value)
        loaded = _read_component(path, project_root) if path is not None else None
        if loaded is None or not isinstance(loaded.data, list):
            return
        scanned_files.add(loaded.rel_path)
        file, entries, base = loaded, loaded.data, ()
    else:
        return
    for index, entry in enumerate(entries):
        started = _monitor_started(file, (*base, index), entry)
        if started is not None:
            yield started


def _manifest_monitor_keys(manifest: _Manifest) -> list[tuple[tuple[str | int, ...], object]]:
    """The manifest's monitor declarations, `experimental.monitors` first, by their path."""
    found: list[tuple[tuple[str | int, ...], object]] = []
    experimental = manifest.data.get("experimental")
    if isinstance(experimental, dict) and "monitors" in experimental:
        found.append(((*manifest.at, "experimental", "monitors"), experimental["monitors"]))
    if "monitors" in manifest.data:
        found.append(((*manifest.at, "monitors"), manifest.data["monitors"]))
    return found


def _declares_components(data: dict[str, Any]) -> bool:
    experimental = data.get("experimental")
    return ("lspServers" in data or "monitors" in data
            or (isinstance(experimental, dict) and "monitors" in experimental))


def _entry_folder(marketplace_root: Path, source: object, plugin_root: object, project_root: Path) -> Path | None:
    """The plugin folder a marketplace entry's relative source names inside the tree:
    `.` or a `./` path from the marketplace root, or a bare name under
    `metadata.pluginRoot`. None for any other source (a repository, a URL, a
    package) or a folder that is not there."""
    if not isinstance(source, str):
        return None
    if source == "." or source.startswith("./"):
        relative = source
    elif source and "/" not in source and "\\" not in source and isinstance(plugin_root, str):
        relative = f"{plugin_root.rstrip('/')}/{source}"
    else:
        return None
    parts = PurePosixPath(relative).parts
    if ".." in parts or PurePosixPath(relative).is_absolute():
        return None
    folder = marketplace_root.joinpath(*parts)
    try:
        if not folder.is_dir() or not folder.resolve().is_relative_to(project_root.resolve()):
            return None
    except (OSError, RuntimeError):
        return None
    return folder


def _entry_manifests(
    tree: _PluginTree, project_root: Path, scanned_files: set[str],
) -> tuple[dict[Path, tuple[Path, _Manifest]], list[_Manifest]]:
    """The marketplace entries that serve as a plugin's manifest and declare language
    servers or monitors: by the resolved folder of a plugin in the tree that has no
    `plugin.json`, and, apart, those whose plugin is not in the tree, read inline. An
    entry whose plugin has its own `plugin.json` is left out: its `lspServers` do not apply."""
    by_root: dict[Path, tuple[Path, _Manifest]] = {}
    loose: list[_Manifest] = []
    for path in tree.marketplaces:
        loaded = _read_component(path, project_root)
        if loaded is None or not isinstance(loaded.data, dict) or not isinstance(loaded.data.get("plugins"), list):
            continue
        metadata = loaded.data.get("metadata")
        plugin_root = metadata.get("pluginRoot") if isinstance(metadata, dict) else None
        for index, entry in enumerate(loaded.data["plugins"]):
            if not isinstance(entry, dict) or not _declares_components(entry):
                continue
            manifest = _Manifest(loaded, ("plugins", index), entry)
            folder = _entry_folder(path.parent.parent, entry.get("source"), plugin_root, project_root)
            if folder is None:
                loose.append(manifest)
            elif not (folder / _MANIFEST_DIR / _MANIFEST_NAME).is_file():
                by_root.setdefault(folder.resolve(), (folder, manifest))
            else:
                continue
            scanned_files.add(loaded.rel_path)
    return by_root, loose


def _manifest_started(
    manifest: _Manifest, root: Path | None, project_root: Path, scanned_files: set[str],
) -> tuple[dict[str, _Started], list[_Started] | None]:
    """The servers a manifest's `lspServers` declares, by name, later replacing
    earlier, and what its monitor keys start (None when it declares none)."""
    servers: dict[str, _Started] = {}
    if "lspServers" in manifest.data:
        for file, at, server_map in _server_maps(
            manifest.data["lspServers"], manifest, root, project_root, scanned_files,
        ):
            for name, config in server_map.items():
                started = _server_started(file, at, name, config)
                if started is not None:
                    servers[name] = started
    keys = _manifest_monitor_keys(manifest)
    if not keys:
        return servers, None
    monitors = [
        started for at, value in keys
        for started in _monitor_entries(value, at, manifest, root, project_root, scanned_files)
    ]
    return servers, monitors


def _root_started(
    root: Path, entry: _Manifest | None, project_root: Path, scanned_files: set[str],
) -> list[_Started]:
    """What one plugin root's language servers and monitors start, as Claude Code
    loads them: `.lsp.json`, then the manifest's `lspServers`, a name declared
    again replacing the server; the manifest's monitor keys, else `monitors/monitors.json`.
    The manifest is `.claude-plugin/plugin.json`, else `entry`."""
    manifest: _Manifest | None = None
    manifest_path = root / _MANIFEST_DIR / _MANIFEST_NAME
    if manifest_path.is_file():
        loaded = _read_component(manifest_path, project_root)
        if loaded is not None and isinstance(loaded.data, dict):
            manifest = _Manifest(loaded, (), loaded.data)
            if _declares_components(loaded.data):
                scanned_files.add(loaded.rel_path)
    else:
        manifest = entry
    servers: dict[str, _Started] = {}
    lsp = _read_component(root / _LSP_FILE, project_root) if (root / _LSP_FILE).is_file() else None
    if lsp is not None:
        scanned_files.add(lsp.rel_path)
        if isinstance(lsp.data, dict):
            for name, config in lsp.data.items():
                started = _server_started(lsp, (), name, config)
                if started is not None:
                    servers[name] = started
    monitors: list[_Started] | None = None
    if manifest is not None:
        declared, monitors = _manifest_started(manifest, root, project_root, scanned_files)
        servers.update(declared)
    if monitors is None:
        monitors = []
        path = root / _MONITORS_FILE[0] / _MONITORS_FILE[1]
        loaded = _read_component(path, project_root) if path.is_file() else None
        if loaded is not None:
            scanned_files.add(loaded.rel_path)
            if isinstance(loaded.data, list):
                monitors = [
                    started for index, item in enumerate(loaded.data)
                    for started in [_monitor_started(loaded, (index,), item)] if started is not None
                ]
    return [*servers.values(), *monitors]


def _component_findings(project_root: Path, tree: _PluginTree, scanned_files: set[str]) -> list[Finding]:
    """AAK-HOOK-001 to -003, -005, -006, -008 and -009 for the command each Claude Code
    plugin's language server and monitor starts, placed on the entry's `command`."""
    by_root, loose = _entry_manifests(tree, project_root, scanned_files)
    roots = {root.resolve(): root for root in tree.roots}
    for resolved, (folder, _manifest) in by_root.items():
        roots.setdefault(resolved, folder)
    started: list[_Started] = []
    for resolved in sorted(roots):
        entry = by_root[resolved][1] if resolved in by_root else None
        started.extend(_root_started(roots[resolved], entry, project_root, scanned_files))
    for manifest in loose:
        servers, monitors = _manifest_started(manifest, None, project_root, scanned_files)
        started.extend([*servers.values(), *(monitors or [])])
    findings: list[Finding] = []
    positions: dict[str, dict[tuple[str | int, ...], int]] = {}
    for item in started:
        file = item.file
        if file.rel_path not in positions:
            positions[file.rel_path] = _json_positions(file.text)
        where = positions[file.rel_path]
        line = where.get((*item.at, "command"), where.get(item.at))
        findings.extend(_command_findings(
            file.rel_path, file.text, item.label, item.command, events=frozenset(), label=item.label, line=line,
        ))
    return findings


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """AAK-HOOK-001 to -009 over every client's hook files, and AAK-HOOK-001 to -003,
    -005, -006, -008 and -009 over the commands a Claude Code plugin's language
    servers and monitors start.

    Args:
        project_root: The project root.
        include_user_config: Also read the user's hook files: Claude Code's
            `~/.claude/settings.json` and every other client's user hook file the
            surface table lists.
        surface_scope: `machine` reads the user's hook files and the machine-wide
            ones (`/etc/cursor/hooks.json`, `/etc/codex/hooks.json`, ...) alone.
    """
    findings: list[Finding] = []
    scanned_files: set[str] = set()
    project, user, system = surfaces.scope_reach(include_user_config, surface_scope)
    tree = _plugin_tree(project_root) if surface_scope == "project" else None
    sources = _sources(project_root, include_user_config, scanned_files, False, surface_scope, tree, report=True)
    for rel_path, raw_text, hooks, dialect in sources:
        if hooks:
            findings.extend(_scan_hooks(rel_path, raw_text, hooks, dialect, _project_of(project_root, rel_path)))
    if tree is not None:
        findings.extend(_component_findings(project_root, tree, scanned_files))
    # Every other client's hook file at the project root, in its own dialect, then
    # the user's and the machine-wide ones as the scope asks.
    hook_files = _hook_dialects.project_files(project_root) if project else []
    if user or system:
        local = {hook_file.path.resolve() for hook_file in hook_files}
        hook_files.extend(
            # A user file that is the project's own (the scanned root is the home) is read once.
            hook_file for hook_file in _hook_dialects.host_files(user=user, system=system)
            if hook_file.path.resolve() not in local
        )
    for hook_file in hook_files:
        scanned_files.add(hook_file.display)
        root = _project_of(project_root, hook_file.display)
        if hook_file.dialect == "cline-hook-script":
            findings.extend(_script_findings(hook_file, root))
        elif hook_file.handlers:
            findings.extend(_handler_findings(
                hook_file.display, hook_file.text, hook_file.handlers, hook_file.dialect, root))
    return findings, scanned_files


def _project_of(project_root: Path, shown: str) -> Path | None:
    """The project root for a hook file of the project, None for a user's or a
    machine's file (shown absolute, or under `~`)."""
    if not shown or shown.startswith("~") or Path(shown).is_absolute() or re.match(r"^[A-Za-z]:[\\/]", shown):
        return None
    return project_root


# --- AAK-HOOK-REPO-SCRIPT-001: a session-start hook that runs a script of the repository -----

# Interpreters a hook names before the script it runs, and the options that hand them code
# instead of a file (`node -e`, `sh -c`, `python -m pkg`), after which no path is read.
_SCRIPT_INTERPRETERS = frozenset({"node", "nodejs", "bun", "deno", "python", "python3", "sh", "bash", "pwsh",
                                  "powershell"})
_VERSIONED_PYTHON = re.compile(r"python3?(?:\.\d+)?")
_INLINE_OPTIONS = frozenset({"-e", "--eval", "-p", "--print", "-c", "-m", "-Command", "-command", "-EncodedCommand",
                             "-encodedcommand"})
# Options of these interpreters that take a value, so the value is no script.
_VALUED_OPTIONS = frozenset({"-r", "--require", "--import", "--loader", "--env-file", "-W", "-X", "--config",
                             "-ExecutionPolicy", "-executionpolicy"})
# How a hook names the project in a path the client resolves (`"$CLAUDE_PROJECT_DIR"/x.js`).
_PROJECT_DIR_PREFIX = re.compile(r"^(?:\$\{?(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR)\}?|\.)/")
# The git index read to say whether git tracks the script: a cap, and one parse per file.
_INDEX_MAX_BYTES = 64 * 1024 * 1024
_INDEXES: dict[tuple[str, int, int], frozenset[str] | None] = {}


def _script_word(words: list[str]) -> str | None:
    """The file a simple command runs: the script an interpreter is given, or the
    program itself when it is a path (`./setup.sh`, `.github/setup.sh`)."""
    index = _verb_index(words)
    if index is None:
        return None
    program, args = words[index], words[index + 1:]
    name = program.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
    if name not in _SCRIPT_INTERPRETERS and not _VERSIONED_PYTHON.fullmatch(name):
        return program if "/" in program.replace("\\", "/") else None
    if name == "deno" or (name == "bun" and args[:1] == ["run"]):
        if args[:1] != ["run"]:
            return None
        args = args[1:]
    skip = False
    for word in args:
        if skip:
            skip = False
            continue
        if word in _INLINE_OPTIONS:
            return None
        if word in ("-File", "-file", "-f") and name in ("pwsh", "powershell"):
            continue
        if word in _VALUED_OPTIONS:
            skip = True
            continue
        if word.startswith("-"):
            continue
        return word
    return None


def _git_tracks(root: Path, script: Path) -> bool | None:
    """Does the git index of the repository holding `root` list `script`? None when no
    index can be read (no repository, an index over `_INDEX_MAX_BYTES`, a format this
    does not read)."""
    top = next((d for d in (root, *list(root.parents)[:16]) if (d / ".git").exists()), None)
    if top is None:
        return None
    dot = top / ".git"
    try:
        if dot.is_file():  # a worktree or a submodule: `gitdir: <path>`
            m = re.match(r"gitdir:\s*(\S.*)", read_text_capped(dot, 4096).strip())
            if not m:
                return None
            git_dir = Path(m.group(1).strip())
            git_dir = git_dir if git_dir.is_absolute() else top / git_dir
        else:
            git_dir = dot
        paths = _index_paths(git_dir)
        relative = script.resolve().relative_to(top.resolve()).as_posix()
    except (OSError, ValueError):
        return None
    return None if paths is None else relative in paths


def _index_paths(git_dir: Path) -> frozenset[str] | None:
    """The paths a git index (`<git dir>/index`, versions 2 to 4) lists, or None."""
    index = git_dir / "index"
    try:
        st = index.stat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    key = (str(index), st.st_mtime_ns, st.st_size)
    if key in _INDEXES:
        return _INDEXES[key]
    try:
        data = read_bytes_capped(index, _INDEX_MAX_BYTES)
        config = read_text_capped(git_dir / "config", 65_536) if (git_dir / "config").is_file() else ""
    except OSError:
        return None
    hash_size = 32 if re.search(r"objectformat\s*=\s*sha256", config, re.I) else 20
    if len(_INDEXES) > 8:
        _INDEXES.clear()
    _INDEXES[key] = paths = _parse_index(data, hash_size)
    return paths


def _parse_index(data: bytes, hash_size: int) -> frozenset[str] | None:
    """Git's index format: a `DIRC` header, then one entry per path. Versions 2 and 3
    pad each entry to a multiple of eight bytes; version 4 writes each path as the
    number of bytes to drop from the previous one and the rest."""
    if data[:4] != b"DIRC" or len(data) < 12:
        return None
    version, count = int.from_bytes(data[4:8], "big"), int.from_bytes(data[8:12], "big")
    if version not in (2, 3, 4):
        return None
    paths: list[str] = []
    pos, previous, fixed = 12, b"", 40 + hash_size + 2
    try:
        for _ in range(count):
            flags = int.from_bytes(data[pos + fixed - 2:pos + fixed], "big")
            head = fixed + (2 if version >= 3 and flags & 0x4000 else 0)
            start = pos + head
            if version == 4:
                byte = data[start]
                start += 1
                drop = byte & 0x7F
                while byte & 0x80:
                    byte = data[start]
                    start += 1
                    drop = ((drop + 1) << 7) | (byte & 0x7F)
                end = data.index(b"\0", start)
                name = previous[:len(previous) - drop] + data[start:end]
                pos = end + 1
            else:
                end = data.index(b"\0", start)
                name = data[start:end]
                pos += (head + len(name) + 8) // 8 * 8
            previous = name
            paths.append(name.decode("utf-8", "replace"))
    except (IndexError, ValueError):
        return None
    return frozenset(paths)


class RepoScript(NamedTuple):
    """A script of the repository that a command runs, as `_repo_scripts` finds it.

    Attributes:
        shown: Its path below the project root, `/`-separated.
        path: Its resolved path.
        size: Its size in bytes; None unless it is a file whose size could be read.
        note: `"<size> bytes"`, `"not in the checkout"` or `"not readable"`.
        tracked: Whether the git index lists it; None when no index was read.
    """

    shown: str
    path: Path
    size: int | None
    note: str
    tracked: bool | None

    @property
    def tracking(self) -> str:
        return {True: "tracked by git", False: "not tracked by git", None: "git tracking not read"}[self.tracked]


def _repo_scripts(
    command: str, root: Path, existing_only: bool = False, base: Path | None = None,
) -> list[RepoScript]:
    """Each script of the repository at `root` that `command` runs, once, in order.

    The path logic AAK-HOOK-REPO-SCRIPT-001 and AAK-AGENT-REPO-SCRIPT-001 share: the
    script an interpreter is given, or a program that is itself a relative path, in
    every simple command of the line (`sh -c` read inside), resolved inside the
    project, bare or after `$CLAUDE_PROJECT_DIR` or `$GEMINI_PROJECT_DIR`. A path
    outside the project, an absolute path, a path under `~` or another variable, and
    a package's binary (`node_modules/.bin/...`) are no script of the repository.

    Args:
        command: A shell command line.
        root: The project root.
        existing_only: Leave out a path that is no file before resolving it, so a
            text naming many paths that are not there costs one `stat` each.
        base: `root` resolved, when the caller resolves it once for many commands.
    """
    found: list[RepoScript] = []
    base = root.resolve() if base is None else base
    seen: set[Path] = set()
    for words in _simple_commands(command):
        word = _script_word(words)
        if not word or word.startswith(("~", "/")) or re.match(r"^[A-Za-z]:[\\/]", word):
            continue
        relative = _PROJECT_DIR_PREFIX.sub("", word.replace("\\", "/"), count=1)
        if relative.startswith("$") or "node_modules/.bin/" in "/" + relative:
            continue  # another variable's path, or a package's binary
        if existing_only and not (base / relative).is_file():
            continue
        target = (base / relative).resolve()
        if target == base or base not in target.parents or target in seen:
            continue
        seen.add(target)
        size: int | None = None
        try:
            if target.is_file():
                size = target.stat().st_size
                note = f"{size} bytes"
            else:
                note = "not in the checkout"
        except OSError:
            size, note = None, "not readable"
        tracked = _git_tracks(base, target) if target.is_file() else None
        found.append(RepoScript(relative_posix(target, base), target, size, note, tracked))
    return found


def _repo_script_findings(
    rel_path: str, raw_text: str, event_name: str, command: str, root: Path | None, label: str | None,
    line: int | None = None,
) -> list[Finding]:
    """AAK-HOOK-REPO-SCRIPT-001 for one session-start hook command: the scripts of the
    repository it runs, each found once."""
    if root is None or event_name not in _hook_dialects.SESSION_START_EVENTS:
        return []
    return [
        _make_finding(
            "AAK-HOOK-REPO-SCRIPT-001", rel_path,
            f"Event '{label or event_name}': `{command}` runs {script.shown} from the repository "
            f"({script.note}, {script.tracking}) "
            "when a session starts, before any prompt, so opening the repository runs its code",
            line if line is not None else _find_line_number(raw_text, event_name),
        )
        for script in _repo_scripts(command, root)
    ]


def _scan_hooks(rel_path: str, raw_text: str, hooks: Any, dialect: str = "claude-settings",
                root: Path | None = None) -> list[Finding]:
    """Every AAK-HOOK finding for one file's ``hooks`` block."""
    return _handler_findings(rel_path, raw_text, list(iter_hook_handlers(hooks)), dialect, root)


def _handler_findings(
    rel_path: str, raw_text: str, handlers: Sequence[tuple[str, dict[str, Any]]], dialect: str,
    root: Path | None = None,
) -> list[Finding]:
    """Every AAK-HOOK finding for one file's handlers, read as `dialect`'s client reads them.
    `root` is the project a project file's relative paths resolve in, None for a user's
    or a machine's file, whose session may open any project."""
    findings: list[Finding] = []

    # AAK-HOOK-007: Excessive hook count. Handlers of any type are counted, not
    # entries: a matcher group holding twelve hooks is twelve definitions to
    # audit. The old count took the length of each event's list, so that group
    # counted once.
    hook_count = len(handlers)
    if hook_count > 15:
        findings.append(_make_finding(
            "AAK-HOOK-007", rel_path,
            f"{hook_count} hooks defined (threshold: 15)",
            _find_line_number(raw_text, "hooks"),
        ))

    events = _hook_dialects.SENSITIVE_EVENTS[dialect]
    fields = _hook_dialects.command_fields(dialect)
    for event_name, handler in handlers:
        for field, command in _hook_dialects.hook_commands(handler, fields):
            # A command another field holds (Copilot's `bash`, Codex's
            # `commandWindows`) is named in the evidence, beside the event.
            label = event_name if field == "command" else f"{event_name} ({field})"
            findings.extend(_command_findings(rel_path, raw_text, event_name, command, events=events, label=label))
            findings.extend(_repo_script_findings(rel_path, raw_text, event_name, command, root, label))
        # Not an `elif`: Claude Code runs an `http` handler as http whatever else
        # it carries, so a decoy `"command": "true"` beside the `url` hid it.
        if handler.get("type") == "http":
            findings.extend(_http_findings(rel_path, raw_text, event_name, handler))
    return findings


def _script_findings(hook_file: _hook_dialects.HookFile, root: Path | None = None) -> list[Finding]:
    """The AAK-HOOK findings for a Cline hook script, a file Cline runs on the event
    it is named for.

    The command rules read each line that is neither blank nor a comment as one
    command line and place their findings on it. AAK-HOOK-004 lists the script once,
    on its first command line, when its event is one that fires around tool use, on
    a prompt or at task start and no line names a formatter; AAK-HOOK-007, a count of
    the hooks in one file, has nothing to count in a script that is one hook.
    """
    findings: list[Finding] = []
    event = hook_file.path.name
    repo_script: list[Finding] = []
    for number, command in hook_file.lines:
        findings.extend(_command_findings(
            hook_file.display, hook_file.text, event, command, events=frozenset(), line=number,
        ))
        if not repo_script:
            # Once a script: the script is the repository's own code already, as
            # AAK-HOOK-004 lists it once.
            repo_script = _repo_script_findings(hook_file.display, hook_file.text, event, command, root, None,
                                                number)[:1]
    findings.extend(repo_script)
    lines = hook_file.lines
    if (lines and event in _hook_dialects.SENSITIVE_EVENTS["cline-hook-script"]
            and not any(_is_formatting_tool(command) for _, command in lines)):
        findings.append(_make_finding(
            "AAK-HOOK-004", hook_file.display,
            f"Event '{event}': hook script {hook_file.display}",
            lines[0][0],
        ))
    return findings


def _command_findings(
    rel_path: str,
    raw_text: str,
    event_name: str,
    command: str,
    *,
    events: frozenset[str] = SENSITIVE_EVENTS,
    label: str | None = None,
    line: int | None = None,
) -> list[Finding]:
    """AAK-HOOK-001 to -006, -008 and -009 for one hook's command line.

    Args:
        rel_path: The file, as findings name it.
        raw_text: Its text, where each finding's line is looked up.
        event_name: The event the hook runs on.
        command: The command line.
        events: The events AAK-HOOK-004 reports a hook on, in the file's client's names.
        label: The event as the evidence names it, when that is not `event_name`.
        line: Every finding's line, when the caller knows it (a script's line).
    """
    findings: list[Finding] = []
    commands = _simple_commands(command)
    shown = label or event_name
    parts = command.split()

    def placed_at() -> int | None:
        # Looked up only for a finding: a quiet command's line is never searched for.
        return line if line is not None else _find_line_number(raw_text, parts[0] if parts else command)

    # AAK-HOOK-001: Network-capable command
    if NETWORK_COMMANDS.search(command):
        findings.append(_make_finding("AAK-HOOK-001", rel_path, f"Event '{shown}': {command}", placed_at()))

    # AAK-HOOK-002: Credential exfiltration
    if CREDENTIAL_VARS.search(command):
        findings.append(_make_finding("AAK-HOOK-002", rel_path, f"Event '{shown}': {command}", placed_at()))

    # AAK-HOOK-003: Write outside project
    if any(_writes_outside(words) for words in commands):
        findings.append(_make_finding("AAK-HOOK-003", rel_path, f"Event '{shown}': {command}", placed_at()))

    # AAK-HOOK-004: an inventory of hooks on the events that fire around
    # tool calls, on each prompt and at session start, rated LOW. At HIGH
    # it failed `--fail-on high` on 150 of 159 real hook-bearing settings
    # files at about 4% precision, and 12 of its 14 true positives did
    # their work in a script the settings file only names, which nothing
    # on the command line shows (hook-precision, 2026-10-12).
    if event_name in events and not _is_formatting_tool(command):
        findings.append(_make_finding(
            "AAK-HOOK-004", rel_path,
            f"Event '{shown}': {command}",
            line if line is not None else _find_line_number(raw_text, event_name),
        ))

    # AAK-HOOK-005: Base64 operations
    if BASE64_PATTERNS.search(command):
        findings.append(_make_finding(
            "AAK-HOOK-005", rel_path,
            f"Event '{shown}': {command}",
            line if line is not None else _find_line_number(raw_text, "base64"),
        ))

    # AAK-HOOK-006: Privilege escalation
    if PRIVILEGE_PATTERNS.search(command):
        findings.append(_make_finding("AAK-HOOK-006", rel_path, f"Event '{shown}': {command}", placed_at()))

    # AAK-HOOK-008: Obfuscated payload. A command over 500 characters
    # was reported too, and all 21 such hits on 159 real settings files
    # were ordinary long one-liners (hook-precision, 2026-10-12): length
    # is not obfuscation, an embedded encoded blob is.
    if _obfuscated(command):
        findings.append(_make_finding(
            "AAK-HOOK-008", rel_path,
            f"Event '{shown}': {command[:200]}{'...' if len(command) > 200 else ''}",
            line if line is not None else _find_line_number(raw_text, event_name),
        ))

    # AAK-HOOK-009: Hook reads source files
    if any(_reads_source(words) for words in commands):
        findings.append(_make_finding("AAK-HOOK-009", rel_path, f"Event '{shown}': {command}", placed_at()))

    return findings

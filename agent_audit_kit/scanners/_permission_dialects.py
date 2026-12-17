"""Every client's approval settings, read into the arms `agent_permissions` judges.

AAK-PERM-AUTOAPPROVE-001 and -002 started with VS Code's keys. Each other client
writes its own: OpenCode a `permissions` list of `{action, resource, effect}`
rules (and the older `permission` object), Cursor `permissions.json` allowlists
and the legacy CLI's `permissions.allow` tokens, Kiro, Roo Code and Cline a tool
list on each MCP server, Gemini CLI a server's `trust`, `tools.allowed` and
`general.defaultApprovalMode`, Zed `agent.tool_permissions`, Amp
`amp.dangerouslyAllowAll`, and GitHub Copilot's user settings
`defaultPermissionMode` and `allowedUrls`. A function per dialect reads a parsed
file into `Arm`s, each one finding before its severity and line: 001 for an
approval of every tool call, of shell commands, or of a program that runs
anything it is handed; 002 for named commands, tools, edits and fetches.

What each client honours from which file (a key Zed or Amp ignores in a
project, one only an older release reads) is `surfaces.KEY_LOADED`, which
`agent_permissions` applies; nothing here decides a severity. Each key was read
on the client's own page on 2026-12-06 (`tests/fixtures/agent-permissions/README.md`).
"""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from typing import Any, Callable

from agent_audit_kit.scanners import _mcp_dialects

ALL_RULE = "AAK-PERM-AUTOAPPROVE-001"
NAMED_RULE = "AAK-PERM-AUTOAPPROVE-002"

#: The bodies of a `/regex/` rule (or a Zed pattern) that matches every command line.
MATCH_ALL = frozenset({
    "", ".*", "^.*", ".*$", "^.*$", ".+", "^.+", ".+$", "^.+$", "[\\s\\S]*", "[\\s\\S]+", "^[\\s\\S]*",
    "^[\\s\\S]*$", "[\\S\\s]*", "^",
})
#: Programs that run anything they are handed: shells, interpreters, runners that
#: fetch a package and run it, downloaders and deleters. A rule naming one with
#: only options after it approves whatever comes next.
RUNS_ANYTHING = frozenset({
    "bash", "sh", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd", "python", "python3", "py", "node",
    "deno", "bun", "perl", "ruby", "php", "npx", "bunx", "pnpx", "uvx", "curl", "wget", "iwr", "irm",
    "invoke-webrequest", "invoke-restmethod", "invoke-expression", "iex", "rm", "rmdir", "del", "remove-item",
    "sudo", "eval", "xargs", "env",
})
#: Programs whose documented options start another program, so an approval of the
#: program with only options or a wildcard after it approves whatever that program runs,
#: as an approval of `bash` does. Each option as its manual gives it (read 2026-12-17):
#: - GNU tar (gnu.org/software/tar/manual, Option Summary): `--to-command=command`, "pipe
#:   extracted files to the standard input of command"; `--checkpoint-action=exec=command`,
#:   "Execute the given command."; `-I`, `--use-compress-program=prog`, "access the archive
#:   through prog"; `--rsh-command=cmd`, "use cmd to communicate with remote devices";
#:   `-F`, `--info-script`, `--new-volume-script=command`, "command is run at the end of
#:   each tape". Kiro CLI's permissions page names the first and third as options that
#:   need approval even when `tar` is trusted (CVE-2026-152905, fixed in 2.18.1).
#: - find (macOS find(1); GNU findutils the same): `-exec utility`, "True if the program
#:   named utility returns a zero value"; `-execdir`, `-ok` and `-okdir`, the same with a
#:   directory change or a prompt.
#: - rsync (rsync.1, download.samba.org): `-e`, `--rsh=COMMAND`, "an alternative remote
#:   shell program"; `--rsync-path=PROGRAM`, "what program is to be run on the remote
#:   machine", run "with the help of a shell".
#: - zip (Info-ZIP zip(1)): `-TT cmd`, `--unzip-command cmd`, "Use command cmd instead of
#:   'unzip -tqq' to test an archive".
RUNS_VIA_OPTION: dict[str, str] = {
    "tar": "tar --to-command",
    "find": "find -exec",
    "rsync": "rsync -e",
    "zip": "zip -TT",
}
#: Tool names that run a shell command, as clients and MCP servers name them; with
#: the programs above, a tool approved by one of these names runs any command.
SHELL_TOOLS = RUNS_ANYTHING | frozenset({
    "shell", "exec", "execute", "execute_command", "run_command", "run_terminal_cmd", "run_shell_command",
    "terminal",
})
#: How many entries a finding's evidence lists, and how much of each.
LISTED = 5
SHOWN = 100


@dataclasses.dataclass(frozen=True)
class Arm:
    """One finding before its severity and line.

    Attributes:
        rule: AAK-PERM-AUTOAPPROVE-001 or -002.
        key: The key as `surfaces.KEY_LOADED` names it (a placeholder part left out).
        effect: What the setting approves, for the evidence.
        entry: The entry whose line places the finding; None for the key's own line.
        shown: The key as the evidence names it, when that is not `key`.
        place: The key's path as the file writes it, searched for in order.
        group: A server's or agent's name: the finding is placed on `place[-1]`
            after that name, below `place[0]`, all such arms of a file in one pass.
        flag: The setting as JSON text, which AAK-AGENT-TRUST-003's pattern may match.
    """

    rule: str
    key: str
    effect: str
    entry: str | None = None
    shown: str = ""
    place: tuple[str, ...] = ()
    group: str | None = None
    flag: str = ""


def setting(settings: dict[str, Any], key: str) -> Any:
    """A setting's value, written dotted as VS Code and Amp write it or as nested objects."""
    if key in settings:
        return settings[key]
    node: Any = settings
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def runs_anything(rule: str) -> bool:
    """Whether a command rule approves every command, or a program that runs anything
    with only options after it (`bash`, `python3 -c`, `rm -rf`, `npx -y`)."""
    regex = re.fullmatch(r"/(.*)/[dgimsuvy]*", rule, re.DOTALL)
    if regex is not None:
        return regex.group(1) in MATCH_ALL
    words = rule.split()
    if not words:
        return True  # an empty prefix starts every command
    program = _program(words[0])
    return (program in RUNS_ANYTHING or program in RUNS_VIA_OPTION) and all(
        word.startswith(("-", "/")) for word in words[1:]
    )


def _program(word: str) -> str:
    """A command's first word as a program name: its last path part, lower case, no `.exe`."""
    program = re.split(r"[\\/]", word)[-1].lower()
    return program[:-4] if program.endswith(".exe") else program


def runs_any_command(entries: list[str]) -> str:
    """The evidence clause for approvals that run anything, naming the option that does
    it for a program that starts another one (`tar --to-command`)."""
    options = []
    for entry in entries:
        head = re.split(r"[\s:(]", entry.strip().lstrip("^/").strip(), maxsplit=1)[0]
        head = re.sub(r"(?:\.[*+]|\*)+$", "", head)  # a regex's or glob's wildcard after the name
        option = RUNS_VIA_OPTION.get(_program(head))
        if option and option not in options:
            options.append(option)
    if not options:
        return "which runs any command"
    named = [f"`{option}`" for option in options]
    if len(named) == 1:
        return f"which runs any command ({named[0]} starts another program)"
    return f"which runs any command ({', '.join(named[:-1])} and {named[-1]} each start another program)"


def _glob_tail(rule: str) -> str:
    """A command pattern without a trailing wildcard (`bash *` is `bash`), as a prefix reads it."""
    stripped = rule.rstrip()
    while stripped.endswith("*"):
        stripped = stripped[:-1].rstrip()
    return stripped


def shell_tool(name: str) -> bool:
    return name.strip().lower() in SHELL_TOOLS


def listed(entries: list[str]) -> str:
    shown = ", ".join(json.dumps(entry[:SHOWN]) for entry in entries[:LISTED])
    return shown + (f" and {len(entries) - LISTED} more" if len(entries) > LISTED else "")


def _strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _split(entries: list[str], anything: Callable[[str], bool]) -> tuple[list[str], list[str]]:
    return [e for e in entries if anything(e)], [e for e in entries if not anything(e)]


# ---- Tool lists on each MCP server: Kiro, Roo Code, Cline ---------------------------------

#: The key each client keeps a server's approved tools under.
SERVER_LIST_KEYS = {"kiro": "autoApprove", "roo-code": "alwaysAllow", "cline": "autoApprove"}
#: Clients whose pages document `*` in that list as every tool; to the others it names no tool.
_SERVER_WILDCARD = frozenset({"kiro"})


def _server_list_arms(data: object, path: Path, client: str) -> list[Arm]:
    """Each server's approved tools: every tool or a shell tool is 001, other names 002.
    A server set `disabled: true` starts no tools and is not judged."""
    key = SERVER_LIST_KEYS[client]
    arms: list[Arm] = []
    for smap in _mcp_dialects.server_maps(data, path, "mcp-json"):
        for name, server in smap.servers.items():
            if not isinstance(server, dict) or server.get("disabled") is True:
                continue
            tools = list(dict.fromkeys(_strings(server.get(key))))
            every = "*" in tools and client in _SERVER_WILDCARD
            shells, named = _split([tool for tool in tools if tool != "*"], shell_tool)
            of = f"of the server {json.dumps(name)} without asking"
            if every:
                found = [(ALL_RULE, f"approves every tool {of}")]
            else:
                found = [(ALL_RULE, f"approves {listed(shells)} {of}, a tool that runs any command")] if shells else []
                found += [(NAMED_RULE, f"approves {listed(named)} {of}")] if named else []
            arms += [Arm(rule, key, effect, shown=f"{smap.key}.{name}.{key}", place=(smap.key, key), group=name)
                     for rule, effect in found]
    return arms


# ---- Gemini CLI ---------------------------------------------------------------------------

_GEMINI_SHELL = re.compile(r"run_shell_command(?:\((.*)\))?", re.DOTALL)


def _gemini_shell_anything(entry: str) -> bool:
    match = _GEMINI_SHELL.fullmatch(entry.strip())
    return match is not None and (match.group(1) is None or runs_anything(_glob_tail(match.group(1))))


def _gemini_arms(data: dict[str, Any], path: Path) -> list[Arm]:
    """A server's `trust` (every call of that server), `tools.allowed` (a bare
    `run_shell_command` is every command) and `general.defaultApprovalMode`
    `auto_edit` (edits). `yolo` is not a value Gemini CLI takes from a file."""
    arms: list[Arm] = []
    for smap in _mcp_dialects.server_maps(data, path, "gemini-settings"):
        for name, server in smap.servers.items():
            if isinstance(server, dict) and server.get("trust") is True:
                arms.append(Arm(
                    ALL_RULE, "mcpServers.trust",
                    f"trusts the server {json.dumps(name)}, so none of its tool calls asks first",
                    shown=f"{smap.key}.{name}.trust", place=(smap.key, "trust"), group=name,
                    flag=json.dumps({"trust": True}),
                ))
    allowed = list(dict.fromkeys(_strings(setting(data, "tools.allowed"))))
    shells, named = _split(allowed, _gemini_shell_anything)
    if shells:
        arms.append(Arm(ALL_RULE, "tools.allowed", f"approves {listed(shells)} without asking, {runs_any_command(shells)}",
                        shells[0], place=("tools", "allowed")))
    if named:
        arms.append(Arm(NAMED_RULE, "tools.allowed", f"approves {listed(named)} without asking", named[0],
                        place=("tools", "allowed")))
    if setting(data, "general.defaultApprovalMode") == "auto_edit":
        arms.append(Arm(NAMED_RULE, "general.defaultApprovalMode", "approves file edits without asking",
                        place=("general", "defaultApprovalMode")))
    return arms


# ---- OpenCode -----------------------------------------------------------------------------

_OPENCODE_SHELL = frozenset({"shell", "bash", "execute"})
_OPENCODE_NAMED = frozenset({"edit", "write", "patch", "webfetch", "websearch"})
_OPENCODE_OWN = frozenset({
    "read", "glob", "grep", "list", "subagent", "task", "skill", "question", "lsp", "todowrite", "todoread",
    "external_directory", "doom_loop", "generate_image",
})
_WIDE = frozenset({"*", "**", ""})


def _opencode_kind(action: str, resource: str) -> str | None:
    """`all` (001), `named` (002) or None for an allowed (action, resource) pair."""
    if action == "*":
        return "all" if resource in _WIDE else "named"
    if action in _OPENCODE_SHELL:
        return "all" if resource in _WIDE or runs_anything(_glob_tail(resource)) else "named"
    if action in _OPENCODE_NAMED:
        return "named"
    if action in _OPENCODE_OWN or action.startswith("opencode_") or "_" not in action:
        return None
    # `<server>_<tool>`: an MCP tool, a shell when the tool's name is one.
    return "all" if any(shell_tool(action[i + 1:]) for i, ch in enumerate(action) if ch == "_") else "named"


def _opencode_rules(rules: object) -> tuple[list[str], list[str]]:
    """The allowed `(action resource)` pairs of a `permissions` list that no later rule
    for the same action, or for every action, on every resource asks or denies: the
    last matching rule wins."""
    closed: set[str] = set()
    found: list[tuple[str, str]] = []
    for rule in reversed(rules if isinstance(rules, list) else []):
        if not isinstance(rule, dict) or not isinstance(rule.get("action"), str):
            continue
        action, resource, effect = rule["action"], rule.get("resource", "*"), rule.get("effect")
        if not isinstance(resource, str):
            continue
        if effect in ("ask", "deny"):
            if resource in _WIDE:
                closed.add(action)
            continue
        if effect != "allow" or "*" in closed or action in closed:
            continue
        kind = _opencode_kind(action, resource)
        if kind is not None:
            found.append((kind, f"{action} {resource}".strip()))
    found.reverse()
    return [desc for kind, desc in found if kind == "all"], [desc for kind, desc in found if kind == "named"]


def _opencode_legacy(permission: object) -> tuple[list[str], list[str]]:
    """The older `permission`: `"allow"` for every tool, or an action's `"allow"` or a
    pattern map (`bash: {"git *": "allow"}`)."""
    if permission == "allow":
        return ["*"], []
    if not isinstance(permission, dict):
        return [], []
    every: list[str] = []
    named: list[str] = []
    for action, value in permission.items():
        if not isinstance(action, str):
            continue
        patterns = value if isinstance(value, dict) else {"*": value}
        for pattern, effect in patterns.items():
            kind = _opencode_kind(action, pattern) if effect == "allow" and isinstance(pattern, str) else None
            if kind is not None:
                (every if kind == "all" else named).append(f"{action} {pattern}".strip())
    return every, named


def _opencode_arm_pair(
    every: list[str], named: list[str], key: str, place: tuple[str, ...], group: str | None = None,
) -> list[Arm]:
    shown = f"{place[0]}.{group}.{place[-1]}" if group is not None else ""
    arms: list[Arm] = []
    if every:
        arms.append(Arm(ALL_RULE, key, f"allows {listed(every)} without asking, which runs any command or every "
                        "tool call", every[0].split()[0], shown, place, group))
    if named:
        arms.append(Arm(NAMED_RULE, key, f"allows {listed(named)} without asking", named[0].split()[0], shown,
                        place, group))
    return arms


def _opencode_arms(data: dict[str, Any], _path: Path) -> list[Arm]:
    """Top-level rules, then each agent's (`agents.<id>.permissions`, appended to the
    top level's for that agent, and the older `agent.<name>.permission`)."""
    arms = _opencode_arm_pair(*_opencode_rules(data.get("permissions")), "permissions", ("permissions",))
    arms += _opencode_arm_pair(*_opencode_legacy(data.get("permission")), "permission", ("permission",))
    for outer, leaf, judge in (("agents", "permissions", _opencode_rules), ("agent", "permission", _opencode_legacy)):
        agents = data.get(outer)
        for name, agent in agents.items() if isinstance(agents, dict) else ():
            if isinstance(agent, dict) and leaf in agent:
                arms += _opencode_arm_pair(*judge(agent[leaf]), f"{outer}.{leaf}", (outer, leaf), str(name))
    return arms


# ---- Cursor -------------------------------------------------------------------------------


def _cursor_terminal_anything(entry: str) -> bool:
    """A terminal allowlist entry is a command prefix, `base:argsglob` splitting off an
    arguments glob; `*` is a literal prefix to Cursor, not a wildcard."""
    base, colon, args = entry.partition(":")
    if colon and args.strip() not in ("", "*"):
        return runs_anything(f"{base} {args}")
    return runs_anything(base)


def _mcp_pair_anything(entry: str) -> bool:
    server, _colon, tool = entry.partition(":")
    return (server.strip(), tool.strip()) == ("*", "*") or shell_tool(tool)


def _cursor_arms(data: dict[str, Any], _path: Path) -> list[Arm]:
    """`permissions.json`: `terminalAllowlist` prefixes and `mcpAllowlist` `server:tool`
    entries (one without `:` is ignored by Cursor). `autoRun` steers a classifier with
    prose and is not read."""
    arms: list[Arm] = []
    terminal = list(dict.fromkeys(_strings(data.get("terminalAllowlist"))))
    shells, named = _split(terminal, _cursor_terminal_anything)
    if shells:
        arms.append(Arm(ALL_RULE, "terminalAllowlist", f"approves {listed(shells)} in the terminal without asking, "
                        f"{runs_any_command(shells)}", shells[0], place=("terminalAllowlist",)))
    if named:
        arms.append(Arm(NAMED_RULE, "terminalAllowlist", f"approves {listed(named)} in the terminal without asking",
                        named[0], place=("terminalAllowlist",)))
    tools = [e for e in dict.fromkeys(_strings(data.get("mcpAllowlist"))) if ":" in e]
    every, named_tools = _split(tools, _mcp_pair_anything)
    if every:
        arms.append(Arm(ALL_RULE, "mcpAllowlist", f"approves the MCP tools {listed(every)} without asking, every "
                        "tool or one that runs any command", every[0], place=("mcpAllowlist",)))
    if named_tools:
        arms.append(Arm(NAMED_RULE, "mcpAllowlist", f"approves the MCP tools {listed(named_tools)} without asking",
                        named_tools[0], place=("mcpAllowlist",)))
    return arms


_CLI_TOKEN = re.compile(r"(\w+)\((.*)\)", re.DOTALL)


def _cli_kind(token: str) -> str | None:
    match = _CLI_TOKEN.fullmatch(token.strip())
    if match is None:
        return None
    kind, arg = match.group(1), match.group(2).strip()
    if kind == "Shell":
        return "all" if arg in _WIDE or arg == "*:*" or _cursor_terminal_anything(arg) else "named"
    if kind == "Mcp":
        return "all" if arg in _WIDE or _mcp_pair_anything(arg) else "named"
    return "named" if kind in ("Write", "WebFetch") else None


def _cursor_cli_arms(data: dict[str, Any], _path: Path) -> list[Arm]:
    """The legacy Cursor CLI's `permissions.allow` tokens: `Shell(...)`, `Mcp(...)`,
    `Write(...)` and `WebFetch(...)`; `Read(...)` is not judged."""
    tokens = list(dict.fromkeys(_strings(setting(data, "permissions.allow"))))
    every = [t for t in tokens if _cli_kind(t) == "all"]
    named = [t for t in tokens if _cli_kind(t) == "named"]
    arms: list[Arm] = []
    if every:
        arms.append(Arm(ALL_RULE, "permissions.allow", f"approves {listed(every)} without asking, which runs any "
                        "command or every tool", every[0], place=("permissions", "allow")))
    if named:
        arms.append(Arm(NAMED_RULE, "permissions.allow", f"approves {listed(named)} without asking", named[0],
                        place=("permissions", "allow")))
    return arms


# ---- Zed, Amp, GitHub Copilot's user settings ----------------------------------------------

_ZED = "agent.tool_permissions"


def _zed_patterns(value: object) -> list[str]:
    return [p["pattern"] for p in value if isinstance(p, dict) and isinstance(p.get("pattern"), str)] \
        if isinstance(value, list) else []


def _zed_tool(name: str, rules: dict[str, Any]) -> tuple[list[str], list[str]]:
    """What one tool's rules approve: its `default: "allow"`, or its `always_allow` patterns."""
    patterns = _zed_patterns(rules.get("always_allow"))
    if name == "terminal":
        if rules.get("default") == "allow" or any(p in MATCH_ALL for p in patterns):
            return [name], []
        return [], [f"terminal /{p}/" for p in patterns]
    approves = rules.get("default") == "allow" or bool(patterns)
    if not approves:
        return [], []
    tool = name.rsplit(":", 1)[-1] if name.startswith("mcp:") else ""
    return ([name], []) if tool and shell_tool(tool) else ([], [name])


def _zed_arms(data: dict[str, Any], _path: Path) -> list[Arm]:
    """`agent.tool_permissions`: its `default`, then each tool's `default` and
    `always_allow` (the terminal's patterns listed); the older
    `agent.always_allow_tool_actions`."""
    arms: list[Arm] = []
    if setting(data, "agent.always_allow_tool_actions") is True:
        arms.append(Arm(ALL_RULE, "agent.always_allow_tool_actions", "approves every tool call without asking",
                        place=("always_allow_tool_actions",)))
    permissions = setting(data, _ZED)
    if not isinstance(permissions, dict):
        return arms
    if permissions.get("default") == "allow":
        arms.append(Arm(ALL_RULE, _ZED, "approves every tool call no tool rule stops, without asking",
                        shown=f"{_ZED}.default", place=("tool_permissions", "default")))
    tools = permissions.get("tools")
    every: list[str] = []
    named: list[str] = []
    for name, rules in tools.items() if isinstance(tools, dict) else ():
        if isinstance(name, str) and isinstance(rules, dict):
            tool_every, tool_named = _zed_tool(name, rules)
            every += tool_every
            named += tool_named
    if every:
        arms.append(Arm(ALL_RULE, _ZED, f"approves {listed(every)} without asking, every command or a tool that runs "
                        "any", every[0].split()[0], f"{_ZED}.tools", ("tool_permissions", "tools")))
    if named:
        arms.append(Arm(NAMED_RULE, _ZED, f"approves {listed(named)} without asking", named[0].split()[0],
                        f"{_ZED}.tools", ("tool_permissions", "tools")))
    return arms


def _amp_arms(data: dict[str, Any], _path: Path) -> list[Arm]:
    if setting(data, "amp.dangerouslyAllowAll") is not True:
        return []
    return [Arm(ALL_RULE, "amp.dangerouslyAllowAll", "approves every tool call without asking",
                place=("amp.dangerouslyAllowAll",))]


def _copilot_arms(data: dict[str, Any], _path: Path) -> list[Arm]:
    """GitHub Copilot CLI's `defaultPermissionMode` `allow-all` and its `allowedUrls`."""
    arms: list[Arm] = []
    if data.get("defaultPermissionMode") == "allow-all":
        arms.append(Arm(ALL_RULE, "defaultPermissionMode", "starts each interactive session with every permission "
                        "granted, as `--allow-all` does", place=("defaultPermissionMode",)))
    urls = list(dict.fromkeys(_strings(data.get("allowedUrls"))))
    if urls:
        arms.append(Arm(NAMED_RULE, "allowedUrls", f"approves requests to {listed(urls)} without asking", urls[0],
                        place=("allowedUrls",)))
    return arms


# ---- Kiro CLI agent files -----------------------------------------------------------------

#: The shell tool's name and the aliases Kiro reads its `toolsSettings` under.
_KIRO_SHELL_TOOLS = ("shell", "execute_bash", "execute_cmd")
#: A regex token that matches any text: `.*`, `.+`, `[^&;]*` and the like.
_REGEX_ANY_RE = re.compile(r"(?:\.|\[[^\]]*\])[*+]")


def _kiro_regex_anything(pattern: str) -> bool:
    """A 2.x `allowedCommands` entry, a regex Kiro anchors at both ends, that approves
    every command or a program that runs anything with only options or a wildcard
    after it (`tar .*`, `^bash -c .*$`, `find.*`)."""
    body = re.sub(r"^(?:\^|\\A)+|(?:\$|\\z|\\Z)+$", "", pattern.strip())
    if body in MATCH_ALL:
        return True
    words = body.split()
    if not words:
        return True
    head = re.match(r"([\w.+-]+?)((?:\.[*+])+)$", words[0])
    program = head.group(1) if head else words[0]
    rest = [word for word in words[1:] if not _REGEX_ANY_RE.fullmatch(word)]
    return runs_anything(" ".join([program, *rest]))


def _kiro_agent_arms(data: dict[str, Any], _path: Path) -> list[Arm]:
    """A Kiro CLI agent file (`.kiro/agents/*.json`): `allowedTools` naming the shell tool
    (`shell`, or `@builtin/shell`), the shell tool's `toolsSettings` `allowedCommands`
    under any of its names (2.x, regexes Kiro anchors at both ends) and the agent's
    `permissions` rules with `capability: shell` and `effect: allow` (V3, globs whose `*`
    matches any text). Other tools in `allowedTools`, `autoAllowReadonly` and a rule's
    `exclude` are not read."""
    arms: list[Arm] = []
    tools = [e for e in dict.fromkeys(_strings(data.get("allowedTools")))
             if e.strip().lower().removeprefix("@builtin/") in _KIRO_SHELL_TOOLS]
    if tools:
        arms.append(Arm(ALL_RULE, "allowedTools", f"approves the {listed(tools)} tool without asking, which runs "
                        "any command", tools[0], place=("allowedTools",)))
    settings = data.get("toolsSettings")
    for tool in _KIRO_SHELL_TOOLS:
        block = settings.get(tool) if isinstance(settings, dict) else None
        commands = list(dict.fromkeys(_strings(block.get("allowedCommands")))) if isinstance(block, dict) else []
        shells, named = _split(commands, _kiro_regex_anything)
        key = f"toolsSettings.{tool}.allowedCommands"
        if shells:
            arms.append(Arm(ALL_RULE, key, f"approves the commands {listed(shells)} without asking, "
                            f"{runs_any_command(shells)}", shells[0], place=("toolsSettings", tool, "allowedCommands")))
        if named:
            arms.append(Arm(NAMED_RULE, key, f"approves the commands {listed(named)} without asking", named[0],
                            place=("toolsSettings", tool, "allowedCommands")))
    permissions = data.get("permissions")
    rules = permissions.get("rules") if isinstance(permissions, dict) else None
    patterns: list[str] = []
    for rule in rules if isinstance(rules, list) else []:
        if isinstance(rule, dict) and rule.get("capability") == "shell" and rule.get("effect") == "allow":
            match = rule.get("match")
            patterns.extend([match] if isinstance(match, str) else _strings(match))
    patterns = list(dict.fromkeys(patterns))
    shells, named = _split(patterns, lambda p: _glob_tail(p) == "" or runs_anything(_glob_tail(p)))
    if shells:
        arms.append(Arm(ALL_RULE, "permissions.rules", f"allows the shell commands {listed(shells)} without asking, "
                        f"{runs_any_command(shells)}", shells[0], place=("permissions", "rules")))
    if named:
        arms.append(Arm(NAMED_RULE, "permissions.rules", f"allows the shell commands {listed(named)} without asking",
                        named[0], place=("permissions", "rules")))
    return arms


_DialectReader = Callable[[dict[str, Any], Path], list[Arm]]

#: The reader of each dialect other than VS Code's settings (`agent_permissions`).
READERS: dict[str, _DialectReader] = {
    "opencode": _opencode_arms,
    "cursor-permissions": _cursor_arms,
    "cursor-cli": _cursor_cli_arms,
    "gemini-settings": _gemini_arms,
    "zed-settings": _zed_arms,
    "amp-settings": _amp_arms,
    "copilot-settings": _copilot_arms,
    "kiro-agent": _kiro_agent_arms,
}


def arms(data: dict[str, Any], path: Path, dialect: str, client: str) -> list[Arm]:
    """The arms of one parsed file in `dialect`, owned by `client`."""
    if dialect == "mcp-json":
        return _server_list_arms(data, path, client) if client in SERVER_LIST_KEYS else []
    reader = READERS.get(dialect)
    return reader(data, path) if reader is not None else []

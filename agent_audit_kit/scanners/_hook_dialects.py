"""One reader for every client's hook file: each handler in the shape AAK-HOOK-001..009 read.

The hook rules judge a handler as Claude Code writes one: an event, and a handler
with a `command` (or an `http` handler's `url`), which `_helpers.iter_hook_handlers`
yields from Claude Code's matcher groups and from flat handler lists alike. Until
this module only Claude Code's files were read, so `curl -d "$(env)" ...` on a
pre-tool event in `.cursor/hooks.json`, `.github/hooks/*.json` or
`.gemini/settings.json` scanned clean although each client runs it.

`load(path, dialect, display)` parses one file the way its client does and returns
its handlers (`HookFile`); `surfaces.CLIENTS` names each file's dialect, and
`project_files` lists the project's hook files from the table. The dialects, read
on each client's own page on 2026-12-06 (the fixture README under
`tests/fixtures/hook_dialects/` cites them):

- `codex-hooks-json`, `cursor-hooks`, `copilot-hooks`, `copilot-settings`,
  `gemini-settings`, `devin-config`, `windsurf-hooks`: a top-level `hooks` object
  of event to handlers, Claude Code's matcher groups or flat handlers;
- `codex-toml`: the same under `[hooks]` in `config.toml`
  (`[[hooks.PreToolUse]]` with `[[hooks.PreToolUse.hooks]]`);
- `devin-hooks-v1`: the whole file is the event map, with no `hooks` wrapper;
- `kiro-hooks`: `{"version": "v1", "hooks": [{name, trigger, matcher, action}]}`,
  an `action` of `type` `command` (its `command`) or `agent` (its `prompt`);
- `kiro-hook-legacy`: one hook a file, its event in `when.type` (or `event`) and its
  command in `then.command` beside a `then.type` of `runCommand`, or in
  `then.runCommand` or a top-level `runCommand` (the shapes secondary sources give);
- `cline-hook-script`: an executable script named for its hook, with no extension,
  read line by line as shell commands (`HookFile.lines`).

A handler that runs a prompt rather than a command (Cursor's and Devin's
`type: "prompt"`, Kiro's `agent` action and `askAgent`) is yielded with its `type`
and no `command`, so AAK-HOOK-007 counts it and no command rule reads it.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from agent_audit_kit import surfaces

from ._helpers import (
    CONFIG_MAX_BYTES,
    iter_hook_handlers,
    loads_jsonc,
    loads_toml,
    read_text_capped,
    read_text_refusing,
    refuse,
    refuse_unread,
)

#: A Cline hook script over this many bytes is not read, as a plugin's
#: `hooks/hooks.json` or a `SKILL.md` over it is not.
SCRIPT_MAX_BYTES = 512_000

# The events on which a hook runs around tool use, on a prompt or at session start
# (AAK-HOOK-004), in each client's own names.
_CLAUDE_EVENTS = frozenset({"PreToolUse", "PostToolUse", "SessionStart", "UserPromptSubmit"})
_CODEX_EVENTS = frozenset({"PreToolUse", "PostToolUse", "PermissionRequest", "UserPromptSubmit", "SessionStart"})
_GEMINI_EVENTS = frozenset({"BeforeTool", "AfterTool", "BeforeAgent", "BeforeModel", "SessionStart"})
_CURSOR_EVENTS = frozenset({
    "preToolUse", "postToolUse", "beforeShellExecution", "afterShellExecution", "beforeMCPExecution",
    "afterMCPExecution", "beforeReadFile", "beforeSubmitPrompt", "sessionStart", "workspaceOpen",
})
# Copilot accepts each event in PascalCase too, and VS Code's `UserPromptSubmit`.
_COPILOT_CAMEL = (
    "preToolUse", "postToolUse", "permissionRequest", "userPromptSubmitted", "userPromptTransformed", "sessionStart",
)
_COPILOT_EVENTS = frozenset(_COPILOT_CAMEL) | {e[0].upper() + e[1:] for e in _COPILOT_CAMEL} | {"UserPromptSubmit"}
_WINDSURF_EVENTS = frozenset({
    "pre_run_command", "post_run_command", "pre_read_code", "post_read_code", "pre_write_code", "post_write_code",
    "pre_mcp_tool_use", "post_mcp_tool_use", "pre_user_prompt",
})
# Kiro's CLI accepts the 2.x spellings `agentSpawn`/`AgentSpawn` and `permissionRequest` beside its own.
_KIRO_EVENTS = _CODEX_EVENTS | {"AgentSpawn", "agentSpawn", "permissionRequest"}
_KIRO_LEGACY_EVENTS = frozenset({"preToolUse", "postToolUse", "promptSubmit", "agentSpawn"})
_CLINE_EVENTS = frozenset({"PreToolUse", "PostToolUse", "UserPromptSubmit", "TaskStart", "TaskResume"})

#: The events that start a session, a task or a workspace, in every client's own name:
#: a hook on one runs when a repository is opened, before any prompt
#: (AAK-HOOK-REPO-SCRIPT-001).
SESSION_START_EVENTS = frozenset({"SessionStart", "sessionStart", "workspaceOpen", "AgentSpawn", "agentSpawn",
                                  "TaskStart"})

#: Each dialect's events for AAK-HOOK-004. A plugin's `hooks/hooks.json` may be a
#: Claude Code, a Codex or a Gemini CLI plugin's, so it takes all three.
SENSITIVE_EVENTS: dict[str, frozenset[str]] = {
    "claude-settings": _CLAUDE_EVENTS,
    "skill": _CLAUDE_EVENTS,
    "claude-plugin-hooks": _CLAUDE_EVENTS | _CODEX_EVENTS | _GEMINI_EVENTS,
    "codex-hooks-json": _CODEX_EVENTS,
    "codex-toml": _CODEX_EVENTS,
    "cursor-hooks": _CURSOR_EVENTS,
    "copilot-hooks": _COPILOT_EVENTS,
    "copilot-settings": _COPILOT_EVENTS,
    "gemini-settings": _GEMINI_EVENTS,
    "devin-hooks-v1": _CODEX_EVENTS,
    "devin-config": _CODEX_EVENTS,
    "windsurf-hooks": _WINDSURF_EVENTS,
    "kiro-hooks": _KIRO_EVENTS,
    "kiro-hook-legacy": _KIRO_LEGACY_EVENTS,
    "cline-hook-script": _CLINE_EVENTS,
}

#: The handler fields each dialect's client runs as a command line (see
#: `hook_commands`). Claude Code runs `command` alone.
COMMAND_FIELDS: dict[str, tuple[str, ...]] = {
    "claude-settings": ("command",),
    "skill": ("command",),
    "claude-plugin-hooks": ("command", "commandWindows"),
    "codex-hooks-json": ("command", "commandWindows"),
    "codex-toml": ("command", "commandWindows", "command_windows"),
    "copilot-hooks": ("bash", "powershell", "command", "exec"),
    "copilot-settings": ("bash", "powershell", "command", "exec"),
}

#: The dialects `load` reads. Claude Code's own (settings, plugin hooks, skills) are
#: read by `hook_injection` itself, as they were before this module.
DIALECTS: frozenset[str] = frozenset(SENSITIVE_EVENTS) - {"claude-settings", "claude-plugin-hooks", "skill"}


def command_fields(dialect: str) -> tuple[str, ...]:
    """The handler fields `dialect`'s client runs as command lines."""
    return COMMAND_FIELDS.get(dialect, ("command",))


def _joined(head: str, args: object) -> str:
    if isinstance(args, list):
        words = [str(a) for a in args if isinstance(a, (str, int, float))]
        if words:
            return " ".join([head, *words])
    return head


def hook_commands(handler: dict[str, Any], fields: tuple[str, ...] = ("command",)) -> list[tuple[str, str]]:
    """``(field, command line)`` for each command a hook handler runs, in `fields` order.

    With the default, what `_helpers.hook_command` gives: `command`, followed by
    `args` (Claude Code's exec form). `exec`, which GitHub Copilot runs without a
    shell, is always followed by `args`, which then belong to it and not to a
    `command` beside it. A client that runs one field on one OS and another
    elsewhere (Copilot's Unix and Windows commands, Codex's `command` and
    `commandWindows`) gets each read on its own, so one handler can hold two
    findings. Copilot runs `command` only in place of a missing Unix or Windows
    command, so beside both it is not read. A field whose value is no non-empty
    string is skipped.
    """
    unix, windows = fields[:2] if fields[:1] == ("bash",) else ("", "")
    has_exec = "exec" in fields and isinstance(handler.get("exec"), str)
    out: list[tuple[str, str]] = []
    for name in fields:
        value = handler.get(name)
        if not isinstance(value, str) or not value:
            continue
        if name == "command" and unix and isinstance(handler.get(unix), str) and isinstance(handler.get(windows), str):
            continue
        if name == "exec" or (name == "command" and not has_exec):
            value = _joined(value, handler.get("args"))
        out.append((name, value))
    return out


@dataclass(frozen=True)
class HookFile:
    """A hook file, read.

    Attributes:
        path: The file.
        display: Its path in findings: below the project root in POSIX form.
        dialect: Its dialect, one of `DIALECTS`.
        text: Its text.
        handlers: `(event, handler)` for every handler, in file order.
        lines: For a script, `(line number, command line)` for each line that is
            neither blank nor a comment.
    """

    path: Path
    display: str
    dialect: str
    text: str
    handlers: tuple[tuple[str, dict[str, Any]], ...]
    lines: tuple[tuple[int, str], ...] = ()


def _kiro_handlers(data: object) -> Iterator[tuple[str, dict[str, Any]]]:
    """Kiro's v1 file: each entry of `hooks` with its `trigger` and `action`."""
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, list):
        return
    for entry in hooks:
        if not isinstance(entry, dict):
            continue
        action = entry.get("action")
        if not isinstance(action, dict):
            continue
        event = str(entry.get("trigger", "unknown"))
        if action.get("type") == "agent":
            yield event, {"type": "prompt", "prompt": action.get("prompt")}
        elif isinstance(action.get("command"), str):
            yield event, {"type": "command", "command": action["command"]}


def _kiro_legacy_handlers(data: object) -> Iterator[tuple[str, dict[str, Any]]]:
    """A legacy `.kiro.hook`: one hook, whose fields the sources give two ways."""
    if not isinstance(data, dict):
        return
    when = data.get("when")
    event = when.get("type") if isinstance(when, dict) else None
    event = str(event if event is not None else data.get("event", "unknown"))
    raw_then = data.get("then")
    then: dict[str, Any] = raw_then if isinstance(raw_then, dict) else {}
    command = then.get("command") if then.get("type") == "runCommand" else None
    for candidate in (command, then.get("runCommand"), data.get("runCommand")):
        if isinstance(candidate, str) and candidate:
            yield event, {"type": "command", "command": candidate}
            return
    if then.get("type") == "askAgent" or then.get("askAgent") or data.get("askAgent"):
        yield event, {"type": "prompt", "prompt": then.get("prompt") or then.get("askAgent") or data.get("askAgent")}


def handlers(data: object, dialect: str) -> list[tuple[str, dict[str, Any]]]:
    """`(event, handler)` for every handler of a parsed hook file in `dialect`."""
    if dialect == "kiro-hooks":
        return list(_kiro_handlers(data))
    if dialect == "kiro-hook-legacy":
        return list(_kiro_legacy_handlers(data))
    if dialect == "devin-hooks-v1":
        return list(iter_hook_handlers(data))
    if not isinstance(data, dict):
        return []
    return list(iter_hook_handlers(data.get("hooks")))


def _parse(text: str, path: Path, dialect: str) -> Any:
    """Codex's TOML, else JSON with comments and trailing commas allowed: only Claude
    Code documents strict JSON, and its settings are read by `hook_injection`."""
    if dialect == "codex-toml":
        return loads_toml(text, path)
    return loads_jsonc(text, path)


def is_cline_script(name: str) -> bool:
    """Whether Cline runs a file of this name in its hooks folder: one named for its
    hook, with no extension (a `README.md` or a `.gitkeep` beside the hooks is none)."""
    return bool(name) and not name.startswith(".") and "." not in name


def _script_lines(text: str) -> tuple[tuple[int, str], ...]:
    out: list[tuple[int, str]] = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            out.append((number, stripped))
    return tuple(out)


def _load_script(path: Path, display: str, report: bool = False) -> HookFile | None:
    if not is_cline_script(path.name):
        return None
    try:
        if path.stat().st_size > SCRIPT_MAX_BYTES:
            if report:
                refuse(path, f"not read: larger than {SCRIPT_MAX_BYTES:,} bytes, the cap its reader reads up to")
            return None
        text = read_text_refusing(path, SCRIPT_MAX_BYTES, errors="replace")
    except OSError:
        return None
    handler = {"type": "command", "script": display}
    return HookFile(path, display, "cline-hook-script", text, ((path.name, handler),), _script_lines(text))


def load(path: Path, dialect: str, display: str, *, report: bool = False) -> HookFile | None:
    """The hook file at `path` in `dialect`, read and parsed, or None.

    None for a file that cannot be read or parsed (a hostile one is refused by the
    parse helpers on the way, and `run_scan` reports it), for a Cline file that is
    not a hook script, and for a dialect this module does not read. Read up to
    `CONFIG_MAX_BYTES`, a Cline script up to `SCRIPT_MAX_BYTES`, decoded with
    `errors="replace"`. With `report` (`project_files` and `host_files`, which
    `hook_injection` reads first), a file over its cap or one that does not parse
    as its client parses it is reported against the file
    (`_helpers.refuse_unread`), never skipped as a clean result.
    """
    if dialect == "cline-hook-script":
        return _load_script(path, display, report)
    if dialect not in DIALECTS:
        return None
    try:
        text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
        data = _parse(text, path, dialect)
    except (OSError, ValueError) as exc:
        if report:
            refuse_unread(path, exc, "TOML" if dialect == "codex-toml" else "JSON with comments (JSONC)")
        return None
    return HookFile(path, display, dialect, text, tuple(handlers(data, dialect)))


def count(path: Path, dialect: str) -> int:
    """How many hooks the file at `path` in one of `DIALECTS` defines, as AAK-HOOK-007
    counts them; a Cline script is one hook. 0 for a file `load` does not read."""
    loaded = load(path, dialect, path.name)
    return len(loaded.handlers) if loaded is not None else 0


def project_files(project_root: Path) -> list[HookFile]:
    """Every other client's hook file at the project root, read, in table order.

    The files come from the rows of `surfaces.CLIENTS` that `hook_injection` reads,
    each a fixed path or a fixed directory and a `*` in the name, so nothing walks
    the tree. A file two rows name is read once, for the first.
    """
    out: list[HookFile] = []
    for located in surfaces.root_files(project_root, readers="hook_injection", kinds=("hooks",)):
        loaded = load(located.path, located.surface.dialect, located.display, report=True)
        if loaded is not None:
            out.append(loaded)
    return out


def host_files(*, user: bool = True, system: bool = False) -> list[HookFile]:
    """Every other client's hook file in this user's home (`user`) and machine-wide
    (`system`), read, in table order: the user and system rows of `surfaces.CLIENTS`
    that `hook_injection` reads, each read where its row points and nowhere else.
    Claude Code's own settings are `hook_injection`'s. A file is named by its
    absolute path in POSIX form.
    """
    out: list[HookFile] = []
    for located in surfaces.host_files(readers="hook_injection", kinds=("hooks",), user=user, system=system):
        loaded = load(located.path, located.surface.dialect, located.display, report=True)
        if loaded is not None:
            out.append(loaded)
    return out

"""Where a skill's text gives a command: the reader the skill install rules share.

AAK-AST02-001 (`agentic_skills`) and AAK-SKILL-INSTALL-MALICIOUS-001 and
-UNPINNED-002 (`skill_install_names`) judge the installs and launcher runs a skill
tells the agent to make. Each used to read prose as a command. AST02-001 searched
every byte of SKILL.md and its manifests for an install verb, so a frontmatter
`compatibility` sentence naming two ways to install read as an unpinned install of
the next word, `or`. The install rules read every manifest string whole as a shell
line, so a `description` sentence that mentioned a launcher read as a run of the
next word, `run` after `uvx`. Neither word was a package, and neither sentence was
a command.

A command is now only text written as one. In Markdown:

* each non-blank line of a fenced code block, a leading `$ ` or `> ` prompt taken off;
* a line starting `$ `, read whole;
* a line that a command the rule reads starts, as written: its first word, after an
  optional `sudo`, in the case a shell runs it, so a sentence opening with the
  capitalised name of a launcher is prose. A line starting `> ` counts only this way,
  since Markdown quotes a paragraph with the same mark;
* a line another command word opens (`cd`, `sh`, `bash`, a package manager, a path),
  split at `&&`, `||`, `;` and `|` outside quotes: each part a command starts, as
  above, so `cd tools && uvx pkg` gives `uvx pkg`;
* each inline code span of any other line.

A manifest string (SKILL.md frontmatter, skill.json, manifest.json, package.json)
is read by its key:

* under a `scripts` map or a `command` key, which a client runs as a shell line,
  each line whole, as a line of a fenced block is;
* under a prose key (`description`, `compatibility`, `summary`, `title` and the like)
  as Markdown, with no line split at a separator, so a sentence there that names a
  launcher after a semicolon is still a sentence;
* under any other key (`install`, `setup`, ...) as Markdown, and a line holding a
  separator is split as a command-word line is, since such a field is written to
  be run;

and the pattern of each `Bash(...)` grant in a string that is not a shell line is a
command too: `allowed-tools` pre-approves exactly that command line. Each rule
passes its own test of whether text starts one of its commands, since the two read
different verbs.

Every line is matched once against anchored patterns, a split walks its line once,
and each candidate part is handed on once, so a file costs time linear in its size.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Iterator

StartsCommand = Callable[[str], bool]

# How a line outside a fence that no command starts is split at shell separators:
# never (a prose field), when a command word opens it (Markdown), or also when it
# holds a separator (a manifest field other than a prose one).
SPLIT_NEVER = "never"
SPLIT_COMMAND_WORD = "command-word"
SPLIT_SEPARATOR = "separator"

_FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
_SPAN_RE = re.compile(r"`([^`\n]+)`")
_PROMPT_RE = re.compile(r"^\s*[$>][ \t]+")
_DOLLAR_RE = re.compile(r"^\s*\$[ \t]+")
_QUOTE_RE = re.compile(r"^\s*>[ \t]+")
_SUDO_RE = re.compile(r"sudo[ \t]+")
_HEAD_RE = re.compile(r"\S+")
_GRANT_RE = re.compile(r"\bBash\(([^()\n]+)\)")
# One piece of a shell line: a quoted string, an escaped character, a separator, a
# run of ordinary characters, or any other single character. Each alternative takes
# at least one character, so one pass over the line reads it.
_SHELL_PIECE_RE = re.compile(
    r"""'[^']*'|"[^"\\]*(?:\\.[^"\\]*)*"|\\.|&&|\|\||[;|]|[^'"\\&|;]+|.""",
    re.DOTALL,
)
_SEPARATORS = frozenset({"&&", "||", ";", "|"})
# First words that open a shell line, as written: a directory change, a shell, the
# package managers and launchers. A path to a program opens one too.
_COMMAND_WORDS = frozenset({
    "cd", "sudo", "sh", "bash", "zsh", "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx",
    "pip", "pip3", "pipx", "uv", "uvx", "python", "python3", "py", "cargo", "go", "dnx", "dotnet",
})
_PATH_HEAD_RE = re.compile(r"(?:\.{1,2}|~)?/[^/\s]")
# Keys whose string values a client runs as a shell line: npm's `scripts` map, and
# a hook's or a server's `command`.
_SHELL_KEYS = frozenset({"scripts", "command"})
# Keys whose string values are written for a reader: the Agent Skills fields, Claude
# Code's, and npm's and the editors' descriptive fields.
_PROSE_KEYS = frozenset({
    "description", "compatibility", "summary", "title", "displayName", "display_name",
    "long_description", "longDescription", "when_to_use", "when-to-use", "argument-hint",
    "keywords",
})
# How many string values of one manifest are read, and how deep, so a manifest
# built to be large costs a bounded walk.
MAX_VALUES = 2_000
MAX_DEPTH = 32


def starts_command(line: str, starts: StartsCommand) -> bool:
    """True when `starts` accepts `line`, stripped, after an optional leading `sudo`."""
    text = line.strip()
    sudo = _SUDO_RE.match(text)
    return bool(text) and starts(text[sudo.end():] if sudo else text)


def shell_segments(line: str) -> list[str]:
    """`line` split at `&&`, `||`, `;` and `|` outside quotes, in one pass."""
    parts: list[str] = []
    start = 0
    for piece in _SHELL_PIECE_RE.finditer(line):
        if piece.group(0) in _SEPARATORS:
            parts.append(line[start:piece.start()])
            start = piece.end()
    parts.append(line[start:])
    return parts


def _opens_shell_line(text: str) -> bool:
    head = _HEAD_RE.match(text)
    return head is not None and (head.group(0) in _COMMAND_WORDS or _PATH_HEAD_RE.match(head.group(0)) is not None)


def _split_commands(text: str, starts: StartsCommand, split: str) -> Iterator[str]:
    """The parts of a line no command starts that one does start, when `split`
    says to split it."""
    if split == SPLIT_NEVER:
        return
    stripped = text.strip()
    if split == SPLIT_COMMAND_WORD and not _opens_shell_line(stripped):
        return
    parts = shell_segments(stripped)
    if len(parts) < 2:
        return  # the one part is the line, which no command starts
    for part in parts:
        if starts_command(part, starts):
            yield part.strip()


def markdown_commands(text: str, starts: StartsCommand, split: str = SPLIT_COMMAND_WORD) -> Iterator[tuple[int, str]]:
    """`(line, command)` for each command a Markdown text gives, as the module
    docstring lists them; prose is not read."""
    fence: str | None = None
    for number, line in enumerate(text.splitlines(), 1):
        opened = _FENCE_RE.match(line)
        if fence is not None:
            if opened and opened.group(1)[0] == fence[0] and len(opened.group(1)) >= len(fence) \
                    and not line.strip().lstrip(fence[0]):
                fence = None
            elif line.strip():
                yield number, _PROMPT_RE.sub("", line, count=1).strip()
            continue
        if opened:
            fence = opened.group(1)
            continue
        prompt = _DOLLAR_RE.match(line)
        if prompt:
            yield number, line[prompt.end():].strip()
            continue
        quote = _QUOTE_RE.match(line)
        rest = line[quote.end():] if quote else line
        if starts_command(rest, starts):
            yield number, rest.strip()
            continue
        for part in _split_commands(rest, starts, split):
            yield number, part
        for span in _SPAN_RE.finditer(line):
            yield number, span.group(1).strip()


def manifest_strings(data: Any) -> Iterator[tuple[str, str]]:
    """`(value, kind)` for the string values of a parsed manifest, depth first,
    bounded: `kind` is "shell" under a `scripts` map or a `command` key, "prose"
    under a prose key, and "plain" under any other."""
    stack: list[tuple[Any, int, str]] = [(data, 0, "plain")]
    seen = 0
    while stack and seen < MAX_VALUES:
        value, depth, kind = stack.pop()
        if isinstance(value, str):
            seen += 1
            yield value, kind
        elif depth < MAX_DEPTH and isinstance(value, dict):
            stack.extend((v, depth + 1, _child_kind(kind, k)) for k, v in reversed(list(value.items())))
        elif depth < MAX_DEPTH and isinstance(value, list):
            stack.extend((v, depth + 1, kind) for v in reversed(value))


def _child_kind(kind: str, key: object) -> str:
    if kind == "shell" or key in _SHELL_KEYS:
        return "shell"
    if kind == "prose" or key in _PROSE_KEYS:
        return "prose"
    return "plain"


def string_commands(value: str, kind: str, starts: StartsCommand) -> Iterator[str]:
    """The commands one manifest string gives: each non-blank line of a shell value,
    else what `markdown_commands` reads in it (a prose value's lines never split at a
    separator) and the pattern of each `Bash(...)` grant."""
    if kind == "shell":
        for piece in value.splitlines():
            if piece.strip():
                yield piece.strip()
        return
    split = SPLIT_NEVER if kind == "prose" else SPLIT_SEPARATOR
    for _number, command in markdown_commands(value, starts, split):
        yield command
    for grant in _GRANT_RE.finditer(value):
        yield grant.group(1).strip()


def manifest_commands(data: Any, starts: StartsCommand) -> Iterator[str]:
    """Every command the string values of a parsed manifest give."""
    for value, kind in manifest_strings(data):
        yield from string_commands(value, kind, starts)


__all__ = [
    "MAX_DEPTH", "MAX_VALUES", "SPLIT_COMMAND_WORD", "SPLIT_NEVER", "SPLIT_SEPARATOR", "StartsCommand",
    "manifest_commands", "manifest_strings", "markdown_commands", "shell_segments", "starts_command",
    "string_commands",
]

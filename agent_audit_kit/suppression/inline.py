"""`aak-ignore: RULE-ID[,RULE-ID...] reason` comments next to a finding.

A directive suppresses a finding of a rule it names when it is a comment on the
finding's own line, or a whole-line comment in the block of up to
`BLOCK_LINES` consecutive comment lines directly above it. It must name each
rule (there is no blanket form) and give a reason after the ids. Only files
under the scanned directory are read, and only the lines next to findings, so
a directive that suppresses nothing is never seen and never reported.

What counts as a comment depends on the file (`leaders_for`). JSON and Markdown
have none here: strict JSON has no comment syntax (Claude Code and other
clients reject one in `.mcp.json`), and in a `SKILL.md`, `CLAUDE.md` or
`AGENTS.md` the text is what the agent reads, so a directive there would sit
inside the payload it excuses. Findings in those files take a waiver.

AAK does not tokenize strings: a comment marker followed by the directive
inside a quoted value on the flagged line counts as a comment. The rules where
that would matter, the ones that judge text an agent reads, do not accept an
inline directive at all (`policy.inline_allowed`).

Each line is cut to its first `MAX_DIRECTIVE_LINE` characters before it is
searched, and the search is one linear scan of that slice, so a crafted line
costs at most that much per finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from agent_audit_kit.models import Finding, Notice
from agent_audit_kit.scanners._helpers import linear_find

__all__ = [
    "BLOCK_LINES",
    "COMMENT_LEADERS",
    "DIRECTIVE",
    "Directive",
    "MAX_DIRECTIVE_LINE",
    "directives_for",
    "inline_target",
    "leaders_for",
    "parse_directive",
    "unreadable_notice",
]

#: The text that starts a directive, after the comment marker.
DIRECTIVE = "aak-ignore:"

#: How many consecutive comment lines above a finding are read.
BLOCK_LINES = 5

#: Characters of each line searched for a directive; the rest is not read.
MAX_DIRECTIVE_LINE = 4096

_HASH = ("#",)
_SLASH = ("//", "/*")
_DASH = ("--",)

#: Comment markers by file suffix (lower case).
COMMENT_LEADERS: dict[str, tuple[str, ...]] = {
    **{suffix: _HASH for suffix in (
        ".py", ".pyi", ".yaml", ".yml", ".toml", ".sh", ".bash", ".zsh", ".rb", ".r", ".tf",
        ".tfvars", ".hcl", ".ini", ".cfg", ".conf", ".properties", ".dockerfile",
    )},
    **{suffix: _SLASH for suffix in (
        ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx", ".go", ".rs", ".java",
        ".kt", ".kts", ".scala", ".cs", ".swift", ".c", ".h", ".cc", ".cpp", ".hpp", ".gradle",
        ".jsonc", ".json5",
    )},
    **{suffix: _DASH for suffix in (".sql", ".lua")},
}

#: Files with a `#` comment named by their whole name.
_HASH_NAMES = frozenset({
    "Pipfile", "Gemfile", "Makefile", "Caddyfile", "sshd_config", "ssh_config",
})
#: Files with a `#` comment named by how their name starts.
_HASH_PREFIXES = ("Dockerfile", "Containerfile", ".env")
#: `requirements*.txt` and `constraints*.txt`.
_HASH_TXT_PREFIXES = ("requirements", "constraints")

_ID = r"AAK-[A-Z0-9]+(?:-[A-Z0-9]+)*"
# Unambiguous: an id ends where its characters stop, and ids are separated by a
# comma, so the match never backtracks more than one token.
_IDS_RE = re.compile(rf"[ \t]*({_ID}(?:[ \t]*,[ \t]*{_ID})*)")


@dataclass(frozen=True)
class Directive:
    """One `aak-ignore` comment: the ids it names, its reason, where it is,
    and why it cannot suppress anything (``error``), if it cannot."""

    rule_ids: tuple[str, ...]
    reason: str
    line: int
    error: str = ""


def leaders_for(file_path: str) -> tuple[str, ...]:
    """The comment markers AAK reads in `file_path`, or () when it reads none."""
    name = PurePosixPath(file_path.replace("\\", "/")).name
    found = COMMENT_LEADERS.get(PurePosixPath(name.lower()).suffix)
    if found:
        return found
    if name in _HASH_NAMES or name.startswith(_HASH_PREFIXES):
        return _HASH
    if name.endswith(".txt") and name.startswith(_HASH_TXT_PREFIXES):
        return _HASH
    return ()


def _run_starts_with(text: str, leader: str) -> bool:
    """Whether `text` is made only of `leader`'s characters and starts with it
    (`#`, `##`, `//`, `///`, `/*`, `/**`, `--`, `---`)."""
    chars = set(leader)
    return text.startswith(leader) and all(c in chars for c in text)


def _trailing_run(text: str, chars: str) -> str:
    """The longest suffix of `text` made of `chars`."""
    end = len(text)
    while end and text[end - 1] in chars:
        end -= 1
    return text[end:]


def _after_marker(line: str, leaders: tuple[str, ...], whole_line: bool) -> str | None:
    """The text after `aak-ignore:` when the line holds a directive in a comment.

    ``whole_line`` asks for a comment that is the whole line (the block above a
    finding); otherwise the directive may follow code (the finding's own line).
    """
    head = line[:MAX_DIRECTIVE_LINE]
    at = linear_find(head, DIRECTIVE)
    if at < 0:
        return None
    before = head[:at].rstrip(" \t")
    if whole_line:
        before = before.lstrip(" \t")
        if not any(_run_starts_with(before, leader) for leader in leaders):
            return None
    elif not any(_run_starts_with(_trailing_run(before, leader), leader) for leader in leaders):
        return None
    return head[at + len(DIRECTIVE):]


def parse_directive(text: str, line: int) -> Directive:
    """Read the ids and the reason that follow `aak-ignore:`."""
    rest = text.rstrip(" \t")
    for closer in ("*/", "-->"):
        if rest.endswith(closer):
            rest = rest[: -len(closer)].rstrip(" \t")
            break
    match = _IDS_RE.match(rest)
    if not match:
        return Directive((), "", line, "it names no rule id (write aak-ignore: AAK-RULE-ID reason)")
    ids = tuple(part.strip() for part in match.group(1).split(","))
    after = rest[match.end():]
    if after and after[0] not in " \t":
        return Directive(ids, "", line, "the rule ids must be followed by a space and the reason")
    reason = after.strip(" \t")
    if not reason:
        return Directive(ids, "", line, "it gives no reason after the rule ids")
    return Directive(ids, reason, line)


def _is_comment_line(line: str, leaders: tuple[str, ...]) -> bool:
    head = line[:MAX_DIRECTIVE_LINE].lstrip(" \t")
    return any(head.startswith(leader) for leader in leaders)


def directives_for(lines: list[str], line_number: int, leaders: tuple[str, ...]) -> list[Directive]:
    """Every directive on line `line_number` (1-based) or in the comment block
    of up to `BLOCK_LINES` lines directly above it."""
    found: list[Directive] = []
    own = _after_marker(lines[line_number - 1], leaders, whole_line=False)
    if own is not None:
        found.append(parse_directive(own, line_number))
    above = line_number - 1
    while above >= 1 and line_number - above <= BLOCK_LINES and _is_comment_line(lines[above - 1], leaders):
        text = _after_marker(lines[above - 1], leaders, whole_line=True)
        if text is not None:
            found.append(parse_directive(text, above))
        above -= 1
    return found


def inline_target(finding: Finding, project_root: Path) -> Path | None:
    """The file an inline directive for `finding` is read from, or None.

    Only a file named relative to the scanned directory and inside it: a
    finding in a user-level config (`--include-user-config`) or with no line
    number takes a waiver.
    """
    if not finding.line_number or not finding.file_path:
        return None
    rel = PurePosixPath(finding.file_path.replace("\\", "/"))
    if rel.is_absolute() or ".." in rel.parts or Path(finding.file_path).is_absolute():
        return None
    return project_root / finding.file_path


def unreadable_notice(finding: Finding, lines: list[str]) -> Notice | None:
    """A note when a directive sits on the flagged line of a file type whose
    comments AAK does not read (JSON, Markdown, ...): it suppresses nothing."""
    number = finding.line_number
    if not number or number > len(lines):
        return None
    if linear_find(lines[number - 1][:MAX_DIRECTIVE_LINE], DIRECTIVE) < 0:
        return None
    return Notice(
        "inline-invalid",
        "aak-ignore is not read in this kind of file (no comment syntax AAK reads here, such as "
        "JSON or Markdown); add a waiver to .agent-audit-kit.yml instead",
        finding.file_path,
        number,
    )

#!/usr/bin/env python3
"""Regenerate, or check, the generated parts of the CLI reference (docs/cli.md).

docs/cli.md listed 18 of the 27 commands, six of the nine `--compliance` values
and no INCOMPLETE exit, because every row was typed by hand and nothing compared
the page with the commands. Three regions of the page are now written from the
Click objects themselves, between markers:

- `<!-- cli-commands:begin -->` ... `<!-- cli-commands:end -->`: one row per
  command a user can type (groups expanded, so `aak corpus update`, not
  `aak corpus`), with its short help and when it uses the network, in one
  table per section of `aak --help` (`commands/_help.COMMAND_SECTIONS`);
- `<!-- cli-options:begin -->` ... `<!-- cli-options:end -->`: every visible
  option of every command except `scan`, whose flags have the hand-written
  table on the same page (tests/test_cli_reference.py holds that table to the
  command's options);
- `<!-- compliance-values -->` ... `<!-- /compliance-values -->`, inside the
  `--compliance` row of that table: the frameworks `scan --compliance` accepts,
  read from `output.compliance.FRAMEWORKS` plus the `aicm` route.

Hidden commands and options are left out, as `--help` leaves them out.

The output does not depend on which Click is installed (8.1 on Python 3.9, the
newest release elsewhere). Later releases changed three things this page shows:
an option declared without a default holds a truthy `Sentinel.UNSET` where 8.1
and 8.2 held None (from 8.3; from 8.5 a flag too, where 8.2 held False), and
from 8.4 a group that runs without a command prints `[COMMAND]` instead of
`COMMAND` in its usage and an optional Choice argument prints `[a|b]` instead
of `[[a|b]]`. So the Default cells and the usage lines are built from the
parameter objects here, never from Click's formatted help; a sentinel reads as
no default, and the usage lines take the 8.4 forms, which say what `aak` does.

The Network column comes from `NETWORK` below, not from the code, because no
Click attribute says whether a command opens a connection. The script fails when
a command has no entry, so a new command cannot reach the page without saying
whether it goes online, and when an entry names a command that no longer exists.
It also fails when a top-level command is in no `COMMAND_SECTIONS` section,
which `aak --help` would print under "Other".

Usage:
    python scripts/gen_cli_reference.py            # rewrite the generated regions
    python scripts/gen_cli_reference.py --check    # exit 1 if they differ from the commands

Callers: `make cli-reference` / `make cli-reference-check`, the `counts` job in
ci.yml, and tests/test_cli_reference.py, which asserts the same equality.
"""

from __future__ import annotations

import argparse
import difflib
import enum
import inspect
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PAGE = REPO_ROOT / "docs" / "cli.md"

COMMANDS_BEGIN = "<!-- cli-commands:begin -->"
COMMANDS_END = "<!-- cli-commands:end -->"
OPTIONS_BEGIN = "<!-- cli-options:begin -->"
OPTIONS_END = "<!-- cli-options:end -->"
COMPLIANCE_BEGIN = "<!-- compliance-values -->"
COMPLIANCE_END = "<!-- /compliance-values -->"

#: When each command connects to anything, keyed by the words after `aak`. A
#: command not listed here fails the script; "No" means it never does.
NETWORK: dict[str, str] = {
    "corpus update": "Always: the corpus manifest from this repository on GitHub, and the files it lists",
    "coverage": "No",
    "diff": "No",
    "discover": "No",
    "export-rules": "No",
    "fix": "No",
    "inspect-ide": "No (`--serve` speaks LSP over stdin and stdout)",
    "install-precommit": "No",
    "kill": "Only to 127.0.0.1, to ask the recorded proxy for its PID before signalling it",
    "notify": "To the sinks in `.aak-notify.yaml`, unless `--dry-run`",
    "parity": "No",
    "pin": "No",
    "pipelock import": "No",
    "proxy": "Always: listens on 127.0.0.1 `--port` and forwards each request to `--target`",
    "report": "No",
    "rule lint": "No",
    "rule list": "No",
    "rule show": "No",
    "sbom": "No",
    "scan": (
        "Only with `--verify-secrets`, `--probe-tls`, `--llm-scan` (a local Ollama model stays on "
        "the machine), `--advisories`, or `AAK_FETCH_SERVER_CARD_URL` set"
    ),
    "scanners": "No",
    "score": "No",
    "suggest": "Only with `--auto-pr`, which pushes a branch and opens a draft PR through `gh`",
    "update": (
        "Always: the vulnerability database from this repository on GitHub, OSV's exports, NVD "
        "(`--nvd-days 0` skips it), and GitHub's advisory API with `--github-malware`"
    ),
    "verify": "No",
    "verify-bundle": "Only with `--signature`, unless `--offline`",
    "vex": "No",
    "watch": "Only with `--webhook` or `AAK_WEBHOOK_URL` set, to post a drift",
    "watch-cve": "Only with `--online` (NVD)",
}

#: How a Click parameter type's name reads in the Value column.
_TYPE_WORDS: dict[str, str] = {"integer": "integer", "float": "number", "text": "text", "boolean": "true or false"}

#: The command whose flags the page documents in a hand-written table instead.
HAND_WRITTEN = "scan"
HAND_WRITTEN_ANCHOR = "#scan-flags"

_CODE_SPAN_RE = re.compile(r"(`[^`]*`)")
_EDGE_UNDERSCORE_RE = re.compile(r"(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])")


def _root() -> Any:
    sys.path.insert(0, str(REPO_ROOT))
    from agent_audit_kit.cli import cli

    return cli


def md_inline(text: str) -> str:
    """One line of Click help as Markdown that renders the same on GitHub and MkDocs.

    Whitespace collapses to single spaces. Code spans are kept as written; outside
    them the characters Markdown would act on are escaped: `*` (`claude-*` would
    start emphasis), `[` and `]`, `|` (a table cell boundary), `\\`, an underscore
    at a word edge, and `<` and `>` as entities (`<model>` would be an HTML tag,
    and Python-Markdown does not unescape a backslash before `<`).
    """
    text = " ".join(text.split())
    out: list[str] = []
    for i, part in enumerate(_CODE_SPAN_RE.split(text)):
        if i % 2:
            if "|" in part:
                raise ValueError(f"a code span in help text holds a pipe, which would split the table cell: {part}")
            out.append(part)
            continue
        part = part.replace("\\", "\\\\")
        part = part.replace("<", "&lt;").replace(">", "&gt;")
        for ch in "*[]|":
            part = part.replace(ch, "\\" + ch)
        out.append(_EDGE_UNDERSCORE_RE.sub(r"\\_", part))
    return "".join(out)


def iter_commands(cli: Any) -> Iterator[tuple[str, Any, Any]]:
    """(name after `aak`, command, context) for each command a user can type.

    Groups are expanded into their subcommands; hidden commands are skipped.
    """
    import click

    root_ctx = click.Context(cli, info_name="aak")

    def walk(cmd: Any, ctx: Any, words: list[str]) -> Iterator[tuple[str, Any, Any]]:
        if isinstance(cmd, click.Group):
            for name in cmd.list_commands(ctx):
                sub = cmd.get_command(ctx, name)
                if sub is None or sub.hidden:
                    continue
                yield from walk(sub, click.Context(sub, info_name=name, parent=ctx), words + [name])
        else:
            yield " ".join(words), cmd, ctx

    yield from walk(cli, root_ctx, [])


def check_network_map(names: list[str]) -> None:
    """Fail when a command has no NETWORK entry, or an entry names no command."""
    missing = [n for n in names if n not in NETWORK]
    stale = sorted(set(NETWORK) - set(names))
    problems = []
    if missing:
        problems.append("no NETWORK entry for: " + ", ".join(f"`aak {n}`" for n in missing)
                        + " (say when it uses the network, or \"No\")")
    if stale:
        problems.append("NETWORK names commands that do not exist: " + ", ".join(stale))
    if problems:
        raise SystemExit("gen_cli_reference: " + "; ".join(problems))


def _anchor(name: str) -> str:
    return HAND_WRITTEN_ANCHOR if name == HAND_WRITTEN else "#aak-" + name.replace(" ", "-")


def sectioned_commands(cli: Any) -> list[tuple[str, list[tuple[str, Any, Any]]]]:
    """`iter_commands` under the headings `aak --help` prints, in its order.

    A group's subcommands stay under the group's section. A top-level command
    in no section fails the script, as a command missing from `NETWORK` does.
    """
    from agent_audit_kit.commands._help import OTHER, command_sections

    by_top: dict[str, list[tuple[str, Any, Any]]] = {}
    for name, cmd, ctx in iter_commands(cli):
        by_top.setdefault(name.split(" ")[0], []).append((name, cmd, ctx))
    sections = command_sections(list(by_top))
    unlisted = [name for title, names in sections if title == OTHER for name in names]
    if unlisted:
        raise SystemExit(
            "gen_cli_reference: no COMMAND_SECTIONS section for: "
            + ", ".join(f"`aak {n}`" for n in unlisted)
            + " (add it to agent_audit_kit/commands/_help.py)"
        )
    return [(title, [row for top in names for row in by_top[top]]) for title, names in sections]


def render_commands(cli: Any) -> str:
    sections = sectioned_commands(cli)
    check_network_map([name for _, rows in sections for name, _, _ in rows])
    out: list[str] = []
    for title, rows in sections:
        if out:
            out.append("")
        out += [f"#### {title}", "", "| Command | What it does | Network |", "|---|---|---|"]
        for name, cmd, _ in rows:
            out.append(
                f"| [`aak {name}`]({_anchor(name)}) | {md_inline(cmd.get_short_help_str(limit=150))} "
                f"| {md_inline(NETWORK[name])} |"
            )
    return "\n".join(out)


def _is_version_option(param: Any) -> bool:
    return param.name == "version" and getattr(param, "is_eager", False) and getattr(param, "is_flag", False)


def _value(param: Any) -> str:
    import click

    if getattr(param, "is_flag", False) and not getattr(param, "count", False):
        return "flag"
    kind = param.type
    text: str
    if isinstance(kind, click.Choice):
        text = ", ".join(f"`{c}`" for c in kind.choices)
    elif param.metavar:
        text = f"`{param.metavar}`"
    elif isinstance(kind, click.IntRange):
        if kind.min is not None and kind.max is not None:
            text = f"integer, {kind.min} to {kind.max}"
        elif kind.min is not None:
            text = f"integer, {kind.min} or more"
        else:
            text = "integer"
    elif isinstance(kind, click.FloatRange):
        if kind.min is not None and kind.max is not None:
            text = f"number, {kind.min:g} to {kind.max:g}"
        elif kind.min is not None:
            text = f"number, {kind.min:g} or more"
        else:
            text = "number"
    elif isinstance(kind, click.Path):
        text = "path"
    else:
        type_name = str(kind.name)
        text = _TYPE_WORDS.get(type_name, type_name)
    if param.multiple:
        text = text + ", repeatable"
    return text


def _is_click_sentinel(value: Any) -> bool:
    """True for a marker Click stores in place of a value, such as `Sentinel.UNSET`.

    Click 8.3 and later keep these as members of an enum defined inside the
    `click` package; matching on that, rather than importing the private
    `click._utils`, also works on 8.1 and 8.2, which have no such enum.
    """
    return isinstance(value, enum.Enum) and type(value).__module__.partition(".")[0] == "click"


def _no_default(value: Any) -> bool:
    """True when an option's stored default means it was declared without one.

    That is None (Click 8.1 and 8.2), a Click sentinel (8.3 and later; it is
    truthy, and from 8.5 a flag declared without a default holds one too, so a
    bare truth test would call that flag "on"), or the empty tuple a `multiple`
    option collects when none is given.
    """
    if value is None or _is_click_sentinel(value):
        return True
    return isinstance(value, tuple) and not value


def _default(param: Any) -> str:
    """The Default cell: "on" or "off" for a flag, else the value in a code span, or empty."""
    default = param.default
    if getattr(param, "is_flag", False) and not getattr(param, "count", False):
        return "off" if _no_default(default) or not default else "on"
    if _no_default(default) or callable(default):
        return ""
    return f"`{default}`"


def _option_names(param: Any) -> str:
    names = ", ".join(f"`{o}`" for o in param.opts)
    if param.secondary_opts:
        names += " / " + ", ".join(f"`{o}`" for o in param.secondary_opts)
    return names


def _and_list(items: list[str]) -> str:
    if len(items) < 3:
        return " and ".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def render_option_table(cmd: Any) -> list[str]:
    import click

    params = [
        p for p in cmd.params
        if isinstance(p, click.Option) and not p.hidden and not _is_version_option(p)
    ]
    if not params:
        return ["No options."]
    rows = ["| Option | Value | Default | What it does |", "|---|---|---|---|"]
    for p in params:
        rows.append(f"| {_option_names(p)} | {_value(p)} | {_default(p)} | {md_inline(p.help or '')} |")
    return rows


#: The subcommand placeholders Click itself has defaulted to, in any release; a
#: group whose `subcommand_metavar` is one of these gets `_subcommand_metavar`'s
#: form instead, and one that set its own keeps it.
_CLICK_SUBCOMMAND_METAVARS = frozenset({
    "COMMAND [ARGS]...",
    "[COMMAND] [ARGS]...",
    "COMMAND1 [ARGS]... [COMMAND2 [ARGS]...]...",
    "[COMMAND1] [ARGS]... [COMMAND2 [ARGS]...]...",
})


def _argument_metavar(param: Any) -> str:
    """How an argument reads in a usage line, from the argument itself.

    The forms are Click's: NAME when required, [NAME] when not, `...` after one
    that takes several values, and a Choice as its values joined by `|`, braced
    when required. One thing differs from Click 8.1 to 8.3, which print an
    optional Choice argument as `[[a|b]]`: the brackets go on once, as 8.4 and
    later print it. A `metavar` the command sets is used as written.
    """
    import click

    if param.metavar is not None:
        return str(param.metavar)
    deprecated = "!" if getattr(param, "deprecated", False) else ""
    if isinstance(param.type, click.Choice):
        values = "|".join(str(c) for c in param.type.choices)
        text = (f"{{{values}}}" if param.required else f"[{values}]") + deprecated
    else:
        text = str(param.name).upper() + deprecated
        if not param.required:
            text = f"[{text}]"
    if param.nargs != 1:
        text += "..."
    return text


def _subcommand_metavar(group: Any) -> str:
    """The group's subcommand placeholder, bracketed when the group runs without one.

    Click 8.4 and later bracket it for a group made with
    `invoke_without_command=True` (`aak` alone runs a scan); earlier releases
    never did.
    """
    if group.subcommand_metavar not in _CLICK_SUBCOMMAND_METAVARS:
        return str(group.subcommand_metavar)
    first = "COMMAND1" if group.chain else "COMMAND"
    if group.invoke_without_command:
        first = f"[{first}]"
    return f"{first} [ARGS]... [COMMAND2 [ARGS]...]..." if group.chain else f"{first} [ARGS]..."


def _usage(cmd: Any, ctx: Any) -> str:
    """The usage line `--help` prints, built from the command's own parameters.

    Click's `collect_usage_pieces` is not used: its output changed in 8.4 (see
    `_argument_metavar` and `_subcommand_metavar`), and the page must not.
    """
    import click

    pieces = [ctx.command_path]
    if cmd.options_metavar:
        pieces.append(cmd.options_metavar)
    pieces += [_argument_metavar(p) for p in cmd.params if isinstance(p, click.Argument)]
    if isinstance(cmd, click.Group):
        pieces.append(_subcommand_metavar(cmd))
    return " ".join(pieces)


def _takes_version(cmd: Any) -> bool:
    return any(_is_version_option(p) for p in cmd.params)


def render_options(cli: Any) -> str:
    import click

    commands = list(iter_commands(cli))
    if HAND_WRITTEN not in {name for name, _, _ in commands}:
        raise SystemExit(f"gen_cli_reference: `aak {HAND_WRITTEN}` is gone; update HAND_WRITTEN")
    without = [f"`aak {name}`" for name, cmd, _ in commands if not _takes_version(cmd)]
    if not _takes_version(cli):
        without.insert(0, "`aak` itself")
    if without:
        version = f"`--version` on every command except {_and_list(without)}"
    else:
        version = "`--version` on `aak` itself and on every command"
    lines = [f"`--help` works on every command and {version}, so neither is repeated in the tables below.", ""]

    root_ctx = click.Context(cli, info_name="aak")
    lines += [
        "### `aak`",
        "",
        md_inline(cli.get_short_help_str(limit=150)),
        "",
        f"`{_usage(cli, root_ctx)}`",
        "",
    ]
    lines += render_option_table(cli)
    for name, cmd, ctx in commands:
        if name == HAND_WRITTEN:
            continue
        lines += [
            "",
            f"### `aak {name}`",
            "",
            md_inline(cmd.get_short_help_str(limit=150)),
            "",
            f"`{_usage(cmd, ctx)}`",
            "",
        ]
        lines += render_option_table(cmd)
    return "\n".join(lines)


def render_compliance_values() -> str:
    sys.path.insert(0, str(REPO_ROOT))
    from agent_audit_kit.output.compliance import FRAMEWORKS

    values = [f"`{key}`" for key in sorted(FRAMEWORKS)]
    return ", ".join(values) + ", and `aicm` (CSA AI Controls Matrix, written as CSV)"


def _replace(text: str, begin: str, end: str, body: str, *, inline: bool = False) -> str:
    start = text.find(begin)
    stop = text.find(end, start + len(begin)) if start >= 0 else -1
    if start < 0 or stop < 0:
        raise SystemExit(f"gen_cli_reference: {PAGE.name} lost its {begin} ... {end} markers")
    sep = "" if inline else "\n"
    return text[: start + len(begin)] + sep + body + sep + text[stop:]


def rendered(page_text: str) -> str:
    """`page_text` with every generated region rewritten from the commands."""
    cli = _root()
    text = _replace(page_text, COMMANDS_BEGIN, COMMANDS_END, render_commands(cli))
    text = _replace(text, OPTIONS_BEGIN, OPTIONS_END, render_options(cli))
    return _replace(text, COMPLIANCE_BEGIN, COMPLIANCE_END, render_compliance_values(), inline=True)


def check(page: Path) -> int:
    """0 when the page's generated regions match the commands, else 1 with the first
    differing lines and the command that regenerates them."""
    try:
        have = page.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"cli-reference-check: cannot read {page}: {exc}")
        return 1
    want = rendered(have)
    if have == want:
        print(f"cli-reference-check: {page.name} matches the commands.")
        return 0
    diff = list(difflib.unified_diff(have.splitlines(), want.splitlines(), "committed", "generated",
                                     lineterm="", n=0))
    shown = [line for line in diff if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))]
    print(f"cli-reference-check: {page} differs from the commands ({len(shown)} changed line(s)); "
          "run `make cli-reference` and commit the result.")
    for line in shown[:12]:
        print(f"  {line}")
    if len(shown) > 12:
        print(f"  ... {len(shown) - 12} more")
    return 1


def write(page: Path) -> int:
    page.write_text(rendered(page.read_text(encoding="utf-8")), encoding="utf-8")
    print(f"wrote {page}")
    return 0


def main(argv: list[str] | None = None) -> int:
    doc = inspect.getdoc(sys.modules[__name__]) or ""
    parser = argparse.ArgumentParser(description=doc.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="Fail if the generated regions are stale.")
    parser.add_argument("--path", type=Path, default=PAGE, help=f"The page to write or check (default: {PAGE}).")
    args = parser.parse_args(argv)
    return check(args.path) if args.check else write(args.path)


if __name__ == "__main__":
    raise SystemExit(main())

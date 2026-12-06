#!/usr/bin/env python3
"""Regenerate, or check, the generated parts of the CLI reference (docs/cli.md).

docs/cli.md listed 18 of the 27 commands, six of the nine `--compliance` values
and no INCOMPLETE exit, because every row was typed by hand and nothing compared
the page with the commands. Three regions of the page are now written from the
Click objects themselves, between markers:

- `<!-- cli-commands:begin -->` ... `<!-- cli-commands:end -->`: one row per
  command a user can type (groups expanded, so `aak corpus update`, not
  `aak corpus`), with its short help and when it uses the network;
- `<!-- cli-options:begin -->` ... `<!-- cli-options:end -->`: every visible
  option of every command except `scan`, whose flags have the hand-written
  table on the same page (tests/test_cli_reference.py holds that table to the
  command's options);
- `<!-- compliance-values -->` ... `<!-- /compliance-values -->`, inside the
  `--compliance` row of that table: the frameworks `scan --compliance` accepts,
  read from `output.compliance.FRAMEWORKS` plus the `aicm` route.

Hidden commands and options are left out, as `--help` leaves them out.

The Network column comes from `NETWORK` below, not from the code, because no
Click attribute says whether a command opens a connection. The script fails when
a command has no entry, so a new command cannot reach the page without saying
whether it goes online, and when an entry names a command that no longer exists.

Usage:
    python scripts/gen_cli_reference.py            # rewrite the generated regions
    python scripts/gen_cli_reference.py --check    # exit 1 if they differ from the commands

Callers: `make cli-reference` / `make cli-reference-check`, the `counts` job in
ci.yml, and tests/test_cli_reference.py, which asserts the same equality.
"""

from __future__ import annotations

import argparse
import difflib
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


def render_commands(cli: Any) -> str:
    commands = list(iter_commands(cli))
    check_network_map([name for name, _, _ in commands])
    rows = ["| Command | What it does | Network |", "|---|---|---|"]
    for name, cmd, _ in commands:
        rows.append(
            f"| [`aak {name}`]({_anchor(name)}) | {md_inline(cmd.get_short_help_str(limit=150))} "
            f"| {md_inline(NETWORK[name])} |"
        )
    return "\n".join(rows)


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


def _default(param: Any) -> str:
    if getattr(param, "is_flag", False) and not getattr(param, "count", False):
        return "on" if param.default else "off"
    default = param.default
    if default is None or default == () or callable(default):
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


def _usage(cmd: Any, ctx: Any) -> str:
    return " ".join([ctx.command_path] + cmd.collect_usage_pieces(ctx))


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

"""docs/cli.md says what the commands do, because part of it is written from them.

The page listed 18 of the 27 commands, six of the nine `--compliance` values and
no INCOMPLETE exit while every check was green: each row was typed by hand and
nothing compared the page with the code. `scripts/gen_cli_reference.py` now
writes the command table, every option of every command except `scan`, and the
`--compliance` values from the Click objects. These tests hold the committed
page to that output, as tests/test_crosswalk.py holds the crosswalk page, and
hold the hand-written parts that remain (the Scan flags table, and the exit codes,
which moved to docs/reference/exit-codes.md with the Diataxis nav) to the code they
describe.
"""

from __future__ import annotations

import enum
import re
import subprocess
import sys
from pathlib import Path

import click
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
PAGE = REPO_ROOT / "docs" / "cli.md"
EXIT_CODES_PAGE = REPO_ROOT / "docs" / "reference" / "exit-codes.md"
SCRIPT = REPO_ROOT / "scripts" / "gen_cli_reference.py"
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import gen_cli_reference as gen  # noqa: E402

from agent_audit_kit.cli import cli  # noqa: E402
from agent_audit_kit.commands._help import COMMAND_SECTIONS  # noqa: E402
from agent_audit_kit.commands.scan import scan_cmd  # noqa: E402
from agent_audit_kit.output.frameworks import FRAMEWORK_KEYS  # noqa: E402


def _page() -> str:
    return PAGE.read_text(encoding="utf-8")


def _between(text: str, begin: str, end: str) -> str:
    start = text.index(begin) + len(begin)
    return text[start:text.index(end, start)]


def _section(text: str, heading: str) -> str:
    """From `heading` to the next heading of the same or a higher level."""
    level = len(heading) - len(heading.lstrip("#"))
    start = text.index("\n" + heading + "\n") + 1
    rest = text[start + len(heading):]
    nxt = re.search(r"^#{1,%d} " % level, rest, re.M)
    return rest[: nxt.start()] if nxt else rest


def _leaf_commands() -> list[tuple[str, click.Command]]:
    return [(name, cmd) for name, cmd, _ in gen.iter_commands(cli)]


def test_committed_page_matches_its_generator() -> None:
    text = _page()
    assert gen.rendered(text) == text, "docs/cli.md is stale; run `make cli-reference` and commit it"


def test_check_fails_on_a_stale_page_and_passes_on_a_fresh_one(tmp_path: Path) -> None:
    page = tmp_path / "cli.md"
    stale = re.sub(r"^\| \[`aak watch-cve`\].*\n", "", _page(), count=1, flags=re.M)
    assert stale != _page(), "fixture did not apply"
    page.write_text(stale, encoding="utf-8")
    run = [sys.executable, str(SCRIPT), "--path", str(page)]
    failed = subprocess.run(run + ["--check"], capture_output=True, text=True)
    assert failed.returncode == 1, failed.stdout + failed.stderr
    assert "run `make cli-reference`" in failed.stdout
    written = subprocess.run(run, capture_output=True, text=True)
    assert written.returncode == 0, written.stdout + written.stderr
    assert page.read_text(encoding="utf-8") == _page()
    fresh = subprocess.run(run + ["--check"], capture_output=True, text=True)
    assert fresh.returncode == 0, fresh.stdout + fresh.stderr


def test_every_command_is_in_the_table() -> None:
    block = _between(_page(), gen.COMMANDS_BEGIN, gen.COMMANDS_END)
    rows = re.findall(r"^\| \[`aak ([a-z -]+)`\]", block, re.M)
    leaves = [name for name, _ in _leaf_commands()]
    assert sorted(rows) == sorted(leaves) and len(rows) == len(set(rows))
    # In the order and under the headings `aak --help` prints.
    sections = gen.sectioned_commands(cli)
    assert rows == [name for _, commands in sections for name, _, _ in commands]
    headings = re.findall(r"^#### (.+)$", block, re.M)
    assert headings == [title for title, _ in sections] == [title for title, _ in COMMAND_SECTIONS]
    top_level = cli.list_commands(click.Context(cli))
    assert len(top_level) >= 27
    assert sorted({row.split(" ")[0] for row in rows}) == sorted(top_level), (
        "a top-level command is missing from the table"
    )
    for group in ("corpus", "pipelock", "rule"):
        assert group not in rows, f"`aak {group}` is a group: its subcommands get the rows"


def test_a_command_without_a_network_entry_fails_the_generator(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(gen.NETWORK, "kill")
    with pytest.raises(SystemExit, match="no NETWORK entry for: `aak kill`"):
        gen.render_commands(cli)


def test_a_network_entry_for_no_command_fails_the_generator(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(gen.NETWORK, "teleport", "No")
    with pytest.raises(SystemExit, match="do not exist: teleport"):
        gen.render_commands(cli)


def test_network_column_names_every_opt_in_flag_of_scan() -> None:
    """The scan options that make a connection, each named in its Network cell."""
    for flag in ("--verify-secrets", "--probe-tls", "--llm-scan", "--advisories"):
        assert f"`{flag}`" in gen.NETWORK["scan"]


def _command_section(name: str) -> str:
    return _section(_page(), f"### `aak {name}`")


def _visible_options(cmd: click.Command) -> list[click.Option]:
    return [
        p for p in cmd.params
        if isinstance(p, click.Option) and not p.hidden and not gen._is_version_option(p)
    ]


def test_every_visible_option_of_every_other_command_is_documented() -> None:
    sections = [("", cli)] + [(name, cmd) for name, cmd in _leaf_commands() if name != gen.HAND_WRITTEN]
    checked = 0
    for name, cmd in sections:
        section = _section(_page(), f"### `aak {name}`" if name else "### `aak`")
        for param in _visible_options(cmd):
            for opt in param.opts + param.secondary_opts:
                assert f"`{opt}`" in section, f"`aak {name}` {opt} is missing from docs/cli.md"
                checked += 1
    assert checked > 60, f"checked suspiciously few options: {checked}"


def test_the_generator_leaves_a_hidden_option_out() -> None:
    """No command has a hidden option since 0.9.0 removed `watch-cve --emit`, so
    the check below has nothing of the CLI's to look at; this one keeps it honest."""

    @click.command()
    @click.option("--shown", help="A visible option.")
    @click.option("--kept-quiet", hidden=True, help="A hidden option.")
    def probe(shown: str | None, kept_quiet: str | None) -> None:
        """Probe."""

    table = "\n".join(gen.render_option_table(probe))
    assert "`--shown`" in table
    assert "--kept-quiet" not in table


def test_hidden_options_stay_hidden() -> None:
    hidden = [
        (name, opt)
        for name, cmd in _leaf_commands()
        for p in cmd.params
        if isinstance(p, click.Option) and p.hidden
        for opt in p.opts
    ]
    assert ("watch-cve", "--emit") not in hidden, "0.9.0 removed watch-cve --emit"
    for name, opt in hidden:
        section = _command_section(name) if name != gen.HAND_WRITTEN else _section(_page(), "### Scan Flags")
        assert f"`{opt}`" not in section, f"hidden option `aak {name}` {opt} is documented"


def test_every_long_option_of_scan_is_in_the_scan_flags_table() -> None:
    """The hand-written table missed --preset, --profile, --advisories and five more."""
    table = _section(_page(), "### Scan Flags")
    missing = [
        opt
        for p in scan_cmd.params
        if isinstance(p, click.Option) and not p.hidden and not gen._is_version_option(p)
        for opt in p.opts + p.secondary_opts
        if opt.startswith("--") and not re.search(r"`" + re.escape(opt) + r"[` ]", table)
    ]
    assert not missing, f"scan options missing from the Scan Flags table: {missing}"


def test_compliance_row_lists_what_the_code_accepts() -> None:
    row = next(line for line in _page().splitlines() if line.startswith("| `--compliance"))
    values = re.findall(r"`([a-z0-9-]+)`", _between(row, gen.COMPLIANCE_BEGIN, gen.COMPLIANCE_END))
    assert values == list(FRAMEWORK_KEYS) + ["aicm"]
    assert len(values) >= 9


def test_exit_codes_put_incomplete_ahead_of_fail_on() -> None:
    section = _section(EXIT_CODES_PAGE.read_text(encoding="utf-8"), "## `aak scan`")
    codes = re.findall(r"^\| (\d) \| (.*) \|$", section, re.M)
    assert [code for code, _ in codes] == ["2", "1", "1", "2", "0"]
    incomplete = codes[1][1]
    assert incomplete.startswith("INCOMPLETE")
    assert "whatever `--fail-on` says" in incomplete
    assert "`--allow-scanner-failure`" in incomplete
    assert '"complete": false' in incomplete
    assert "`--fail-on-stale-feed`" in codes[0][1]


def test_the_cli_reference_still_lands_old_exit_code_links_on_a_pointer() -> None:
    """`cli.md#exit-codes` is linked from outside the site; the heading stays and points on."""
    section = _section(_page(), "### Exit Codes")
    assert "(reference/exit-codes.md)" in section


def test_md_inline_escapes_what_markdown_would_act_on() -> None:
    assert gen.md_inline("ollama/<model> or claude-*") == "ollama/&lt;model&gt; or claude-\\*"
    assert gen.md_inline("pip install 'x[pdf]' a|b") == "pip install 'x\\[pdf\\]' a\\|b"
    assert gen.md_inline("keep `claude-* <x>` as written") == "keep `claude-* <x>` as written"
    assert gen.md_inline("rule_id and _edge") == "rule_id and \\_edge"
    with pytest.raises(ValueError, match="pipe"):
        gen.md_inline("a code span `a|b` would split the cell")


#: Stands in for the marker Click 8.3 and later store for an option declared
#: without a default (`Sentinel.UNSET`, an enum defined in `click._utils`), so the
#: tests below hold on every Click, including the 8.1 and 8.2 that have no such marker.
_StandInSentinel = enum.Enum("Sentinel", "UNSET", module="click._utils")


def _no_default_markers() -> list[object]:
    """None, the stand-in, and the installed Click's own UNSET when it has one."""
    markers: list[object] = [None, _StandInSentinel.UNSET]
    real = getattr(click.core, "UNSET", None)
    if real is not None:
        markers.append(real)
    return markers


def test_default_cell_reads_a_missing_default_the_same_on_every_click() -> None:
    """Click 8.3 stores a truthy `Sentinel.UNSET` where 8.2 stored None, and 8.5 does
    so for a flag too, where 8.2 stored False: the page printed `Sentinel.UNSET` in
    the Default column and called `aak scanners --json` "on" until the cell
    stopped reading Click's raw value."""
    for marker in _no_default_markers():
        option = click.Option(["--out"])
        option.default = marker
        assert gen._default(option) == "", marker
        flag = click.Option(["--json"], is_flag=True)
        flag.default = marker
        assert gen._default(flag) == "off", marker
    assert gen._default(click.Option(["--out"])) == ""
    assert gen._default(click.Option(["--json"], is_flag=True)) == "off"
    assert gen._default(click.Option(["--json"], is_flag=True, default=False)) == "off"
    assert gen._default(click.Option(["--strict/--lenient"], default=True)) == "on"
    assert gen._default(click.Option(["--ids"], multiple=True)) == ""
    assert gen._default(click.Option(["--format"], default="md")) == "`md`"
    assert gen._default(click.Option(["--retries"], type=int, default=0)) == "`0`"
    own = enum.Enum("Mode", "UNSET")
    assert gen._default(click.Option(["--mode"], default=own.UNSET)) == "`Mode.UNSET`", (
        "only Click's own markers mean no default"
    )


def _usage_of(cmd: click.Command, name: str) -> str:
    return gen._usage(cmd, click.Context(cmd, info_name=name))


def test_usage_lines_take_one_form_on_every_click() -> None:
    """Click 8.4 brackets the command of a group that runs without one, as `aak`
    does, and stopped printing an optional Choice argument as `[[a|b]]`. The page
    takes those forms whichever Click writes it."""
    assert _usage_of(click.Group("x", invoke_without_command=True), "x") == "x [OPTIONS] [COMMAND] [ARGS]..."
    assert _usage_of(click.Group("x"), "x") == "x [OPTIONS] COMMAND [ARGS]..."
    assert _usage_of(click.Group("x", chain=True), "x") == "x [OPTIONS] COMMAND1 [ARGS]... [COMMAND2 [ARGS]...]..."
    assert _usage_of(click.Group("x", chain=True, invoke_without_command=True), "x") == (
        "x [OPTIONS] [COMMAND1] [ARGS]... [COMMAND2 [ARGS]...]..."
    )
    assert _usage_of(click.Group("x", subcommand_metavar="TOOL ..."), "x") == "x [OPTIONS] TOOL ..."
    cmd = click.Command("c", params=[
        click.Argument(["mode"], type=click.Choice(["a", "b"])),
        click.Argument(["target"], metavar="URL"),
        click.Argument(["sub"], type=click.Choice(["report", "list"]), required=False),
        click.Argument(["path"], required=False),
        click.Argument(["files"], nargs=-1),
    ])
    assert _usage_of(cmd, "c") == "c [OPTIONS] {a|b} URL [report|list] [PATH] [FILES]..."
    assert _usage_of(cli, "aak") == "aak [OPTIONS] [COMMAND] [ARGS]..."

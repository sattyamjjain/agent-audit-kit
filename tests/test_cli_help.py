"""`aak --help` and `aak scan --help` print in sections.

`aak --help` listed every command alphabetically, so `scan` sat between `sbom`
and `scanners` and nothing said where to begin; `aak scan --help` mixed the
flags that open a connection with the offline ones. Both now print from the
tables in `commands/_help.py`, and these tests hold the tables to the commands:
a command or a `scan` option in no section would otherwise land under "Other"
without anyone deciding where it belongs.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.commands import _help
from agent_audit_kit.commands.scan import scan_cmd

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import gen_cli_reference as gen  # noqa: E402


def _help_text(*args: str) -> str:
    result = CliRunner().invoke(cli, [*args, "--help"])
    assert result.exit_code == 0, result.output
    return result.output


def test_every_command_is_in_exactly_one_section() -> None:
    listed = [name for _, names in _help.COMMAND_SECTIONS for name in names]
    assert len(listed) == len(set(listed)), "a command is in two sections"
    assert sorted(listed) == sorted(cli.commands), (
        "COMMAND_SECTIONS and the commands disagree: "
        f"unsectioned {sorted(set(cli.commands) - set(listed))}, missing {sorted(set(listed) - set(cli.commands))}"
    )


def test_help_prints_the_sections_in_order_and_starts_with_scan() -> None:
    text = _help_text()
    headings = [line[:-1] for line in text.splitlines() if line.endswith(":") and not line.startswith(" ")]
    sections = [title for title, _ in _help.COMMAND_SECTIONS]
    assert headings[: len(sections)] == sections, headings
    assert headings[len(sections)] == "Options", "the group's own options come after the commands"
    start = text.split("Start here:\n", 1)[1].split("\n\n", 1)[0]
    assert [line.split()[0] for line in start.splitlines()] == ["scan", "check-file", "discover", "rule"]
    assert "Other:" not in text


def test_help_ends_with_the_start_here_line() -> None:
    text = _help_text()
    assert "Start here: aak scan .   Explain a finding: aak rule show <ID>\n" in text
    assert "Docs: https://sattyamjjain.github.io/agent-audit-kit/docs/" in text


def test_every_section_aligns_its_descriptions() -> None:
    text = _help_text()
    body = text.split("Start here:\n", 1)[1].split("\nOptions:\n", 1)[0]
    columns = {
        len(m.group(1)) for m in re.finditer(r"^(  \S+\s+)\S", body, re.M)
    }
    assert len(columns) == 1, f"command descriptions start in different columns: {columns}"


def test_a_command_in_no_section_is_printed_under_other() -> None:
    @click.group(cls=_help.SectionedGroup)
    def group() -> None:
        """A group."""

    @group.command("scan")
    def _scan() -> None:
        """Scan."""

    @group.command("teleport")
    def _teleport() -> None:
        """Not in any section."""

    text = CliRunner().invoke(group, ["--help"]).output
    assert "Start here:\n  scan" in text
    assert "Other:\n  teleport" in text


def test_the_reference_generator_refuses_a_command_in_no_section(monkeypatch: pytest.MonkeyPatch) -> None:
    sections = tuple((t, tuple(n for n in names if n != "kill")) for t, names in _help.COMMAND_SECTIONS)
    monkeypatch.setattr(_help, "COMMAND_SECTIONS", sections)
    with pytest.raises(SystemExit, match="no COMMAND_SECTIONS section for: `aak kill`"):
        gen.render_commands(cli)


def test_every_scan_option_has_a_section() -> None:
    names = {p.name for p in scan_cmd.params if isinstance(p, click.Option)}
    missing = names - set(_help.SCAN_OPTION_SECTIONS)
    assert not missing, f"scan options in no section of `aak scan --help`: {sorted(missing)}"
    params = {p.name for p in scan_cmd.params} | {"help"}
    stale = set(_help.SCAN_OPTION_SECTIONS) - params
    assert not stale, f"SCAN_OPTION_SECTIONS names parameters scan does not have: {sorted(stale)}"


def test_scan_help_prints_its_sections_in_order() -> None:
    text = _help_text("scan")
    headings = [line[:-1] for line in text.splitlines() if line.endswith(":") and not line.startswith(" ")]
    assert headings == list(_help.SCAN_SECTION_ORDER)
    assert "Other:" not in text


def test_the_network_section_holds_exactly_the_scan_flags_that_connect() -> None:
    """The section heading is a claim: every flag the CLI page says connects is under it."""
    text = _help_text("scan")
    network = text.split("Opt-in network checks:\n", 1)[1].split("\n\n", 1)[0]
    flags = set(re.findall(r"^  (--[a-z-]+)", network, re.M))
    connects = set(re.findall(r"`(--[a-z-]+)`", gen.NETWORK["scan"]))
    assert connects <= flags, f"connecting flags outside the section: {connects - flags}"
    # The rest are the companions of those flags: the model for --llm-scan, the
    # preview for --advisories, and the --live options.
    assert flags - connects == {
        "--llm", "--advisories-dry-run", "--yes", "--live-server", "--live-timeout", "--live-env",
        "--live-allow-private", "--live-out",
    }


def test_cli_py_stays_under_its_limit() -> None:
    n = len((REPO_ROOT / "agent_audit_kit" / "cli.py").read_text(encoding="utf-8").splitlines())
    assert n < 1300, f"cli.py is {n} lines"
    assert "rule_cmd" not in {
        m.group(1) for m in re.finditer(r"^def (\w+)", (REPO_ROOT / "agent_audit_kit" / "cli.py").read_text(), re.M)
    }, "the rule group moved to commands/rule.py"

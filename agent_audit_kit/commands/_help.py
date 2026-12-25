"""`--help` in sections: the commands of `aak --help`, and the options of `aak scan --help`.

`aak --help` listed 27 commands in alphabetical order, so `scan` sat between
`sbom` and `scanners` and nothing said where to start; `aak scan --help` put
the flags that open a network connection among the offline ones. Both now print
in sections, from the two tables below:

* `COMMAND_SECTIONS`: each top-level command in one section, read by
  `SectionedGroup` and by `scripts/gen_cli_reference.py`, which writes the CLI
  page's command tables under the same headings. A command in no section is
  printed under "Other" rather than dropped, and `tests/test_cli_help.py` fails
  on it.
* `SCAN_OPTION_SECTIONS`: each `scan` parameter in one section, read by
  `SectionedCommand`.

Only Click's long-standing help primitives are used (`HelpFormatter.section`,
`write_dl`, `get_help_record`, `get_short_help_str`), which behave the same
from Click 8.1 to 8.5.
"""

from __future__ import annotations

from typing import Any

import click

from agent_audit_kit.rules.links import DOCS_URL

__all__ = [
    "COMMAND_SECTIONS",
    "OTHER",
    "SCAN_OPTION_SECTIONS",
    "START_HERE",
    "SectionedCommand",
    "SectionedGroup",
    "command_sections",
]

#: Top-level commands by section, in the order `aak --help` prints them.
COMMAND_SECTIONS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Start here", ("scan", "check-file", "discover", "rule")),
    ("In your assistant", ("mcp", "hook", "integrate", "vet")),
    ("Fix and track", ("fix", "suggest", "diff", "pin", "verify", "watch")),
    ("Reports and evidence", (
        "report", "score", "sbom", "vex", "evidence", "coverage", "export-rules", "verify-bundle",
    )),
    ("CI and alerts", ("install-precommit", "update", "notify", "watch-cve", "bitbucket-insights")),
    ("Org and fleet", ("policy", "inventory")),
    ("Editor and runtime", ("inspect-ide", "proxy", "kill", "parity")),
    ("Maintainer and data", ("scanners", "corpus", "pipelock")),
)

#: The section a command no table names is printed under.
OTHER = "Other"

#: The epilog of `aak --help`. `\b` keeps Click from rewrapping the two lines.
START_HERE = (
    "\b\n"
    "Start here: aak scan .   Explain a finding: aak rule show <ID>\n"
    f"Docs: {DOCS_URL}"
)


def command_sections(names: list[str]) -> list[tuple[str, list[str]]]:
    """`names` (the commands a group has) in `COMMAND_SECTIONS` order, under their headings.

    A section with none of its commands present is left out; names no section
    lists go last, under `OTHER`.
    """
    present = set(names)
    out: list[tuple[str, list[str]]] = []
    for title, members in COMMAND_SECTIONS:
        shown = [n for n in members if n in present]
        if shown:
            out.append((title, shown))
    listed = {n for _, members in COMMAND_SECTIONS for n in members}
    other = [n for n in names if n not in listed]
    if other:
        out.append((OTHER, other))
    return out


def _write_sections(
    formatter: click.HelpFormatter, sections: list[tuple[str, list[tuple[str, str]]]]
) -> None:
    """One `write_dl` per section, the first column padded so every section aligns."""
    terms = [term for _, rows in sections for term, _ in rows]
    if not terms:
        return
    width = min(max(len(t) for t in terms), 30)  # 30: write_dl's own col_max
    for title, rows in sections:
        with formatter.section(title):
            formatter.write_dl([(term.ljust(width), text) for term, text in rows])


class SectionedGroup(click.Group):
    """A group whose `--help` lists its commands under `COMMAND_SECTIONS` headings.

    The commands come before the group's own options, so `aak --help` opens with
    "Start here" rather than with `--emit-coverage`.
    """

    def format_options(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        self.format_commands(ctx, formatter)
        click.Command.format_options(self, ctx, formatter)

    def format_commands(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        commands: dict[str, click.Command] = {}
        for name in self.list_commands(ctx):
            cmd = self.get_command(ctx, name)
            if cmd is not None and not cmd.hidden:
                commands[name] = cmd
        if not commands:
            return
        limit = formatter.width - 6 - max(len(name) for name in commands)
        sections = [
            (title, [(name, commands[name].get_short_help_str(limit)) for name in names])
            for title, names in command_sections(list(commands))
        ]
        _write_sections(formatter, sections)


#: Every `scan` parameter's section in `aak scan --help`. The order of this
#: tuple is the order of the sections; within one, options keep their order on
#: the command.
SCAN_OPTION_SECTIONS: dict[str, str] = {
    # Output
    "output_format": "Output",
    "min_severity": "Output",
    "output_file": "Output",
    "extra_report": "Output",
    "group_by": "Output",
    "quiet": "Output",
    "show_score": "Output",
    "owasp_report": "Output",
    "compliance": "Output",
    "include_advisory": "Output",
    "airlock_policy_out": "Output",
    # What to scan
    "path": "What to scan",
    "include_user_config": "What to scan",
    "machine": "What to scan",
    "ignore_paths": "What to scan",
    "rules": "What to scan",
    "exclude_rules": "What to scan",
    "custom_rules": "What to scan",
    "preset": "What to scan",
    "profile": "What to scan",
    "config_path": "What to scan",
    "list_configs": "What to scan",
    "split_by_config": "Output",
    "diff_base": "What to scan",
    "sessions": "What to scan",
    "from_stdin": "What to scan",
    "as_path": "What to scan",
    # Gating and exit code
    "fail_on": "Gating and exit code",
    "allow_scanner_failure": "Gating and exit code",
    "max_scan_time": "Gating and exit code",
    # Org policy: a platform team's defaults, floor and lists (docs/how-to/org-policy.md).
    "org_policy": "Org policy",
    "require_policy_sha256": "Org policy",
    # Suppression and baseline
    "baseline": "Suppression and baseline",
    "create_baseline": "Suppression and baseline",
    "no_suppressions": "Suppression and baseline",
    "show_suppressed": "Suppression and baseline",
    "sarif_suppressed": "Suppression and baseline",
    # Feeds
    "max_feed_age": "Feeds",
    "fail_on_stale_feed": "Feeds",
    # Opt-in network checks: the only scan flags that open a connection.
    "verify_secrets": "Opt-in network checks",
    "probe_tls": "Opt-in network checks",
    "llm_scan": "Opt-in network checks",
    "llm_model": "Opt-in network checks",
    "advisories_repo": "Opt-in network checks",
    "advisories_dry_run": "Opt-in network checks",
    "allow_policy_fetch": "Opt-in network checks",
    # `--live` starts approved servers and connects to https ones (docs/live.md).
    "live": "Opt-in network checks",
    "yes": "Opt-in network checks",
    "live_server": "Opt-in network checks",
    "live_timeout": "Opt-in network checks",
    "live_env": "Opt-in network checks",
    "live_allow_private": "Opt-in network checks",
    "live_out": "Opt-in network checks",
    # CI
    "ci": "CI",
    "step_summary": "CI",
    "pr_summary_out": "CI",
    "fingerprint_strategy": "CI",
    # Debug
    "verbose": "Debug",
    "strict_loading": "Debug",
    # Help
    "version": "Help",
    "help": "Help",
}

SCAN_SECTION_ORDER: tuple[str, ...] = tuple(dict.fromkeys(SCAN_OPTION_SECTIONS.values()))


class SectionedCommand(click.Command):
    """A command whose `--help` lists its options under `SCAN_OPTION_SECTIONS` headings."""

    option_sections: dict[str, str] = SCAN_OPTION_SECTIONS

    def format_options(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        grouped: dict[str, list[tuple[str, str]]] = {}
        for param in self.get_params(ctx):
            # From Click 8.5.1 an argument has a help record too; like Click's own
            # format_options, the options list leaves arguments to the usage line.
            if isinstance(param, click.Argument):
                continue
            record: Any = param.get_help_record(ctx)
            if record is None:
                continue
            # The help option is named `help` up to Click 8.4 and
            # `_click_default_help` from 8.5, so it is found by its flags.
            is_help = bool(set(param.opts) & set(ctx.help_option_names))
            title = self.option_sections.get("help" if is_help else param.name or "", OTHER)
            grouped.setdefault(title, []).append(record)
        order = list(SCAN_SECTION_ORDER) + [OTHER]
        _write_sections(formatter, [(t, grouped[t]) for t in order if t in grouped])

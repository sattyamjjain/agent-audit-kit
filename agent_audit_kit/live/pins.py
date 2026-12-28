"""`aak pin --live` and `aak verify --live`: pins of what servers list at run time.

`pin_tools` lists every configured server the options allow and returns the
tools of each one whose `tools/list` was read to the end; `pinning.write_pins`
records them as `live:<server>/<tool>` entries beside the config's own pins.
`compare` lists them again and hands both kinds of listing to
`pinning.verify_live_pins`, which reports AAK-RUGPULL-001/-002/-003 with
evidence prefixed `[live]`. A server that was not listed this time keeps its
old live pins, and `compare` names it as not compared.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent_audit_kit._output_file import write_output
from agent_audit_kit.live.options import LiveOptions
from agent_audit_kit.live.run import LiveReport, run_live
from agent_audit_kit.pinning import LiveComparison, verify_live_pins


def write_snapshot(report: LiveReport, path: str, project_root: Path) -> None:
    """Write the `live-v1` snapshot to `path` (`_output_file.write_output`)."""
    write_output(Path(path), json.dumps(report.snapshot(), indent=2, default=str) + "\n", project_root)


def _run(project_root: Path, options: LiveOptions, echo: Callable[[str], None]) -> LiveReport:
    report = run_live(project_root, options, echo=echo)
    for line in report.stderr_lines(options.verbose):
        echo(line)
    if options.out:
        write_snapshot(report, options.out, project_root)
    return report


def pin_tools(project_root: Path, options: LiveOptions, echo: Callable[[str], None]) -> dict[str, list[Any]]:
    """Server name to the tools it listed in full, for `pinning.write_pins`."""
    return _run(project_root, options, echo).tools_by_server(complete=True)


def compare(project_root: Path, options: LiveOptions, echo: Callable[[str], None]) -> LiveComparison:
    """List the servers again and compare the live pins with what they listed.

    Raises:
        PinFileError: the pin file cannot be read.
    """
    report = _run(project_root, options, echo)
    return verify_live_pins(
        project_root, report.tools_by_server(complete=True), report.tools_by_server(complete=False),
    )

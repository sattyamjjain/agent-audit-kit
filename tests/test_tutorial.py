"""docs/tutorials/first-scan.md runs as the page says it does.

A tutorial is the one page a new user follows word for word, so a command whose
output or exit code moved under it is a broken first hour. Each command block the
page marks `<!-- tutorial-step exit=N shows="..." creates=FILE -->` is run here, in
page order, in one temporary project, and each config block marked
`<!-- tutorial-file path=P -->` is written there first. The first config must be
example 01's, so the page cannot drift from the example it names.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli

REPO_ROOT = Path(__file__).resolve().parent.parent
PAGE = REPO_ROOT / "docs" / "tutorials" / "first-scan.md"
EXAMPLE = REPO_ROOT / "examples" / "vulnerable-configs" / "01-no-auth-remote" / ".mcp.json"

_MARKED = re.compile(
    r"^<!-- tutorial-(?P<kind>step|file)(?P<attrs>[^\n]*?)-->\n```(?P<lang>\w+)\n(?P<body>.*?)^```$",
    re.M | re.S,
)
_FENCE = re.compile(r"^```(?P<lang>\w*)\n(?P<body>.*?)^```$", re.M | re.S)


def _attrs(raw: str) -> dict[str, str]:
    pairs = (token.split("=", 1) for token in shlex.split(raw))
    return {key: value for key, value in pairs}


def _blocks() -> list[tuple[str, dict[str, str], str, str]]:
    text = PAGE.read_text(encoding="utf-8")
    return [(m["kind"], _attrs(m["attrs"]), m["lang"], m["body"]) for m in _MARKED.finditer(text)]


def test_the_page_has_its_eight_numbered_steps() -> None:
    text = PAGE.read_text(encoding="utf-8")
    numbered = re.findall(r"^## (\d+)\. ", text, re.M)
    assert numbered == [str(n) for n in range(1, 9)]


def test_every_aak_command_on_the_page_is_a_marked_step() -> None:
    """An unmarked command block is one this test never runs, so it could rot."""
    text = PAGE.read_text(encoding="utf-8")
    marked = {m["body"] for m in _MARKED.finditer(text) if m["kind"] == "step"}
    for fence in _FENCE.finditer(text):
        if fence["lang"] == "bash" and any(line.startswith("aak ") for line in fence["body"].splitlines()):
            assert fence["body"] in marked, f"unmarked aak command block:\n{fence['body']}"


def test_each_step_holds_one_aak_command() -> None:
    steps = [body for kind, _, _, body in _blocks() if kind == "step"]
    assert len(steps) >= 8
    for body in steps:
        lines = [line for line in body.splitlines() if line.strip()]
        assert len(lines) == 1 and lines[0].startswith("aak "), body


def test_the_first_config_is_example_01() -> None:
    files = [(attrs, body) for kind, attrs, _, body in _blocks() if kind == "file"]
    assert files, "the page writes no config"
    attrs, body = files[0]
    assert attrs == {"path": ".mcp.json"}
    assert body.strip() == EXAMPLE.read_text(encoding="utf-8").strip()


def test_every_step_runs_as_the_page_says(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    ran = 0
    for kind, attrs, _lang, body in _blocks():
        if kind == "file":
            (tmp_path / attrs["path"]).write_text(body, encoding="utf-8")
            continue
        args = shlex.split(body.strip())[1:]
        result = runner.invoke(cli, args)
        shown = f"`{body.strip()}` (exit {result.exit_code}):\n{result.output}"
        assert result.exit_code == int(attrs["exit"]), shown
        for expected in filter(None, attrs.get("shows", "").split(",")):
            assert expected in result.output, f"{expected!r} missing from {shown}"
        if "creates" in attrs:
            assert (tmp_path / attrs["creates"]).is_file(), shown
        ran += 1
    assert ran >= 8

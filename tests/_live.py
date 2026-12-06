"""Shared pieces of the `aak scan --live` tests (tests/test_live_*.py).

`server(...)` is a config entry that starts the fake MCP server
(tests/fixtures/live/fake_mcp_server.py) with this interpreter; each records its
pid (and any child's) under `pids/` in the project, and the `reaper` fixture
kills whatever is still running there when the test ends, so no test leaves a
process behind even when it fails.
"""

from __future__ import annotations

import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any


from agent_audit_kit.live.options import LiveOptions
from agent_audit_kit.live.run import LiveReport, run_live

FIXTURES = Path(__file__).parent / "fixtures" / "live"
FAKE = FIXTURES / "fake_mcp_server.py"


def fake_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("fake_mcp_server", FAKE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def server(root: Path, name: str, *args: str, env: dict[str, str] | None = None) -> dict[str, Any]:
    """A stdio entry starting the fake as `name`, logging to `<root>/<name>.log`."""
    pids = root / "pids"
    pids.mkdir(exist_ok=True)
    entry: dict[str, Any] = {
        "command": sys.executable,
        "args": [str(FAKE), *args, "--log", str(root / f"{name}.log"), "--pid-file", str(pids / name)],
    }
    if env:
        entry["env"] = env
    return entry


def remote(url: str) -> dict[str, Any]:
    """An entry for the remote server at `url` (built here, not written as a JSON-looking
    literal in each test, which the repository's own self-scan would read as a config)."""
    return {"url": url}


def write_config(root: Path, servers: dict[str, Any], name: str = ".mcp.json") -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")
    return path


def methods(root: Path, name: str) -> list[str]:
    log = root / f"{name}.log"
    return log.read_text(encoding="utf-8").split("\n")[:-1] if log.is_file() else []


def pids(root: Path, name: str) -> list[int]:
    path = root / "pids" / name
    return [int(p) for p in path.read_text(encoding="utf-8").split()] if path.is_file() else []


def alive(pid: int) -> bool:
    if os.name == "nt":
        # `os.kill(pid, 0)` would end the process on Windows: ask tasklist instead.
        listing = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True)
        return str(pid) in listing.stdout.split()
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        # A zombie still answers kill(0); its state says it is gone (Linux; macOS has no /proc).
        with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
            return handle.read().split(") ", 1)[1][:1] != "Z"
    except OSError:
        return True


def gone(pid: int, seconds: float = 5.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if not alive(pid):
            return True
        time.sleep(0.05)
    return not alive(pid)


def run(root: Path, *, ask: bool = False, **options: Any) -> tuple[LiveReport, list[str]]:
    lines: list[str] = []
    report = run_live(root, LiveOptions(**options), echo=lines.append, ask=ask)
    return report, lines


def outcome(report: LiveReport, name: str) -> Any:
    return next(o for o in report.outcomes if o.plan.name == name)


def aak(*args: str, input: str | None = None) -> Any:
    """`aak ARGS` through Click's runner, stdout and stderr kept apart."""
    from click.testing import CliRunner

    from agent_audit_kit.cli import cli

    try:
        runner = CliRunner(mix_stderr=False)  # type: ignore[call-arg]
    except TypeError:
        runner = CliRunner()
    return runner.invoke(cli, list(args), input=input, catch_exceptions=False)


def findings(result: Any) -> list[dict[str, Any]]:
    """The findings of a `--format json` run (Click's runner echoes a prompt's typed
    answer to stdout ahead of the report)."""
    text = result.stdout
    return list(json.loads(text[text.index("{"):])["findings"])


def use_feed(source: Path) -> None:
    """Make `source` the cached malicious-release feed (the tests' home is empty)."""
    from agent_audit_kit import malicious_feed

    target = malicious_feed.cache_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")


def reap(tmp_path: Path) -> Iterator[Path]:
    """The body of each module's `reaper` fixture: `tmp_path`, and every process a
    fake under it recorded is killed afterwards."""
    yield tmp_path
    for pid_file in tmp_path.rglob("pids/*"):
        for pid in (int(p) for p in pid_file.read_text(encoding="utf-8").split()):
            if alive(pid):
                try:
                    os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
                except OSError:
                    pass

"""The MCP TypeScript SDK client of the `aak proxy` real-client tests
(tests/test_proxy_stdio_real_client.py over stdio, tests/test_proxy_real_client.py
over Streamable HTTP).

The client is tests/fixtures/proxy_stdio/ts_client/client.mjs on
`@modelcontextprotocol/client`, pinned in that directory's package.json and
package-lock.json. Nothing here installs it: `npm ci` there, with Node.js on PATH,
enables the tests, and without it they skip and say how. CI installs it in its
reports job and sets `AAK_TEST_TS_CLIENT=required` there, which turns the skip into
a failure, so a run that skipped cannot pass for one that ran.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
CLIENT_DIR = Path(__file__).parent / "fixtures" / "proxy_stdio" / "ts_client"
PACKAGE = "@modelcontextprotocol/client"
REQUIRED_ENV = "AAK_TEST_TS_CLIENT"


def pin() -> str:
    package = json.loads((CLIENT_DIR / "package.json").read_text(encoding="utf-8"))
    return str(package["dependencies"][PACKAGE])


def problem(sdk_error: str | None) -> str | None:
    """Why the TypeScript client cannot run here, or None. `sdk_error` is why the
    MCP Python SDK 2.x, which serves the client's server, did not import."""
    if sdk_error is not None:
        return f"the server side needs MCP Python SDK 2.x: {sdk_error}"
    if shutil.which("node") is None:
        return "Node.js is not on PATH"
    installed = CLIENT_DIR / "node_modules" / PACKAGE / "package.json"
    pinned = pin()
    if not installed.is_file():
        return f"{PACKAGE} {pinned} is not installed; run `npm ci` in {CLIENT_DIR.relative_to(REPO)}"
    version = json.loads(installed.read_text(encoding="utf-8")).get("version")
    if version != pinned:
        return f"{PACKAGE} {version} is installed where the test pins {pinned}; run `npm ci` there again"
    return None


def require(sdk_error: str | None) -> None:
    """Skip the calling test when the client cannot run, or fail it where
    `AAK_TEST_TS_CLIENT=required` says it must run."""
    why = problem(sdk_error)
    if why is None:
        return
    if os.environ.get(REQUIRED_ENV) == "required":
        pytest.fail(f"TypeScript SDK client required by {REQUIRED_ENV}, but {why}")
    pytest.skip(f"TypeScript SDK client: {why}")


def run(mode: str, argument: str, target: list[str], env: dict[str, str], errlog: Path,
        timeout: float) -> dict[str, Any]:
    """Run client.mjs in `mode` against `target` (a server command, or
    `["--url", URL]`) and return what it saw; its stderr goes to `errlog`."""
    with errlog.open("w", encoding="utf-8") as err:
        done = subprocess.run(
            ["node", str(CLIENT_DIR / "client.mjs"), mode, argument, *target],
            stdout=subprocess.PIPE, stderr=err, env=env, timeout=timeout, check=False,
        )
    error = errlog.read_text(encoding="utf-8")
    assert done.returncode == 0, f"the TypeScript client failed ({errlog.stem}, {mode}):\n{error}"
    return dict(json.loads(done.stdout.decode("utf-8").strip().splitlines()[-1]))

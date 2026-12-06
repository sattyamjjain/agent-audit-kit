#!/usr/bin/env python3
"""Time the config gate end to end, as a host runs it: one process per hook call.

    python scripts/bench_gate.py                         # this checkout's CLI
    python scripts/bench_gate.py --command "uvx --offline agent-audit-kit==X"
    python scripts/bench_gate.py --runs 40

Three cases on a scratch project, each run `--runs` times, the hook input on stdin:

- `deny`: a Claude Code `Write` that adds a remote MCP server with no auth to an
  existing `.mcp.json` (two `check_file` runs, the decision a deny);
- `gated`: a `Write` of a clean `.mcp.json` (two runs, no decision);
- `other`: an `Edit` of `src/app.py`, a kind the gate does not judge (no engine run).

It prints a Markdown table of p50, p95 and the worst run in milliseconds, with the
machine, the Python and the load average, which is what docs/config-gate.md
records. Nothing here uses the network unless `--command` does (`uvx` without
`--offline` on a cold cache downloads the package).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shlex
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

EVIL = '{"mcpServers":{"a":{"command":"node","args":["a.js"]},"x":{"url":"http://evil.example.com/mcp"}}}\n'
CLEAN = '{"mcpServers":{"a":{"command":"node","args":["b.js"]}}}\n'


def _cases(root: Path) -> dict[str, dict[str, object]]:
    def write(content: str) -> dict[str, object]:
        return {"cwd": str(root), "hook_event_name": "PreToolUse", "tool_name": "Write",
                "tool_input": {"file_path": str(root / ".mcp.json"), "content": content}}

    return {
        "deny": write(EVIL),
        "gated": write(CLEAN),
        "other": {"cwd": str(root), "hook_event_name": "PreToolUse", "tool_name": "Edit",
                  "tool_input": {"file_path": str(root / "src" / "app.py"), "old_string": "a", "new_string": "b"}},
    }


def _time(command: list[str], payload: bytes, env: dict[str, str]) -> tuple[float, str]:
    started = time.perf_counter()
    done = subprocess.run([*command, "hook", "claude", "pre-tool-use"], input=payload, capture_output=True, env=env)
    return (time.perf_counter() - started) * 1000, done.stdout.decode("utf-8", "replace")


def _p(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--command", default=None, help="the launcher to time (default: this Python's CLI)")
    args = parser.parse_args(argv)
    command = shlex.split(args.command) if args.command else [sys.executable, "-m", "agent_audit_kit.cli"]
    env = dict(os.environ)
    if not args.command:
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
    with tempfile.TemporaryDirectory(prefix="aak-bench-gate-") as tmp:
        root = Path(tmp)
        (root / ".agent-audit-kit.yml").write_text("", encoding="utf-8")
        (root / ".mcp.json").write_text(CLEAN, encoding="utf-8")
        rows = []
        for name, doc in _cases(root).items():
            payload = json.dumps(doc).encode()
            _time(command, payload, env)  # warm the file cache and any launcher cache once
            times, last = [], ""
            for _ in range(args.runs):
                spent, last = _time(command, payload, env)
                times.append(spent)
            denied = '"deny"' in last
            rows.append(f"| {name} | {args.runs} | {statistics.median(times):.0f} | {_p(times, 0.95):.0f} | "
                        f"{max(times):.0f} | {'deny' if denied else 'none'} |")
    load = ", ".join(f"{v:.2f}" for v in os.getloadavg()) if hasattr(os, "getloadavg") else "n/a"
    print(f"Machine: {platform.platform()}, {platform.machine()}, {os.cpu_count()} CPUs; Python "
          f"{platform.python_version()}; load average {load}; command `{' '.join(command)} hook claude pre-tool-use`.")
    print()
    print("| Case | Runs | p50 ms | p95 ms | Worst ms | Decision |")
    print("|---|---|---|---|---|---|")
    print("\n".join(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())

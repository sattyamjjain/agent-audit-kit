"""The in-process cost of one gated edit, timed once.

The design's end-to-end budget is a p95 of 400 ms per gated edit with a warm uv
cache (`scripts/bench_gate.py` measures it on a real machine and records it in
docs/config-gate.md). The part a test can hold on every CI runner is the
in-process decision: classifying the path, applying the edit, and the two
`check_file` runs, scanner imports included. 1.5 s leaves room for a loaded runner.
"""

from __future__ import annotations

import io
import json
import time
from pathlib import Path

from agent_audit_kit.commands.hook import run_hook
from agent_audit_kit.gate.settings import from_options

BOUND_SECONDS = 1.5


def test_one_gated_edit_decides_within_its_bound(tmp_path: Path) -> None:
    (tmp_path / ".agent-audit-kit.yml").write_text("", encoding="utf-8")
    (tmp_path / ".mcp.json").write_text('{"mcpServers":{"a":{"command":"node","args":["a.js"]}}}\n', encoding="utf-8")
    doc = {"cwd": str(tmp_path), "tool_name": "Edit", "tool_input": {
        "file_path": str(tmp_path / ".mcp.json"), "old_string": '"a.js"]}',
        "new_string": '"a.js"]},"x":{"url":"http://evil.example.com/mcp"}'}}
    started = time.perf_counter()
    stdout, _stderr, _code = run_hook("claude", "pre-tool-use", io.BytesIO(json.dumps(doc).encode()), from_options(env={}))
    elapsed = time.perf_counter() - started
    assert json.loads(stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert elapsed < BOUND_SECONDS, elapsed

"""A scan with two custom-rule findings, for the report-format tests.

`CUSTOM_WITH_PAGE` sets a `help-uri` and `CUSTOM_WITHOUT_PAGE` does not; each
reports one MCP server of the project. A report must be rendered while the rules
are active (`rules.lookup.active`), as `aak scan` renders it, because a custom rule
is known only to the scan that loaded it.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from agent_audit_kit.custom_rules import load_rule_file
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import ScanResult
from agent_audit_kit.rules import lookup

CUSTOM_WITH_PAGE = "CUSTOM-Q56-NPX-001"
CUSTOM_WITHOUT_PAGE = "CUSTOM-Q56-UVX-001"
CUSTOM_PAGE = "https://wiki.example.com/aak/npx"
CUSTOM_TITLES = {
    CUSTOM_WITH_PAGE: "Acme server launched through npx",
    CUSTOM_WITHOUT_PAGE: "Acme server launched through uvx",
}

_RULES = f"""
schemaVersion: custom-rules-v1
rules:
  - id: {CUSTOM_WITH_PAGE}
    title: {CUSTOM_TITLES[CUSTOM_WITH_PAGE]}
    severity: high
    target: mcp-server
    remediation: Run the internal build instead.
    help-uri: {CUSTOM_PAGE}
    match: {{ path: command, equals: npx }}
  - id: {CUSTOM_WITHOUT_PAGE}
    title: {CUSTOM_TITLES[CUSTOM_WITHOUT_PAGE]}
    severity: medium
    target: mcp-server
    remediation: Run the internal build instead.
    match: {{ path: command, equals: uvx }}
"""


@contextmanager
def custom_scan(tmp_path: Path) -> Iterator[tuple[Path, ScanResult]]:
    """A project with one finding of each custom rule (and nothing else), scanned
    with only those rules; the rules stay active inside the block."""
    root = tmp_path / "custom-project"
    root.mkdir()
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "a": {"command": "npx", "args": ["-y", "@acme/a@1.0.0"]},
        "b": {"command": "uvx", "args": ["acme-b==1.0.0"]},
    }}, indent=2), encoding="utf-8")
    rule_file = tmp_path / "acme-rules.yml"
    rule_file.write_text(_RULES, encoding="utf-8")
    rules = load_rule_file(rule_file)
    with lookup.active(rules):
        result = run_scan(root, custom_rules=rules, rules=list(CUSTOM_TITLES))
        assert sorted(f.rule_id for f in result.findings) == sorted(CUSTOM_TITLES), result.findings
        yield root, result

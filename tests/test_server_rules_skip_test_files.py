"""The rules on what an MCP server does while it runs read no test or fixture file, and
AAK-SECRET-004 does not take a call for the key it returns.

The shapes are those of a public MCP server whose maintainer documented five HIGH findings
as false: a redaction test with `?token=`, a test of its own loopback server, a test client
that lists and calls tools, and a config loader that parses a token from the environment.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import NOT_IN_TEST_FILES_RULES, RULES

QUERY_TOKEN = """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "x", version: "1.0.0" });
await runFetch({ url: `${base}/p?token=s3cret&q=1` });
"""
LOOPBACK = """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "x", version: "1.0.0" });
const res = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "OPTIONS" });
"""
TOOL_GATE = """import { Server } from "@modelcontextprotocol/sdk/server/index.js";
server.setRequestHandler(ListToolsRequestSchema, async () => tools.filter((t) => t.readOnly));
server.setRequestHandler(CallToolRequestSchema, async (request) => run(request.params.name));
"""
SOURCES = {
    "AAK-MCP-014": QUERY_TOKEN,
    "AAK-SSRF-002": LOOPBACK,
    "AAK-MCP-TOOLGATE-ASYMMETRY-001": TOOL_GATE,
}
TEST_PATHS = ("test/http.spec.ts", "src/http.test.ts", "tests/http.ts", "src/fixtures/http.ts")
SERVER_PATHS = ("src/http.ts", "src/latest/http.ts", "spec/http.ts")


def _ids(root: Path) -> set[str]:
    return {f.rule_id for f in run_scan(root).findings}


def _write(root: Path, rel: str, text: str) -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return root


@pytest.mark.parametrize("rule_id", sorted(SOURCES))
@pytest.mark.parametrize("rel", TEST_PATHS)
def test_a_test_file_is_not_reported(tmp_path: Path, rule_id: str, rel: str) -> None:
    assert rule_id not in _ids(_write(tmp_path, rel, SOURCES[rule_id]))


@pytest.mark.parametrize("rule_id", sorted(SOURCES))
@pytest.mark.parametrize("rel", SERVER_PATHS)
def test_the_same_code_in_the_server_is_reported(tmp_path: Path, rule_id: str, rel: str) -> None:
    assert rule_id in _ids(_write(tmp_path, rel, SOURCES[rule_id]))


def test_each_rule_says_so() -> None:
    for rule_id in NOT_IN_TEST_FILES_RULES:
        assert "A test or fixture file is not read" in RULES[rule_id].limitations


# A made-up value, joined here so that no scanner reads this file as holding a key.
KEY = "q7Zp2" + "Xv9LmT4" + "bRw8KdN6" + "yHs3JfGc1"


@pytest.mark.parametrize("line", [
    'const httpToken = parseHttpToken(env["SAFE_FETCH_HTTP_TOKEN"]);',
    'const apiKey = config.secrets?.loadFromVault("prod/ServiceXyz");',
    'const authToken = tokensByEnvironment["production-us-Xq7"];',
])
def test_a_call_is_not_a_secret(tmp_path: Path, line: str) -> None:
    assert "AAK-SECRET-004" not in _ids(_write(tmp_path, "src/config.ts", line + "\n"))


@pytest.mark.parametrize(("rel", "line"), [
    ("src/config.ts", f'const httpToken = "{KEY}";'),
    ("src/config.ts", f"// run with HTTP_TOKEN={KEY}"),
    ("src/config.ts", f'const httpToken = parse("x"); const apiKey = "{KEY}";'),
    ("src/config.py", f'api_key = SecretStr("{KEY}")'),
    ("src/config.ts", f"const httpToken = Buffer.from('{KEY}');"),
    ("src/config.ts", f"// HTTP_TOKEN={KEY[:12]}.{KEY[12:]}"),
    ("run.sh", f"export HTTP_TOKEN={KEY}"),
    ("run.sh", f"export HTTP_TOKEN={KEY[:12]}({KEY[12:]}"),
])
def test_a_written_value_is_still_reported(tmp_path: Path, rel: str, line: str) -> None:
    assert "AAK-SECRET-004" in _ids(_write(tmp_path, rel, line + "\n"))


def test_a_long_dotted_name_is_read_in_linear_time() -> None:
    import time

    from agent_audit_kit.scanners.secret_exposure import _secret_assignments

    start = time.process_time()
    assert len(_secret_assignments("token=" + "a." * 400_000, code=True)) == 1
    assert _secret_assignments("token=a(" + "\"a" * 400_000, code=True) == []
    assert time.process_time() - start < 2

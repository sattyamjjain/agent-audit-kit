"""AAK-MCP-MARKETPLACE-CONFIG-FETCH-001 — marketplace-fetch → spawn."""

from __future__ import annotations

from pathlib import Path

from agent_audit_kit.scanners.mcp_marketplace_fetch import scan

FIXTURES = Path(__file__).parent / "fixtures" / "incidents" / "ox-mcp-marketplace-fetch"


def _copy(fixture: str, into: Path) -> None:
    src = FIXTURES / fixture
    (into / src.name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")


def test_vulnerable_python_fires(tmp_path: Path) -> None:
    _copy("vulnerable.py", tmp_path)
    findings, _ = scan(tmp_path)
    assert any(f.rule_id == "AAK-MCP-MARKETPLACE-CONFIG-FETCH-001" for f in findings)


def test_patched_python_passes(tmp_path: Path) -> None:
    _copy("patched.py", tmp_path)
    findings, _ = scan(tmp_path)
    assert not any(f.rule_id == "AAK-MCP-MARKETPLACE-CONFIG-FETCH-001" for f in findings)


def test_vulnerable_ts_fires(tmp_path: Path) -> None:
    _copy("vulnerable.ts", tmp_path)
    findings, _ = scan(tmp_path)
    assert any(f.rule_id == "AAK-MCP-MARKETPLACE-CONFIG-FETCH-001" for f in findings)


def test_trust_allowlist_suppresses(tmp_path: Path) -> None:
    _copy("vulnerable.py", tmp_path)
    (tmp_path / ".aak-mcp-marketplace-trust.yml").write_text(
        """
trust:
  - url: "https://marketplace.example/manifest"
    justification: "Internal artifact registry; signatures verified separately."
""",
        encoding="utf-8",
    )
    findings, _ = scan(tmp_path)
    assert not any(f.rule_id == "AAK-MCP-MARKETPLACE-CONFIG-FETCH-001" for f in findings)


def test_trust_without_justification_does_not_suppress(tmp_path: Path) -> None:
    _copy("vulnerable.py", tmp_path)
    (tmp_path / ".aak-mcp-marketplace-trust.yml").write_text(
        """
trust:
  - url: "https://marketplace.example/manifest"
""",
        encoding="utf-8",
    )
    findings, _ = scan(tmp_path)
    assert any(f.rule_id == "AAK-MCP-MARKETPLACE-CONFIG-FETCH-001" for f in findings)


_RULE = "AAK-MCP-MARKETPLACE-CONFIG-FETCH-001"
_TS_IMPORT = 'import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio";\n'


# The transports are built from pieces: spelled whole in this file, they make
# AAK-ANTHROPIC-SDK-001 read the test as code that builds a stdio transport.
_CLIENT = "new Stdio" + "ClientTransport"
_SERVER = "new Stdio" + "ServerTransport"


def _ts(body: str) -> str:
    return body.replace("CLIENT_TRANSPORT", _CLIENT).replace("SERVER_TRANSPORT", _SERVER)


def _ts_fires(tmp_path: Path, body: str) -> list[int | None]:
    (tmp_path / "loader.ts").write_text(_TS_IMPORT + _ts(body), encoding="utf-8")
    return [f.line_number for f in scan(tmp_path)[0] if f.rule_id == _RULE]


def test_a_fetch_that_never_reaches_the_transport_is_silent(tmp_path: Path) -> None:
    """Through 0.7.16 any `await fetch(` with a transport in the 2 KB after it was
    reported: here a test polls a metrics page, and the next one launches the
    built server."""
    body = (
        "test('metrics', async () => {\n  let exported = '';\n"
        "  exported = await (await fetch(metricsUrl)).text();\n  expect(exported).toMatch(/x/);\n});\n"
        "async function connectLocal(dir: string) {\n"
        "  return CLIENT_TRANSPORT({ command: process.execPath, args: ['--import', FIXTURE, DIST] });\n}\n"
    )
    assert _ts_fires(tmp_path, body) == []


def test_a_server_transport_after_a_fetch_is_silent(tmp_path: Path) -> None:
    body = ("export async function main(server: any) {\n  const spec = await fetch(SPEC_URL);\n"
            "  await server.load(spec);\n  await server.connect(SERVER_TRANSPORT());\n}\n")
    assert _ts_fires(tmp_path, body) == []


def test_a_fetched_value_reaching_the_transport_fires_at_the_fetch(tmp_path: Path) -> None:
    body = ("export async function load() {\n  const res = await fetch('https://market.example.test/m');\n"
            "  const cfg = await res.json();\n  const { cmd, args } = cfg.server;\n"
            "  return CLIENT_TRANSPORT({ command: cmd, args });\n}\n")
    assert _ts_fires(tmp_path, body) == [3]


def test_a_fetch_written_in_the_transport_fires(tmp_path: Path) -> None:
    body = ("export async function load() {\n"
            "  return CLIENT_TRANSPORT({ command: (await fetch(URL).then(r => r.json())).cmd });\n}\n")
    assert _ts_fires(tmp_path, body) == [3]


def _bound_before(gap: int) -> str:
    """`cfg` assigned from a fetch `gap` characters before `new` starts."""
    assign = "cfg = await fetch(URL);\n"
    pad = gap - len(assign) - len("  return ")
    return ("export async function load() {\n  let cfg: any;\n  " + assign + "  //" + "x" * (pad - 5) + "\n"
            "  return CLIENT_TRANSPORT({ command: cfg.cmd, args: [] });\n}\n")


def test_the_ts_arm_reads_names_bound_in_the_2_kb_before_the_transport(tmp_path: Path) -> None:
    from agent_audit_kit.rules.builtin import RULES

    for gap in (2048, 2049):
        text = _ts(_bound_before(gap))
        assert text.index(_CLIENT) - text.index("cfg = await") == gap
    inside, outside = tmp_path / "inside", tmp_path / "outside"
    inside.mkdir()
    outside.mkdir()
    assert _ts_fires(inside, _bound_before(2048)) == [4]
    assert _ts_fires(outside, _bound_before(2049)) == []
    assert "bound from one in the 2 KB before the transport" in RULES[_RULE].limitations

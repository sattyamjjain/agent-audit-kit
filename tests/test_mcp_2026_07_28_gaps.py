"""The MCP 2026-07-28 gaps: AAK-OAUTH-009 and -010 (SEP-2468), AAK-MCP-SCHEMA-004 and
-005 (SEP-2243), AAK-MCP-DEPRECATED-004 (SEP-2596) and -005 (PR #2858).

Each rule has a firing and a negative case here, besides its limitation fixture pair
under ``tests/fixtures/limitations/``; the guards each rule states are pinned one by
one, so breaking one fails a named test.

The fixture text carries ``~~`` inside the words these rules (and AAK's OAuth and MCP
rules) look for, so AAK's own self-scan of this file reads none of them; ``_write``
and ``_src`` remove it.
"""

from __future__ import annotations

import json
from pathlib import Path

from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_deprecated_features, mcp_tool_schema, oauth_misconfig

ISSUER_METADATA = "AAK-OAUTH-009"
ISS_COMPARISON = "AAK-OAUTH-010"
HEADER_NAME = "AAK-MCP-SCHEMA-004"
HEADER_PLACE = "AAK-MCP-SCHEMA-005"
SSE = "AAK-MCP-DEPRECATED-004"
DCR = "AAK-MCP-DEPRECATED-005"


def _src(text: str) -> str:
    return text.replace("~~", "")


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(_src(text), encoding="utf-8")
    return root


def _hits(scan, root: Path, rule_id: str) -> list:
    findings, _files = scan(root)
    return [f for f in findings if f.rule_id == rule_id]


# ---------------------------------------------------------------------------
# The registry
# ---------------------------------------------------------------------------


def test_the_new_rules_have_the_severities_the_order_set() -> None:
    assert RULES[ISSUER_METADATA].severity is Severity.MEDIUM
    assert RULES[ISS_COMPARISON].severity is Severity.MEDIUM
    assert RULES[HEADER_NAME].severity is Severity.MEDIUM
    assert RULES[HEADER_PLACE].severity is Severity.LOW
    # A deprecation notice is report-only, so INFO; 001 to 003 keep the severity they shipped with.
    assert RULES[SSE].severity is Severity.INFO and RULES[DCR].severity is Severity.INFO
    assert RULES["AAK-TRANSPORT-003"].severity is Severity.MEDIUM


def test_the_stale_2026_07_28_sentences_are_gone() -> None:
    oauth = RULES["AAK-OAUTH-006"]
    assert "A later spec version will require" not in oauth.description
    assert "authorization_response_iss_parameter_supported" in oauth.description
    assert "before the 2026-07-28 cutover" not in oauth.remediation
    stateless = RULES["AAK-MCP-STATELESS-001"].description
    assert "make the initialization handshake optional" not in stateless
    assert "After the final spec lands" not in stateless and "SEP-1442" not in stateless
    assert "removes the `initialize` handshake" in stateless
    assert " RC" not in Path(oauth_misconfig.__file__).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# AAK-OAUTH-009: metadata used without its `issuer` checked
# ---------------------------------------------------------------------------

_TS_TRANSPORT = (
    'import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";\n'
    'const t = new StreamableHTTP~~ClientTransport(new URL("https://srv.example.invalid/server"), {\n'
    "  authProvider,\n  {option},\n});\n"
)


def test_009_fires_on_the_sdk_opt_out(tmp_path: Path) -> None:
    _write(tmp_path, {"c.ts": _TS_TRANSPORT.replace("{option}", "skipIssuer~~MetadataValidation: true")})
    (finding,) = _hits(oauth_misconfig.scan, tmp_path, ISSUER_METADATA)
    assert finding.line_number == 4
    assert _src("skipIssuer~~MetadataValidation: true") in finding.evidence


def test_009_fires_on_the_discovery_helpers_opt_out_and_a_quoted_key(tmp_path: Path) -> None:
    _write(tmp_path, {
        "a.ts": "const m = await discoverAuthorizationServerMetadata(url, { skipIssuer~~Validation: true });\n",
        "b.js": 'const opts = { "skipIssuer~~MetadataValidation": true };\n',
    })
    assert {f.file_path for f in _hits(oauth_misconfig.scan, tmp_path, ISSUER_METADATA)} == {"a.ts", "b.js"}


def test_009_is_silent_when_the_opt_out_is_false(tmp_path: Path) -> None:
    _write(tmp_path, {"c.ts": _TS_TRANSPORT.replace("{option}", "skipIssuer~~MetadataValidation: false")})
    assert _hits(oauth_misconfig.scan, tmp_path, ISSUER_METADATA) == []


def test_009_reads_code_files_only(tmp_path: Path) -> None:
    _write(tmp_path, {"notes.md": "Set `skipIssuer~~MetadataValidation: true` only in tests.\n",
                      "c.json": '{"skipIssuer~~MetadataValidation": true}\n'})
    assert _hits(oauth_misconfig.scan, tmp_path, ISSUER_METADATA) == []


_DISCOVERY = (
    "import httpx\n\n"
    "def discover(issuer_url: str) -> dict:\n"
    '    meta = httpx.get(f"{issuer_url}/.well-known/oauth-~~authorization-server").json()\n'
    "{check}"
    '    return {"token": meta["token_~~endpoint"]}\n'
)


def test_009_fires_on_hand_written_discovery_that_never_reads_issuer(tmp_path: Path) -> None:
    _write(tmp_path, {"d.py": _DISCOVERY.replace("{check}", "")})
    (finding,) = _hits(oauth_misconfig.scan, tmp_path, ISSUER_METADATA)
    assert finding.line_number == 5 and _src('["token_~~endpoint"]') in finding.evidence


def test_009_fires_on_openid_configuration_and_attribute_reads(tmp_path: Path) -> None:
    _write(tmp_path, {"d.ts": (
        'const meta = await (await fetch(base + "/.well-known/openid-~~configuration")).json();\n'
        "const res = await fetch(meta.token_~~endpoint, { method: 'POST' });\n")})
    (finding,) = _hits(oauth_misconfig.scan, tmp_path, ISSUER_METADATA)
    assert finding.line_number == 2


def test_009_stands_down_on_any_read_of_issuer(tmp_path: Path) -> None:
    checks = {
        "subscript": '    if meta["issuer"] != issuer_url:\n        raise ValueError("issuer")\n',
        "get": '    assert meta.get("issuer") == issuer_url\n',
        "attribute": "    assert parsed.issuer == issuer_url\n",
    }
    for name, check in checks.items():
        root = _write(tmp_path / name, {"d.py": _DISCOVERY.replace("{check}", check)})
        assert _hits(oauth_misconfig.scan, root, ISSUER_METADATA) == [], name
    root = _write(tmp_path / "destructured", {"d.ts": (
        'const { issuer, token_~~endpoint } = await (await fetch(u + "/.well-known/oauth-~~authorization-server")).json();\n'
        "if (issuer !== expected) throw new Error('issuer');\nconst r = meta.token_~~endpoint;\n")})
    assert _hits(oauth_misconfig.scan, root, ISSUER_METADATA) == []


def test_009_does_not_read_an_assignment_as_a_use(tmp_path: Path) -> None:
    """An authorization server that builds its own metadata writes the endpoints."""
    _write(tmp_path, {"as.py": (
        'WELL_KNOWN = "/.well-known/oauth-~~authorization-server"\n'
        'meta["token_~~endpoint"] = BASE + "/to~~ken"\nmeta.authorization_~~endpoint = BASE + "/auth"\n')})
    assert _hits(oauth_misconfig.scan, tmp_path, ISSUER_METADATA) == []


def test_009_needs_the_metadata_path(tmp_path: Path) -> None:
    _write(tmp_path, {"d.py": 'token = config["token_~~endpoint"]\n'})
    assert _hits(oauth_misconfig.scan, tmp_path, ISSUER_METADATA) == []


# ---------------------------------------------------------------------------
# AAK-OAUTH-010: `iss` normalized, or skipped when absent
# ---------------------------------------------------------------------------

_CALLBACK = (
    "# oauth callback\n"
    "def callback(args, expected_issuer):\n"
    '    code = args.get("code")\n'
    '    iss = args.get("iss")\n'
    "{check}"
    '    return exchange(code, grant_~~type="authorization_~~code")\n'
)


def test_010_fires_on_a_normalized_comparison(tmp_path: Path) -> None:
    _write(tmp_path, {"cb.py": _CALLBACK.replace(
        "{check}", '    if i~~ss.rstrip("/").lower() != expected_issuer:\n        raise ValueError("mix-up")\n')})
    (finding,) = _hits(oauth_misconfig.scan, tmp_path, ISS_COMPARISON)
    assert finding.line_number == 5 and ".rstrip(" in finding.evidence


def test_010_fires_on_a_typescript_normalized_comparison(tmp_path: Path) -> None:
    _write(tmp_path, {"cb.ts": (
        "// oauth callback\nconst returnedIss = params.get('iss');\n"
        "if (returnedI~~ss.toLowerCase() !== expectedIssuer.toLowerCase()) throw new Error('mix-up');\n")})
    (finding,) = _hits(oauth_misconfig.scan, tmp_path, ISS_COMPARISON)
    assert finding.line_number == 3


def test_010_is_silent_on_a_plain_comparison(tmp_path: Path) -> None:
    _write(tmp_path, {"cb.py": _CALLBACK.replace(
        "{check}", '    if i~~ss != expected_issuer:\n        raise ValueError("mix-up")\n')})
    assert _hits(oauth_misconfig.scan, tmp_path, ISS_COMPARISON) == []


def test_010_does_not_read_the_metadata_issuer_comparison(tmp_path: Path) -> None:
    """`issuer` is not `iss`: the metadata check is AAK-OAUTH-009's, and a normalized
    one is not reported by either rule."""
    _write(tmp_path, {"cb.py": "# oauth\nif meta['issuer'].rstrip('/') != issuer_url.rstrip('/'):\n    raise E\n"})
    assert _hits(oauth_misconfig.scan, tmp_path, ISS_COMPARISON) == []


def test_010_fires_when_absent_iss_is_accepted(tmp_path: Path) -> None:
    _write(tmp_path, {"cb.py": _CALLBACK.replace(
        "{check}", '    if i~~ss and i~~ss != expected_issuer:\n        raise ValueError("mix-up")\n')})
    (finding,) = _hits(oauth_misconfig.scan, tmp_path, ISS_COMPARISON)
    assert finding.line_number == 5 and "authorization_response_iss_parameter_supported" in finding.evidence


def test_010_reads_the_typescript_and_not_none_forms(tmp_path: Path) -> None:
    _write(tmp_path, {
        "a.ts": "// oauth\nif (i~~ss && i~~ss !== expected) throw new Error('mix-up');\n",
        "b.ts": "// oauth\nif (callbackI~~ss !== undefined && callbackIss !== expected) throw new Error('x');\n",
        "c.py": "# oauth\nif i~~ss is not None and i~~ss != expected:\n    raise E\n",
    })
    assert {f.file_path for f in _hits(oauth_misconfig.scan, tmp_path, ISS_COMPARISON)} == {"a.ts", "b.ts", "c.py"}


def test_010_absent_iss_stands_down_when_the_flag_is_read_anywhere(tmp_path: Path) -> None:
    for flag in ("authorization_response_iss_parameter_supported", "authorizationResponseIssParameterSupported"):
        root = _write(tmp_path / flag, {
            "cb.py": _CALLBACK.replace("{check}", "    if i~~ss and i~~ss != expected_issuer:\n        raise E\n"),
            "meta.py": f"def requires_iss(meta):\n    return bool(meta.get('{flag}'))\n",
        })
        assert _hits(oauth_misconfig.scan, root, ISS_COMPARISON) == [], flag


def test_010_absent_iss_needs_the_same_name_twice(tmp_path: Path) -> None:
    _write(tmp_path, {"cb.py": "# oauth\nif i~~ss and other_iss != expected:\n    raise E\n"})
    assert _hits(oauth_misconfig.scan, tmp_path, ISS_COMPARISON) == []


def test_010_reads_only_files_with_an_oauth_word(tmp_path: Path) -> None:
    _write(tmp_path, {"cb.py": "if i~~ss.lower() != expected:\n    raise E\nif i~~ss and i~~ss != expected:\n    raise E\n"})
    assert _hits(oauth_misconfig.scan, tmp_path, ISS_COMPARISON) == []


def test_010_reads_code_files_only(tmp_path: Path) -> None:
    _write(tmp_path, {"flow.yaml": "oauth:\n  check: \"i~~ss.lower() != expected\"\n  skip: \"i~~ss and i~~ss != x\"\n"})
    assert _hits(oauth_misconfig.scan, tmp_path, ISS_COMPARISON) == []


def test_010_does_not_fire_without_a_comparison(tmp_path: Path) -> None:
    _write(tmp_path, {"cb.py": "# oauth\niss = params['iss'].strip()\n"})
    assert _hits(oauth_misconfig.scan, tmp_path, ISS_COMPARISON) == []


def test_the_readiness_scripts_file_reader_still_returns_findings(tmp_path: Path) -> None:
    """The readiness script (`mcp_2026_07_28_readiness.py`) calls `_check_file` on one
    file; it keeps its shape and returns the file's findings, the absent-`iss` one
    included."""
    target = _write(tmp_path, {"cb.py": _CALLBACK.replace("{check}", "    if i~~ss and i~~ss != x:\n        raise E\n")})
    found = oauth_misconfig._check_file(target / "cb.py", tmp_path)
    assert {f.rule_id for f in found} == {"AAK-OAUTH-007", ISS_COMPARISON}


# ---------------------------------------------------------------------------
# AAK-MCP-SCHEMA-004 and -005: `x-mcp-header`
# ---------------------------------------------------------------------------


def _config(properties: dict, schema_key: str = "inputSchema", root_extra: dict | None = None) -> dict[str, str]:
    schema = {"type": "object", "properties": properties, **(root_extra or {})}
    tool = {"name": "t", "description": "A tool.", schema_key: schema}
    return {".mcp.json": json.dumps({"mcpServers": {"s": {"command": "node", "tools": [tool]}}}, indent=1)}


def test_004_fires_on_cr_lf_control_characters_spaces_and_empty_names(tmp_path: Path) -> None:
    _write(tmp_path, _config({
        "a": {"type": "string", "x-mcp-header": "Region\r\nX-Injected: 1"},
        "b": {"type": "string", "x-mcp-header": "Tenant\x00"},
        "c": {"type": "string", "x-mcp-header": "Tenant Id"},
        "d": {"type": "string", "x-mcp-header": ""},
        "e": {"type": "string", "x-mcp-header": 7},
        "f": {"type": "string", "x-mcp-header": "Region:"},
    }))
    hits = _hits(mcp_tool_schema.scan, tmp_path, HEADER_NAME)
    assert len(hits) == 6
    joined = "\n".join(f.evidence for f in hits)
    assert "carriage return or line feed" in joined and "a control character" in joined
    assert "is empty" in joined and "not a string" in joined and "tchar" in joined
    # The CR LF is shown escaped, so the evidence stays one line.
    assert all("\r" not in f.evidence and "\n" not in f.evidence for f in hits)
    assert all(f.line_number for f in hits)


def test_004_is_silent_on_valid_token_names(tmp_path: Path) -> None:
    _write(tmp_path, _config({
        "a": {"type": "string", "x-mcp-header": "Region"},
        "b": {"type": "string", "x-mcp-header": "X-Tenant_Id.v2!#$%&'*+^`|~"},
    }))
    assert _hits(mcp_tool_schema.scan, tmp_path, HEADER_NAME) == []


def test_004_and_005_read_input_schemas_only(tmp_path: Path) -> None:
    _write(tmp_path, _config({"a": {"type": "number", "x-mcp-header": "Bad Name"}}, schema_key="outputSchema"))
    findings, _files = mcp_tool_schema.scan(tmp_path)
    assert not {f.rule_id for f in findings} & {HEADER_NAME, HEADER_PLACE}


def test_004_reads_a_pydantic_field(tmp_path: Path) -> None:
    _write(tmp_path, {"m.py": (
        "from pydantic import BaseModel, Field\n\nclass Args(BaseModel):\n"
        "    region: str = Field(json_schema_extra={'x-mcp-header': 'Region Name'})\n"
        "    zone: str = Field(json_schema_extra={'x-mcp-header': 'Zone'})\n")})
    (finding,) = _hits(mcp_tool_schema.scan, tmp_path, HEADER_NAME)
    assert finding.line_number == 4 and "parameter 'region'" in finding.evidence
    assert _hits(mcp_tool_schema.scan, tmp_path, HEADER_PLACE) == []


def test_005_fires_on_each_placement_the_specification_forbids(tmp_path: Path) -> None:
    _write(tmp_path, _config({
        "ratio": {"type": "number", "x-mcp-header": "Ratio"},
        "tags": {"type": "array", "items": {"type": "string", "x-mcp-header": "Tag"}},
        "choice": {"anyOf": [{"type": "string", "x-mcp-header": "Choice"}]},
        "tenant": {"type": "string", "x-mcp-header": "Tenant"},
        "tenant_again": {"type": "string", "x-mcp-header": "TENANT"},
        "mixed": {"type": ["string", "object"], "x-mcp-header": "Mixed"},
    }, root_extra={"x-mcp-header": "Root"}))
    hits = _hits(mcp_tool_schema.scan, tmp_path, HEADER_PLACE)
    joined = "\n".join(f.evidence for f in hits)
    assert len(hits) == 6, joined
    assert "schema root" in joined
    assert "type `number`" in joined and "include `object`" in joined
    assert joined.count("something other than `properties` keys") == 2
    assert "repeats the header name 'TENANT' already used at /properties/tenant" in joined


def test_005_is_silent_on_allowed_placements(tmp_path: Path) -> None:
    _write(tmp_path, _config({
        "region": {"type": "string", "x-mcp-header": "Region"},
        "count": {"type": "integer", "x-mcp-header": "Count"},
        "flag": {"type": ["boolean", "null"], "x-mcp-header": "Flag"},
        "nested": {"type": "object", "properties": {"zone": {"type": "string", "x-mcp-header": "Zone"}}},
        "untyped": {"x-mcp-header": "Untyped"},
    }))
    assert _hits(mcp_tool_schema.scan, tmp_path, HEADER_PLACE) == []


def test_005_reports_a_repeat_once_per_later_place(tmp_path: Path) -> None:
    _write(tmp_path, _config({f"p{i}": {"type": "string", "x-mcp-header": "Region"} for i in range(4)}))
    assert len(_hits(mcp_tool_schema.scan, tmp_path, HEADER_PLACE)) == 3


def test_a_bad_name_and_a_bad_place_are_two_findings(tmp_path: Path) -> None:
    _write(tmp_path, _config({"ratio": {"type": "number", "x-mcp-header": "Ratio Value"}}))
    findings, _files = mcp_tool_schema.scan(tmp_path)
    assert sorted(f.rule_id for f in findings) == [HEADER_NAME, HEADER_PLACE]


# ---------------------------------------------------------------------------
# AAK-MCP-DEPRECATED-004: HTTP+SSE set up in code
# ---------------------------------------------------------------------------


def test_004_deprecated_fires_on_the_sdk_classes_and_imports(tmp_path: Path) -> None:
    _write(tmp_path, {
        "a.ts": 'import { SSEServer~~Transport } from "@modelcontextprotocol/sdk/server/s~~se.js";\n',
        "b.ts": 'const t = new SSE~~ClientTransport(new URL("https://srv.example.invalid/events"));\n',
        "c.py": "from mcp.server.s~~se import SseServer~~Transport\n",
        "d.py": "from mcp.client.s~~se import sse_client\n",
    })
    hits = _hits(mcp_deprecated_features.scan, tmp_path, SSE)
    assert {f.file_path for f in hits} == {"a.ts", "b.ts", "c.py", "d.py"}
    assert all(f.severity is Severity.INFO for f in hits)


def test_004_deprecated_reads_the_softer_calls_only_with_an_mcp_word(tmp_path: Path) -> None:
    calls = ('mcp.run(transport="s~~se")\n', "app = mcp.sse_~~app()\n", "await mcp.run_sse_~~async()\n",
             "server.run('s~~se')\n", "const cfg = { transportType: 's~~se' };\n")
    for i, call in enumerate(calls):
        with_hint = _write(tmp_path / f"hint{i}", {"s.py": "from mcp.server.fastmcp import FastMCP\n" + call})
        assert _hits(mcp_deprecated_features.scan, with_hint, SSE), call
        without = _write(tmp_path / f"bare{i}", {"s.py": "import events\n" + call})
        assert _hits(mcp_deprecated_features.scan, without, SSE) == [], call


def test_004_deprecated_needs_a_use_not_a_name(tmp_path: Path) -> None:
    """A class named in a comment, docstring or pattern, and a variable set to the
    word, set nothing up."""
    _write(tmp_path, {
        "a.py": "import mcp\n# Wraps SseServer~~Transport when the app asks for it.\n",
        "b.ts": "// Replaces @modelcontextprotocol/sdk/server/s~~se.js\nconst NAMES = /SSEServer~~Transport|SSEClient~~Transport/;\n",
        "c.py": 'import mcp\ntransport = "s~~se" if kind == "s~~se" else "http"\n',
    })
    assert _hits(mcp_deprecated_features.scan, tmp_path, SSE) == []


def test_004_deprecated_is_silent_on_streamable_http_and_configs(tmp_path: Path) -> None:
    _write(tmp_path, {
        "s.py": 'from mcp.server.fastmcp import FastMCP\nmcp.run(transport="streamable-http")\n',
        ".mcp.json": json.dumps({"mcpServers": {"r": {"type": "sse", "url": "https://srv.example.invalid/sse"}}}),
    })
    assert _hits(mcp_deprecated_features.scan, tmp_path, SSE) == []


# ---------------------------------------------------------------------------
# AAK-MCP-DEPRECATED-005: Dynamic Client Registration with no metadata document
# ---------------------------------------------------------------------------


def test_005_deprecated_fires_on_registration_calls_and_reads(tmp_path: Path) -> None:
    _write(tmp_path, {
        "a.ts": 'import { registerClient } from "@modelcontextprotocol/sdk/client/auth.js";\n'
                "const info = await register~~Client(server, { metadata });\n",
        "b.ts": 'import type { OAuthClientProvider } from "@modelcontextprotocol/sdk/client/auth.js";\n'
                "class P implements OAuthClientProvider { saveClientInformation(i) { this.i = i; } }\n",
        "c.py": "import mcp\nendpoint = meta['registration_endpoint']\n",
        "d.py": "from mcp.server.auth.settings import ClientRegistrationOptions\n"
                "opts = ClientRegistration~~Options(enabled=True)\n",
    })
    hits = _hits(mcp_deprecated_features.scan, tmp_path, DCR)
    assert {f.file_path for f in hits} == {"a.ts", "b.ts", "c.py", "d.py"}
    assert all(f.severity is Severity.INFO for f in hits)


def test_005_deprecated_stands_down_on_any_metadata_document_word(tmp_path: Path) -> None:
    for word in ("clientMetadataUrl", "client_metadata_url", "client_id_metadata_document_supported",
                 "clientIdMetadataDocumentSupported"):
        root = _write(tmp_path / word, {"c.py": "import mcp\np = OAuthClientProvider(s)\n",
                                        "other.ts": f"// {word}\n"})
        assert _hits(mcp_deprecated_features.scan, root, DCR) == [], word


def test_005_deprecated_is_silent_without_an_mcp_word_or_on_an_assignment(tmp_path: Path) -> None:
    _write(tmp_path, {
        "a.py": "import oauthlib\np = OAuthClientProvider(s)\n",
        "b.py": "import mcp\nmeta['registration_endpoint'] = BASE + '/register'\n",
        "c.py": "import mcp\nopts = ClientRegistrationOptions(enabled=False)\n",
    })
    assert _hits(mcp_deprecated_features.scan, tmp_path, DCR) == []

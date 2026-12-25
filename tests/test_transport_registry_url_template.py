"""AAK-TRANSPORT-001 judges a Registry package's url as a client builds it.

In an MCP Registry `server.json` a package's `transport.url` is a template. The
schema says its `{name}` refers, in a package, to one of the package's argument
valueHints, argument names or environment variable names, and the client fills
it from that input. Through 0.7.16 the template was judged as written, so
`http://{host}:{port}/mcp` read as cleartext to a remote host even where
`{host}` was an `--address` argument whose value defaults to 127.0.0.1.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners.transport_security import scan

CLEARTEXT_RULE = "AAK-TRANSPORT-001"
_SCHEMA = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"


def _server(*, packages: list[dict[str, Any]] | None = None, remotes: list[dict[str, Any]] | None = None) -> str:
    doc: dict[str, Any] = {"$schema": _SCHEMA, "name": "io.example/probe", "version": "1.0.0"}
    if packages is not None:
        doc["packages"] = packages
    if remotes is not None:
        doc["remotes"] = remotes
    return json.dumps(doc, indent=2)


def _package(url: str, arguments: list[dict[str, Any]], env: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    package: dict[str, Any] = {
        "registryType": "oci", "identifier": "registry.example.invalid/probe:1.0.0",
        "transport": {"type": "streamable-http", "url": url}, "runtimeArguments": arguments,
    }
    if env is not None:
        package["environmentVariables"] = env
    return package


def _address(host: dict[str, Any]) -> dict[str, Any]:
    """The `--address` argument the toolbox-like shape declares, its host a variable."""
    return {"type": "named", "name": "--address", "valueHint": "host", "value": "{host}",
            "variables": {"host": host}}


_PORT = {"type": "named", "name": "--port", "valueHint": "port", "value": "{port}",
         "variables": {"port": {"isRequired": True, "default": "5000"}}}


def _evidence(tmp_path: Path, text: str) -> list[str]:
    (tmp_path / "server.json").write_text(text, encoding="utf-8")
    return [f.evidence for f in scan(tmp_path)[0] if f.rule_id == CLEARTEXT_RULE]


@pytest.mark.parametrize(("label", "packages", "fires"), [
    ("a-loopback-default-by-valuehint",
     [_package("http://{host}:{port}/mcp", [_address({"isRequired": True, "default": "127.0.0.1"}), _PORT])], False),
    ("a-remote-default-by-valuehint",
     [_package("http://{host}:{port}/mcp", [_address({"isRequired": True, "default": "mcp.example.invalid"}),
                                            _PORT])], True),
    ("no-default-for-the-host",
     [_package("http://{host}:{port}/mcp", [_address({"isRequired": True}), _PORT])], True),
    ("an-input-no-argument-names",
     [_package("http://{server}:{port}/mcp", [_PORT])], True),
    ("by-the-argument-name-without-dashes",
     [_package("http://{host}:8080/mcp", [{"type": "named", "name": "--host", "default": "localhost"}])], False),
    ("by-an-environment-variable",
     [_package("http://{MCP_HOST}:8080/mcp", [], [{"name": "MCP_HOST", "default": "127.0.0.1"}])], False),
    ("a-variable-value-before-its-default",
     [_package("http://{host}:8080/mcp", [_address({"value": "127.0.0.1", "default": "mcp.example.invalid"})])],
     False),
    ("the-input-value-before-its-default",
     [_package("http://{host}:8080/mcp", [{"type": "named", "name": "--host", "value": "127.0.0.1",
                                            "default": "mcp.example.invalid"}])], False),
    ("the-second-package-read-from-its-own-inputs",
     [_package("http://{host}:8080/mcp", [_address({"default": "127.0.0.1"})]),
      _package("http://{host}:8080/mcp", [_address({"default": "mcp.example.invalid"})])], True),
    ("the-first-package-read-from-its-own-inputs",
     [_package("http://{host}:8080/mcp", [_address({"default": "mcp.example.invalid"})]),
      _package("http://{host}:8080/mcp", [_address({"default": "127.0.0.1"})])], True),
    ("a-https-template", [_package("https://{host}:{port}/mcp", [_address({"default": "mcp.example.invalid"}),
                                                                   _PORT])], False),
])
def test_a_package_url_template(tmp_path: Path, label: str, packages: list[dict[str, Any]], fires: bool) -> None:
    assert bool(_evidence(tmp_path, _server(packages=packages))) is fires, label


def test_the_evidence_names_the_url_the_client_builds(tmp_path: Path) -> None:
    packages = [_package("http://{host}:{port}/mcp", [_address({"default": "mcp.example.invalid"}), _PORT])]
    (evidence,) = _evidence(tmp_path, _server(packages=packages))
    assert "http://${host}:${port}/mcp" in evidence
    assert "built from the package's defaults as http://mcp.example.invalid:5000/mcp" in evidence


def test_a_remote_template_is_judged_as_written(tmp_path: Path) -> None:
    """The limitation: a remote's url `variables` are not read."""
    remotes = [{"type": "streamable-http", "url": "http://{host}/mcp",
                "variables": {"host": {"default": "127.0.0.1"}}}]
    assert _evidence(tmp_path, _server(remotes=remotes))
    assert "a remote's url `variables` are not read" in RULES[CLEARTEXT_RULE].limitations
    assert "so is a remote's template, judged as written" in RULES[CLEARTEXT_RULE].limitations


def test_a_client_config_url_is_judged_as_written(tmp_path: Path) -> None:
    """Only a Registry package's template is filled: a `${HOST}` in a client's own
    config is the client's environment, which a scan cannot read."""
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"s": {"url": "http://${HOST}:8080/mcp"}}}),
                                        encoding="utf-8")
    assert [f.rule_id for f in scan(tmp_path)[0]] == [CLEARTEXT_RULE]


def test_a_name_with_no_default_is_not_named_as_built(tmp_path: Path) -> None:
    """An input whose own `{host}` has no value or default fills nothing: the url
    is reported as written, with no built url in the evidence."""
    packages = [_package("http://{host}:8080/mcp", [_address({"isRequired": True})])]
    (evidence,) = _evidence(tmp_path, _server(packages=packages))
    assert "built from" not in evidence


def test_only_a_registry_file_is_filled(tmp_path: Path) -> None:
    """A client config whose server key happens to end in `#pkg0`, beside a
    top-level `packages` list, is not a Registry file and is judged as written."""
    doc = {"mcpServers": {"s#pkg0": {"url": "http://${host}:8080/mcp"}},
           "packages": [{"runtimeArguments": [{"type": "named", "name": "--host", "default": "127.0.0.1"}],
                         "transport": {"type": "streamable-http", "url": "http://{host}:9090/mcp"}}]}
    (tmp_path / ".mcp.json").write_text(json.dumps(doc), encoding="utf-8")
    findings = scan(tmp_path)[0]
    assert [f.rule_id for f in findings] == [CLEARTEXT_RULE]
    assert "built from" not in findings[0].evidence


# --- where a package's url findings sit ---------------------------------------


def _line_of(text: str, needle: str, start: int = 0) -> int:
    return text.count("\n", 0, text.index(needle, start)) + 1


def _rule_lines(tmp_path: Path, text: str, rule: str) -> list[int | None]:
    (tmp_path / "server.json").write_text(text, encoding="utf-8")
    return [f.line_number for f in scan(tmp_path)[0] if f.rule_id == rule]


def test_a_package_url_finding_sits_on_its_url_line(tmp_path: Path) -> None:
    """The built url is not in the file, so the finding fell back to the
    package's `identifier` line; it is placed by the url as written now."""
    packages = [_package("http://{host}:{port}/mcp", [_address({"default": "mcp.example.invalid"}), _PORT])]
    text = _server(packages=packages)
    assert _rule_lines(tmp_path, text, CLEARTEXT_RULE) == [_line_of(text, '"url": "http://{host}:{port}/mcp"')]


def test_the_other_url_rules_sit_on_the_url_line_too(tmp_path: Path) -> None:
    package = _package("http://{host}:8080/sse?token={key}", [_address({"default": "mcp.example.invalid"})])
    package["transport"]["type"] = "sse"
    text = _server(packages=[package])
    url_line = _line_of(text, '"url": "http://{host}:8080/sse?token={key}"')
    for rule in ("AAK-TRANSPORT-001", "AAK-TRANSPORT-003", "AAK-TRANSPORT-004"):
        assert _rule_lines(tmp_path, text, rule) == [url_line], rule


def test_a_finding_keyed_by_an_env_name_keeps_its_own_line(tmp_path: Path) -> None:
    env = [{"name": "NODE_TLS_REJECT_UNAUTHORIZED", "default": "0"}]
    text = _server(packages=[_package("http://{host}:8080/mcp", [_address({"default": "mcp.example.invalid"})], env)])
    assert _rule_lines(tmp_path, text, "AAK-TRANSPORT-002") == [_line_of(text, '"NODE_TLS_REJECT_UNAUTHORIZED"')]


def test_a_url_written_as_built_is_placed_as_before(tmp_path: Path) -> None:
    text = _server(packages=[_package("http://mcp.example.invalid:8080/mcp", [])])
    assert _rule_lines(tmp_path, text, CLEARTEXT_RULE) == [_line_of(text, '"url": "http://mcp.example.invalid:8080/mcp"')]


def test_a_url_written_as_an_earlier_package_wrote_it_sits_on_that_line(tmp_path: Path) -> None:
    """The limitation: the url is found by its text, so a second package that
    writes the same url is placed on the first one's url line."""
    packages = [_package("http://{host}:8080/mcp", [_address({"default": "mcp.example.invalid"})]),
                _package("http://{host}:8080/mcp", [_address({"default": "mcp2.example.invalid"})])]
    text = _server(packages=packages)
    first = _line_of(text, '"url": "http://{host}:8080/mcp"')
    assert _rule_lines(tmp_path, text, CLEARTEXT_RULE) == [first, first]
    for rule in ("AAK-TRANSPORT-001", "AAK-TRANSPORT-003", "AAK-TRANSPORT-004"):
        assert "a package whose url is written as an earlier package's is placed on that one's line" in (
            RULES[rule].limitations), rule

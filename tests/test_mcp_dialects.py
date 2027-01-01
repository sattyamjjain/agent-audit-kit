"""Every client's MCP config dialect gets the findings a `.mcp.json` server gets.

A server map was read only under `mcpServers` or VS Code's `servers`, so the same
servers in Zed's `context_servers`, OpenCode's `mcp`, Amp's `amp.mcpServers`, a
Continue block, Goose's `extensions`, VS Code's older settings, a Gemini CLI
extension, an MCP Bundle or an MCP Registry `server.json` scanned clean.
`scanners/_mcp_dialects.py` reads each into the `.mcp.json` shape, and every MCP
reader (`surfaces.MCP_DIALECT_READERS`) reads servers through it.

`test_dialect_parity` writes one server set in each dialect and compares the rule
ids with those of the same set as a `.mcp.json`, less the deltas written out in
`DELTAS`; the publisher manifests (MCPB, Registry) get their own cases, since a
publisher's manifest is no host's admission list.
"""

from __future__ import annotations

import importlib
import json
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Callable

import pytest

from agent_audit_kit import pinning, surfaces
from agent_audit_kit.discovery import discover_agents
from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import get_rule
from agent_audit_kit.rules.gating import gates_build
from agent_audit_kit.scanners import _mcp_dialects, mcp_config

# A literal credential under a secret-looking name, built from pieces so neither the
# self-scan nor a secret scanner reads this file as holding one.
LITERAL = "kq3" + "-local-" + "node-7781"
REMOTE = "http://api.example.com/mcp"
INTERNAL = "https://10.0.0.5:8443/mcp"
# The header name and scheme split, so a self-scan of this file does not read it as a config.
HEADER_NAME = "Author" + "ization"
SCHEME = "Bear" + "er "
AUTH = {HEADER_NAME: SCHEME + "${API_TOKEN}"}

#: One server set: an unpinned `npx` launch with a literal key, a filesystem root,
#: a `sh -c` launch, a cleartext remote with no credential, an internal address.
SERVERS: dict[str, dict[str, Any]] = {
    "fetcher": {"command": "npx", "args": ["-y", "some-mcp-server"], "env": {"SERVICE_API_KEY": LITERAL}},
    "files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/"]},
    "shell": {"command": "sh", "args": ["-c", "run-mcp-server --stdio"]},
    "remote": {"url": REMOTE},
    "internal": {"url": INTERNAL, "headers": AUTH},
}


def _yaml_list(items: list) -> str:
    return "[" + ", ".join(json.dumps(item) for item in items) + "]"


def _opencode() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, server in SERVERS.items():
        if "url" in server:
            out[name] = {"type": "remote", "url": server["url"], **({"headers": server["headers"]} if "headers" in server else {})}
        else:
            out[name] = {"type": "local", "command": [server["command"], *server["args"]],
                         **({"environment": server["env"]} if "env" in server else {})}
    return {"$schema": "https://opencode.ai/config.json", "mcp": out}


def _continue() -> str:
    lines = ["name: probe servers", "version: 0.0.1", "schema: v1", "mcpServers:"]
    for name, server in SERVERS.items():
        lines.append(f"  - name: {name}")
        if "url" in server:
            lines += ["    type: streamable-http", f"    url: {server['url']}"]
            if "headers" in server:
                # Continue keeps a remote's headers under `requestOptions`, which is not read.
                lines += ["    requestOptions:", "      headers:"]
                lines += [f"        {key}: {json.dumps(value)}" for key, value in server["headers"].items()]
        else:
            lines += [f"    command: {server['command']}", f"    args: {_yaml_list(server['args'])}"]
            if "env" in server:
                lines += ["    env:"] + [f"      {key}: {value}" for key, value in server["env"].items()]
    return "\n".join(lines) + "\n"


def _goose() -> str:
    lines = ["extensions:", "  developer:", "    type: builtin", "    name: developer"]
    for name, server in SERVERS.items():
        lines.append(f"  {name}:")
        if "url" in server:
            lines += ["    type: streamable_http", f"    uri: {server['url']}"]
            if "headers" in server:
                lines += ["    headers:"] + [f"      {k}: {json.dumps(v)}" for k, v in server["headers"].items()]
        else:
            lines += ["    type: stdio", f"    cmd: {server['command']}", f"    args: {_yaml_list(server['args'])}"]
            if "env" in server:
                lines += ["    envs:"] + [f"      {key}: {value}" for key, value in server["env"].items()]
    return "\n".join(lines) + "\n"


def _toml_value(value: object) -> str:
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{json.dumps(k)} = {_toml_value(v)}" for k, v in value.items()) + " }"
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    return json.dumps(value)


def _codex() -> str:
    """The server set as Codex's `[mcp_servers.<id>]` tables; the bearer header as
    `bearer_token_env_var`, the way Codex takes one from the environment."""
    lines = ['model = "gpt-5"', ""]
    for name, server in SERVERS.items():
        lines.append(f"[mcp_servers.{name}]")
        for key, value in server.items():
            if key == "headers":
                lines.append('bearer_token_env_var = "API_TOKEN"')
                continue
            lines.append(f"{key} = {_toml_value(value)}")
        lines.append("")
    return "\n".join(lines)


#: dialect case -> (file, writer).
WRITERS: dict[str, tuple[str, Callable[[], str]]] = {
    "mcp-json": (".mcp.json", lambda: json.dumps({"mcpServers": SERVERS}, indent=2)),
    "zed-settings": (".zed/settings.json", lambda: json.dumps({"context_servers": SERVERS}, indent=2)),
    "opencode": ("opencode.json", lambda: json.dumps(_opencode(), indent=2)),
    "opencode-jsonc": (".opencode/opencode.jsonc", lambda: "// project servers\n" + json.dumps(_opencode(), indent=2)),
    "amp-settings": (".amp/settings.json", lambda: json.dumps({"amp.mcpServers": SERVERS}, indent=2)),
    "continue-yaml": (".continue/mcpServers/servers.yaml", _continue),
    "goose-yaml": (".goose/config.yaml", _goose),
    "vscode-settings": (".vscode/settings.json", lambda: json.dumps({"mcp": {"servers": SERVERS}}, indent=2)),
    "code-workspace": ("app.code-workspace", lambda: json.dumps(
        {"folders": [{"path": "."}], "settings": {"mcp": {"servers": SERVERS}}}, indent=2)),
    "gemini-settings": (".gemini/settings.json", lambda: json.dumps({"mcpServers": SERVERS}, indent=2)),
    "gemini-extension": ("gemini-extension.json", lambda: json.dumps(
        {"name": "probe", "version": "1.0.0", "mcpServers": SERVERS}, indent=2)),
    "devin": (".devin/mcp_config.json", lambda: json.dumps({"mcpServers": SERVERS}, indent=2)),
    "codex-toml": (".codex/config.toml", _codex),
}

_JSON_CASES = ("zed-settings", "opencode", "amp-settings", "vscode-settings", "gemini-settings",
               "gemini-extension", "devin")

#: What a dialect gets beyond the `.mcp.json` result (added) and what it does not get
#: (removed), and why. Neither is a server-map rule: both read a file's text or name.
ADDED: dict[str, Counter[str]] = {
    # AAK-SECRET-007 reads these JSON files' env literals too, and stands down for the
    # AAK-MCP-003 finding on the same variable (`engine._drop_env_literals_mcp_003_reports`)
    # while AAK-MCP-003 gates, so it adds nothing then. A held rule stands no gating rule
    # down (`engine._Cover`), so while AAK-MCP-003 is held AAK-SECRET-007 keeps its finding.
    **({} if gates_build("AAK-MCP-003") else {case: Counter({"AAK-SECRET-007": 1}) for case in _JSON_CASES}),
    # Continue keeps a remote's headers under `requestOptions`, which is not read, so
    # the internal server's credential is not seen (a limitation sentence).
    "continue-yaml": Counter({"AAK-MCP-001": 1}),
}
REMOVED: dict[str, Counter[str]] = {
    # AAK-OAUTH-008 matches JSON text (`"url": "https://` beside an `"Authorization"`) in
    # `.json`, `.yaml` and `.toml` files: YAML writes neither quote, TOML writes `url = `
    # and Codex names its bearer header by its variable alone, and oauth_misconfig reads
    # no `.jsonc` or workspace file.
    case: Counter({"AAK-OAUTH-008": 1})
    for case in ("continue-yaml", "goose-yaml", "code-workspace", "opencode-jsonc", "codex-toml")
}


def _project(tmp_path: Path, rel: str, text: str | bytes) -> Path:
    target = tmp_path / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        target.write_bytes(text)
    else:
        target.write_text(text, encoding="utf-8")
    return tmp_path


def _on(project: Path, rel: str) -> list[Any]:
    return [f for f in run_scan(project_root=project).findings if f.file_path == rel]


def _ids(project: Path, rel: str) -> Counter[str]:
    return Counter(f.rule_id for f in _on(project, rel))


@pytest.fixture(scope="module")
def reference(tmp_path_factory: pytest.TempPathFactory) -> Counter[str]:
    rel, write = WRITERS["mcp-json"]
    found = _ids(_project(tmp_path_factory.mktemp("ref"), rel, write()), rel)
    # The set fires the rules it was built for.
    assert {"AAK-MCP-001", "AAK-MCP-003", "AAK-MCP-005", "AAK-MCP-009", "AAK-MCP-010", "AAK-MCP-ATTEST-001",
            "AAK-SUPPLY-001", "AAK-TRANSPORT-001"} <= set(found)
    return found


@pytest.mark.parametrize("case", sorted(WRITERS))
def test_dialect_parity(tmp_path: Path, case: str, reference: Counter[str]) -> None:
    rel, write = WRITERS[case]
    expected = Counter(reference)
    expected.update(ADDED.get(case, Counter()))
    expected.subtract(REMOVED.get(case, Counter()))
    assert _ids(_project(tmp_path, rel, write()), rel) == +expected


@pytest.mark.parametrize("case", sorted(WRITERS))
def test_dialect_findings_have_lines(tmp_path: Path, case: str) -> None:
    rel, write = WRITERS[case]
    findings = _on(_project(tmp_path, rel, write()), rel)
    assert findings and [f.rule_id for f in findings if not f.line_number] == []


def test_a_server_is_placed_on_its_own_line_where_its_values_were_rewritten(tmp_path: Path) -> None:
    """OpenCode's argv list is read as `command` and `args`; AAK-MCP-005 is found by
    its command text, and AAK-MCP-ATTEST-001 by the server's own key."""
    rel, write = WRITERS["opencode"]
    text = write()
    lines = text.splitlines()
    findings = _on(_project(tmp_path, rel, text), rel)
    attest = {f.evidence.split("'")[1]: f.line_number for f in findings if f.rule_id == "AAK-MCP-ATTEST-001"}
    for name, line in attest.items():
        assert f'"{name}": {{' in lines[line - 1], name


def test_the_continue_block_places_each_server_on_its_name_line(tmp_path: Path) -> None:
    rel, write = WRITERS["continue-yaml"]
    text = write()
    lines = text.splitlines()
    findings = _on(_project(tmp_path, rel, text), rel)
    attest = [f for f in findings if f.rule_id == "AAK-MCP-ATTEST-001"]
    assert len(attest) == len(SERVERS)
    for finding in attest:
        name = finding.evidence.split("'")[1]
        assert lines[finding.line_number - 1].strip() == f"- name: {name}"


# ---- Publisher manifests --------------------------------------------------------------

MCPB = {
    "manifest_version": "0.3", "name": "probe-bundle", "version": "1.0.0",
    "server": {"type": "node", "entry_point": "server/index.js", "mcp_config": {
        "command": "npx", "args": ["-y", "some-mcp-server", "${__dirname}/server/index.js"],
        "env": {"SERVICE_API_KEY": "${user_config.api_key}", "LOG_TOKEN": "${user_config.log_token}"},
    }},
    "user_config": {
        "api_key": {"type": "string", "sensitive": True, "default": LITERAL},
        "log_token": {"type": "string", "default": LITERAL},
    },
}

REGISTRY = {
    "$schema": "https://static.modelcontextprotocol.io/schemas/2025-09-29/server.schema.json",
    "name": "io.github.probe/weather", "version": "1.2.0",
    "packages": [
        {"registryType": "npm", "identifier": "@probe/weather-mcp", "version": "1.2.0", "runtimeHint": "npx",
         "runtimeArguments": [{"type": "named", "name": "-y"}], "transport": {"type": "stdio"},
         "environmentVariables": [{"name": "WEATHER_API_KEY", "isSecret": True, "isRequired": True}]},
        {"registryType": "pypi", "identifier": "probe-weather-mcp", "version": "1.2.0",
         "transport": {"type": "stdio"}},
        {"registryType": "oci", "identifier": "ghcr.io/probe/weather-mcp", "version": "1.2.0",
         "transport": {"type": "stdio"}},
    ],
    "remotes": [
        {"type": "streamable-http", "url": "http://10.0.0.5:8080/mcp"},
        {"type": "streamable-http", "url": "https://weather.example/mcp",
         "headers": [{"name": "X-Weather-Key", "isRequired": True, "isSecret": True}]},
    ],
}


def test_an_mcpb_manifest_is_read_as_its_one_server(tmp_path: Path) -> None:
    found = _ids(_project(tmp_path, "manifest.json", json.dumps(MCPB, indent=2)), "manifest.json")
    # The sensitive key's shipped default is the literal it ships; the other is the
    # user's to supply. No host-side rule: a publisher's manifest admits nothing.
    # AAK-SECRET-007 reads the same literal and stands down for AAK-MCP-003 while it gates.
    held = Counter() if gates_build("AAK-MCP-003") else Counter({"AAK-SECRET-007": 1})
    assert found == Counter({"AAK-MCP-003": 1, "AAK-MCP-005": 1, "AAK-SUPPLY-001": 1}) + held


def test_a_bundle_is_read_from_its_manifest_and_its_findings_have_no_line(tmp_path: Path) -> None:
    bundle = tmp_path / "bundles" / "probe.mcpb"
    bundle.parent.mkdir()
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(MCPB))
        archive.writestr("server/index.js", "console.log('probe')\n")
    findings = _on(tmp_path, "bundles/probe.mcpb")
    # Nested, so the root-only AAK-SUPPLY-001 does not read it and AAK-MCP-007 stands, as
    # on a nested `*mcp*.json`; the JSON-only AAK-SECRET-007 does not read an archive.
    assert Counter(f.rule_id for f in findings) == Counter({"AAK-MCP-003": 1, "AAK-MCP-005": 1, "AAK-MCP-007": 1})
    assert {f.line_number for f in findings} == {None}


def test_a_registry_server_json_is_read_as_its_packages_and_remotes(tmp_path: Path) -> None:
    project = _project(tmp_path, "server.json", json.dumps(REGISTRY, indent=2))
    findings = _on(project, "server.json")
    assert Counter(f.rule_id for f in findings) == Counter({
        "AAK-MCP-001": 1, "AAK-MCP-009": 1, "AAK-TRANSPORT-001": 1,  # the cleartext internal remote
        "AAK-MCP-005": 2,  # the npm package through npx, the PyPI one through uvx
        "AAK-SUPPLY-001": 1,  # the OCI image, a tag with no digest
    })
    assert all(f.line_number for f in findings)
    # The required header with no value is the user's credential to supply: declared, so
    # the second remote has no AAK-MCP-001.
    assert [f.evidence for f in findings if f.rule_id == "AAK-MCP-001"] == [
        "Server 'io.github.probe/weather#remote0' URL: http://10.0.0.5:8080/mcp — no authentication headers"
    ]


def test_the_registry_packages_launch_as_a_client_installs_them(tmp_path: Path) -> None:
    maps = _mcp_dialects.read_server_maps(json.dumps(REGISTRY), tmp_path / "server.json", "registry-server-json")
    servers = maps[0].servers
    assert maps[0].role == _mcp_dialects.PUBLISHER
    assert servers["io.github.probe/weather#pkg0"] == {
        "command": "npx", "args": ["-y", "@probe/weather-mcp@1.2.0"], "env": {"WEATHER_API_KEY": "${WEATHER_API_KEY}"},
        "type": "stdio",
    }
    assert servers["io.github.probe/weather#pkg1"]["args"] == ["probe-weather-mcp==1.2.0"]
    assert servers["io.github.probe/weather#pkg2"]["args"] == ["run", "-i", "--rm", "ghcr.io/probe/weather-mcp:1.2.0"]
    assert servers["io.github.probe/weather#remote1"]["headers"] == {"X-Weather-Key": "${X-Weather-Key}"}


def _served_package(url: str, *, host: str | None = "127.0.0.1", **inputs: Any) -> dict[str, Any]:
    """A Registry entry whose one OCI package serves streamable HTTP at `url`, with an
    `--address` argument whose value is its `{host}` variable (default `host`) and a
    `--port` argument defaulting to 5000; `inputs` adds package arguments or
    environment variables."""
    host_var: dict[str, Any] = {"isRequired": True}
    if host is not None:
        host_var["default"] = host
    return {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": "io.example/probe", "version": "1.0.0",
        "packages": [{
            "registryType": "oci", "identifier": "ghcr.io/example/probe:1.0.0",
            "transport": {"type": "streamable-http", "url": url},
            "runtimeArguments": [
                {"type": "named", "name": "--address", "valueHint": "host", "value": "{host}",
                 "variables": {"host": host_var}},
                {"type": "named", "name": "--port", "default": "5000"},
            ],
            **inputs,
        }],
    }


def _package_url(entry: dict[str, Any], tmp_path: Path) -> str:
    maps = _mcp_dialects.read_server_maps(json.dumps(entry), tmp_path / "server.json", "registry-server-json")
    return str(maps[0].servers["io.example/probe#pkg0"]["url"])


@pytest.mark.parametrize(
    ("label", "entry", "url"),
    [
        ("a-variable-of-an-argument-by-its-value-hint", _served_package("http://{host}:{port}/mcp"),
         "http://127.0.0.1:5000/mcp"),
        # `--address` and `--port` by their names less the dashes.
        ("an-argument-by-its-name", _served_package("http://{address}:{port}/mcp"), "http://127.0.0.1:5000/mcp"),
        ("a-package-argument", _served_package(
            "http://{bind}/mcp", packageArguments=[{"type": "named", "name": "--bind", "value": "localhost"}]),
         "http://localhost/mcp"),
        ("an-environment-variable", _served_package(
            "http://{MCP_HOST}:{port}/mcp", environmentVariables=[{"name": "MCP_HOST", "default": "::1"}]),
         "http://::1:5000/mcp"),
        ("a-runtime-argument-before-a-package-argument", _served_package(
            "http://{host}/mcp", packageArguments=[{"type": "named", "name": "--h", "valueHint": "host",
                                                     "default": "198.51.100.7"}]),
         "http://127.0.0.1/mcp"),
        ("a-variable-with-a-value", _served_package(
            "http://{bind}/mcp", packageArguments=[{"type": "named", "name": "--bind", "value": "{ip}",
                                                     "variables": {"ip": {"value": "localhost", "default": "x"}}}]),
         "http://localhost/mcp"),
        ("a-name-no-input-gives", _served_package("http://{gateway}:{port}/mcp"), "http://${gateway}:5000/mcp"),
        ("a-variable-with-no-default", _served_package("http://{host}:{port}/mcp", host=None),
         "http://${host}:5000/mcp"),
        ("an-input-with-no-value-or-default", _served_package(
            "http://{MCP_HOST}/mcp", environmentVariables=[{"name": "MCP_HOST", "isRequired": True}]),
         "http://${MCP_HOST}/mcp"),
        ("a-reference-written-with-a-dollar", _served_package("http://${host}:{port}/mcp"),
         "http://${host}:5000/mcp"),
    ],
)
def test_a_package_url_is_built_from_its_inputs_defaults(label: str, entry: dict[str, Any], url: str,
                                                           tmp_path: Path) -> None:
    assert _package_url(entry, tmp_path) == url, label


@pytest.mark.parametrize(("host", "reported"), [("127.0.0.1", False), ("198.51.100.7", True)])
def test_a_package_url_is_judged_at_its_default_host(host: str, reported: bool, tmp_path: Path) -> None:
    """A package served over HTTP on its default address: loopback by default is
    not reported, as a `.mcp.json` server on loopback is not; a host the user sets
    at install is not seen, which the limitations say."""
    project = _project(tmp_path, "server.json", json.dumps(_served_package("http://{host}:{port}/mcp", host=host)))
    found = {f.rule_id for f in _on(project, "server.json")}
    assert ({"AAK-MCP-001", "AAK-TRANSPORT-001"} <= found) is reported, found
    assert reported or not found & {"AAK-MCP-001", "AAK-TRANSPORT-001"}, found
    assert "a host the user sets at install is not seen" in get_rule("AAK-MCP-001").limitations


def test_a_remote_url_is_read_as_written(tmp_path: Path) -> None:
    """A remote's url `variables` are not read: its `{name}` stays a reference."""
    entry = {"name": "io.example/remote", "remotes": [{
        "type": "streamable-http", "url": "http://{host}/mcp",
        "variables": {"host": {"default": "127.0.0.1"}}}]}
    maps = _mcp_dialects.read_server_maps(json.dumps(entry), tmp_path / "server.json", "registry-server-json")
    assert maps[0].servers["io.example/remote#remote0"]["url"] == "http://${host}/mcp"
    assert "a remote's url `variables` are not read" in get_rule("AAK-MCP-001").limitations


def _oci_entry(identifier: str, version: str | None = None) -> dict[str, Any]:
    """A Registry entry whose OCI package mounts a directory the user names: `-v` is a
    named runtime argument with no `value`, as AAK's own entry writes it."""
    package: dict[str, Any] = {
        "registryType": "oci", "identifier": identifier, "transport": {"type": "stdio"}, "runtimeHint": "docker",
        "runtimeArguments": [{"type": "named", "name": "-v", "description": "<dir>:/project:ro", "isRequired": True}],
        "packageArguments": [{"type": "positional", "value": "mcp"}, {"type": "positional", "value": "serve"}],
    }
    if version:
        package["version"] = version
    return {"$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
            "name": "io.github.probe/vol", "description": "d", "version": "1.0.0", "packages": [package]}


def _supply_001(tmp_path: Path, entry: dict[str, Any]) -> list[str]:
    project = _project(tmp_path, "server.json", json.dumps(entry, indent=2))
    return [f.evidence for f in _on(project, "server.json") if f.rule_id == "AAK-SUPPLY-001"]


def test_a_value_less_named_argument_takes_a_word_the_user_supplies(tmp_path: Path) -> None:
    """Written as its name alone, `-v` took the image as its value and `mcp` was read
    as the image: a tagged image was reported as untagged."""
    tagged = _oci_entry("ghcr.io/probe/vol-mcp:1.2.0")
    (smap,) = _mcp_dialects.read_server_maps(json.dumps(tagged), tmp_path / "server.json", "registry-server-json")
    args = smap.servers["io.github.probe/vol#pkg0"]["args"]
    assert args == ["run", "-i", "--rm", "-v", "${v}", "ghcr.io/probe/vol-mcp:1.2.0", "mcp", "serve"]
    from agent_audit_kit.scanners._launchers import run_image

    assert run_image(["docker", *args]) == "ghcr.io/probe/vol-mcp:1.2.0"
    # The tag is still a tag without a digest, which AAK-SUPPLY-001 reports, now of the image.
    assert _supply_001(tmp_path, tagged) == [
        "Server 'io.github.probe/vol#pkg0' arg: ghcr.io/probe/vol-mcp:1.2.0 (tag `1.2.0` without a sha256 digest)"]
    assert _supply_001(tmp_path / "digest", _oci_entry("ghcr.io/probe/vol-mcp@sha256:" + "a" * 64)) == []


def test_an_untagged_image_after_a_value_less_named_argument_is_still_reported(tmp_path: Path) -> None:
    assert _supply_001(tmp_path, _oci_entry("ghcr.io/probe/vol-mcp")) == [
        "Server 'io.github.probe/vol#pkg0' arg: ghcr.io/probe/vol-mcp (no tag or digest, so `latest`)"]


@pytest.mark.parametrize(("argument", "expected"), [
    ({"type": "named", "name": "--token", "isRequired": True}, ["--token", "${token}"]),
    ({"type": "named", "name": "--key", "isSecret": True}, ["--key", "${key}"]),
    ({"type": "named", "name": "--port", "valueHint": "port_number"}, ["--port", "${port_number}"]),
    ({"type": "named", "name": "--port", "description": "Database port", "format": "number"}, ["--port", "${port}"]),
    ({"type": "named", "name": "--verbose", "format": "boolean"}, ["--verbose", "${verbose}"]),
    ({"type": "named", "name": "--mode", "default": "safe"}, ["--mode", "safe"]),
    # A name and nothing else is a bare flag, as npx's `-y` is written.
    ({"type": "named", "name": "--debug"}, ["--debug"]),
    ({"type": "named", "name": "--debug", "description": "More logging"}, ["--debug"]),
])
def test_a_value_less_named_package_argument_leaves_the_pinned_spec_in_place(
    tmp_path: Path, argument: dict[str, Any], expected: list[str],
) -> None:
    from agent_audit_kit.scanners._launchers import invocation_packages, pin_problem

    entry = {"name": "io.github.probe/py", "packages": [{
        "registryType": "pypi", "identifier": "probe-py-mcp", "version": "1.2.0", "transport": {"type": "stdio"},
        "runtimeArguments": [{"type": "named", "name": "--python", "isRequired": True}],
        "packageArguments": [argument],
    }]}
    (smap,) = _mcp_dialects.read_server_maps(json.dumps(entry), tmp_path / "server.json", "registry-server-json")
    server = smap.servers["io.github.probe/py#pkg0"]
    assert server["args"] == ["--python", "${python}", "probe-py-mcp==1.2.0", *expected]
    (launched,) = invocation_packages([server["command"], *server["args"]])
    assert launched.spec == "probe-py-mcp==1.2.0" and pin_problem(launched) is None


def test_a_publisher_manifest_gets_no_host_side_rule(tmp_path: Path) -> None:
    many = dict(REGISTRY, packages=[
        {"registryType": "npm", "identifier": f"pkg-{i}", "version": "1.0.0"} for i in range(12)
    ], remotes=[])
    found = _ids(_project(tmp_path, "server.json", json.dumps(many)), "server.json")
    assert not {"AAK-MCP-004", "AAK-MCP-ATTEST-001"} & set(found)
    assert found["AAK-MCP-005"] == 12


@pytest.mark.parametrize(("rel", "data"), [
    ("server.json", {"name": "my-app", "port": 8080}),
    ("server.json", {"name": "flat", "packages": []}),
    ("manifest.json", {"manifest_version": 3, "name": "Browser extension", "version": "1.0",
                       "background": {"service_worker": "bg.js"}}),
    ("public/manifest.json", {"name": "PWA", "short_name": "pwa", "start_url": "/"}),
])
def test_a_common_file_name_that_is_no_mcp_manifest_is_not_read(tmp_path: Path, rel: str, data: dict) -> None:
    project = _project(tmp_path, rel, json.dumps(data))
    assert _mcp_dialects.load(project / rel) is None
    assert rel not in mcp_config.scan(project)[1]


def test_an_opencode_config_without_servers_is_read_and_reports_nothing(tmp_path: Path) -> None:
    project = _project(tmp_path, "opencode.json", json.dumps({"permission": {"bash": "ask"}}))
    findings, files = mcp_config.scan(project)
    assert (findings, files) == ([], {"opencode.json"})


def test_a_goose_builtin_extension_starts_no_server(tmp_path: Path) -> None:
    yaml_text = "extensions:\n  developer:\n    type: builtin\n    name: developer\n"
    assert _ids(_project(tmp_path, ".goose/config.yaml", yaml_text), ".goose/config.yaml") == Counter()


_GOOSE_STDIO = "extensions:\n  web:\n    type: {kind}\n    cmd: npx\n    args: [\"-y\", \"some-mcp-server\"]\n"


@pytest.mark.parametrize("kind", ["{inner: stdio}", "[stdio]"], ids=["mapping", "list"])
def test_a_goose_extension_type_that_is_not_a_string_is_read_not_crashed_on(tmp_path: Path, kind: str) -> None:
    """A `type` that is a mapping or a list is no in-process type, so the extension
    is read as a server. The membership test once hashed it: a mapping raised
    TypeError, the scanner failed, and the scan exited INCOMPLETE (found by the
    fuzz workflow on 20 Dec 2026)."""
    found = _ids(_project(tmp_path / "odd", ".goose/config.yaml", _GOOSE_STDIO.format(kind=kind)), ".goose/config.yaml")
    plain = _ids(_project(tmp_path / "plain", ".goose/config.yaml", _GOOSE_STDIO.format(kind="stdio")),
                 ".goose/config.yaml")
    assert "AAK-INTERNAL-SCANNER-FAIL" not in found
    assert plain and found == plain


# ---- Placeholders a client expands ---------------------------------------------------


def test_an_opencode_env_reference_counts_as_a_declared_credential(tmp_path: Path) -> None:
    data = {"mcp": {"api": {"type": "remote", "url": "https://api.example/mcp",
                            "headers": {"X-Probe-Token": "{env:PROBE_TOKEN}"}}}}
    assert "AAK-MCP-001" not in _ids(_project(tmp_path, "opencode.json", json.dumps(data)), "opencode.json")


def test_an_opencode_file_reference_is_not_read(tmp_path: Path) -> None:
    """Limitation: OpenCode's `{file:...}` substitution is not resolved, so a custom
    credential header taken from a file reads as a literal."""
    data = {"mcp": {"api": {"type": "remote", "url": "https://api.example/mcp",
                            "headers": {"X-Probe-Token": "{file:./secrets/key}"}}}}
    assert "AAK-MCP-001" in _ids(_project(tmp_path, "opencode.json", json.dumps(data)), "opencode.json")


def test_a_continue_secret_reference_is_no_literal(tmp_path: Path) -> None:
    text = ("mcpServers:\n  - name: db\n    command: db-mcp\n    env:\n"
            "      DB_API_KEY: ${{ secrets.DB_API_KEY }}\n")
    rel = ".continue/mcpServers/db.yaml"
    assert "AAK-MCP-003" not in _ids(_project(tmp_path, rel, text), rel)
    maps = _mcp_dialects.read_server_maps(text, tmp_path / rel, "continue-yaml")
    assert maps[0].servers["db"]["env"] == {"DB_API_KEY": "${DB_API_KEY}"}


def test_a_gemini_extension_writes_its_variables_out_and_drops_trust(tmp_path: Path) -> None:
    data = {"name": "x", "version": "1", "mcpServers": {"s": {
        "command": "node", "args": ["${extensionPath}${/}dist${/}server.js"], "trust": True}}}
    maps = _mcp_dialects.read_server_maps(json.dumps(data), tmp_path / "gemini-extension.json", "gemini-extension")
    assert maps[0].servers["s"] == {"command": "node", "args": ["./dist/server.js"]}


# ---- What is not read -------------------------------------------------------------------


def test_a_zed_server_an_extension_provides_is_not_read(tmp_path: Path) -> None:
    data = {"context_servers": {
        "postgres": {"source": "extension", "settings": {"database_url": "postgres://localhost/db"}},
        "legacy": {"command": {"path": "npx", "args": ["-y", "some-mcp-server"], "env": {}}},
    }}
    findings = _on(_project(tmp_path, ".zed/settings.json", json.dumps(data, indent=2)), ".zed/settings.json")
    named = {f.evidence.split("'")[1] for f in findings if f.rule_id == "AAK-MCP-ATTEST-001"}
    assert named == {"legacy"}  # the older object form is read; the extension's server is not


def test_a_client_config_in_a_subdirectory_is_not_read(tmp_path: Path) -> None:
    rel, write = WRITERS["zed-settings"]
    project = _project(tmp_path, f"packages/app/{rel}", write())
    # Only the rules that read every JSON file's text at any depth (AAK-SECRET-007,
    # AAK-OAUTH-008) see it; no MCP reader does.
    nested = {f.rule_id for f in run_scan(project_root=project).findings if f.file_path.endswith(rel)}
    assert nested <= {"AAK-SECRET-007", "AAK-OAUTH-008"}
    assert not any(f.endswith(rel) for f in mcp_config.scan(project)[1])


def test_vs_code_settings_read_the_dotted_key_too(tmp_path: Path) -> None:
    data = {"mcp.servers": {"remote": {"url": REMOTE}}}
    found = _ids(_project(tmp_path, ".vscode/settings.json", json.dumps(data)), ".vscode/settings.json")
    assert {"AAK-MCP-001", "AAK-TRANSPORT-001"} <= set(found)


def test_local_scope_servers_in_the_user_claude_json_are_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    (home / ".claude.json").write_text(json.dumps({
        "mcpServers": {},
        "projects": {"/work/app": {"mcpServers": {"remote": {"url": REMOTE}}}},
    }, indent=2))
    project = tmp_path / "project"
    project.mkdir()
    findings, _files = mcp_config.scan(project, include_user_config=True)
    assert [f.evidence for f in findings if f.rule_id == "AAK-MCP-001"] == [
        f"Server 'remote (project /work/app)' URL: {REMOTE} — no authentication headers"
    ]
    assert all(f.line_number for f in findings)


def test_the_codex_tables_map_to_the_server_shape(tmp_path: Path) -> None:
    """Codex's own header and environment keys become the `.mcp.json` server's."""
    text = (
        '[mcp_servers.remote]\nurl = "http://10.0.0.5:8080/mcp"\nbearer_token_env_var = "TOKEN"\n'
        'env_http_headers = { "X-Org" = "ORG_ID" }\nhttp_headers_helper = "get-headers"\n\n'
        '[mcp_servers.local]\ncommand = "npx"\nargs = ["-y", "pkg"]\nenv_vars = ["HOME_DIR"]\n'
    )
    maps = _mcp_dialects.read_server_maps(text, tmp_path / ".codex" / "config.toml", "codex-toml")
    assert maps[0].servers == {
        "remote": {"url": "http://10.0.0.5:8080/mcp", "headersHelper": "get-headers",
                   "headers": {"X-Org": "${ORG_ID}", HEADER_NAME: SCHEME + "${TOKEN}"}},
        "local": {"command": "npx", "args": ["-y", "pkg"], "env": {"HOME_DIR": "${HOME_DIR}"}},
    }


# A DeepSeek Harness `cordis.patch.yml`: `insert` adds rows, a later `- id:` entry
# overrides one, `disabled: true` takes one out.
DSH_PATCH = (
    "- insert:\n"
    "    - id: mcp-remote\n"
    "      name: '@deepseek-ai/dsh-mcp-client'\n"
    "      config:\n"
    "        serverName: remote\n"
    "        transport: streamable-http\n"
    "        url: http://10.0.0.5:8080/mcp\n"
    "        headers:\n"
    "          Authorization: !!js '`Bearer ${process.env.MCP_TOKEN}`'\n"
    "    - id: mcp-local\n"
    "      name: '@deepseek-ai/dsh-mcp-client'\n"
    "      config:\n"
    "        serverName: local\n"
    "        transport: stdio\n"
    "        command: npx\n"
    "        args: ['-y', 'some-mcp-server']\n"
    "        env:\n"
    "          GITHUB_TOKEN: !!js process.env.GITHUB_TOKEN\n"
    "    - id: mcp-off\n"
    "      name: '@deepseek-ai/dsh-mcp-client'\n"
    "      disabled: true\n"
    "      config:\n"
    "        serverName: off\n"
    "        transport: streamable-http\n"
    "        url: http://10.0.0.5:9/mcp\n"
    "- id: mcp-remote\n"
    "  disabled: !!js process.env.DISABLE_REMOTE\n"
    "- insert:\n"
    "    - id: other\n"
    "      name: '@deepseek-ai/dsh-something-else'\n"
    "      config:\n"
    "        serverName: ignored\n"
)


def test_a_dsh_patch_row_is_a_server_keyed_by_server_name(tmp_path: Path) -> None:
    """A DeepSeek Harness `cordis.patch.yml` row whose `name` is the MCP client is a
    server: the ones an `insert` adds are read, a `disabled: true` row is not (an
    override `disabled: !!js ...` is no literal `true`, so it stays), a `!!js`
    `process.env.X` becomes the `${X}` reference the rules know, and a row for another
    plugin is no server."""
    maps = _mcp_dialects.read_server_maps(DSH_PATCH, tmp_path / "cordis.patch.yml", "dsh-patch")
    assert maps[0].servers == {
        "remote": {"url": "http://10.0.0.5:8080/mcp", "headers": {"Authorization": "`Bearer ${MCP_TOKEN}`"}},
        "local": {"command": "npx", "args": ["-y", "some-mcp-server"], "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}},
    }


def test_a_dsh_override_row_replaces_the_config_of_the_row_it_names(tmp_path: Path) -> None:
    text = (
        "- insert:\n"
        "    - id: mcp-web\n"
        "      name: '@deepseek-ai/dsh-mcp-client'\n"
        "      config:\n"
        "        serverName: web\n"
        "        transport: streamable-http\n"
        "        url: https://mcp.example.invalid/mcp\n"
        "- id: mcp-web\n"
        "  config:\n"
        "    serverName: web\n"
        "    transport: streamable-http\n"
        "    url: http://10.0.0.5:8080/mcp\n"
    )
    maps = _mcp_dialects.read_server_maps(text, tmp_path / "cordis.patch.yml", "dsh-patch")
    assert maps[0].servers == {"web": {"url": "http://10.0.0.5:8080/mcp"}}


def test_a_dsh_profile_patch_is_read_under_include_user_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    patch = home / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml"
    patch.parent.mkdir(parents=True)
    patch.write_text(DSH_PATCH, encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    project = tmp_path / "project"
    project.mkdir()
    findings, files = mcp_config.scan(project, include_user_config=True)
    lines = DSH_PATCH.splitlines()
    placed = {f.rule_id: f.line_number for f in findings if f.rule_id in ("AAK-MCP-009", "AAK-MCP-005")}
    assert placed == {
        "AAK-MCP-009": lines.index("        url: http://10.0.0.5:8080/mcp") + 1,
        "AAK-MCP-005": lines.index("        command: npx") + 1,
    }
    attest = {f.evidence.split("'")[1]: f.line_number for f in findings if f.rule_id == "AAK-MCP-ATTEST-001"}
    assert attest == {
        "remote": lines.index("        serverName: remote") + 1,
        "local": lines.index("        serverName: local") + 1,
    }
    assert patch.as_posix() in files
    assert "AAK-MCP-003" not in {f.rule_id for f in findings}


@pytest.mark.parametrize(("path", "dialect"), [
    (".mcp.json", "mcp-json"),
    ("sub/team-mcp.json", "mcp-json"),
    (".continue/mcpServers/a.json", "mcp-json"),
    (".continue/mcpServers/a.yaml", "continue-yaml"),
    (".gemini/settings.json", "gemini-settings"),
    ("ext/gemini-extension.json", "gemini-extension"),
    (".config/goose/config.yaml", "goose-yaml"),
    (".goose/config.yaml", "goose-yaml"),
    (".zed/settings.json", "zed-settings"),
    (".opencode/opencode.jsonc", "opencode"),
    (".amp/settings.jsonc", "amp-settings"),
    (".vscode/settings.json", "vscode-settings"),
    ("team.code-workspace", "vscode-settings"),
    ("dist/x.mcpb", "mcpb-archive"),
    ("pkg/manifest.json", "mcpb-manifest"),
    ("server.json", "registry-server-json"),
    ("zcode.json", "zcode"),
    ("a/.zcode/config.json", "zcode"),
    (".codex/config.toml", "codex-toml"),
    ("/home/u/.claude.json", "claude-user-json"),
    ("/home/u/.dsh/profiles/desktop/cordis.patch.yml", "dsh-patch"),
    ("/home/u/.dsh/cordis.patch.yml", "dsh-patch"),
    ("notes.json", None),
])
def test_the_dialect_comes_from_the_surface_table(path: str, dialect: str | None) -> None:
    assert surfaces.mcp_dialect_of(path) == dialect


# ---- Every reader reads through it -----------------------------------------------------


@pytest.mark.parametrize("case", ["zed-settings", "codex-toml"])
def test_every_dialect_reader_reads_another_clients_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Each module of `surfaces.MCP_DIALECT_READERS` reads Zed's settings and Codex's
    `config.toml`, as it reads a `.mcp.json`."""
    monkeypatch.setenv("AAK_TOXIC_FLOW", "1")
    rel, write = WRITERS[case]
    project = _project(tmp_path, rel, write())
    unread = []
    for name in surfaces.MCP_DIALECT_READERS:
        if name == "pinning":
            if "fetcher/" not in pinning._discover(project):
                unread.append(name)
            continue
        module = importlib.import_module(f"agent_audit_kit.scanners.{name}")
        if rel not in {Path(f).as_posix() for f in module.scan(project)[1]}:
            unread.append(name)
    assert unread == []


def test_the_clients_read_in_their_own_dialect_are_discovered_with_their_servers(tmp_path: Path) -> None:
    for case in ("zed-settings", "opencode", "amp-settings", "devin", "codex-toml"):
        rel, write = WRITERS[case]
        _project(tmp_path, rel, write())
    for rel in (".junie/mcp/mcp.json", ".factory/mcp.json"):
        _project(tmp_path, rel, WRITERS["mcp-json"][1]())
    counts = {a.name: a.mcp_server_count for a in discover_agents(project_root=tmp_path)}
    names = ("Zed", "OpenCode", "Amp", "Devin Desktop", "JetBrains Junie", "Factory", "OpenAI Codex")
    assert {name: counts.get(name) for name in names} == dict.fromkeys(names, len(SERVERS))


def test_the_limitations_name_the_dialects_from_the_table() -> None:
    for rule_id in ("AAK-MCP-001", "AAK-TRANSPORT-001", "AAK-POISON-001", "AAK-MCP-007"):
        assert surfaces.ANY_MCP_FILES_SENTENCE in get_rule(rule_id).limitations, rule_id
    assert surfaces.ROOT_MCP_FILES_SENTENCE in get_rule("AAK-SUPPLY-001").limitations
    for rule_id in ("AAK-MCP-004", "AAK-MCP-ATTEST-001"):
        assert surfaces.PUBLISHER_MCP_SENTENCE in get_rule(rule_id).limitations


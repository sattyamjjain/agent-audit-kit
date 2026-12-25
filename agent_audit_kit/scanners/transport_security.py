from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    is_loopback_url,
    make_finding,
    relative_posix,
    url_readings,
)
from agent_audit_kit.scanners._mcp_dialects import load

# ---- AAK-TRANSPORT-001: cleartext URLs (excluding localhost / loopback) ----
#
# Applies to the two cleartext remote schemes MCP is carried over: `http://`
# and `ws://`. `ws://` is not a lesser case of the same defect -- it is the
# same defect. A WebSocket handshake over `ws://` is an unencrypted HTTP
# upgrade, so credentials in the handshake headers and every frame after it
# are on the wire in clear, exactly as with `http://`. `wss://` is the
# encrypted counterpart and is not flagged, as `https://` is not.
#
# This read `^http://` only until v0.3.93, so a `ws://` MCP server was silently
# exempt from the project's cleartext-transport rule while the byte-identical
# `http://` server was CRITICAL. Found via CVE-2026-37006 (gpt-researcher
# WebSocket endpoint); see tests/test_cve_2026_37006_websocket_transport.py.
#
# stdio has no URL and is out of scope for this rule by construction. A loopback
# host is exempt through `_helpers.is_loopback_url`, the definition AAK-MCP-001
# and AAK-MCP-009 share; it replaced an anchored regex that knew 127.0.0.1 alone
# of the 127.0.0.0/8 block.
_CLEARTEXT_URL_RE = re.compile(r"^(http|ws)://", re.IGNORECASE)


def _cleartext_scheme(url: str) -> str | None:
    """`http` or `ws` when a client would reach `url` in cleartext, else None.

    The anchored regex alone missed every spelling a client accepts that does
    not open with `http://`: a leading space, `http:/host`, `http:\\\\host`, a
    tab inside the scheme. Node strips, removes and skips those as
    `url_readings` describes, so such a server was reached in cleartext with no
    finding. The regex stays as the first test, so a URL it matched still fires.
    """
    match = _CLEARTEXT_URL_RE.match(url)
    if match:
        return match.group(1).lower()
    for reading in url_readings(url):
        if reading.scheme in ("http", "ws"):
            return reading.scheme
    return None

# A Registry package's `transport.url` is a template: in a package, the schema's
# `{name}` refers to one of the package's argument valueHints, argument names or
# environment variable names, and the client fills it from that input. The
# dialect writes it `${name}`. Through 0.7.16 the template was judged as written,
# so `http://{host}:{port}/mcp`, with `{host}` an `--address` argument whose
# value defaults to 127.0.0.1, read as cleartext to a remote host.
_URL_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_.-]*)\}")
_INPUT_VAR_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.-]*)\}")
_REGISTRY_DIALECT = "registry-server-json"
_PACKAGE_KEY_RE = re.compile(r"#pkg(\d+)$")


def _default_value(item: dict[str, Any]) -> str | None:
    """The value a Registry input takes when the user changes nothing: its
    `value`, each `{name}` in it filled from its `variables` (their `value`, else
    `default`), else its `default`; None when a `{name}` is left unfilled."""
    raw = item.get("value")
    if not (isinstance(raw, str) and raw):
        raw = item.get("default")
    if not (isinstance(raw, str) and raw):
        return None
    variables = item.get("variables")
    variables = variables if isinstance(variables, dict) else {}

    def fill(match: re.Match[str]) -> str:
        var = variables.get(match.group(1))
        if isinstance(var, dict):
            for key in ("value", "default"):
                if isinstance(var.get(key), str) and var[key]:
                    return str(var[key])
        return match.group(0)

    value = _INPUT_VAR_RE.sub(fill, raw)
    return None if _INPUT_VAR_RE.search(value) else value


def _package_inputs(package: object) -> dict[str, str]:
    """The names a Registry package's url template may use, each with its default
    value: every argument's valueHint and name (and the name without its dashes),
    every environment variable's name."""
    inputs: dict[str, str] = {}
    if not isinstance(package, dict):
        return inputs
    for field in ("runtimeArguments", "runtime_arguments", "packageArguments", "package_arguments",
                  "environmentVariables", "environment_variables"):
        items = package.get(field)
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            value = _default_value(item)
            if value is None:
                continue
            for key in ("valueHint", "value_hint", "name"):
                name = item.get(key)
                if isinstance(name, str) and name:
                    inputs.setdefault(name, value)
                    inputs.setdefault(name.lstrip("-"), value)
    return inputs


def _client_url(url: str, config: Any, server_name: str) -> str:
    """The url a client builds: a Registry package's template filled from its
    inputs' defaults, a name with no default left as written. Any other url as is."""
    if getattr(config, "dialect", None) != _REGISTRY_DIALECT or "${" not in url:
        return url
    index = _PACKAGE_KEY_RE.search(server_name)
    packages = config.data.get("packages") if isinstance(config.data, dict) else None
    if index is None or not isinstance(packages, list) or int(index.group(1)) >= len(packages):
        return url
    inputs = _package_inputs(packages[int(index.group(1))])
    return _URL_VAR_RE.sub(lambda m: inputs.get(m.group(1), m.group(0)), url)


# ---- AAK-TRANSPORT-002: TLS validation disabling ----
_TLS_DISABLE_KEYS = {
    "NODE_TLS_REJECT_UNAUTHORIZED": "0",
}
_SSL_CERT_OVERRIDE_KEY = "SSL_CERT_FILE"

# ---- AAK-TRANSPORT-003: SSE transport indicators ----
_SSE_URL_RE = re.compile(r"/sse\b", re.IGNORECASE)
# The keys a client config declares a server's transport under. `type` is the
# one Claude Code and VS Code write. The rule read `transport` alone, so
# on the State of MCP corpus it missed 11 of the 47 configs that declare SSE:
# each a `"type": "sse"` server at a URL without a whole-word `/sse`.
_TRANSPORT_KEYS = ("transport", "type")

# ---- AAK-TRANSPORT-004: Token in URL query string ----
_TOKEN_QUERY_RE = re.compile(
    r"[?&](token|key|api_key|apikey|secret|auth|access_token|session_token)=",
    re.IGNORECASE,
)


def _find_mcp_configs(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> list[Path]:
    """The MCP configs read here: every client's at the root, in its own dialect,
    and every `*mcp*.json` and publisher manifest below it (`surfaces.mcp_config_files`);
    the user's and the machine-wide ones as the scope asks (`surfaces.scoped_mcp_config_files`)."""
    return surfaces.scoped_mcp_config_files(
        project_root, reach="any", include_user_config=include_user_config, surface_scope=surface_scope,
    )


def _check_server(
    server_name: str,
    server_cfg: dict[str, Any],
    rel_path: str,
    client_url: str | None = None,
) -> list[tuple[Finding, str]]:
    """Run transport security rules against a single MCP server block; each finding
    comes with the key its line is found by (see `placed`). `client_url` is the url
    a client builds from it, when that differs from the one written (`_client_url`):
    AAK-TRANSPORT-001 judges that one."""
    findings: list[tuple[Finding, str]] = []

    # A malformed config can put a non-string here; the MCP-config scanner
    # reports that as AAK-MCP-CONFIG-MALFORMED-001. Reading it as "" means the
    # transport rules skip a value they cannot evaluate instead of raising
    # TypeError out of the regex and taking the scanner down (issue #743).
    _raw_url = server_cfg.get("url", "")
    url: str = _raw_url if isinstance(_raw_url, str) else ""
    env: dict[str, Any] = server_cfg.get("env", {})

    # AAK-TRANSPORT-001: cleartext http:// or ws://, excluding loopback
    judged = client_url if client_url is not None else url
    scheme = _cleartext_scheme(judged) if judged else None
    if scheme and not is_loopback_url(judged):
        secure = "wss" if scheme == "ws" else "https"
        built = f", built from the package's defaults as {judged}" if judged != url else ""
        findings.append((make_finding(
            "AAK-TRANSPORT-001",
            rel_path,
            f"Server '{server_name}' URL: {url}{built} — cleartext {scheme}:// "
            f"(use {secure}://)",
        ), url))

    # AAK-TRANSPORT-002: TLS validation disabled
    if isinstance(env, dict):
        for env_key, bad_value in _TLS_DISABLE_KEYS.items():
            val = env.get(env_key)
            if isinstance(val, str) and val == bad_value:
                findings.append((make_finding(
                    "AAK-TRANSPORT-002",
                    rel_path,
                    f"Server '{server_name}' env.{env_key}={val}",
                ), env_key))
        # SSL_CERT_FILE override
        if _SSL_CERT_OVERRIDE_KEY in env:
            findings.append((make_finding(
                "AAK-TRANSPORT-002",
                rel_path,
                f"Server '{server_name}' env.{_SSL_CERT_OVERRIDE_KEY}={env[_SSL_CERT_OVERRIDE_KEY]}",
            ), _SSL_CERT_OVERRIDE_KEY))

    # AAK-TRANSPORT-003: Deprecated SSE transport, reported once per server: by
    # the key that declares it when the server has one, otherwise by its URL.
    # Read as two independent checks, a `type: sse` server at an `/sse` URL, the
    # commonest shape, would be reported twice, as one with `transport: sse`
    # was. The line is the server's own `url` line when it has one: the first
    # "sse" anywhere in the file can sit in another server, or in a name such as
    # `assessment`.
    declared = next(
        (key for key in _TRANSPORT_KEYS
         if isinstance(server_cfg.get(key), str) and server_cfg[key].lower() == "sse"),
        None,
    )
    if declared is not None:
        findings.append((make_finding(
            "AAK-TRANSPORT-003",
            rel_path,
            f"Server '{server_name}' {declared}: sse (deprecated)",
        ), url or "sse"))
    elif url and _SSE_URL_RE.search(url):
        findings.append((make_finding(
            "AAK-TRANSPORT-003",
            rel_path,
            f"Server '{server_name}' URL contains /sse: {url}",
        ), url))

    # AAK-TRANSPORT-004: Token / key / secret in URL query string
    if url and _TOKEN_QUERY_RE.search(url):
        findings.append((make_finding(
            "AAK-TRANSPORT-004",
            rel_path,
            f"Server '{server_name}' URL query contains credential: {url}",
        ), url))

    return findings


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """Scan MCP config files for transport security issues.

    Args:
        project_root: The root directory of the project to scan.
        include_user_config: Also read every client's user MCP config the surface table lists.
        surface_scope: `machine` reads the user's and the machine-wide MCP configs alone.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned_files: set[str] = set()

    for config_path in _find_mcp_configs(project_root, include_user_config, surface_scope):
        # Goose's config is YAML; a JSON parse failed on it, so it was skipped.
        config = load(config_path)
        if config is None:
            continue

        rel_path = (
            relative_posix(config_path, project_root)
            if config_path.is_relative_to(project_root)
            else str(config_path)
        )
        scanned_files.add(rel_path)

        # `mcpServers`, and VS Code's `servers`, which this read past until
        # mcp_server_maps: a cleartext VS Code server came back clean. Each server
        # is read as its client reads it (`_mcp_dialects`): a Goose extension's
        # `uri`, a Gemini CLI server's `httpUrl` and a Zed or OpenCode remote's
        # `url` are its URL.
        unplaced: list[tuple[Finding, object, str | None]] = []
        for server_name, server_cfg, _map in config.servers():
            raw_url = server_cfg.get("url")
            built = _client_url(raw_url, config, server_name) if isinstance(raw_url, str) else None
            unplaced.extend((f, key, server_name) for f, key in _check_server(
                server_name, server_cfg, rel_path, built if built != raw_url else None))
        # Every finding's line in one pass over the file, not one search of it per finding.
        findings.extend(config.place(unplaced))

    return findings, scanned_files

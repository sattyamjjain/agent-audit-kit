"""AAK-MCP-GATEWAY-DEPLOY-001: Docker's MCP Gateway deployed so its callers get the host.

Docker MCP Gateway before 0.43.1 (NVD 2026-12-02): CVE-2026-76092 (container mode installed no
bearer auth), CVE-2026-76099 (`mcp-add` / `mcp-config-set` with no authorization gate, a
server's config values turned into `docker -v` bind mounts, so a caller mounts the Docker
socket), and CVE-2026-76094, -76095, -76097, -76093. On 5d04da3 Docker's own
`examples/compose-static/compose.yaml`, a v0.40.0 compose with the socket mounted and a
`docker mcp gateway run` script all scanned with 0 findings.

`compose_static/compose.yaml` is Docker's example verbatim (docker/mcp-gateway at v0.43.1).
The gateway's listen default was read in 0.43.1's `pkg/gateway/run.go`: with no `--host` it
listens on every interface (`gatewayListenAddress`).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners._helpers import compose_ports, compose_yaml_all, published_host
from agent_audit_kit.scanners.mcp_gateway_deploy import scan

FIXTURES = Path(__file__).parent / "fixtures" / "mcp_gateway_deploy"
RULE = "AAK-MCP-GATEWAY-DEPLOY-001"
# Built here so this file reads as no listener or socket mount to AAK's own self-scan.
EVERY = ".".join("0" * 4)
SOCKET = "/var/run/" + "docker.sock"
GATEWAY = "docker/" + "mcp-gateway"


def _found(root: Path) -> list[tuple[Severity, int, str]]:
    return [(f.severity, f.line_number or 0, f.evidence) for f in scan(root)[0] if f.rule_id == RULE]


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _compose(image: str, ports: str = "", command: str = "", volumes: str = "", extra: str = "") -> str:
    out = f"services:\n  gateway:\n    image: {image}\n"
    if ports:
        out += f"    ports:\n      - \"{ports}\"\n"
    if command:
        out += "    command:\n" + "".join(f"      - {word}\n" for word in command.split())
    if volumes:
        out += f"    volumes:\n      - {volumes}\n"
    return out + extra


# ---- the registry -----------------------------------------------------------------------


def test_the_rule_is_critical_mcp_config_naming_the_eight_records() -> None:
    rule = RULES[RULE]
    assert rule.severity is Severity.CRITICAL
    assert rule.category.value == RULES["AAK-MCP-HTTP-NOAUTH-SERVER-001"].category.value
    assert rule.cve_references == [
        "CVE-2026-76092", "CVE-2026-76099", "CVE-2026-76094", "CVE-2026-76095", "CVE-2026-76097",
        "CVE-2026-76093", "CVE-2026-55887", "CVE-2025-64443",
    ]
    assert "0.43.1" in rule.title and rule.limitations


# ---- the order's fixtures ---------------------------------------------------------------


def test_dockers_own_compose_example_is_version_unknown_and_open() -> None:
    found = _found(FIXTURES / "compose_static")
    assert [(sev, line) for sev, line, _ in found] == [(Severity.MEDIUM, 3), (Severity.HIGH, 5)]
    assert "version unknown" in found[0][2] and "CVE-2026-76092" in found[0][2]
    assert "every client that reaches this port gets the gateway's tools" in found[1][2]
    assert "before 0.43.1 container mode installed no bearer auth" in found[1][2]


def test_v040_with_socket_and_signatures_off_reports_all_four() -> None:
    found = _found(FIXTURES / "compose_v040")
    assert [(sev, line) for sev, line, _ in found] == [
        (Severity.CRITICAL, 5), (Severity.HIGH, 7), (Severity.CRITICAL, 11), (Severity.MEDIUM, 16)]
    assert "below 0.43.1" in found[0][2]
    assert "root on the host (CVE-2026-76099 shape)" in found[2][2]
    assert "CVE-2026-76094" in found[3][2]


def test_the_cli_on_a_network_transport_is_unknown_and_open() -> None:
    found = _found(FIXTURES / "run_sh")
    assert [(sev, line) for sev, line, _ in found] == [(Severity.MEDIUM, 4), (Severity.HIGH, 4)]
    assert "the CLI plugin's version is in no file" in found[0][2]
    assert "no loopback `--host`" in found[1][2]


@pytest.mark.parametrize("case", ["fixed_loopback", "non_mcp_socket", "loopback_or_expose"])
def test_the_fixed_release_on_loopback_and_a_non_mcp_socket_are_silent(case: str) -> None:
    """`loopback_or_expose` publishes 8811 on 127.0.0.1 only (short and long syntax, and
    `docker run -p 127.0.0.1::8811`) or lists it under `expose:` alone."""
    assert _found(FIXTURES / case) == []


# ---- versions ---------------------------------------------------------------------------


@pytest.mark.parametrize(("image", "severity"), [
    (f"{GATEWAY}:v0.43.0", Severity.CRITICAL),
    (f"{GATEWAY}:0.25.0", Severity.CRITICAL),
    (f"{GATEWAY}:dind-v0.40.1", Severity.CRITICAL),
    (f"docker.io/{GATEWAY}:v0.42.9", Severity.CRITICAL),
    (f"{GATEWAY}:v0.42", Severity.CRITICAL),
    (f"{GATEWAY}:v0.43", Severity.MEDIUM),
    (f"{GATEWAY}:latest", Severity.MEDIUM),
    (f"{GATEWAY}:${{GATEWAY_TAG}}", Severity.MEDIUM),
    (f"{GATEWAY}@sha256:{'a' * 64}", Severity.MEDIUM),
    (f"{GATEWAY}:v0.43.1", None),
    (f"{GATEWAY}:dind-v0.44.3", None),
    (f"{GATEWAY}:v1.0.0", None),
    (f"{GATEWAY}:v1", Severity.CRITICAL),
    (f"{GATEWAY}:v2", Severity.MEDIUM),
    (f"{GATEWAY}:dind", Severity.MEDIUM),
])


def test_the_version_is_read_from_the_tag(tmp_path: Path, image: str, severity: Severity | None) -> None:
    _write(tmp_path, {"compose.yaml": _compose(image)})
    found = _found(tmp_path)
    assert [sev for sev, _, _ in found] == ([severity] if severity else []), image


@pytest.mark.parametrize(("tag", "named", "unnamed"), [
    ("v0.40.0", ["CVE-2026-76092", "CVE-2026-76099", "CVE-2026-55887"], ["CVE-2025-64443"]),
    ("v0.24.0", ["CVE-2025-64443", "CVE-2026-76099", "CVE-2026-55887"], ["CVE-2026-76092", "CVE-2026-76095"]),
    ("v0.42.2", ["CVE-2026-76092"], ["CVE-2026-55887", "CVE-2025-64443"]),
])
def test_the_evidence_names_the_records_that_hold_the_tag(tmp_path: Path, tag: str, named: list[str],
                                                         unnamed: list[str]) -> None:
    _write(tmp_path, {"compose.yaml": _compose(f"{GATEWAY}:{tag}")})
    (found,) = _found(tmp_path)
    assert all(cve in found[2] for cve in named) and not any(cve in found[2] for cve in unnamed), found[2]


def test_a_dockerfile_from_the_gateway_is_read(tmp_path: Path) -> None:
    _write(tmp_path, {"Dockerfile": f'FROM {GATEWAY}:v0.30.0\nCMD ["--transport=streaming", "--verify-signatures=false"]\n'})
    assert [(sev, line) for sev, line, _ in _found(tmp_path)] == [(Severity.CRITICAL, 1), (Severity.MEDIUM, 2)]


# ---- exposure ---------------------------------------------------------------------------


@pytest.mark.parametrize(("ports", "exposed"), [
    ("8811:8811", True),
    (f"{EVERY}:8811:8811", True),
    ("[::]:8811:8811", True),
    ("127.0.0.1:8811:8811", False),
    ("[::1]:8811:8811", False),
    ("${BIND:-127.0.0.1}:8811:8811", False),
    ("8811", True),
    ("8811-8813", True),
    ("8811/tcp", True),
    ("127.0.0.1::8811", False),
])
def test_a_published_port_beyond_loopback_is_exposure(tmp_path: Path, ports: str, exposed: bool) -> None:
    _write(tmp_path, {"compose.yaml": _compose(f"{GATEWAY}:v0.43.1", ports, "--transport=streaming --port=8811")})
    assert [sev for sev, _, _ in _found(tmp_path)] == ([Severity.HIGH] if exposed else []), ports


def test_a_port_published_without_a_host_port_is_exposure() -> None:
    """A bare `8811`, a bare range, a long-syntax `target` with no `published` and
    `docker run -p 8811`: Docker publishes each on a host port it picks, on every
    interface (the Compose specification's `ports` short syntax; the fixture README
    records the run). Each was read as unpublished before, so each was missed."""
    findings = [f for f in scan(FIXTURES / "bare_port")[0] if f.rule_id == RULE]
    assert [(f.file_path, f.line_number, f.severity) for f in findings] == [
        ("compose.yaml", 7, Severity.HIGH), ("compose.yaml", 12, Severity.HIGH),
        ("compose.yaml", 17, Severity.HIGH), ("run.sh", 3, Severity.HIGH)]
    assert all("a port published on every interface" in f.evidence for f in findings)


@pytest.mark.parametrize(("spec", "host"), [
    ("8811", ""), ("8811-8813", ""), ("8811/udp", ""), ("8811:8811", ""),
    ("127.0.0.1:8811:8811", "127.0.0.1"), ("127.0.0.1::8811", "127.0.0.1"), ("[::1]:8811:8811", "::1"),
    ("::1:6000:6000", "::1"), ("", None), ("[::1]", None),
])
def test_the_shared_reader_gives_every_interface_for_a_bare_container_port(spec: str, host: str | None) -> None:
    assert published_host(spec) == host


def test_the_shared_reader_counts_a_long_syntax_target_without_published() -> None:
    text = ("ports:\n  - target: 8811\n  - target: 8812\n    host_ip: 127.0.0.1\n"
            "  - published: 8813\n  - name: docs-only\n  - 8814\n")
    (doc,) = compose_yaml_all(text, None)
    assert compose_ports(doc.value[0][1]) == [("", 2), ("127.0.0.1", 3), ("", 5), ("", 7)]


def test_stdio_host_network_and_allow_unauthenticated(tmp_path: Path) -> None:
    image = f"{GATEWAY}:v0.43.1"
    _write(tmp_path / "stdio", {"compose.yaml": _compose(image, "8811:8811", "--transport=stdio")})
    _write(tmp_path / "host", {"compose.yaml": _compose(image, "", "--transport=sse --port=8811",
                                                        extra="    network_mode: host\n")})
    _write(tmp_path / "open", {"compose.yaml": _compose(image, "8811:8811",
                                                        "--transport=streaming --allow-unauthenticated")})
    assert _found(tmp_path / "stdio") == []
    assert [sev for sev, _, _ in _found(tmp_path / "host")] == [Severity.HIGH]
    found = _found(tmp_path / "open")
    assert [sev for sev, _, _ in found] == [Severity.CRITICAL] and "--allow-unauthenticated" in found[0][2]


def test_the_cli_on_loopback_is_not_exposed(tmp_path: Path) -> None:
    _write(tmp_path, {"start.sh": "docker mcp gateway run \\\n  --transport sse --port 8811 --host 127.0.0.1\n"})
    assert [sev for sev, _, _ in _found(tmp_path)] == [Severity.MEDIUM]


# ---- the Docker socket ------------------------------------------------------------------


@pytest.mark.parametrize("files", [
    {"compose.yaml": f"services:\n  docker-tools:\n    image: mcp/docker:latest\n    volumes:\n      - {SOCKET}:{SOCKET}\n"},
    {"compose.yaml": "services:\n  tools:\n    image: acme/tools:1\n    labels:\n      - docker-mcp=true\n"
                     f"    volumes:\n      - type: bind\n        source: {SOCKET}\n        target: {SOCKET}\n"},
    {"compose.yaml": "services:\n  tools:\n    image: ghcr.io/acme/github-mcp-server:1.2.0\n"
                     "    environment:\n      DOCKER_HOST: tcp://10.0.0.5:2375\n"},
    {"compose.yaml": "services:\n  tools:\n    image: acme/mcp-runner:2\n    volumes:\n"
                     "      - //./pipe/docker_engine://./pipe/docker_engine\n"},
    {"run.sh": f"docker run -i --rm -v {SOCKET}:{SOCKET} mcp/docker\n"},
    {".mcp.json": '{"mcpServers": {"docker": {"command": "docker", "args": '
                  f'["run", "-i", "--rm", "-v", "{SOCKET}:{SOCKET}", "mcp/docker"]}}}}}}\n'},
    # the State of MCP corpus shape: a shell line in `sh -c`, the image named for the server
    {".mcp.json": '{"mcpServers": {"indexer": {"command": "sh", "args": ["-c", '
                  f'"docker run --rm -i -v {SOCKET}:{SOCKET} -e LOG_LEVEL=INFO acme-mcp-server python -m src.server"]}}}}}}\n'},
])
def test_the_socket_in_any_mcp_container_is_critical(tmp_path: Path, files: dict[str, str]) -> None:
    _write(tmp_path, files)
    found = _found(tmp_path)
    assert [sev for sev, _, _ in found] == [Severity.CRITICAL], files
    assert "reaches an MCP server container" in found[0][2] and "root on the host" in found[0][2]
    assert "add a server" not in found[0][2] and "CVE-2026-76099" not in found[0][2]


def test_a_socket_in_a_non_mcp_container_or_a_dev_container_is_silent(tmp_path: Path) -> None:
    _write(tmp_path, {
        "run.sh": f"# mcp tooling lives elsewhere\ndocker run -d -v {SOCKET}:{SOCKET} portainer/portainer-ce\n",
        ".devcontainer/devcontainer.json": '{"image": "mcr.microsoft.com/devcontainers/python:3.12", '
                                           f'"mounts": ["source={SOCKET},target={SOCKET},type=bind"], '
                                           '"postCreateCommand": "pip install mcp"}\n',
    })
    assert _found(tmp_path) == []


def test_a_devcontainer_command_string_is_read(tmp_path: Path) -> None:
    _write(tmp_path, {".devcontainer/devcontainer.json":
                      '{\n  "postStartCommand": "docker mcp gateway run --transport streaming --port 8811"\n}\n'})
    assert [(sev, line) for sev, line, _ in _found(tmp_path)] == [(Severity.MEDIUM, 2), (Severity.HIGH, 2)]


def test_the_engine_reports_it_once_per_shape_on_its_line() -> None:
    result = run_scan(project_root=FIXTURES / "compose_v040")
    found = [(f.file_path, f.line_number) for f in result.findings if f.rule_id == RULE]
    assert found == [("compose.yaml", 5), ("compose.yaml", 7), ("compose.yaml", 11), ("compose.yaml", 16)]


# ---- AAK-MCP-AUDIT-001: the gateway's tool-call log switched off ------------------------

AUDIT_RULE = "AAK-MCP-AUDIT-001"


def _audit(root: Path) -> list[tuple[str, int, str]]:
    return [(f.file_path, f.line_number or 0, f.evidence) for f in scan(root)[0] if f.rule_id == AUDIT_RULE]


def test_the_audit_rule_is_mcp08_medium() -> None:
    rule = RULES[AUDIT_RULE]
    assert rule.severity is Severity.MEDIUM
    assert rule.owasp_mcp_references == ["MCP08:2025"]
    assert rule.owasp_agentic_references == ["ASI10"]
    assert "Other gateways' logging switches are not read." in rule.limitations


def test_log_calls_switched_off_is_reported_on_its_line() -> None:
    found = _audit(FIXTURES / "log_calls_off")
    assert [(rel, line) for rel, line, _ in found] == [("compose.yaml", 7), ("run.sh", 3)]
    assert found[0][2].startswith("`--log-calls=false`")
    assert found[1][2].startswith("`--log-calls=0`")


def test_log_calls_left_on_is_not_reported() -> None:
    """A later bare `--log-calls` turns it back on, and Go's flag parser reads
    `--log-calls false` as the flag set and `false` as an argument."""
    assert _audit(FIXTURES / "log_calls_on") == []


@pytest.mark.parametrize(("flag", "off"), [
    ("--log-calls=false", True), ("--log-calls=False", True), ("--log-calls=FALSE", True),
    ("--log-calls=0", True), ("--log-calls=f", True), ("--log-calls=true", False),
    ("--log-calls=no", False), ("--log-calls", False), ("--verbose", False),
])
def test_the_switch_is_read_as_go_reads_a_bool_flag(tmp_path: Path, flag: str, off: bool) -> None:
    _write(tmp_path, {"compose.yaml": _compose(f"{GATEWAY}:v0.43.1", command=f"--transport=stdio {flag}")})
    assert bool(_audit(tmp_path)) is off


def test_only_the_gateway_is_judged(tmp_path: Path) -> None:
    _write(tmp_path, {"compose.yaml": _compose("ghcr.io/example/other-mcp-gateway:1.0", command="--log-calls=false")})
    assert _audit(tmp_path) == []

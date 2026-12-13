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
from agent_audit_kit.scanners._helpers import collecting_refusals, compose_ports, compose_yaml_all, published_host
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
    # A colon inside an interpolation separates nothing (Letta's `compose.yaml`).
    ("${PG_PORT:-5432}:5432", ""), ("127.0.0.1:${PG_PORT:-5432}:5432", "127.0.0.1"),
    ("${BIND:-127.0.0.1}:${PORT:-8811}:8811", "${BIND:-127.0.0.1}"),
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


# ---- Dockerfiles, read one stage at a time ----------------------------------------------


def test_a_later_stage_built_from_something_else_is_not_the_gateways(tmp_path: Path) -> None:
    """The reader searched the rest of the file after each gateway `FROM`, so a `CMD` in a
    later stage built from another image was read as the gateway's."""
    _write(tmp_path, {"Dockerfile": f'FROM {GATEWAY}:v0.43.1\nRUN true\nFROM python:3.12\n'
                                    'CMD ["--transport=sse", "--verify-signatures=false"]\n'})
    assert _found(tmp_path) == []


def test_a_stage_built_from_a_gateway_stage_is_the_gateway(tmp_path: Path) -> None:
    _write(tmp_path, {"Dockerfile": f'FROM {GATEWAY}:v0.43.1 AS gw\nFROM gw\nCMD ["--verify-signatures=false"]\n'})
    assert [(sev, line) for sev, line, _ in _found(tmp_path)] == [(Severity.MEDIUM, 3)]


def test_blank_lines_before_from_keep_each_finding_on_its_line(tmp_path: Path) -> None:
    """Blank lines once moved every Dockerfile finding to the file's first lines."""
    _write(tmp_path, {"Dockerfile": f'\n\n\nFROM {GATEWAY}:v0.30.0\n\n\nCMD ["--verify-signatures=false"]\n'})
    assert [(sev, line) for sev, line, _ in _found(tmp_path)] == [(Severity.CRITICAL, 4), (Severity.MEDIUM, 7)]


# ---- MCPJungle --------------------------------------------------------------------------

# Built here so the self-scan reads no image reference in this file.
JUNGLE = "mcpjungle/" + "mcpjungle"
PIN_RULE = "AAK-MCP-MCPJUNGLE-CVE-2026-145359-001"


def _jungle(tmp_path: Path, image: str = f"{JUNGLE}:0.4.7", ports: str = "8080:8080",
            body: str = "") -> list[tuple[Severity, int, str]]:
    text = f"services:\n  mcpjungle:\n    image: {image}\n"
    if ports:
        text += f"    ports:\n      - \"{ports}\"\n"
    _write(tmp_path, {"docker-compose.yml": text + body})
    return _found(tmp_path)


def _severities(found: list[tuple[Severity, int, str]]) -> list[Severity]:
    return [sev for sev, _, _ in found]


class TestMcpJungle:
    """MCPJungle, read at tag 0.4.7 (cmd/start.go, internal/api/middleware.go and server.go,
    internal/model/server_config.go) and at the older tags each setting arrived in."""

    def test_the_rule_text_names_the_table_and_the_pin(self) -> None:
        rule = RULES[RULE]
        assert "MCPJungle" in rule.title and "MCPJungle second" in rule.description
        assert "`_GATEWAYS`" in rule.limitations and PIN_RULE in rule.limitations
        assert "CVE-2026-145359" not in rule.cve_references
        assert RULE in RULES[PIN_RULE].limitations

    def test_the_projects_development_compose_is_critical_and_names_the_mount(self) -> None:
        ((sev, line, evidence),) = _found(FIXTURES / "mcpjungle_dev")
        assert (sev, line) == (Severity.CRITICAL, 16)
        assert "development mode (`SERVER_MODE=${SERVER_MODE:-development}`)" in evidence
        assert "publishes `${HOST_PORT:-8080}:8080`" in evidence and "mounts the host's `.:/host:ro`" in evidence
        assert PIN_RULE not in evidence

    def test_the_enterprise_compose_is_high_and_leaves_the_release_to_the_pin(self) -> None:
        ((sev, line, evidence),) = _found(FIXTURES / "mcpjungle_enterprise")
        assert (sev, line) == (Severity.HIGH, 10)
        assert "enterprise mode (`SERVER_MODE=${SERVER_MODE:-enterprise}`)" in evidence
        assert "`mcpjungle init-server`" in evidence and PIN_RULE in evidence
        assert "0.4.7" not in evidence

    def test_the_engine_reports_the_pin_on_the_image_and_the_posture_on_the_port(self) -> None:
        """Two rules, two lines: the release is the pin's, mode and reach are this rule's."""
        found = sorted((f.rule_id, f.line_number) for f in run_scan(FIXTURES / "mcpjungle_enterprise").findings
                       if f.rule_id in (RULE, PIN_RULE))
        assert found == [(RULE, 10), (PIN_RULE, 5)]

    def test_loopback_is_silent(self) -> None:
        """A port published on 127.0.0.1, and a container that binds 127.0.0.1 itself."""
        assert _found(FIXTURES / "mcpjungle_loopback") == []
        assert [f.rule_id for f in run_scan(FIXTURES / "mcpjungle_loopback").findings
                if f.rule_id in (RULE, PIN_RULE)] == [PIN_RULE, PIN_RULE]

    def test_the_scripts(self) -> None:
        findings = [f for f in scan(FIXTURES / "mcpjungle_scripts")[0] if f.rule_id == RULE]
        assert [(f.file_path, f.line_number, f.severity) for f in findings] == [
            ("enterprise.sh", 3, Severity.HIGH), ("open.sh", 4, Severity.CRITICAL),
            ("run.sh", 3, Severity.CRITICAL), ("run.sh", 5, Severity.HIGH),
        ]
        assert "mounts the host's `$PWD:/host:ro`" in findings[2].evidence

    def test_a_dockerfile_alone_publishes_nothing(self) -> None:
        assert _found(FIXTURES / "mcpjungle_dockerfile") == []

    def test_a_compose_build_is_followed_into_its_dockerfile(self) -> None:
        findings, files = scan(FIXTURES / "mcpjungle_build")
        ((sev, line, evidence),) = [(f.severity, f.line_number, f.evidence) for f in findings if f.rule_id == RULE]
        assert (sev, line) == (Severity.CRITICAL, 7)
        assert evidence.startswith(f"MCPJungle (built from `ghcr.io/{JUNGLE}:latest-stdio`) in development mode")
        assert files == {"Dockerfile", "compose.yaml"}

    @pytest.mark.parametrize("image", [JUNGLE, f"ghcr.io/{JUNGLE}", f"docker.io/{JUNGLE}",
                                       f"registry.example.com:5000/{JUNGLE}"])
    @pytest.mark.parametrize("tag", [
        ":0.4.7", ":0.4.7-stdio", ":0.4.7-amd64", ":0.4.7-stdio-arm64", ":latest", ":latest-stdio",
        ":${MCPJUNGLE_IMAGE_TAG:-latest-stdio}", ":${MCPJUNGLE_IMAGE_TAG}", "", f"@sha256:{'a' * 64}",
    ])
    def test_every_name_and_tag_is_read(self, tmp_path: Path, image: str, tag: str) -> None:
        assert _severities(_jungle(tmp_path, image + tag)) == [Severity.CRITICAL]

    @pytest.mark.parametrize("image", ["example/mcpjungle-proxy:1.0", f"{JUNGLE}-fork:0.4.7", f"x{JUNGLE}:0.4.7"])
    def test_other_images_are_not_mcpjungle(self, tmp_path: Path, image: str) -> None:
        assert _jungle(tmp_path, image) == []

    @pytest.mark.parametrize(("body", "severity"), [
        ("", Severity.CRITICAL),
        ("    environment:\n      SERVER_MODE: enterprise\n", Severity.HIGH),
        ("    environment:\n      SERVER_MODE: Production\n", Severity.HIGH),
        ("    environment:\n      - SERVER_MODE=ENTERPRISE\n", Severity.HIGH),
        ("    environment:\n      SERVER_MODE: development\n", Severity.CRITICAL),
        ("    environment:\n      SERVER_MODE: \"\"\n", Severity.CRITICAL),
        ("    environment:\n      SERVER_MODE: ${SERVER_MODE:-enterprise}\n", Severity.HIGH),
        ("    environment:\n      SERVER_MODE: ${SERVER_MODE-enterprise}\n", Severity.HIGH),
        ("    environment:\n      SERVER_MODE: ${SERVER_MODE}\n", Severity.CRITICAL),
        ("    environment:\n      SERVER_MODE: ${SERVER_MODE:?set it}\n", Severity.CRITICAL),
        ("    environment:\n      - SERVER_MODE\n", Severity.CRITICAL),
        ("    environment:\n      SERVER_MODE: prod\n", None),
        ("    command: [start, --enterprise]\n    environment:\n      SERVER_MODE: development\n", Severity.HIGH),
        ("    command: [start, --prod]\n", Severity.HIGH),
        ("    command: start --enterprise=1\n", Severity.HIGH),
        ("    command: [start, --enterprise=T]\n", Severity.HIGH),
        ("    command: [start, --enterprise=false]\n", Severity.CRITICAL),
        ("    command: [start, --enterprise=False, --prod=0]\n", Severity.CRITICAL),
        ("    command: [start, --enterprise=yes]\n", None),
        ("    command: [version]\n", None),
        ("    command: [init-server]\n", None),
        ("    entrypoint: [/mcpjungle, start, --enterprise]\n", Severity.HIGH),
        ("    entrypoint: [/bin/sh, -c, \"mcpjungle start --enterprise\"]\n", Severity.HIGH),
        ("    entrypoint: [/bin/sh]\n", None),
    ])
    def test_the_mode_is_read_as_start_reads_it(self, tmp_path: Path, body: str, severity: Severity | None) -> None:
        """`--enterprise` or `--prod` wins, a Go boolean; else the last SERVER_MODE, case
        ignored, `production` read as enterprise; an empty or unset one is development, and
        a value `start` refuses stops it."""
        assert _severities(_jungle(tmp_path, body=body)) == ([severity] if severity else [])

    def test_the_last_server_mode_wins(self, tmp_path: Path) -> None:
        _write(tmp_path, {"run.sh": f"docker run -p 8080:8080 -e SERVER_MODE=development -e SERVER_MODE=enterprise "
                                    f"{JUNGLE}:0.4.7\n"})
        assert _severities(_found(tmp_path)) == [Severity.HIGH]

    @pytest.mark.parametrize(("tag", "body", "severity", "says"), [
        ("v0.1.10", "    environment:\n      SERVER_MODE: production\n", Severity.CRITICAL, "no modes before v0.1.11"),
        ("v0.1.14", "", Severity.CRITICAL, "STDIO servers arrived in 0.2"),
        ("v0.1.14", "    environment:\n      SERVER_MODE: production\n", Severity.HIGH, "enterprise mode"),
        ("0.2", "", Severity.CRITICAL, "registers a STDIO MCP server"),
        ("0.2.11", "    environment:\n      SERVER_MODE: production\n", Severity.HIGH, "enterprise mode"),
        ("0.2.11", "    command: [start, --prod]\n", Severity.HIGH, "enterprise mode"),
        ("0.2.11", "    environment:\n      SERVER_MODE: enterprise\n", None, ""),
        ("0.2.11", "    command: [start, --enterprise]\n", None, ""),
        ("0.2.12-stdio", "    environment:\n      SERVER_MODE: enterprise\n", Severity.HIGH, "enterprise mode"),
    ])
    def test_older_releases_are_read_at_their_tags(self, tmp_path: Path, tag: str, body: str,
                                                    severity: Severity | None, says: str) -> None:
        """No modes and no authentication before v0.1.11; `production` and `--prod` alone
        until 0.2.12; STDIO servers from 0.2."""
        found = _jungle(tmp_path, f"{JUNGLE}:{tag}", body=body)
        assert _severities(found) == ([severity] if severity else [])
        assert all(says in evidence for _, _, evidence in found)

    @pytest.mark.parametrize(("ports", "body", "line", "says"), [
        ("", "    network_mode: host\n", 4, "runs on the host's network"),
        (f"{EVERY}:8080:8080", "", 5, f"publishes `{EVERY}:8080:8080`"),
        ("8080", "", 5, "publishes `8080`"),
        ("[::]:8080:8080", "", 5, "beyond loopback"),
        ("8080:8080", "    command: [start, --host=]\n    environment:\n      MCPJUNGLE_BIND_HOST: 127.0.0.1\n", 5,
         "publishes `8080:8080`"),
        ("8080:8080", f"    command: [start, --host, {EVERY}]\n", 5, "beyond loopback"),
    ])
    def test_reach(self, tmp_path: Path, ports: str, body: str, line: int, says: str) -> None:
        ((sev, at, evidence),) = _jungle(tmp_path, ports=ports, body=body)
        assert (sev, at) == (Severity.CRITICAL, line) and says in evidence, evidence

    @pytest.mark.parametrize(("ports", "body"), [
        ("", ""),
        ("", "    expose: [\"8080\"]\n"),
        ("127.0.0.1:8080:8080", ""),
        ("[::1]:8080:8080", ""),
        ("${BIND:-127.0.0.1}:8080:8080", ""),
        ("8080:8080", "    environment:\n      MCPJUNGLE_BIND_HOST: 127.0.0.1\n"),
        ("8080:8080", "    environment:\n      MCPJUNGLE_BIND_HOST: ${BIND:-localhost}\n"),
        ("8080:8080", "    command: [start, --host, 127.0.0.1]\n"),
        ("8080:8080", f"    command: [start, --host, 127.0.0.1]\n    environment:\n      MCPJUNGLE_BIND_HOST: {EVERY}\n"),
        ("", "    network_mode: host\n    environment:\n      MCPJUNGLE_BIND_HOST: 127.0.0.1\n"),
    ])
    def test_loopback_shapes_are_silent(self, tmp_path: Path, ports: str, body: str) -> None:
        assert _jungle(tmp_path, ports=ports, body=body) == []

    @pytest.mark.parametrize("tag", ["0.4.5", "0.4.5-stdio", "v0.1.14"])
    def test_a_release_before_the_bind_ignores_it(self, tmp_path: Path, tag: str) -> None:
        """--host and MCPJUNGLE_BIND_HOST arrived in 0.4.6; 0.4.5 listens on `":" + port`."""
        ((sev, line, evidence),) = _jungle(tmp_path, f"{JUNGLE}:{tag}",
                                           body="    environment:\n      MCPJUNGLE_BIND_HOST: 127.0.0.1\n")
        assert (sev, line) == (Severity.CRITICAL, 5)
        assert "(`MCPJUNGLE_BIND_HOST=127.0.0.1` binds nothing before 0.4.6)" in evidence

    def test_a_release_from_the_bind_honours_it(self, tmp_path: Path) -> None:
        body = "    environment:\n      MCPJUNGLE_BIND_HOST: 127.0.0.1\n"
        assert _jungle(tmp_path, f"{JUNGLE}:0.4.6", body=body) == []

    @pytest.mark.parametrize(("script", "found"), [
        ("mcpjungle start\n", [(Severity.CRITICAL, 1)]),
        ("sudo -E nohup /usr/local/bin/mcpjungle start --enterprise\n", [(Severity.HIGH, 1)]),
        ("export MCPJUNGLE_BIND_HOST=127.0.0.1\nmcpjungle start\n", []),
        ("MCPJUNGLE_BIND_HOST=127.0.0.1\nexport MCPJUNGLE_BIND_HOST\nmcpjungle start\n", []),
        ("MCPJUNGLE_BIND_HOST=127.0.0.1\nmcpjungle start\n", [(Severity.CRITICAL, 2)]),   # not exported
        ("export MCPJUNGLE_BIND_HOST=127.0.0.1\nunset MCPJUNGLE_BIND_HOST\nmcpjungle start\n",
         [(Severity.CRITICAL, 3)]),
        ("MCPJUNGLE_BIND_HOST=127.0.0.1 ./mcpjungle start\n", []),
        ("env MCPJUNGLE_BIND_HOST=127.0.0.1 mcpjungle start --enterprise\n", []),
        ("export MCPJUNGLE_BIND_HOST=127.0.0.1\nmcpjungle start --host=\n", [(Severity.CRITICAL, 2)]),
        ("export SERVER_MODE=enterprise\nmcpjungle start\n", [(Severity.HIGH, 2)]),
        ("make build && mcpjungle start --enterprise\n", [(Severity.HIGH, 1)]),
        ("# mcpjungle start\n", []),
        ("echo mcpjungle start\n", []),
        ("docker exec box mcpjungle start\n", []),
        ("mcpjungle version\n", []),
        ("mcpjungle start-server\n", []),
    ])
    def test_a_bare_start(self, tmp_path: Path, script: str, found: list[tuple[Severity, int]]) -> None:
        """The last `--host`, an empty one too, over MCPJUNGLE_BIND_HOST from an assignment
        before the command or an earlier `export`; every interface when neither is set."""
        _write(tmp_path, {"start.sh": script})
        assert [(sev, line) for sev, line, _ in _found(tmp_path)] == found

    def test_a_makefile_recipe(self, tmp_path: Path) -> None:
        _write(tmp_path, {"Makefile": "run:\n\tmcpjungle start --host 127.0.0.1\nopen:\n\tmcpjungle start\n"})
        assert [(sev, line) for sev, line, _ in _found(tmp_path)] == [(Severity.CRITICAL, 4)]

    def test_an_mcp_client_server_with_its_env(self, tmp_path: Path) -> None:
        quiet = ('{"mcpServers": {"j": {"command": "mcpjungle", "args": ["start"], '
                 '"env": {"MCPJUNGLE_BIND_HOST": "::1"}}}}')
        _write(tmp_path / "quiet", {".mcp.json": quiet})
        _write(tmp_path / "open", {".mcp.json": '{"mcpServers": {"j": {"command": "mcpjungle", "args": ["start"]}}}'})
        assert _found(tmp_path / "quiet") == []
        assert _severities(_found(tmp_path / "open")) == [Severity.CRITICAL]

    def test_a_start_in_a_devcontainer_string_is_not_read(self, tmp_path: Path) -> None:
        """A dev container runs it, behind ports this rule does not read."""
        _write(tmp_path, {".devcontainer/devcontainer.json": '{"postStartCommand": "mcpjungle start --enterprise"}\n'})
        assert _found(tmp_path) == []

    def test_docker_run_publish_all_and_mounts(self, tmp_path: Path) -> None:
        _write(tmp_path, {"run.sh": f"docker run -d -P {JUNGLE}:0.4.7\n"
                                    f"docker run -d -p 8080:8080 --mount type=bind,source=/srv,target=/host "
                                    f"{JUNGLE}:0.4.7 start\n"
                                    f"docker run -d -p 8080:8080 {JUNGLE}:0.4.7 start --host 127.0.0.1\n"})
        found = _found(tmp_path)
        assert [(sev, line) for sev, line, _ in found] == [(Severity.CRITICAL, 1), (Severity.CRITICAL, 2)]
        assert "publishes the ports its image exposes on every interface (`-P`)" in found[0][2]
        assert "mounts the host's `type=bind,source=/srv,target=/host`" in found[1][2]

    def test_compose_mounts_name_each_host_path(self, tmp_path: Path) -> None:
        body = ("    volumes:\n      - .:/host:ro\n      - jungle_data:/data\n      - type: bind\n"
                "        source: /etc\n        target: /host/etc\n")
        ((_, _, evidence),) = _jungle(tmp_path, body=body)
        assert "mounts the host's `.:/host:ro`, " in evidence and "jungle_data" not in evidence

    def test_the_socket_is_still_its_own_finding(self, tmp_path: Path) -> None:
        found = _jungle(tmp_path, ports="", body=f"    volumes:\n      - {SOCKET}:{SOCKET}\n")
        assert [(sev, line) for sev, line, _ in found] == [(Severity.CRITICAL, 5)]
        assert "MCPJungle" not in found[0][2]

    # ---- builds ----

    def test_a_build_target_and_a_named_dockerfile(self, tmp_path: Path) -> None:
        dockerfile = f"FROM ghcr.io/{JUNGLE}:0.4.7 AS jungle\nENV SERVER_MODE=enterprise\nFROM alpine:3.20 AS tools\n"
        compose = ("services:\n  a:\n    build:\n      context: docker\n      dockerfile: Jungle.dockerfile\n"
                   "      target: jungle\n    ports: [\"8080:8080\"]\n"
                   "  b:\n    build:\n      context: docker\n      dockerfile: Jungle.dockerfile\n"
                   "    ports: [\"8081:8080\"]\n")
        _write(tmp_path, {"docker/Jungle.dockerfile": dockerfile, "compose.yaml": compose})
        assert [(sev, line) for sev, line, _ in _found(tmp_path)] == [(Severity.HIGH, 7)]

    def test_an_inline_dockerfile(self, tmp_path: Path) -> None:
        compose = (f"services:\n  a:\n    build:\n      dockerfile_inline: |\n        FROM {JUNGLE}:0.4.7\n"
                   "        CMD [\"start\", \"--enterprise\"]\n    ports: [\"8080:8080\"]\n")
        _write(tmp_path, {"compose.yaml": compose})
        assert _severities(_found(tmp_path)) == [Severity.HIGH]

    @pytest.mark.parametrize("context", ["../outside", "https://example.com/repo.tar.gz", "ssh://example.com/o/r"])
    def test_a_build_outside_the_project_is_not_followed(self, tmp_path: Path, context: str) -> None:
        _write(tmp_path, {"outside/Dockerfile": f"FROM {JUNGLE}:0.4.7\n",
                          "project/compose.yaml": f"services:\n  a:\n    build: {context}\n    ports: [\"8080:8080\"]\n"})
        assert _found(tmp_path / "project") == []

    def test_a_symlinked_dockerfile_outside_the_project_is_not_followed(self, tmp_path: Path) -> None:
        _write(tmp_path, {"outside/Dockerfile": f"FROM {JUNGLE}:0.4.7\n",
                          "project/compose.yaml": "services:\n  a:\n    build: .\n    ports: [\"8080:8080\"]\n"})
        (tmp_path / "project" / "Dockerfile").symlink_to(tmp_path / "outside" / "Dockerfile")
        assert _found(tmp_path / "project") == []

    def test_the_docker_gateway_does_not_follow_a_build(self, tmp_path: Path) -> None:
        _write(tmp_path, {"Dockerfile": f"FROM {GATEWAY}:v0.30.0\n",
                          "compose.yaml": "services:\n  a:\n    build: .\n    ports: [\"8811:8811\"]\n"})
        found = [(f.file_path, f.line_number) for f in scan(tmp_path)[0] if f.rule_id == RULE]
        assert found == [("Dockerfile", 1)]   # the Dockerfile's own version finding

    def test_a_built_dockerfile_at_the_size_cap(self, tmp_path: Path) -> None:
        """A Dockerfile is read up to 2,000,000 bytes; one byte more and the build is not
        followed, skipped by its size as the limitation states, not refused as a file
        whose size understated it. Written as bytes, so Windows adds no carriage returns."""
        head = f"FROM {JUNGLE}:0.4.7\n".encode()
        compose = "services:\n  a:\n    build: .\n    ports: [\"8080:8080\"]\n"
        for size, found in ((2_000_000, [Severity.CRITICAL]), (2_000_001, [])):
            root = tmp_path / str(size)
            root.mkdir()
            (root / "Dockerfile").write_bytes(head + b"#" * (size - len(head) - 1) + b"\n")
            (root / "compose.yaml").write_bytes(compose.encode())
            assert (root / "Dockerfile").stat().st_size == size
            with collecting_refusals() as refused:
                built = [f for f in scan(root)[0] if f.rule_id == RULE and f.line_number == 4]
            assert [f.severity for f in built] == found and refused == {}, size

    # ---- what it does not read ----

    def test_dot_env_and_env_files_are_not_read(self, tmp_path: Path) -> None:
        """`mcpjungle start` loads `.env`, and Compose an `env_file`; neither is read, so a
        server they put in enterprise mode is reported as development. Built here: the
        repository takes no `.env` files."""
        _write(tmp_path, {".env": "SERVER_MODE=enterprise\n", "jungle.env": "SERVER_MODE=enterprise\n"})
        assert _severities(_jungle(tmp_path, body="    env_file: jungle.env\n")) == [Severity.CRITICAL]
        _write(tmp_path, {"start.sh": "mcpjungle start\n"})
        assert _severities(_found(tmp_path)) == [Severity.CRITICAL, Severity.CRITICAL]

    def test_docker_run_env_file_is_not_read(self, tmp_path: Path) -> None:
        _write(tmp_path, {"jungle.env": "SERVER_MODE=enterprise\n",
                          "run.sh": f"docker run -p 8080:8080 --env-file jungle.env {JUNGLE}:0.4.7\n"})
        assert _severities(_found(tmp_path)) == [Severity.CRITICAL]

    def test_whether_init_server_ran_is_not_read(self, tmp_path: Path) -> None:
        _write(tmp_path, {"run.sh": f"docker run -d -p 8080:8080 {JUNGLE}:0.4.7 start --enterprise\n"
                                    "docker exec jungle mcpjungle init-server\n"})
        assert _severities(_found(tmp_path)) == [Severity.HIGH]

    def test_the_listen_port_is_not_compared_with_the_published_one(self, tmp_path: Path) -> None:
        """PORT=9090 means 8080 inside the container reaches nothing; the rule does not read PORT."""
        body = "    environment:\n      PORT: \"9090\"\n"
        assert _severities(_jungle(tmp_path, body=body)) == [Severity.CRITICAL]

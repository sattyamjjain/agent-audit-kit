"""AAK-MCP-GATEWAY-DEPLOY-001: an MCP gateway deployed so that its callers get the host.

Docker's MCP Gateway (`docker/mcp-gateway`, and the `docker mcp gateway run` CLI plugin)
runs MCP servers as containers and serves their tools to a client over stdio, SSE or
streamable HTTP. Before 0.43.1:

* CVE-2026-76092: in container mode the bearer-token middleware was never installed, so
  the HTTP endpoints answered anyone who reached the port;
* CVE-2026-76099: `mcp-add` and `mcp-config-set` had no authorization gate, and a server's
  config values became `docker -v` bind mounts with no host-path allowlist, so a caller
  mounted the Docker socket and ran as root on the host;
* CVE-2026-76094, -76095, -76097 and -76093: image signatures checked only for `mcp/`
  images and off by default, `file://` server references reading host paths, tool names
  not scoped per server, and an SSRF.

Docker's own compose example (`examples/compose-static`) runs the gateway untagged and
publishes 8811 on every interface; nothing in AAK read it.

This module reads the places a gateway or an MCP server container is launched from:

* compose files (`services:` in a YAML file `container_image_pins._kind` names): a
  service's `image`, `command` / `entrypoint`, `ports`, `network_mode`, `volumes`,
  `environment` and `labels`, composed, so each finding carries its own line;
* Dockerfiles that start `FROM` the gateway image, for its version and its `CMD` /
  `ENTRYPOINT` flags;
* shell scripts, Makefiles, justfiles, `devcontainer.json` and MCP client JSON, for a
  `docker mcp gateway run` command and a `docker run` of the gateway or an MCP image (an
  MCP client's `command` and `args` are read as one command line).

It reports, each on its own line:

a) the gateway below 0.43.1, by image tag (`vX.Y.Z` or `dind-vX.Y.Z`, any registry
   prefix): CRITICAL. An untagged or `latest` image, a digest, a tag that is a variable,
   and the CLI plugin, whose version no file states, are reported MEDIUM as "version
   unknown";
b) the gateway on a network transport (`--transport sse|streaming`, or `--port`) whose
   port is published beyond loopback (`8811:8811` and `0.0.0.0:8811:8811` both are;
   `127.0.0.1:` and `[::1]:` are not), or run with host networking, or the CLI with no
   loopback `--host` (the gateway then listens on every interface): HIGH, and CRITICAL with
   `--allow-unauthenticated`, which the gateway itself warns lets any client that reaches
   the listener run its tools;
c) the Docker socket (`/var/run/docker.sock`, `/run/docker.sock`, Windows'
   `//./pipe/docker_engine`) bind-mounted into, or a `tcp://` `DOCKER_HOST` passed to, a
   container whose image, command or labels say MCP (the gateway, `mcp/...`,
   `...-mcp-server`, `docker-mcp=true`): CRITICAL, since whoever can add a server or
   change its config through it mounts the host;
d) `--verify-signatures=false` (or `0`): MEDIUM.

It also reports AAK-MCP-AUDIT-001 (OWASP MCP08) on a gateway launch whose last
`--log-calls=` switches the gateway's tool-call log off, the one form Go's flag
parser reads as off (`_switched_off`).

A file is read only when it names `mcp` somewhere, and a YAML file only when it also has a
`services` key. Each command line is read for at most `_COMMAND_LONGEST` characters.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass, field, replace
from pathlib import Path

import yaml

from agent_audit_kit.models import Finding, Severity

from ._helpers import (
    compose_yaml_all,
    find_line_numbers,
    iter_mcp_servers,
    kept_dirs,
    loads_json,
    loads_jsonc,
    make_finding,
    read_text_refusing,
)
from .container_image_pins import _kind

RULE_ID = "AAK-MCP-GATEWAY-DEPLOY-001"
AUDIT_RULE = "AAK-MCP-AUDIT-001"
# What Go's `strconv.ParseBool` reads as false, which the gateway's bool flags go through.
_GO_FALSE = frozenset({"0", "f", "F", "false", "FALSE", "False"})
_FIXED = (0, 43, 1)
# Each record's range, as the GitHub CNA records give them (read 2026-12-03).
_RECORDS: tuple[tuple[str, tuple[int, int, int] | None, tuple[int, int, int]], ...] = (
    ("CVE-2026-76092", (0, 25, 0), (0, 43, 1)),
    ("CVE-2026-76099", (0, 9, 3), (0, 43, 1)),
    ("CVE-2026-76094", (0, 4, 1), (0, 43, 1)),
    ("CVE-2026-76095", (0, 35, 0), (0, 43, 1)),
    ("CVE-2026-76097", (0, 25, 0), (0, 43, 1)),
    ("CVE-2026-76093", (0, 13, 0), (0, 43, 1)),
    ("CVE-2026-55887", (0, 21, 0), (0, 42, 2)),
    ("CVE-2025-64443", None, (0, 28, 0)),
)
_CVES = ", ".join(cve for cve, _, _ in _RECORDS)
# Docker Hub tags that name no version: `v1` is a July 2025 build that predates every fix.
_OLD_TAGS = frozenset({"v1"})
_MAX_FILE_BYTES = 2_000_000
_COMMAND_LONGEST = 4_000

# `docker/mcp-gateway` with any registry in front, and its tag or digest.
_GATEWAY_IMAGE_RE = re.compile(
    r"(?<![\w./-])(?:[\w.-]+(?::\d+)?/)*docker/mcp-gateway(?![\w./-])(?::(?P<tag>[\w.${}-]+))?(?P<digest>@sha256:[0-9a-f]{12,64})?",
    re.IGNORECASE,
)
_TAG_VERSION_RE = re.compile(r"(?:dind-)?v?(\d+)\.(\d+)(?:\.(\d+))?(?![\w.])", re.IGNORECASE)
_CLI_RE = re.compile(r"\bdocker\s+mcp\s+gateway\s+run\b")
_DOCKER_RUN_RE = re.compile(r"\b(?:docker|podman)\s+(?:container\s+)?run\b")
_SOCKETS = ("/var/run/docker.sock", "/run/docker.sock", "//./pipe/docker_engine", "\\\\.\\pipe\\docker_engine")
_LOOPBACK_HOSTS = ("127.", "::1", "[::1]", "localhost")
_SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".mk")
_SCRIPT_NAMES = ("makefile", "gnumakefile", "justfile", "devcontainer.json", ".devcontainer.json")
_NETWORK_TRANSPORTS = ("sse", "streaming", "streamable", "http")
# `docker run` options that take a value in the next word.
_RUN_VALUE_OPTS = frozenset({
    "-p", "--publish", "-v", "--volume", "--mount", "-e", "--env", "--env-file", "--name", "--network", "--net",
    "-l", "--label", "-w", "--workdir", "--entrypoint", "-u", "--user", "--platform", "--cpus", "-m", "--memory",
    "--restart", "-h", "--hostname", "--add-host", "--device", "--cap-add", "--cap-drop", "--security-opt",
    "--ulimit", "--pull", "--log-driver", "--log-opt", "--expose", "--dns", "--ipc", "--pid", "--runtime",
    "--tmpfs", "--group-add", "--label-file", "--stop-signal", "--stop-timeout", "--shm-size", "--gpus",
})


@dataclass
class _Launch:
    """One place a gateway or an MCP container is started, and what it is started with."""

    where: str                      # "compose", "dockerfile", "docker-run" or "cli"
    line: int
    image: str | None = None        # the gateway image as written, when it is the gateway
    tag: str | None = None
    digest: bool = False
    gateway: bool = False
    mcp: bool = False
    args: list[tuple[str, int]] = field(default_factory=list)
    ports: list[tuple[str | None, int]] = field(default_factory=list)   # (host ip or None, line)
    host_network: int = 0
    sockets: list[tuple[str, int]] = field(default_factory=list)


def _names_mcp(text: str) -> bool:
    """An image, command or label that says MCP: a word of it is `mcp` or starts or ends with it."""
    return any(w == "mcp" or w.startswith("mcp") or w.endswith("mcp")
               for w in re.split(r"[^a-z0-9]+", text.lower()) if w)


def _flag(args: list[tuple[str, int]], name: str) -> tuple[str | None, int] | None:
    """The value a `--name` flag takes (`--name=v` or `--name v`; a bare boolean flag is
    `"true"`), with its line; None when absent."""
    for i, (word, line) in enumerate(args):
        if word == name:
            nxt = args[i + 1][0] if i + 1 < len(args) else ""
            if nxt and not nxt.startswith("-"):
                return nxt, line
            return "true", line
        if word.startswith(name + "="):
            return word.split("=", 1)[1], line
    return None


def _switched_off(args: list[tuple[str, int]], name: str) -> tuple[str, int] | None:
    """The word and line of a bool `--name` flag that leaves it off, or None when it is on or absent.

    The gateway's flags go through Go's flag parser, where a bool flag takes its
    value only after `=`: `--log-calls false` sets it on and leaves `false` as an
    argument. The last occurrence wins, as it does there.
    """
    state: tuple[bool, str, int] | None = None
    for word, line in args:
        if word == name:
            state = (True, word, line)
        elif word.startswith(name + "="):
            state = (word.split("=", 1)[1] not in _GO_FALSE, word, line)
    if state is None or state[0]:
        return None
    return state[1], state[2]


def _below_fix(tag: str | None) -> bool | None:
    """Whether a tag names a release below 0.43.1: True or False, or None when it names
    no version AAK can read. A two-part tag (`v0.43`) floats over its line, so it is below
    only when the whole line is, and unknown on the line the fix is in."""
    if not tag:
        return None
    if tag.lower() in _OLD_TAGS:
        return True
    m = _TAG_VERSION_RE.fullmatch(tag)
    if m is None:
        return None
    major, minor = int(m.group(1)), int(m.group(2))
    if m.group(3) is None:
        if (major, minor) == _FIXED[:2]:
            return None
        return (major, minor) < _FIXED[:2]
    return (major, minor, int(m.group(3))) < _FIXED


# ---------------------------------------------------------------------------
# Compose
# ---------------------------------------------------------------------------


def _scalars(node: yaml.Node | None) -> list[tuple[str, int]]:
    """A scalar's words, or a sequence's scalars, with their lines. A command given as one
    string is split as a shell would split it."""
    if isinstance(node, yaml.ScalarNode):
        line = node.start_mark.line + 1
        return [(word, line) for word in _split(str(node.value))]
    if isinstance(node, yaml.SequenceNode):
        return [(str(item.value), item.start_mark.line + 1) for item in node.value if isinstance(item, yaml.ScalarNode)]
    return []


def _pairs(node: yaml.Node | None) -> list[tuple[str, str, int]]:
    """`KEY=VALUE` items or a `KEY: VALUE` mapping, as (key, value, line)."""
    out: list[tuple[str, str, int]] = []
    if isinstance(node, yaml.SequenceNode):
        for item in node.value:
            if isinstance(item, yaml.ScalarNode):
                key, _, value = str(item.value).partition("=")
                out.append((key.strip(), value.strip(), item.start_mark.line + 1))
    elif isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            if isinstance(key, yaml.ScalarNode) and isinstance(value, yaml.ScalarNode):
                out.append((str(key.value), str(value.value), key.start_mark.line + 1))
    return out


def _fields(node: yaml.MappingNode) -> dict[str, yaml.Node]:
    return {str(k.value): v for k, v in node.value if isinstance(k, yaml.ScalarNode)}


def _short_port(spec: str) -> str | None:
    """The host address of a short-syntax published port: `""` for every interface,
    `None` when the entry publishes nothing (`8811` alone is the container port)."""
    spec = spec.split("/", 1)[0].strip()
    if spec.startswith("["):
        host, _, rest = spec[1:].partition("]")
        return host if rest.startswith(":") else None
    parts = spec.rsplit(":", 2)
    if len(parts) == 3:
        return parts[0]
    return "" if len(parts) == 2 else None


def _compose_ports(node: yaml.Node | None) -> list[tuple[str | None, int]]:
    out: list[tuple[str | None, int]] = []
    if not isinstance(node, yaml.SequenceNode):
        return out
    for item in node.value:
        line = item.start_mark.line + 1
        if isinstance(item, yaml.ScalarNode):
            host = _short_port(str(item.value))
            if host is not None:
                out.append((host, line))
        elif isinstance(item, yaml.MappingNode):
            fields = _fields(item)
            if "published" not in fields:
                continue
            ip = fields.get("host_ip")
            out.append((str(ip.value) if isinstance(ip, yaml.ScalarNode) else "", line))
    return out


def _compose_sockets(volumes: yaml.Node | None, env: list[tuple[str, str, int]]) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    if isinstance(volumes, yaml.SequenceNode):
        for item in volumes.value:
            line = item.start_mark.line + 1
            if isinstance(item, yaml.ScalarNode):
                source = _volume_source(str(item.value))
            elif isinstance(item, yaml.MappingNode):
                src = _fields(item).get("source")
                source = str(src.value) if isinstance(src, yaml.ScalarNode) else ""
            else:
                continue
            if _is_socket(source):
                out.append((source, line))
    out.extend((f"DOCKER_HOST={value}", line) for key, value, line in env
               if key == "DOCKER_HOST" and value.lower().startswith("tcp://"))
    return out


def _volume_source(spec: str) -> str:
    """The host side of a `source:target[:mode]` volume, Windows pipes included."""
    for socket in _SOCKETS:
        if spec.startswith(socket):
            return socket
    return spec.split(":", 1)[0]


def _is_socket(source: str) -> bool:
    return source.rstrip("/") in _SOCKETS


def _compose_launches(text: str, path: Path) -> list[_Launch]:
    try:
        roots = compose_yaml_all(text, path)
    except yaml.YAMLError:
        return []
    launches: list[_Launch] = []
    for root in roots:
        if not isinstance(root, yaml.MappingNode):
            continue
        services = _fields(root).get("services")
        if not isinstance(services, yaml.MappingNode):
            continue
        for _name, service in services.value:
            if isinstance(service, yaml.MappingNode):
                launch = _compose_service(_fields(service), service.start_mark.line + 1)
                if launch is not None:
                    launches.append(launch)
    return launches


def _compose_service(fields: dict[str, yaml.Node], line: int) -> _Launch | None:
    image_node = fields.get("image")
    image = str(image_node.value) if isinstance(image_node, yaml.ScalarNode) else ""
    command = _scalars(fields.get("entrypoint")) + _scalars(fields.get("command"))
    labels = _pairs(fields.get("labels"))
    env = _pairs(fields.get("environment"))
    launch = _Launch("compose", image_node.start_mark.line + 1 if isinstance(image_node, yaml.ScalarNode) else line)
    m = _GATEWAY_IMAGE_RE.fullmatch(image.strip()) if image else None
    words = " ".join(word for word, _ in command)
    launch.gateway = m is not None or bool(_CLI_RE.search(words))
    if m is not None:
        launch.image, launch.tag, launch.digest = image, m.group("tag"), bool(m.group("digest"))
    launch.mcp = launch.gateway or _names_mcp(image) or _names_mcp(words) or any(
        _names_mcp(key) or _names_mcp(value) for key, value, _ in labels)
    if not launch.mcp:
        return None
    launch.args = command
    launch.ports = _compose_ports(fields.get("ports"))
    network = fields.get("network_mode")
    if isinstance(network, yaml.ScalarNode) and str(network.value) == "host":
        launch.host_network = network.start_mark.line + 1
    launch.sockets = _compose_sockets(fields.get("volumes"), env)
    return launch


# ---------------------------------------------------------------------------
# Command lines: scripts, Makefiles, devcontainer.json, MCP client JSON, Dockerfiles
# ---------------------------------------------------------------------------


def _split(command: str) -> list[str]:
    """Shell words; a command with no quote or backslash in it splits on blanks alone,
    which is what `shlex` would give, without its per-character reader."""
    command = command[:_COMMAND_LONGEST]
    if not any(char in command for char in "'\"\\"):
        return command.split()
    try:
        return shlex.split(command, comments=False, posix=True)
    except ValueError:
        return command.split()


def _logical_lines(text: str) -> list[tuple[str, int]]:
    """Lines with backslash continuations joined, each with the line it starts on."""
    out: list[tuple[str, int]] = []
    buf: list[str] = []
    length = start = 0
    for number, line in enumerate(text.splitlines(), 1):
        if not buf:
            start, length = number, 0
        if line.rstrip().endswith("\\"):
            buf.append(line.rstrip()[:-1])
            length += len(buf[-1])
            if length > _COMMAND_LONGEST:
                out.append((" ".join(buf), start))
                buf = []
            continue
        buf.append(line)
        out.append((" ".join(buf), start))
        buf = []
    if buf:
        out.append((" ".join(buf), start))
    return out


def _command_launch(words: list[str], line: int) -> _Launch | None:
    """A `docker mcp gateway run ...` or `docker run ... IMAGE ...` command, as words."""
    for i in range(len(words) - 3):
        if words[i].endswith("docker") and words[i + 1:i + 4] == ["mcp", "gateway", "run"]:
            launch = _Launch("cli", line, gateway=True, mcp=True)
            launch.args = [(word, line) for word in words[i + 4:]]
            return launch
    for i in range(len(words) - 1):
        if not words[i].endswith(("docker", "podman")):
            continue
        if words[i + 1] == "run":
            j = i + 2
        elif words[i + 1] == "container" and i + 2 < len(words) and words[i + 2] == "run":
            j = i + 3
        else:
            continue
        launch = _Launch("docker-run", line)
        while j < len(words):
            word = words[j]
            if not word.startswith("-"):
                break
            name, eq, value = word.partition("=")
            if not eq and name in _RUN_VALUE_OPTS and j + 1 < len(words):
                value = words[j + 1]
                j += 1
            _run_option(launch, name, value, line)
            j += 1
        if j >= len(words):
            return None
        image = words[j]
        m = _GATEWAY_IMAGE_RE.fullmatch(image)
        launch.gateway = m is not None
        if m is not None:
            launch.image, launch.tag, launch.digest = image, m.group("tag"), bool(m.group("digest"))
        rest = words[j + 1:]
        launch.mcp = launch.gateway or _names_mcp(image) or launch.mcp or _names_mcp(" ".join(rest))
        if not launch.mcp:
            return None
        launch.args = [(word, line) for word in rest]
        return launch
    return None


def _run_option(launch: _Launch, name: str, value: str, line: int) -> None:
    if name in ("-p", "--publish"):
        host = _short_port(value)
        if host is not None:
            launch.ports.append((host, line))
    elif name in ("--network", "--net") and value == "host":
        launch.host_network = line
    elif name in ("-v", "--volume") and _is_socket(_volume_source(value)):
        launch.sockets.append((_volume_source(value), line))
    elif name == "--mount":
        source = next((part.split("=", 1)[1] for part in value.split(",")
                       if part.startswith(("source=", "src="))), "")
        if _is_socket(source):
            launch.sockets.append((source, line))
    elif name in ("-e", "--env") and value.startswith("DOCKER_HOST=") and value[12:].lower().startswith("tcp://"):
        launch.sockets.append((value, line))
    elif name in ("-l", "--label") and _names_mcp(value):
        launch.mcp = True


def _script_launches(text: str) -> list[_Launch]:
    out: list[_Launch] = []
    for logical, line in _logical_lines(text):
        if not (_CLI_RE.search(logical) or _DOCKER_RUN_RE.search(logical)):
            continue
        for command in re.split(r"&&|\|\||;", logical):
            launch = _command_launch(_split(command.strip()), line)
            if launch is not None:
                out.append(launch)
    return out


def _json_launches(text: str, path: Path) -> list[_Launch]:
    """MCP client servers launched through docker (`command` and `args` read as one command
    line), and a docker command written as one JSON string (`devcontainer.json`'s
    `postStartCommand` and the like)."""
    try:
        data = loads_jsonc(text, path)
    except json.JSONDecodeError:
        return []
    servers = [(name, server) for name, server in iter_mcp_servers(data) if isinstance(server.get("command"), str)]
    commands: list[str] = []
    stack: list[object] = [data]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
        elif isinstance(value, str) and (_CLI_RE.search(value) or _DOCKER_RUN_RE.search(value)):
            commands.append(value)
    if not servers and not commands:
        return []
    # Every key this file will be asked for, found in one pass.
    keys = {json.dumps(name): name for name, _ in servers}
    keys.update({json.dumps(command)[1:61]: command for command in commands})
    lines = find_line_numbers(text, list(keys))
    out: list[_Launch] = []
    for name, server in servers:
        raw_args = server.get("args")
        args: list[object] = raw_args if isinstance(raw_args, list) else []
        launch = _command_launch([server["command"], *(str(a) for a in args)], lines.get(json.dumps(name)) or 1)
        if launch is not None:
            out.append(launch)
    for command in commands:
        launch = _command_launch(_split(command), lines.get(json.dumps(command)[1:61]) or 1)
        if launch is not None:
            out.append(launch)
    return out


_DOCKERFILE_FROM_RE = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)", re.IGNORECASE | re.MULTILINE)
_DOCKERFILE_CMD_RE = re.compile(r"^\s*(?:CMD|ENTRYPOINT)\s+(.+)$", re.IGNORECASE | re.MULTILINE)


def _dockerfile_launches(text: str, path: Path) -> list[_Launch]:
    out: list[_Launch] = []
    for m in _DOCKERFILE_FROM_RE.finditer(text):
        image = _GATEWAY_IMAGE_RE.fullmatch(m.group(1))
        if image is None:
            continue
        launch = _Launch("dockerfile", text.count("\n", 0, m.start()) + 1, image=m.group(1),
                         tag=image.group("tag"), digest=bool(image.group("digest")), gateway=True, mcp=True)
        for cmd in _DOCKERFILE_CMD_RE.finditer(text, m.end()):
            body = cmd.group(1).strip()
            line = text.count("\n", 0, cmd.start()) + 1
            try:
                words = loads_json(body, path) if body.startswith("[") else _split(body)
            except json.JSONDecodeError:
                words = _split(body)
            launch.args.extend((str(word), line) for word in words if isinstance(word, (str, int)))
        out.append(launch)
    return out


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


def _findings(rel: str, launch: _Launch) -> list[Finding]:
    out: list[Finding] = []
    if launch.gateway:
        out.extend(_version_finding(rel, launch))
        out.extend(_exposure_finding(rel, launch))
        signatures = _flag(launch.args, "--verify-signatures")
        if signatures is not None and (signatures[0] or "").lower() in ("false", "0", "no", "off"):
            finding = make_finding(
                RULE_ID, rel,
                "`--verify-signatures=false`: the gateway starts MCP server images without checking their "
                "signatures, so a swapped or typosquatted image runs as the server (CVE-2026-76094)",
                signatures[1],
            )
            out.append(replace(finding, severity=Severity.MEDIUM))
        log_off = _switched_off(launch.args, "--log-calls")
        if log_off is not None:
            out.append(make_finding(
                AUDIT_RULE, rel,
                f"`{log_off[0]}`: the gateway keeps no log of the tool calls its clients make, so "
                "which tools an agent called, and when, cannot be reconstructed afterwards",
                log_off[1],
            ))
    for source, line in launch.sockets:
        if launch.gateway:
            why = ("reaches the Docker gateway: a caller who can add a server or change its config mounts "
                   "the host, root on the host (CVE-2026-76099 shape)")
        else:
            why = ("reaches an MCP server container: the server's code, and any tool call that steers it, "
                   "drives the host's Docker daemon, root on the host")
        out.append(make_finding(RULE_ID, rel, f"`{source}` {why}", line))
    return out


def _version_finding(rel: str, launch: _Launch) -> list[Finding]:
    below = _below_fix(launch.tag) if not launch.digest else None
    if below is False:
        return []
    if below:
        return [make_finding(
            RULE_ID, rel,
            f"`{launch.image}` is below 0.43.1 ({_records_for(launch.tag)}): in container mode the HTTP "
            "endpoints had no bearer auth, and a caller could add a server whose config mounts the host",
            launch.line,
        )]
    if launch.where == "cli":
        shown = "`docker mcp gateway run`: the CLI plugin's version is in no file"
    elif launch.digest:
        shown = f"`{launch.image}` is pinned by digest, which names no version"
    elif launch.tag and launch.tag.lower() != "latest":
        shown = f"`{launch.image}` names no version AAK can read"
    else:
        shown = f"`{launch.image}` is untagged or `latest`, so the version is whatever was pulled"
    finding = make_finding(
        RULE_ID, rel,
        f"{shown}; version unknown: releases below 0.43.1 carry {_CVES}. Pin a tag at v0.43.1 or later",
        launch.line,
    )
    return [replace(finding, severity=Severity.MEDIUM)]


def _records_for(tag: str | None) -> str:
    """The records whose range holds the tag's release (a two-part tag read as its `.0`)."""
    m = _TAG_VERSION_RE.fullmatch(tag or "")
    if m is None:
        return _CVES
    version = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    held = [cve for cve, start, fix in _RECORDS if (start is None or version >= start) and version < fix]
    return ", ".join(held) or _CVES


def _exposure_finding(rel: str, launch: _Launch) -> list[Finding]:
    transport = _flag(launch.args, "--transport")
    port = _flag(launch.args, "--port")
    network = (transport is not None and (transport[0] or "").lower() in _NETWORK_TRANSPORTS) or (
        port is not None and transport is None)
    if not network:
        return []
    where = _exposed(launch, port)
    if where is None:
        return []
    shown, line = where
    unauthenticated = _flag(launch.args, "--allow-unauthenticated")
    open_flag = unauthenticated is not None and (unauthenticated[0] or "").lower() not in ("false", "0")
    tail = ("and `--allow-unauthenticated` turns its bearer auth off"
            if open_flag else "before 0.43.1 container mode installed no bearer auth")
    finding = make_finding(
        RULE_ID, rel,
        f"the gateway serves MCP over the network on {shown}: every client that reaches this port gets the "
        f"gateway's tools; {tail}",
        line,
    )
    return [finding if open_flag else replace(finding, severity=Severity.HIGH)]


def _loopback(host: str) -> bool:
    """A loopback host, or a variable whose default is one (`${HOST:-127.0.0.1}`)."""
    low = host.lower()
    if "${" in low:
        return any(name in low for name in ("127.", "::1", "localhost"))
    return bool(low) and low.startswith(_LOOPBACK_HOSTS)


def _exposed(launch: _Launch, port: tuple[str | None, int] | None) -> tuple[str, int] | None:
    """Where the gateway's port reaches beyond loopback, and the line that says so."""
    if launch.host_network:
        return "the host's network", launch.host_network
    open_ports = [(host, line) for host, line in launch.ports if not _loopback(host or "")]
    if open_ports:
        host, line = open_ports[0]
        return (f"a port published on {host}" if host else "a port published on every interface"), line
    if launch.where == "cli":
        bind = _flag(launch.args, "--host")
        if bind is not None and _loopback(bind[0] or ""):
            return None
        line = port[1] if port is not None else launch.line
        return ("every interface (no loopback `--host`)", line)
    return None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _reads(name: str) -> str | None:
    low = name.lower()
    kind = _kind(name)
    if kind in ("yaml", "dockerfile", "json"):
        return kind
    if low in _SCRIPT_NAMES:
        return "json" if low.endswith(".json") else "script"
    if low.endswith(_SCRIPT_SUFFIXES):
        return "script"
    return None


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report MCP gateway and MCP container deployments that hand callers the host.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for name in sorted(filenames):
            kind = _reads(name)
            if kind is None:
                continue
            path = Path(dirpath) / name
            try:
                if path.stat().st_size > _MAX_FILE_BYTES:
                    continue
                text = read_text_refusing(path, _MAX_FILE_BYTES, errors="replace")
            except OSError:
                continue
            if "mcp" not in text.lower():
                continue
            rel = path.relative_to(project_root).as_posix()
            if kind == "yaml":
                if "services" not in text:
                    continue
                launches = _compose_launches(text, path)
            elif kind == "dockerfile":
                launches = _dockerfile_launches(text, path)
            elif kind == "json":
                launches = _json_launches(text, path)
            else:
                launches = _script_launches(text)
            scanned.add(rel)
            for launch in launches:
                findings.extend(_findings(rel, launch))
    findings.sort(key=lambda f: (f.file_path, f.line_number or 0, f.evidence))
    return findings, scanned

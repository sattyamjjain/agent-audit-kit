"""AAK-MCP-GATEWAY-DEPLOY-001: an MCP gateway deployed so that its callers get the host.

The gateways this module knows are rows of `_GATEWAYS`, each with its image, the command
that starts it without one, and how a launch of it is judged. Docker's MCP Gateway is the
first row and MCPJungle the second.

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

MCPJungle (`mcpjungle/mcpjungle` on Docker Hub and `ghcr.io/mcpjungle/mcpjungle`, with
any registry in front and any tag, and the `mcpjungle start` command) registers MCP
servers, STDIO ones among them, and serves their tools through one endpoint. Read at its
tag 0.4.7 in github.com/mcpjungle/MCPJungle (its main branch at 632edcd reads the same):

* `cmd/start.go` `getDesiredServerMode`: the mode is development unless `--enterprise`,
  or the deprecated `--prod`, is given, which wins, or `SERVER_MODE` says `enterprise`
  or `production` (read as enterprise; case is ignored, and any other value stops
  `start`). `getBindHost`: the server binds `--host` when it is given, an empty one too,
  else `MCPJUNGLE_BIND_HOST`, else every interface. Both arrived in 0.4.6; 0.4.5's
  server listens on `":" + port`, every interface, whatever they say;
* `internal/api/middleware.go`: development mode skips the user, admin and MCP proxy
  checks, so any caller registers a STDIO server (`POST /api/v0/servers`) whose command
  the gateway runs (`internal/service/mcp/util.go`; nothing allowlists the command);
* `internal/api/server.go`: `POST /init` has no auth middleware, so until `mcpjungle
  init-server` has run, the first caller initialises an enterprise server and takes its
  admin token, or initialises it as development (`server_config.go`; CVE-2026-145359);
* `Dockerfile`: `ENTRYPOINT ["/mcpjungle"]`, `CMD ["start"]`, `EXPOSE 8080`, and the
  project's own `docker-compose.yaml` publishes `${HOST_PORT:-8080}:8080` with
  `SERVER_MODE: ${SERVER_MODE:-development}` and mounts `.:/host:ro`.

Read at the older tags, for an image whose tag names a release: v0.1.10 has no modes, no
`/init` and no authentication at all; v0.1.11 brings `SERVER_MODE` (`development` or
`production`) and `--prod`, and development mode already skips every check
(`checkAuthForAPIAccess` in `internal/api/server.go`); 0.2 is the first release that runs
STDIO servers (`internal/service/mcp/util.go`); 0.2.12 brings `--enterprise` and the name
`enterprise`, so before it `--enterprise` and `SERVER_MODE=enterprise` stop `start`. A
tag that names no release (`latest`, untagged, a digest, a variable with no default) is
read as 0.4.7.

This module reads the places a gateway or an MCP server container is launched from:

* compose files (`services:` in a YAML file `container_image_pins._kind` names): a
  service's `image`, `command` / `entrypoint`, `ports`, `network_mode`, `volumes`,
  `environment` and `labels`, composed, so each finding carries its own line; for a
  gateway whose row follows a build (MCPJungle), a service with no gateway image also
  takes the image, `CMD`, `ENTRYPOINT` and `ENV` of the Dockerfile its `build:` names,
  inside the project, or of its `dockerfile_inline`;
* Dockerfiles that start `FROM` a gateway's image, for its version and its `CMD` /
  `ENTRYPOINT` flags, read one stage at a time (a stage `FROM` an earlier one takes its
  gateway);
* shell scripts, Makefiles, justfiles, `devcontainer.json` and MCP client JSON, for a
  `docker mcp gateway run` command, a `docker run` of a gateway or an MCP image (an MCP
  client's `command` and `args` are read as one command line), and `mcpjungle start`,
  with the `SERVER_MODE` and `MCPJUNGLE_BIND_HOST` an earlier `export`, the command's
  own prefix or an MCP client server's `env` gives it. A bare `mcpjungle start` written
  as one JSON string (a `postStartCommand`) is not read: a dev container runs it.

For Docker's gateway it reports, each on its own line:

a) the gateway below 0.43.1, by image tag (`vX.Y.Z` or `dind-vX.Y.Z`, any registry
   prefix): CRITICAL. An untagged or `latest` image, a digest, a tag that is a variable,
   and the CLI plugin, whose version no file states, are reported MEDIUM as "version
   unknown";
b) the gateway on a network transport (`--transport sse|streaming`, or `--port`) whose
   port is published beyond loopback (`8811:8811` and `0.0.0.0:8811:8811` both are, and
   so is a bare `8811`, a range or a long-syntax `target` with no `published`, which
   Docker publishes on a host port it picks on every interface; `127.0.0.1:` and
   `[::1]:` are not), or run with host networking, or the CLI with no
   loopback `--host` (the gateway then listens on every interface): HIGH, and CRITICAL with
   `--allow-unauthenticated`, which the gateway itself warns lets any client that reaches
   the listener run its tools;
c) the Docker socket (`/var/run/docker.sock`, `/run/docker.sock`, Windows'
   `//./pipe/docker_engine`) bind-mounted into, or a `tcp://` `DOCKER_HOST` passed to, a
   container whose image, command or labels say MCP (the gateway, `mcp/...`,
   `...-mcp-server`, `docker-mcp=true`, MCPJungle): CRITICAL, since whoever can add a
   server or change its config through it mounts the host;
d) `--verify-signatures=false` (or `0`): MEDIUM.

For an MCPJungle launch that runs `start` and is reachable (a port published beyond
loopback as in b, host networking, `docker run -P`, or a bare `mcpjungle start` with no
loopback bind), unless a loopback bind it honours keeps it on loopback, it reports on the
line that makes it reachable:

e) development mode, or a release before modes: CRITICAL, naming any host path
   bind-mounted into the container;
f) enterprise mode: HIGH, for `POST /init`. The release is the pin
   AAK-MCP-MCPJUNGLE-CVE-2026-145359-001's to judge, so this finding is about mode and
   reach alone.

It also reports AAK-MCP-AUDIT-001 (OWASP MCP08) on a Docker gateway launch whose last
`--log-calls=` switches the gateway's tool-call log off, the one form Go's flag
parser reads as off (`_switched_off`).

A file is read only when it names `mcp` somewhere (every row's image and command hold
it: `docker/mcp-gateway`, `docker mcp gateway run`, `mcpjungle`), and a YAML file only
when it also has a `services` key; a compose file that names no `mcp` but has `build` in
it is read for the Dockerfiles it builds, and counts as scanned only when one launches a
gateway. Each command line is read for at most `_COMMAND_LONGEST` characters.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable

import yaml

from agent_audit_kit.models import Finding, Severity

from ._helpers import (
    compose_pairs as _pairs,
    compose_ports as _compose_ports,
    compose_yaml_all,
    find_line_numbers,
    is_loopback_bind as _loopback,
    iter_mcp_servers,
    kept_dirs,
    loads_json,
    loads_jsonc,
    make_finding,
    published_host as _short_port,
    read_text_refusing,
    relative_posix,
    yaml_fields as _fields,
)
from .container_image_pins import _kind

RULE_ID = "AAK-MCP-GATEWAY-DEPLOY-001"
AUDIT_RULE = "AAK-MCP-AUDIT-001"
PIN_RULE = "AAK-MCP-MCPJUNGLE-CVE-2026-145359-001"
# What Go's `strconv.ParseBool` reads as false and as true, which the gateways' bool
# flags go through; any other value is an error, and the command does not run.
_GO_FALSE = frozenset({"0", "f", "F", "false", "FALSE", "False"})
_GO_TRUE = frozenset({"1", "t", "T", "true", "TRUE", "True"})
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

# MCPJungle's two image names (Docker Hub and GHCR, `.goreleaser.yaml` at 0.4.7), with
# any registry in front, as Docker's gateway image is read; every tag its releases push
# (`0.4.7`, `0.4.7-stdio`, their `-amd64` / `-arm64` builds, `latest`, `latest-stdio`)
# and a variable such as `${MCPJUNGLE_IMAGE_TAG:-latest-stdio}`.
_JUNGLE_IMAGE_RE = re.compile(
    r"(?<![\w./-])(?:[\w.-]+(?::\d+)?/)*mcpjungle/mcpjungle(?![\w./-])(?::(?P<tag>[\w.${}:-]+))?(?P<digest>@sha256:[0-9a-f]{12,64})?",
    re.IGNORECASE,
)
_JUNGLE_CLI_RE = re.compile(r"(?<![\w.-])mcpjungle\s+start\b")
# The environment `mcpjungle start` reads for its mode and its bind (`cmd/start.go`).
_MODE_VAR = "SERVER_MODE"
_BIND_VAR = "MCPJUNGLE_BIND_HOST"
_JUNGLE_VARS = frozenset({_MODE_VAR, _BIND_VAR})
# When each setting arrived, read in `cmd/start.go`, `internal/model/server_config.go` and
# `internal/service/mcp/util.go` at each tag. Before v0.1.11 there are no modes, no
# `/init` and no authentication; v0.1.11 brings `SERVER_MODE` (development or
# production) and `--prod`; 0.2 runs STDIO servers; 0.2.12 brings `--enterprise` and
# names the mode enterprise, `production` read as it; 0.4.6 brings the bind.
_MODES_SINCE = (0, 1, 11)
_STDIO_SINCE = (0, 2, 0)
_ENTERPRISE_SINCE = (0, 2, 12)
_BIND_SINCE = (0, 4, 6)
_MODES = {"development": "development", "enterprise": "enterprise", "production": "enterprise"}
_OLD_MODES = {"development": "development", "production": "enterprise"}
# A release tag (`0.4.5`, `0.4.5-stdio-arm64`, `v0.1.11`, and `0.2`, a release of its own).
_JUNGLE_VERSION_RE = re.compile(r"v?(\d+)\.(\d+)(?:\.(\d+))?(?![\w.])", re.IGNORECASE)
# Words a bare `mcpjungle start` may follow on its command line.
_START_PREFIXES = frozenset({"env", "sudo", "-E", "nohup", "exec", "command", "time"})
_ASSIGNMENT_RE = re.compile(r"[A-Za-z_]\w*=")
# `${VAR}`, `${VAR:-x}`, `${VAR-x}`, `${VAR:?x}`, `${VAR:+x}` and `$VAR`, as Compose and a shell write them.
_VARIABLE_RE = re.compile(r"\$\{(?P<name>\w+)(?:(?P<op>:?[-=?+])(?P<arg>.*))?\}\Z|\$\w+\Z", re.DOTALL)


@dataclass
class _Launch:
    """One place a gateway or an MCP container is started, and what it is started with."""

    where: str                      # "compose", "dockerfile", "docker-run", "cli" or "start"
    line: int
    image: str | None = None        # the gateway image as written, when it is a gateway
    tag: str | None = None
    digest: bool = False
    gateway: _Gateway | None = None
    mcp: bool = False
    args: list[tuple[str, int]] = field(default_factory=list)
    ports: list[tuple[str, int]] = field(default_factory=list)   # (host ip, "" for every interface; line)
    port_specs: list[str] = field(default_factory=list)          # each port entry as written, by `ports` index
    host_network: int = 0
    sockets: list[tuple[str, int]] = field(default_factory=list)
    # What MCPJungle's judge reads besides: the environment as the launch sets it, in
    # order (key, value as written, line); the entrypoint and command when the launch
    # sets them (None keeps the image's); host paths bind-mounted, as written; the line
    # of `docker run -P`; whether a compose service took its image from the Dockerfile it builds.
    env: list[tuple[str, str, int]] = field(default_factory=list)
    entrypoint: list[tuple[str, int]] | None = None
    command: list[tuple[str, int]] | None = None
    mounts: list[tuple[str, int]] = field(default_factory=list)
    publish_all: int = 0
    built: bool = False


@dataclass(frozen=True)
class _Gateway:
    """One gateway the module reads.

    Attributes:
        name: Its display name.
        image_re: Its image as a compose `image`, a `FROM` or a `docker run` names it,
            matched whole, with groups `tag` and `digest`.
        cli_re: A command that starts it with no image: a script line, a JSON string or
            a compose command is read further when this, or a `docker run`, is in it.
        judge: The findings for one launch of it.
        follows_build: Whether a compose service built from a Dockerfile `FROM` its
            image is judged as a launch of it. Docker's gateway is judged at the
            Dockerfile, whose version finding needs nothing from compose; MCPJungle's
            finding needs the ports compose publishes, so it follows the build.
    """

    name: str
    image_re: re.Pattern[str]
    cli_re: re.Pattern[str]
    judge: Callable[[str, _Launch], list[Finding]]
    follows_build: bool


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


def _gateway_image(image: str) -> tuple[_Gateway, re.Match[str]] | None:
    """The gateway whose image `image` is, and the match, or None."""
    for gateway in _GATEWAYS:
        m = gateway.image_re.fullmatch(image)
        if m is not None:
            return gateway, m
    return None


def _set_image(launch: _Launch, image: str, gateway: _Gateway, m: re.Match[str]) -> None:
    launch.gateway = gateway
    launch.image, launch.tag, launch.digest = image, m.group("tag"), bool(m.group("digest"))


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


def _scalar(node: yaml.Node | None) -> str | None:
    return str(node.value) if isinstance(node, yaml.ScalarNode) else None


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


def _compose_mounts(volumes: yaml.Node | None) -> list[tuple[str, int]]:
    """The host paths a service bind-mounts, each entry as written (the Docker socket,
    reported on its own, and named volumes left out)."""
    out: list[tuple[str, int]] = []
    if not isinstance(volumes, yaml.SequenceNode):
        return out
    for item in volumes.value:
        line = item.start_mark.line + 1
        if isinstance(item, yaml.ScalarNode):
            spec = str(item.value)
            if _mounts_host_path(_volume_source(spec)):
                out.append((spec, line))
        elif isinstance(item, yaml.MappingNode):
            fields = _fields(item)
            source, target = _scalar(fields.get("source")) or "", _scalar(fields.get("target")) or ""
            if _scalar(fields.get("type")) == "bind" or _mounts_host_path(source):
                if source and not _is_socket(source):
                    out.append((f"{source}:{target}", line))
    return out


def _mounts_host_path(source: str) -> bool:
    """A volume source that is a path on the host, not a named volume or the socket."""
    if not source or _is_socket(source):
        return False
    return source.startswith(("/", ".", "~", "$")) or re.match(r"[A-Za-z]:[\\/]", source) is not None


def _compose_port_specs(node: yaml.Node | None) -> list[str]:
    """Each entry `compose_ports` reads, as written, in its order."""
    out: list[str] = []
    if not isinstance(node, yaml.SequenceNode):
        return out
    for item in node.value:
        if isinstance(item, yaml.ScalarNode):
            if _short_port(str(item.value)) is not None:
                out.append(str(item.value))
        elif isinstance(item, yaml.MappingNode):
            fields = _fields(item)
            if "published" not in fields and "target" not in fields:
                continue
            out.append(", ".join(f"{key}: {fields[key].value}" for key in ("host_ip", "published", "target")
                                 if isinstance(fields.get(key), yaml.ScalarNode)))
    return out


def _volume_source(spec: str) -> str:
    """The host side of a `source:target[:mode]` volume, Windows pipes included."""
    for socket in _SOCKETS:
        if spec.startswith(socket):
            return socket
    return spec.split(":", 1)[0]


def _is_socket(source: str) -> bool:
    return source.rstrip("/") in _SOCKETS


class _Builds:
    """The Dockerfiles compose services build from, each read once per scan, inside the project."""

    def __init__(self, project_root: Path) -> None:
        self.root = os.path.realpath(project_root)
        self.read: dict[str, _Stages | None] = {}
        self.resolved: dict[str, str] = {}

    def stages(self, path: Path) -> _Stages | None:
        named = str(path)
        if named not in self.resolved:
            self.resolved[named] = os.path.realpath(path)
        real = self.resolved[named]
        try:
            if os.path.commonpath([self.root, real]) != self.root:
                return None
        except ValueError:  # another drive, on Windows
            return None
        if real not in self.read:
            self.read[real] = None
            try:
                if os.path.isfile(real) and os.path.getsize(real) <= _MAX_FILE_BYTES:
                    self.read[real] = _dockerfile_stages(read_text_refusing(real, _MAX_FILE_BYTES, errors="replace"),
                                                         Path(real))
            except (OSError, ValueError):
                self.read[real] = None
        return self.read[real]

    def files(self) -> set[str]:
        """The Dockerfiles read, relative to the project."""
        return {Path(os.path.relpath(real, self.root)).as_posix() for real, read in self.read.items() if read}


def _built_launch(node: yaml.Node | None, path: Path, builds: _Builds) -> _Launch | None:
    """The launch of the stage a compose `build:` builds (its `target`, else the last
    stage) when that stage is `FROM` a gateway whose row follows a build."""
    if isinstance(node, yaml.ScalarNode):
        context, dockerfile, target, inline = str(node.value), "Dockerfile", None, None
    elif isinstance(node, yaml.MappingNode):
        fields = _fields(node)
        context = _scalar(fields.get("context")) or "."
        dockerfile = _scalar(fields.get("dockerfile")) or "Dockerfile"
        target, inline = _scalar(fields.get("target")), _scalar(fields.get("dockerfile_inline"))
    else:
        return None
    if inline is not None:
        stages: _Stages | None = _dockerfile_stages(inline, path)
    elif "://" in context or context.startswith("git@"):
        return None
    else:
        stages = builds.stages(path.parent / context / dockerfile)
    if stages is None:
        return None
    chosen = stages.named.get(target.lower()) if target else stages.last
    if chosen is None or chosen.gateway is None or not chosen.gateway.follows_build:
        return None
    return chosen


def _compose_launches(text: str, path: Path, builds: _Builds) -> list[_Launch]:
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
                launch = _compose_service(_fields(service), service.start_mark.line + 1, path, builds)
                if launch is not None:
                    launches.append(launch)
    return launches


def _compose_service(fields: dict[str, yaml.Node], line: int, path: Path, builds: _Builds) -> _Launch | None:
    image_node = fields.get("image")
    image = str(image_node.value) if isinstance(image_node, yaml.ScalarNode) else ""
    command = _scalars(fields.get("entrypoint")) + _scalars(fields.get("command"))
    labels = _pairs(fields.get("labels"))
    env = _pairs(fields.get("environment"))
    launch = _Launch("compose", image_node.start_mark.line + 1 if isinstance(image_node, yaml.ScalarNode) else line)
    found = _gateway_image(image.strip()) if image else None
    words = " ".join(word for word, _ in command)
    if found is not None:
        _set_image(launch, image, *found)
    else:
        launch.gateway = next((g for g in _GATEWAYS if g.cli_re.search(words)), None)
        if launch.gateway is None and "build" in fields:
            _take_build(launch, _built_launch(fields["build"], path, builds), fields["build"])
    launch.mcp = launch.gateway is not None or _names_mcp(image) or _names_mcp(words) or any(
        _names_mcp(key) or _names_mcp(value) for key, value, _ in labels)
    if not launch.mcp:
        return None
    launch.args = command
    launch.ports = _compose_ports(fields.get("ports"))
    launch.port_specs = _compose_port_specs(fields.get("ports"))
    network = fields.get("network_mode")
    if isinstance(network, yaml.ScalarNode) and str(network.value) == "host":
        launch.host_network = network.start_mark.line + 1
    launch.sockets = _compose_sockets(fields.get("volumes"), env)
    launch.mounts = _compose_mounts(fields.get("volumes"))
    launch.env.extend(env)
    if "entrypoint" in fields:
        launch.entrypoint, launch.command = _scalars(fields["entrypoint"]), None
    if "command" in fields:
        launch.command = _scalars(fields["command"])
    return launch


def _take_build(launch: _Launch, built: _Launch | None, node: yaml.Node) -> None:
    """Give a compose launch what the Dockerfile it builds sets, under what compose sets.

    The stage's `ENV` holds at most one entry per variable the judge reads (see
    `_dockerfile_stages`), so a thousand services built from one Dockerfile of twenty
    thousand `ENV` lines copy two entries each. Filtering here, per service, walked
    every line for every service: 6.4 s at 3,000 services."""
    if built is None:
        return
    launch.gateway, launch.image, launch.tag, launch.digest = built.gateway, built.image, built.tag, built.digest
    launch.line, launch.built = node.start_mark.line + 1, True
    launch.env = list(built.env)
    launch.entrypoint, launch.command = built.entrypoint, built.command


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
    """A `docker mcp gateway run ...`, `docker run ... IMAGE ...` or `mcpjungle start ...`
    command, as words."""
    for i in range(len(words) - 3):
        if words[i].endswith("docker") and words[i + 1:i + 4] == ["mcp", "gateway", "run"]:
            launch = _Launch("cli", line, gateway=_DOCKER, mcp=True)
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
        return _docker_run(words, j, line)
    return _bare_start(words, line)


def _docker_run(words: list[str], j: int, line: int) -> _Launch | None:
    """A `docker run` whose options start at `words[j]`."""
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
    found = _gateway_image(image)
    if found is not None:
        _set_image(launch, image, *found)
    rest = words[j + 1:]
    launch.mcp = launch.gateway is not None or _names_mcp(image) or launch.mcp or _names_mcp(" ".join(rest))
    if not launch.mcp:
        return None
    launch.args = [(word, line) for word in rest]
    if rest:
        launch.command = list(launch.args)
    return launch


def _bare_start(words: list[str], line: int) -> _Launch | None:
    """`mcpjungle start ...` run as a command, after nothing but environment assignments
    and the wrappers in `_START_PREFIXES`."""
    for i, word in enumerate(words):
        if word.rsplit("/", 1)[-1] == "mcpjungle" and i + 1 < len(words) and words[i + 1] == "start":
            launch = _Launch("start", line, gateway=_JUNGLE, mcp=True)
            launch.env = [(key, value, line) for key, _, value in (w.partition("=") for w in words[:i]
                                                                    if _ASSIGNMENT_RE.match(w))]
            launch.entrypoint, launch.command = [], [(w, line) for w in words[i:]]
            return launch
        if not (_ASSIGNMENT_RE.match(word) or word in _START_PREFIXES):
            return None
    return None


def _run_option(launch: _Launch, name: str, value: str, line: int) -> None:
    if name in ("-p", "--publish"):
        host = _short_port(value)
        if host is not None:
            launch.ports.append((host, line))
            launch.port_specs.append(value)
    elif name in ("-P", "--publish-all"):
        launch.publish_all = line
    elif name in ("--network", "--net") and value == "host":
        launch.host_network = line
    elif name in ("-v", "--volume") and _is_socket(_volume_source(value)):
        launch.sockets.append((_volume_source(value), line))
    elif name in ("-v", "--volume") and _mounts_host_path(_volume_source(value)):
        launch.mounts.append((value, line))
    elif name == "--mount":
        _mount_option(launch, value, line)
    elif name in ("-e", "--env"):
        if value.startswith("DOCKER_HOST=") and value[12:].lower().startswith("tcp://"):
            launch.sockets.append((value, line))
        key, _, env_value = value.partition("=")
        launch.env.append((key, env_value, line))
    elif name in ("-l", "--label") and _names_mcp(value):
        launch.mcp = True
    elif name == "--entrypoint":
        launch.entrypoint = [(value, line)]


def _mount_option(launch: _Launch, value: str, line: int) -> None:
    parts: dict[str, str] = {}
    for part in value.split(","):
        key, _, part_value = part.partition("=")
        parts.setdefault(key, part_value)
    source = parts.get("source") or parts.get("src") or ""
    if _is_socket(source):
        launch.sockets.append((source, line))
    elif parts.get("type") == "bind" and source:
        launch.mounts.append((value, line))


def _note_exports(words: list[str], line: int, assigned: dict[str, tuple[str, int]],
                  exported: dict[str, tuple[str, int]]) -> None:
    """Track the shell variables `mcpjungle start` reads: `VAR=v` assigns, `export VAR=v`
    and `export VAR` export, `unset VAR` drops."""
    if not words:
        return
    if words[0] in ("export", "unset"):
        for word in words[1:]:
            key, eq, value = word.partition("=")
            if key not in _JUNGLE_VARS:
                continue
            if words[0] == "unset":
                assigned.pop(key, None)
                exported.pop(key, None)
            elif eq:
                assigned[key] = exported[key] = (value, line)
            elif key in assigned:
                exported[key] = assigned[key]
        return
    if all(_ASSIGNMENT_RE.match(word) for word in words):
        for word in words:
            key, _, value = word.partition("=")
            if key in _JUNGLE_VARS:
                assigned[key] = (value, line)
                if key in exported:
                    exported[key] = (value, line)


def _script_launches(text: str) -> list[_Launch]:
    out: list[_Launch] = []
    assigned: dict[str, tuple[str, int]] = {}
    exported: dict[str, tuple[str, int]] = {}
    for logical, line in _logical_lines(text):
        head = logical.lstrip()[:7]
        if head.startswith(("export ", "unset ")) or ("=" in logical and any(v in logical for v in _JUNGLE_VARS)):
            _note_exports(_split(logical.strip()), line, assigned, exported)
        if not (any(g.cli_re.search(logical) for g in _GATEWAYS) or _DOCKER_RUN_RE.search(logical)):
            continue
        for command in re.split(r"&&|\|\||;", logical):
            launch = _command_launch(_split(command.strip()), line)
            if launch is not None:
                if launch.where == "start":
                    launch.env[:0] = [(key, value, at) for key, (value, at) in sorted(exported.items())]
                out.append(launch)
    return out


def _json_launches(text: str, path: Path) -> list[_Launch]:
    """MCP client servers launched through docker or `mcpjungle start` (`command` and
    `args` read as one command line, `env` as the server's), and a string holding Docker's
    gateway CLI or a `docker run` (`devcontainer.json`'s `postStartCommand` and the like).
    A string holding only a bare `mcpjungle start` is not read: a dev container runs it,
    behind ports this module does not read."""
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
        line = lines.get(json.dumps(name)) or 1
        launch = _command_launch([server["command"], *(str(a) for a in args)], line)
        if launch is not None:
            env = server.get("env")
            if launch.where == "start" and isinstance(env, dict):
                launch.env[:0] = [(str(key), str(value), line) for key, value in env.items()]
            out.append(launch)
    for command in commands:
        launch = _command_launch(_split(command), lines.get(json.dumps(command)[1:61]) or 1)
        if launch is not None:
            out.append(launch)
    return out


@dataclass
class _Stages:
    """A Dockerfile read: a launch per stage `FROM` a gateway's image, the launch each
    named stage builds on (None for one that is no gateway), and the last stage's."""

    launches: list[_Launch]
    named: dict[str, _Launch | None]
    last: _Launch | None


def _dockerfile_launches(text: str, path: Path) -> list[_Launch]:
    return _dockerfile_stages(text, path).launches


def _dockerfile_stages(text: str, path: Path) -> _Stages:
    """One pass over a Dockerfile's instructions.

    A `CMD` or `ENTRYPOINT` adds its words to the launch of the stage it is in, and an
    `ENV` the variables MCPJungle's judge reads, the last value of each replacing any
    earlier one, so a stage's `env` never holds more than `_JUNGLE_VARS` entries (no
    judge reads another, and every compose service built from the stage copies it); a
    stage `FROM` an earlier one adds to that one's launch. This
    reader once searched the whole rest of the file for every gateway `FROM` and counted
    each match's line from the top: a file of `FROM` and `CMD` pairs took 63 s at
    116,000 bytes, and a `CMD` in a later stage built from something else was read as
    the gateway's.
    """
    stages = _Stages([], {}, None)
    current: _Launch | None = None
    for logical, line in _logical_lines(text):
        parts = logical.split(None, 1)
        if not parts:
            continue
        instruction, rest = parts[0].upper(), (parts[1].strip() if len(parts) > 1 else "")
        if instruction == "FROM":
            current = _stage_from(rest, line, stages)
        elif current is None:
            continue
        elif instruction in ("CMD", "ENTRYPOINT"):
            words = _instruction_words(rest, path)
            current.args.extend((word, line) for word in words)
            if instruction == "CMD":
                current.command = [(word, line) for word in words]
            else:
                current.entrypoint = [(word, line) for word in words]
        elif instruction == "ENV":
            for entry in _env_instruction(rest, line):
                if entry[0] in _JUNGLE_VARS:
                    current.env = [kept for kept in current.env if kept[0] != entry[0]] + [entry]
    stages.last = current
    return stages


def _stage_from(rest: str, line: int, stages: _Stages) -> _Launch | None:
    words = rest.split()
    k = 0
    while k < len(words) and words[k].startswith("--"):
        k += 1
    if k >= len(words):
        return None
    image = words[k]
    found = _gateway_image(image)
    current = stages.named.get(image.lower())
    if found is not None:
        launch = _Launch("dockerfile", line, mcp=True)
        _set_image(launch, image, *found)
        stages.launches.append(launch)
        current = launch
    if k + 2 < len(words) and words[k + 1].lower() == "as":
        stages.named[words[k + 2].lower()] = current
    return current


def _instruction_words(body: str, path: Path) -> list[str]:
    """A `CMD` or `ENTRYPOINT`'s words: its JSON array, else as a shell splits it, for
    `_COMMAND_LONGEST` characters, as every other command is read."""
    try:
        words = loads_json(body, path) if body.startswith("[") else _split(body)
    except json.JSONDecodeError:
        words = _split(body)
    if not isinstance(words, list):
        return []
    out: list[str] = []
    length = 0
    for word in words:
        if isinstance(word, (str, int)):
            text = str(word)
            length += len(text) + 1
            if length > _COMMAND_LONGEST:
                break
            out.append(text)
    return out


def _env_instruction(rest: str, line: int) -> list[tuple[str, str, int]]:
    """`ENV KEY=value ...`, or the older `ENV KEY value`."""
    words = _split(rest)
    if not words:
        return []
    if "=" not in words[0]:
        return [(words[0], " ".join(words[1:]), line)]
    return [(key, value, line) for key, _, value in (word.partition("=") for word in words)]


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


def _findings(rel: str, launch: _Launch) -> list[Finding]:
    out: list[Finding] = []
    if launch.gateway is not None:
        out.extend(launch.gateway.judge(rel, launch))
    for source, line in launch.sockets:
        if launch.gateway is _DOCKER:
            why = ("reaches the Docker gateway: a caller who can add a server or change its config mounts "
                   "the host, root on the host (CVE-2026-76099 shape)")
        else:
            why = ("reaches an MCP server container: the server's code, and any tool call that steers it, "
                   "drives the host's Docker daemon, root on the host")
        out.append(make_finding(RULE_ID, rel, f"`{source}` {why}", line))
    return out


def _docker_findings(rel: str, launch: _Launch) -> list[Finding]:
    """Docker's MCP Gateway: its release, its port, its signature check and its call log."""
    out: list[Finding] = []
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


def _exposed(launch: _Launch, port: tuple[str | None, int] | None) -> tuple[str, int] | None:
    """Where the gateway's port reaches beyond loopback, and the line that says so."""
    if launch.host_network:
        return "the host's network", launch.host_network
    open_ports = [(host, line) for host, line in launch.ports if not _loopback(host)]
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
# MCPJungle
# ---------------------------------------------------------------------------


def _unset(value: str) -> str:
    """A value as it reads with its variables unset, as AAK reads them: `${VAR:-x}` and
    `${VAR-x}` give `x` (read again while that is one variable), and `${VAR}`, `$VAR`,
    `${VAR:?x}` and `${VAR:+x}` give `""`. Anything else is returned as written."""
    for _ in range(4):
        m = _VARIABLE_RE.match(value.strip())
        if m is None:
            return value
        value = m.group("arg") if (m.group("op") or "") in (":-", "-", ":=", "=") else ""
    return value


def _jungle_words(launch: _Launch) -> list[tuple[str, int]]:
    """The command the launch runs: its entrypoint, else the image's `/mcpjungle`, then
    its command, else the image's `start` unless an entrypoint was set (which clears the
    image's command, in Docker and in Compose)."""
    image = launch.image is not None
    entrypoint = launch.entrypoint if launch.entrypoint is not None else (
        [("/mcpjungle", launch.line)] if image else [])
    if launch.command is not None:
        command = launch.command
    else:
        command = [("start", launch.line)] if image and launch.entrypoint is None else []
    return entrypoint + command


def _start_args(launch: _Launch) -> list[tuple[str, int]] | None:
    """What follows `start`, or None when the launch runs another subcommand."""
    words: list[tuple[str, int]] = []
    for word, line in _jungle_words(launch):
        words.extend((part, line) for part in (_split(word) if " " in word else [word]))
    for i, (word, _line) in enumerate(words[:-1]):
        if word.rsplit("/", 1)[-1] == "mcpjungle" and words[i + 1][0] == "start":
            return words[i + 2:]
    if words and words[0][0] == "start":
        return words[1:]
    return None


def _jungle_version(launch: _Launch) -> tuple[int, int, int] | None:
    """The release the launch's tag names, its default if it is a variable; None when it
    names none (`latest`, untagged, a digest, a bare `mcpjungle start`)."""
    m = _JUNGLE_VERSION_RE.match(_unset(launch.tag or ""))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else None


def _jungle_mode(args: list[tuple[str, int]], env: list[tuple[str, str, int]],
                 version: tuple[int, int, int] | None) -> tuple[str, str] | None:
    """The mode `start` runs in and where that was read: "development", "enterprise", or
    "none" for a release with no modes. None when `start` refuses a flag or the variable
    (`getDesiredServerMode`), and an unknown release is read as 0.4.7."""
    no_modes = version is not None and version < _MODES_SINCE
    old = version is not None and version < _ENTERPRISE_SINCE
    flags = () if no_modes else ("--prod",) if old else ("--enterprise", "--prod")
    on: tuple[str, int] | None = None
    for word, line in args:
        name, eq, value = word.partition("=")
        if name not in ("--enterprise", "--prod"):
            continue
        if name not in flags or (eq and value not in _GO_TRUE and value not in _GO_FALSE):
            return None
        if not eq or value in _GO_TRUE:
            on = (word, line)
    if no_modes:
        return "none", "it has no modes before v0.1.11"
    if on is not None:
        return "enterprise", f"`{on[0]}`"
    for key, value, _line in reversed(env):
        if key == _MODE_VAR:
            read = _unset(value)
            mode = (_OLD_MODES if old else _MODES).get(read.lower()) if read else "development"
            shown = f"`{_MODE_VAR}={value}`" if value else f"`{_MODE_VAR}` empty or from the host, read as unset"
            return (mode, shown) if mode else None
    return "development", f"the default: no `--enterprise` and no {_MODE_VAR}"


def _jungle_bind(args: list[tuple[str, int]], env: list[tuple[str, str, int]]) -> tuple[str, str, int] | None:
    """(the address `start` binds, as shown, line): the last `--host`, an empty one too,
    over MCPJUNGLE_BIND_HOST (`getBindHost`); None when neither is set, which binds every
    interface, as `""` does."""
    host: tuple[str, str, int] | None = None
    for i, (word, line) in enumerate(args):
        if word == "--host":
            value = args[i + 1][0] if i + 1 < len(args) else ""
            host = (value, f"`--host {value}`", line)
        elif word.startswith("--host="):
            host = (word[7:], f"`{word}`", line)
    if host is not None:
        return host
    for key, value, line in reversed(env):
        if key == _BIND_VAR:
            return _unset(value), f"`{_BIND_VAR}={value}`", line
    return None


def _jungle_reach(launch: _Launch, args: list[tuple[str, int]],
                 version: tuple[int, int, int] | None) -> tuple[str, int] | None:
    """How a started MCPJungle is reached beyond loopback, and the line that says so. A
    loopback bind keeps it off every published port, unless its release predates the bind."""
    bind = _jungle_bind(args, launch.env)
    if bind is not None and _loopback(bind[0]):
        if version is None or version >= _BIND_SINCE:
            return None
        note = f" ({bind[1]} binds nothing before 0.4.6)"
    else:
        note = ""
    if launch.where == "start":
        if bind is None:
            return f"listens on every interface (no `--host`, {_BIND_VAR} unset)", launch.line
        listens = f"listens on {bind[0]}" if bind[0] else "listens on every interface"
        return f"{listens} ({bind[1]})", bind[2]
    exposed = _exposed(launch, None)
    if exposed is not None and launch.host_network and exposed[1] == launch.host_network:
        return f"runs on the host's network{note}", launch.host_network
    if exposed is not None:
        index = next(i for i, (host, _line) in enumerate(launch.ports) if not _loopback(host))
        spec = launch.port_specs[index] if index < len(launch.port_specs) else ""
        return f"publishes `{spec}` beyond loopback{note}", exposed[1]
    if launch.publish_all:
        return f"publishes the ports its image exposes on every interface (`-P`){note}", launch.publish_all
    return None


def _jungle_findings(rel: str, launch: _Launch) -> list[Finding]:
    """MCPJungle: a started server reachable beyond loopback, by the mode it runs in."""
    args = _start_args(launch)
    if args is None:
        return []
    version = _jungle_version(launch)
    mode = _jungle_mode(args, launch.env, version)
    reach = _jungle_reach(launch, args, version) if mode is not None else None
    if mode is None or reach is None:
        return []
    (kind, shown), (where, line) = mode, reach
    if kind == "enterprise":
        finding = make_finding(
            RULE_ID, rel,
            f"{_jungle_name(launch)} in enterprise mode ({shown}) {where}: POST /init answers anyone until `mcpjungle "
            "init-server` has run, so the first caller initialises it, as enterprise to take the admin token "
            f"or as development to turn authentication off (CVE-2026-145359; the release is {PIN_RULE}'s to "
            "judge). Keep it on loopback until init-server has run, then publish it",
            line,
        )
        return [replace(finding, severity=Severity.HIGH)]
    if version is not None and version < _STDIO_SINCE:
        does = "registers MCP servers and calls their tools through it (STDIO servers arrived in 0.2)"
    else:
        mounts = ", ".join(f"`{spec}`" for spec, _ in launch.mounts)
        does = "registers a STDIO MCP server whose command the gateway runs" + (
            f" inside a container that mounts the host's {mounts}" if mounts else "")
    state = "in development mode" if kind == "development" else f"`{launch.tag}`"
    return [make_finding(
        RULE_ID, rel,
        f"{_jungle_name(launch)} {state} ({shown}) {where}: it authenticates no caller, so anyone who "
        f"reaches it {does}",
        line,
    )]


def _jungle_name(launch: _Launch) -> str:
    return f"MCPJungle (built from `{launch.image}`)" if launch.built else "MCPJungle"


_GATEWAYS: tuple[_Gateway, ...] = (
    _Gateway("Docker MCP Gateway", _GATEWAY_IMAGE_RE, _CLI_RE, _docker_findings, follows_build=False),
    _Gateway("MCPJungle", _JUNGLE_IMAGE_RE, _JUNGLE_CLI_RE, _jungle_findings, follows_build=True),
)
_DOCKER, _JUNGLE = _GATEWAYS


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
    builds = _Builds(project_root)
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
            names_mcp = "mcp" in text.lower()
            if not names_mcp and not (kind == "yaml" and "build" in text):
                continue
            rel = relative_posix(path, project_root)
            if kind == "yaml":
                if "services" not in text:
                    continue
                launches = _compose_launches(text, path, builds)
                if not names_mcp and not launches:
                    continue
            elif kind == "dockerfile":
                launches = _dockerfile_launches(text, path)
            elif kind == "json":
                launches = _json_launches(text, path)
            else:
                launches = _script_launches(text)
            scanned.add(rel)
            for launch in launches:
                findings.extend(_findings(rel, launch))
    scanned.update(builds.files())
    findings.sort(key=lambda f: (f.file_path, f.line_number or 0, f.evidence))
    return findings, scanned

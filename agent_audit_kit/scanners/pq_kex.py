"""AAK-PQC-KEX-001/-002/-003: post-quantum key exchange switched off in code,
runtime settings or go.mod.

Go 1.24, OpenSSL 3.5 (and the Node.js and Python builds linked to it) and
rustls with its aws-lc-rs provider offer the hybrid X25519MLKEM768 group of
RFC 10024 by default, so a project gets post-quantum key exchange by upgrading.
It loses it where it says so, and this module reads those places:

* AAK-PQC-KEX-001: a string-literal group list that names no ML-KEM group:
  Python `set_ecdh_curve()` (one OpenSSL curve name, resolved through
  `OBJ_sn2nid` into one group, so it can never name a hybrid) and 3.15's
  `set_groups()`, Node's `ecdhCurve` option and `tls.DEFAULT_ECDH_CURVE`, Go's
  `CurvePreferences` composite literal, a rustls `kx_groups` list, and rustls'
  ring provider (`ring::default_provider()`), which offers X25519, secp256r1
  and secp384r1 alone in every release from 0.22 through 0.23.48.
* AAK-PQC-KEX-002: `GODEBUG` holding `tlsmlkem=0` or `tlssecpmlkem=0` where a
  Go program is started (a Dockerfile's final-stage `ENV`, with `ARG` defaults
  filled in, a compose `environment`, an MCP server's `env`, a workflow's
  `env`), and the build settings that give a main package `tlsmlkem=0`: a
  go.mod `godebug` line, a `//go:debug` directive, `default=go1.N` below 1.24,
  or a main module's `go` line below 1.24. The go command sets a binary's
  GODEBUG defaults from the main module's go line (internal/godebugs lists
  tlsmlkem as changed in Go 1.24 with old value 0), applies go.mod `godebug`
  lines over them and the main package's `//go:debug` directives over those,
  and ignores both in a library module and in a module built from a go.work.
* AAK-PQC-KEX-003: TLS capped at 1.2, which rules out every hybrid group,
  since they are TLS 1.3 groups: Python `maximum_version`,
  `ssl_maximum_version=`, `PROTOCOL_TLSv1_2` and older, `OP_NO_TLSv1_3`; Node
  `maxVersion`, `secureProtocol`, `tls.DEFAULT_MAX_VERSION` and
  `--tls-max-v1.2` (in `NODE_OPTIONS` or a `node` launch); Go `MaxVersion`.

None of this says what a connection negotiates, since the peer decides that
too. A finding says the setting removes the hybrid the runtime would otherwise
offer. Source files (Python, TS/JS, Go, Rust) and go.mod are read in a project
that uses an MCP SDK: the root's manifests declare one (`declares_mcp_sdk`), a
go.mod in the project requires a Go MCP SDK, or the root Cargo.toml names
`rmcp`. Test files are skipped. The environment readers read every file of
their kind, as runtime_advisories' readers do: the GODEBUG tokens and the Node
flag are switches no one writes by accident.

`crypto_assets()` returns what the same reads saw, for the CBOM.
"""

from __future__ import annotations

import ast
import json
import os
import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterator

import yaml

from agent_audit_kit.discovery import is_mcp_server_config
from agent_audit_kit.models import Finding

from ._crypto_assets import TLS_GROUPS, CryptoAsset, TlsGroup, parse_group_list, tls_group
from ._helpers import (
    CONFIG_MAX_BYTES,
    SOURCE_MAX_BYTES,
    compose_yaml_all,
    declares_mcp_sdk,
    first_offsets,
    iter_mcp_servers,
    kept_dirs,
    line_at,
    loads_jsonc,
    make_finding,
    parse_python,
    read_text_capped,
    relative_posix,
    walk_nodes,
)
from ._http_routes import TEST_FILE_RE, CodeIndex
from .mcp_cve_pins_2026_07 import _GO_MOD_LINE_RE, _go_mod_entries, _go_mod_words
from .runtime_advisories import _ARG_RE
from .startup_hooks import _dockerfile_kind, _env_pairs, _Instruction, _words, instructions, split_words

KEX_001, KEX_002, KEX_003 = "AAK-PQC-KEX-001", "AAK-PQC-KEX-002", "AAK-PQC-KEX-003"
_SOURCE = "pq_kex"

_PY_EXTS = (".py",)
_JS_EXTS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
_GO_EXTS = (".go",)
_RS_EXTS = (".rs",)

#: Go MCP SDK modules a go.mod requires; any one opens the source arms.
_GO_MCP_SDKS = frozenset({
    "github.com/modelcontextprotocol/go-sdk",
    "github.com/mark3labs/mcp-go",
    "github.com/metoro-io/mcp-golang",
    "github.com/ThinkInAIXYZ/go-mcp",
})
#: The official Rust MCP SDK, which `declares_mcp_sdk` does not name.
_RMCP_RE = re.compile(r"^[ \t]*(?:rmcp[ \t]*=|\[[\w.-]*dependencies\.rmcp\])", re.MULTILINE)

_BY_CODEPOINT: dict[int, TlsGroup] = {g.codepoint: g for g in TLS_GROUPS.values()}

# ---- GODEBUG and Node flags ----------------------------------------------------------

_GODEBUG_KEYS = ("tlsmlkem", "tlssecpmlkem")
_GODEBUG_EFFECT = {
    "tlsmlkem": "restores Go's pre-1.24 default list (X25519, P-256, P-384, P-521), with no hybrid group",
    "tlssecpmlkem": "removes SecP256r1MLKEM768 and SecP384r1MLKEM1024 from Go 1.26's default list "
                    "(X25519MLKEM768 stays)",
}
#: The first Go minor whose default turns each setting on (internal/godebugs `Changed`).
_GODEBUG_CHANGED = {"tlsmlkem": 24, "tlssecpmlkem": 26}
_ENV_KEYS = ("GODEBUG", "NODE_OPTIONS")
_TLS_MAX_12 = "--tls-max-v1.2"
_TLS_MAX_13 = "--tls-max-v1.3"


def godebug_off(value: str) -> list[str]:
    """The ML-KEM settings a GODEBUG value turns off, in `_GODEBUG_KEYS` order.

    Read as the runtime reads it (internal/godebug `parse`): comma-separated
    `key=value` pairs, the last pair for a key winning, a `#pattern` suffix
    (bisect) not part of the value.
    """
    last: dict[str, str] = {}
    for pair in value.split(","):
        key, eq, val = pair.partition("=")
        if eq:
            last[key.strip()] = val.split("#", 1)[0].strip()
    return [k for k in _GODEBUG_KEYS if last.get(k) == "0"]


def _node_flag(word: str) -> str:
    """A Node option as Node matches it: `_` and `-` alike in the name."""
    return word.replace("_", "-") if word.startswith("--") and "=" not in word else word


def node_caps_at_12(words: list[str]) -> bool:
    """Do these Node options set the TLS ceiling to 1.2? Node takes the highest
    `--tls-max-v1.x` given, so `--tls-max-v1.3` anywhere cancels it."""
    flags = {_node_flag(w) for w in words}
    return _TLS_MAX_12 in flags and _TLS_MAX_13 not in flags


# ---- what one read produced -------------------------------------------------------------


@dataclass
class _Out:
    findings: list[Finding] = field(default_factory=list)
    scanned: set[str] = field(default_factory=set)
    assets: list[CryptoAsset] = field(default_factory=list)

    def hit(self, rule: str, rel: str, line: int | None, evidence: str) -> None:
        self.findings.append(make_finding(rule, rel, evidence, line))

    def protocol(self, rel: str, line: int | None, symbol: str, *, version: str | None = None,
                 godebug: str | None = None) -> None:
        """A TLS setting (a version cap, a GODEBUG switch), in the CBOM's terms:
        `symbol` names the call, key or directive, then `protocolVersion` or
        `godebug`, in that fixed order."""
        pairs = [("symbol", symbol)]
        if version is not None:
            pairs.append(("protocolVersion", version))
        if godebug is not None:
            pairs.append(("godebug", godebug))
        self.assets.append(CryptoAsset("protocol", "TLS", rel, line, _SOURCE, properties=tuple(pairs)))

    def groups(self, rel: str, line: int | None, symbol: str, groups: tuple[TlsGroup, ...],
               listed: bool = True) -> None:
        """Each group as an algorithm asset under its IANA name, which the CBOM
        resolves (a hybrid stays one component). A list the code writes also
        becomes one TLS protocol asset with a `tlsGroup` per group, in the list's
        order, never sorted; rustls' ring provider is no list, so `listed` is off."""
        for g in groups:
            self.assets.append(CryptoAsset("algorithm", g.name, rel, line, _SOURCE, None, (("symbol", symbol),)))
        if listed and groups:
            order = tuple(("tlsGroup", name) for name in dict.fromkeys(g.name for g in groups))
            self.assets.append(CryptoAsset("protocol", "TLS", rel, line, _SOURCE, properties=(("symbol", symbol),) + order))


def _group_evidence(setting: str, literal: str, groups: tuple[TlsGroup, ...]) -> str:
    names = ", ".join(dict.fromkeys(g.name for g in groups))
    return (f"{setting} `{_short(literal)}` names only {names}, no ML-KEM group, so it leaves out the "
            "hybrid X25519MLKEM768 the runtime would otherwise offer.")


def _short(text: str, limit: int = 120) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


# ---- the files ---------------------------------------------------------------------------


@dataclass
class _Files:
    dockerfiles: list[Path] = field(default_factory=list)
    compose: list[Path] = field(default_factory=list)
    workflows: list[Path] = field(default_factory=list)
    mcp_configs: list[Path] = field(default_factory=list)
    go_mods: list[Path] = field(default_factory=list)
    go_work_dirs: set[str] = field(default_factory=set)
    sources: list[Path] = field(default_factory=list)


_COMPOSE_RE = re.compile(r"(?:docker-)?compose(?:\.[\w.-]+)?\.ya?ml", re.IGNORECASE)


def _rel(path: Path, root: Path) -> str:
    return relative_posix(path, root)


def _files(root: Path) -> _Files:
    out = _Files()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = kept_dirs(dirpath, dirnames, root)
        here = Path(dirpath)
        rel_dir = _rel(here, root) if here != root else ""
        in_workflows = rel_dir == ".github/workflows" or rel_dir.endswith("/.github/workflows")
        for name in sorted(filenames):
            path, low = here / name, name.lower()
            if _dockerfile_kind(name):
                out.dockerfiles.append(path)
            elif _COMPOSE_RE.fullmatch(name):
                out.compose.append(path)
            elif in_workflows and low.endswith((".yml", ".yaml")):
                out.workflows.append(path)
            elif low.endswith(".json") and ("mcp" in low or is_mcp_server_config(path, root)):
                out.mcp_configs.append(path)
            elif name == "go.mod":
                out.go_mods.append(path)
            elif name == "go.work":
                out.go_work_dirs.add(rel_dir)
            elif low.endswith(_PY_EXTS + _JS_EXTS + _GO_EXTS + _RS_EXTS) and not low.endswith(".d.ts"):
                out.sources.append(path)
    return out


def _read(path: Path, cap: int) -> str | None:
    try:
        return read_text_capped(path, cap, errors="replace")
    except OSError:
        return None


# ---- the MCP project gate ----------------------------------------------------------------


def _mcp_project(root: Path, go_mod_texts: dict[str, str]) -> bool:
    """Whether the project uses an MCP SDK, the gate in front of the source arms."""
    if declares_mcp_sdk(root)[0]:
        return True
    if any(_go_mod_entries(text, _GO_MCP_SDKS) for text in go_mod_texts.values()):
        return True
    cargo = root / "Cargo.toml"
    text = _read(cargo, CONFIG_MAX_BYTES) if cargo.is_file() else None
    return text is not None and _RMCP_RE.search(text) is not None


# ---- environment: Dockerfile, compose, MCP configs, workflows ----------------------------


def _env_hit(out: _Out, rel: str, line: int | None, where: str, key: str, value: str) -> None:
    """Report one environment value: a GODEBUG that turns ML-KEM off, or a
    NODE_OPTIONS that caps TLS at 1.2."""
    if key == "GODEBUG":
        for setting in godebug_off(value):
            out.hit(KEX_002, rel, line, f"{where} sets `GODEBUG={_short(value)}`: `{setting}=0` "
                    f"{_GODEBUG_EFFECT[setting]} for every Go program started with it.")
            out.protocol(rel, line, "GODEBUG", godebug=f"{setting}=0")
    elif key == "NODE_OPTIONS" and node_caps_at_12(split_words(value)):
        out.hit(KEX_003, rel, line, f"{where} sets `NODE_OPTIONS={_short(value)}`: `{_TLS_MAX_12}` caps "
                "every Node.js TLS connection at TLS 1.2, which offers no hybrid key exchange.")
        out.protocol(rel, line, "NODE_OPTIONS", version="1.2")


@dataclass
class _Stage:
    base: str  # what its FROM names, lower case
    name: str | None  # its `AS` name, lower case
    index: int
    steps: list[_Instruction] = field(default_factory=list)


def _stages(path: Path, text: str) -> tuple[list[_Instruction], list[_Stage]]:
    """The instructions before the first FROM (global `ARG`s), and the stages."""
    head: list[_Instruction] = []
    stages: list[_Stage] = []
    for step in instructions(text):
        if step.keyword == "FROM":
            words = [w for w in _words(step.args, path) if not w.startswith("--")]
            named = len(words) >= 3 and words[1].upper() == "AS"
            stages.append(_Stage(words[0].lower() if words else "", words[2].lower() if named else None, len(stages)))
            stages[-1].steps.append(step)
        elif stages:
            stages[-1].steps.append(step)
        else:
            head.append(step)
    return head, stages


def _final_chain(stages: list[_Stage]) -> list[_Stage]:
    """The final stage and the stages it is built `FROM`, oldest first. A stage
    names only an earlier one, so the walk ends."""
    names: dict[str, int] = {}
    for stage in stages:
        if stage.name is not None:
            names.setdefault(stage.name, stage.index)
    chain = [stages[-1]]
    while chain[-1].base in names and names[chain[-1].base] < chain[-1].index:
        chain.append(stages[names[chain[-1].base]])
    return chain[::-1]


def _fill(word: str, env: dict[str, str], args: dict[str, str]) -> str | None:
    """`word` with `$X` / `${X}` filled in from ENV, then the stage's ARGs (ENV
    wins, as Docker has it), or None when one is unset or the result runs past
    1,024 characters. `${X:-default}` and other modifiers are not filled in."""
    pieces: list[str] = []
    size = last = 0
    for m in _ARG_RE.finditer(word):
        name = m.group(1) or m.group(2)
        value = env.get(name, args.get(name))
        if value is None:
            return None
        size += m.start() - last + len(value)
        if size > _MAX_FILLED:
            return None
        pieces += (word[last:m.start()], value)
        last = m.end()
    pieces.append(word[last:])
    filled = "".join(pieces)
    return None if "${" in filled or len(filled) > _MAX_FILLED else filled


_MAX_FILLED = 1024


def _dockerfile_env(path: Path, text: str) -> dict[str, tuple[str, int]]:
    """The watched ENV values the image of the final stage carries: its own and
    those of the stages it is built `FROM`, a later ENV winning. A builder
    stage's ENV never reaches the image. An ENV value naming a variable is
    filled in from an earlier ENV on the chain or the stage's `ARG` default (a
    global ARG once the stage declares it again, as Docker requires); one
    naming a variable with neither is not judged. One pass along the chain,
    with one running ENV map, so a chain of many stages costs no copies."""
    head, stages = _stages(path, text)
    if not stages:
        return {}
    global_args: dict[str, str] = {}
    for step in head:
        if step.keyword == "ARG":
            for word in _words(step.args, path):
                name, eq, value = word.partition("=")
                if eq:
                    global_args[name] = value
    env: dict[str, str] = {}
    watched: dict[str, tuple[str, int]] = {}
    for stage in _final_chain(stages):
        args: dict[str, str] = {}  # an ARG's scope ends with its stage
        for step in stage.steps:
            if step.keyword == "ARG":
                for word in _words(step.args, path):
                    name, eq, value = word.partition("=")
                    if eq or name in global_args:
                        args[name] = value if eq else global_args[name]
            elif step.keyword == "ENV":
                for key, value in _env_pairs(step.args, path):
                    filled = _fill(value, env, args) if "$" in value else value
                    if filled is None:
                        env.pop(key, None)
                        watched.pop(key, None)
                    else:
                        env[key] = filled
                        if key in _ENV_KEYS:
                            watched[key] = (filled, step.line)
    return watched


def _scan_dockerfile(out: _Out, path: Path, rel: str) -> None:
    text = _read(path, CONFIG_MAX_BYTES)
    if text is None:
        return
    out.scanned.add(rel)
    for key, (value, line) in sorted(_dockerfile_env(path, text).items()):
        _env_hit(out, rel, line, f"`ENV` (line {line}) in the image's final stage", key, value)


def _yaml_env_entries(roots: list[yaml.Node], env_key: str) -> Iterator[tuple[str, str, int]]:
    """(key, value, line) for each watched entry under a mapping key `env_key`,
    a mapping (`KEY: value`) or, in compose, a list (`- KEY=value`). Each node
    is visited once, an alias's target included."""
    seen: set[int] = set()
    stack: list[yaml.Node] = list(roots)
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)
        elif isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                stack.append(value)
                if isinstance(key, yaml.ScalarNode) and key.value == env_key:
                    yield from _env_node_entries(value)


def _env_node_entries(node: yaml.Node) -> Iterator[tuple[str, str, int]]:
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            if isinstance(key, yaml.ScalarNode) and key.value in _ENV_KEYS and isinstance(value, yaml.ScalarNode):
                yield key.value, value.value, value.start_mark.line + 1
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            if isinstance(item, yaml.ScalarNode):
                key, eq, value = item.value.partition("=")
                if eq and key in _ENV_KEYS:
                    yield key, value, item.start_mark.line + 1


def _scan_yaml_env(out: _Out, path: Path, rel: str, env_key: str, where: str) -> None:
    text = _read(path, CONFIG_MAX_BYTES)
    if text is None:
        return
    try:
        roots = compose_yaml_all(text, path)
    except yaml.YAMLError:
        return
    out.scanned.add(rel)
    entries = sorted(set(_yaml_env_entries(roots, env_key)), key=lambda e: (e[2], e[0], e[1]))
    for key, value, line in entries:
        if "${" not in value:
            _env_hit(out, rel, line, f"{where} `{env_key}` (line {line})", key, value)


def _node_launch_options(server: dict[str, object]) -> list[str]:
    """The options a server's `node` launch takes before its script (later words
    go to the script), or [] when the command is not `node`."""
    command = server.get("command")
    if not isinstance(command, str):
        return []
    if PurePosixPath(command.replace("\\", "/")).name.lower() not in ("node", "node.exe"):
        return []
    args = server.get("args")
    options: list[str] = []
    for word in args if isinstance(args, list) else ():
        if not isinstance(word, str) or not word.startswith("-"):
            break
        options.append(word)
    return options


def _scan_mcp_config(out: _Out, path: Path, rel: str) -> None:
    text = _read(path, CONFIG_MAX_BYTES)
    if text is None:
        return
    try:
        data = loads_jsonc(text, path)
    except ValueError:
        return
    out.scanned.add(rel)
    servers = list(iter_mcp_servers(data))
    starts = first_offsets(text, [json.dumps(name) for name, _ in servers])
    keys = {key: [m.start() for m in re.finditer(re.escape(json.dumps(key)), text)] for key in _ENV_KEYS}
    for (name, server), start in zip(servers, starts):
        _check_mcp_server(out, rel, text, keys, name, server, max(start, 0))


def _check_mcp_server(out: _Out, rel: str, text: str, keys: dict[str, list[int]], name: str,
                      server: dict[str, object], start: int) -> None:
    """One server's `env` and `node` launch. Node takes the highest ceiling it is
    given, from `NODE_OPTIONS` and its own options together."""
    where = f"MCP server `{name}`"
    launch = _node_launch_options(server)
    env = server.get("env")
    env = env if isinstance(env, dict) else {}
    node_options = env.get("NODE_OPTIONS")
    env_words = split_words(node_options) if isinstance(node_options, str) else []
    for key in _ENV_KEYS:
        value = env.get(key)
        if not isinstance(value, str):
            continue
        if key == "NODE_OPTIONS" and not node_caps_at_12(env_words + launch):
            continue
        # The first time the key is written after the server's name, found by
        # bisecting its offsets, collected once per file.
        k = bisect_left(keys[key], start)
        at = keys[key][k] if k < len(keys[key]) else -1
        _env_hit(out, rel, line_at(text, at) if at >= 0 else None, f"{where}'s `env`", key, value)
    if _TLS_MAX_12 in {_node_flag(w) for w in launch} and node_caps_at_12(launch + env_words):
        if node_caps_at_12(env_words):
            return  # reported once, on NODE_OPTIONS
        line = line_at(text, start)
        out.hit(KEX_003, rel, line, f"{where} starts `node {_TLS_MAX_12}`, which caps every Node.js TLS "
                "connection at TLS 1.2, where no hybrid key exchange is offered.")
        out.protocol(rel, line, _TLS_MAX_12, version="1.2")


def _scan_env_files(out: _Out, root: Path, files: _Files) -> None:
    for path in files.dockerfiles:
        _scan_dockerfile(out, path, _rel(path, root))
    for path in files.compose:
        _scan_yaml_env(out, path, _rel(path, root), "environment", "compose")
    for path in files.workflows:
        _scan_yaml_env(out, path, _rel(path, root), "env", "workflow")
    for path in files.mcp_configs:
        _scan_mcp_config(out, path, _rel(path, root))


# ---- Python ------------------------------------------------------------------------------

_PY_HINT_RE = re.compile(r"set_ecdh_curve|set_groups|maximum_version|PROTOCOL_(?:TLSv1|SSLv3)|OP_NO_TLSv1_3")
#: The names `set_ecdh_curve` accepts (OpenSSL short names, case as written) that
#: the shared vocabulary knows. Python looks the name up with `OBJ_sn2nid`, so
#: `P-256`, `secp256r1` or `x25519` raise ValueError and change nothing.
_SET_ECDH_NAMES = frozenset({
    "prime256v1", "secp384r1", "secp521r1", "X25519", "X448",
    "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192",
})
#: `ssl.TLSVersion` members at or below TLS 1.2, and the version each names.
_PY_CAPS = {"TLSv1_2": "1.2", "TLSv1_1": "1.1", "TLSv1": "1.0", "SSLv3": "SSL 3.0"}
#: Protocol constants whose context speaks one version at or below TLS 1.2.
_PY_PROTOCOLS = {"PROTOCOL_TLSv1_2": "1.2", "PROTOCOL_TLSv1_1": "1.1", "PROTOCOL_TLSv1": "1.0",
                 "PROTOCOL_SSLv3": "SSL 3.0"}
_PY_MAX_KWARGS = frozenset({"maximum_version", "ssl_maximum_version"})


def _name_of(node: ast.AST) -> str | None:
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else None


def _tls_version_cap(node: ast.AST) -> str | None:
    """The version a `ssl.TLSVersion.X` / `TLSVersion.X` expression caps at, when at or below 1.2."""
    if not isinstance(node, ast.Attribute) or node.attr not in _PY_CAPS:
        return None
    return _PY_CAPS[node.attr] if _name_of(node.value) == "TLSVersion" else None


def _ors_no_tls13(node: ast.AST) -> bool:
    """Is `OP_NO_TLSv1_3` one of the operands an expression ORs together? A
    negated one (`~ssl.OP_NO_TLSv1_3`) clears it and is not counted."""
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.BitOr):
            stack += (cur.left, cur.right)
        elif _name_of(cur) == "OP_NO_TLSv1_3":
            return True
    return False


def _py_call(out: _Out, rel: str, node: ast.Call) -> None:
    func = node.func
    method = func.attr if isinstance(func, ast.Attribute) else None
    literal = node.args[0].value if len(node.args) == 1 and isinstance(node.args[0], ast.Constant) else None
    if method == "set_ecdh_curve" and isinstance(literal, str) and not node.keywords:
        if literal in _SET_ECDH_NAMES:
            group = tls_group(literal)
            if group is not None:
                out.hit(KEX_001, rel, node.lineno, _group_evidence("`set_ecdh_curve()`", literal, (group,))
                        + " Python's `set_ecdh_curve()` sets exactly one group and cannot name a hybrid.")
                out.groups(rel, node.lineno, "set_ecdh_curve", (group,))
    elif method == "set_groups" and isinstance(literal, str) and not node.keywords:
        parsed = parse_group_list(literal)
        out.groups(rel, node.lineno, "set_groups", parsed.groups)
        if parsed.offers_post_quantum is False:
            out.hit(KEX_001, rel, node.lineno, _group_evidence("`set_groups()`", literal, parsed.groups))
    for kw in node.keywords:
        cap = _tls_version_cap(kw.value) if kw.arg in _PY_MAX_KWARGS else None
        if cap is not None:
            _py_cap(out, rel, node.lineno, f"`{kw.arg}=TLSVersion.{_name_of(kw.value)}`", cap, str(kw.arg))
    for arg in [*node.args, *(kw.value for kw in node.keywords)]:
        name = _name_of(arg)
        if name in _PY_PROTOCOLS:
            _py_cap(out, rel, node.lineno, f"`{name}`", _PY_PROTOCOLS[name], str(name))


def _py_cap(out: _Out, rel: str, line: int, what: str, version: str, symbol: str) -> None:
    out.hit(KEX_003, rel, line, f"{what} caps this context at TLS {version}; every hybrid key exchange "
            "(X25519MLKEM768 and the rest) is a TLS 1.3 group, so none is offered.")
    out.protocol(rel, line, symbol, version=version)


def _py_pairs(node: ast.Assign | ast.AugAssign) -> list[tuple[ast.expr, ast.expr]]:
    """(target, value) for each target an assignment sets: a chain sets each
    target to the value, and a tuple or list of targets takes the values of a
    tuple or list of the same length by position. A tuple set from anything
    else (a call, a starred value) is not read."""
    if isinstance(node, ast.AugAssign):
        return [(node.target, node.value)]
    pairs: list[tuple[ast.expr, ast.expr]] = []
    for target in node.targets:
        if not isinstance(target, (ast.Tuple, ast.List)):
            pairs.append((target, node.value))
        elif (isinstance(node.value, (ast.Tuple, ast.List)) and len(node.value.elts) == len(target.elts)
              and not any(isinstance(e, ast.Starred) for e in [*target.elts, *node.value.elts])):
            pairs.extend(zip(target.elts, node.value.elts))
    return pairs


def _py_assign(out: _Out, rel: str, node: ast.Assign | ast.AugAssign) -> None:
    for target, value in _py_pairs(node):
        attr = target.attr if isinstance(target, ast.Attribute) else None
        if attr == "maximum_version" and isinstance(node, ast.Assign):
            cap = _tls_version_cap(value)
            if cap is not None:
                _py_cap(out, rel, node.lineno, f"`maximum_version = TLSVersion.{_name_of(value)}`", cap,
                        "maximum_version")
        elif attr == "options" and _ors_no_tls13(value):
            if isinstance(node, ast.Assign) or isinstance(node.op, ast.BitOr):
                _py_cap(out, rel, node.lineno, "`options |= OP_NO_TLSv1_3`", "1.2", "OP_NO_TLSv1_3")


def _scan_python(out: _Out, path: Path, rel: str, text: str) -> None:
    if not _PY_HINT_RE.search(text):
        return
    try:
        tree = parse_python(text, path)
    except (SyntaxError, ValueError):
        return
    out.scanned.add(rel)
    for node in walk_nodes(tree):  # iterative: no recursion to run out of
        if isinstance(node, ast.Call):
            _py_call(out, rel, node)
        elif isinstance(node, (ast.Assign, ast.AugAssign)):
            _py_assign(out, rel, node)


# ---- TS/JS -------------------------------------------------------------------------------

_JS_OPTION_KEYS = "ecdhCurve|maxVersion|secureProtocol"
# An option key, bare or quoted, then `:` and a string literal. Not after `.`, so
# `cond ? opts.maxVersion : 'x'` is no key.
_JS_OPTION_RE = re.compile(
    rf"(?<![\w$.])(?:({_JS_OPTION_KEYS})|'({_JS_OPTION_KEYS})'|\"({_JS_OPTION_KEYS})\")\s*:\s*(?=['\"`])"
)
_JS_DEFAULT_RE = re.compile(r"\.(DEFAULT_ECDH_CURVE|DEFAULT_MAX_VERSION)\s*=(?!=)\s*(?=['\"`])")
_JS_LITERAL_RE = {
    "'": re.compile(r"'(?:[^'\\\n]|\\.)*'"),
    '"': re.compile(r'"(?:[^"\\\n]|\\.)*"'),
    "`": re.compile(r"`[^`]*`"),
}
_JS_MAX_VERSIONS = {"TLSv1.2": "1.2", "TLSv1.1": "1.1", "TLSv1": "1.0"}
_JS_SECURE_PROTOCOL_RE = re.compile(r"(TLSv1_2|TLSv1_1|TLSv1|SSLv3)_(?:client_|server_)?method")
_JS_PROTOCOL_VERSIONS = {"TLSv1_2": "1.2", "TLSv1_1": "1.1", "TLSv1": "1.0", "SSLv3": "SSL 3.0"}
_JS_HINT_RE = re.compile(r"ecdhCurve|maxVersion|secureProtocol|DEFAULT_ECDH_CURVE|DEFAULT_MAX_VERSION")
_BLANK_RE = re.compile(r"[ \t\r\n]*")
_LINE_BLANK_RE = re.compile(r"[ \t]*")


def _js_literal(index: CodeIndex, start: int) -> tuple[str, int] | None:
    """(value, end) of the plain string literal opening at `start`, as the index read it."""
    pattern = _JS_LITERAL_RE.get(index.text[start:start + 1])
    m = pattern.match(index.text, start) if pattern is not None else None
    if m is None:
        return None
    value = index.string_literal(start, m.end())
    return None if value is None else (value, m.end())


def _ends_value(text: str, end: int, closers: str, line_ends: bool = False) -> bool:
    """Does the literal ending at `end` end the value? It does when the next
    character is one of `closers`, a `//` comment follows, or, with `line_ends`
    (an assignment, which a line break may end), the line ends. A `+`, `|` or
    `as` after it means the value is built on or is a type."""
    blank = _LINE_BLANK_RE if line_ends else _BLANK_RE
    nxt = blank.match(text, end).end()  # type: ignore[union-attr]
    return nxt >= len(text) or text[nxt] in closers or text.startswith("//", nxt)


def _starts_member(index: CodeIndex, start: int) -> bool:
    """Is the key at `start` an object member: after `{` or `,`, blanks and
    comments between? A ternary's `? maxVersion : 'x'` is not. Each blank run
    read back lies between two keys, so the file is read back once."""
    text, i = index.text, start - 1
    while i >= 0 and text[i] in " \t\r\n":
        i -= 1
    return i < 0 or text[i] in "{," or not index.in_code(i)


def _scan_js(out: _Out, rel: str, text: str) -> None:
    if not _JS_HINT_RE.search(text):
        return
    index = CodeIndex(text)
    out.scanned.add(rel)
    for m in _JS_OPTION_RE.finditer(text):
        key = m.group(1) or m.group(2) or m.group(3)
        if m.group(1) is not None:
            if not index.in_code(m.start()):
                continue
        elif index.string_literal(m.start(), m.start() + len(key) + 2) != key:
            continue
        if not _starts_member(index, m.start()):
            continue
        literal = _js_literal(index, m.end())
        if literal is not None and _ends_value(text, literal[1], ",}"):
            _js_setting(out, rel, index.line_of(m.start()), key, literal[0])
    for m in _JS_DEFAULT_RE.finditer(text):
        if not index.in_code(m.start()):
            continue
        literal = _js_literal(index, m.end())
        if literal is not None and _ends_value(text, literal[1], ";\r\n})", line_ends=True):
            key = "ecdhCurve" if m.group(1) == "DEFAULT_ECDH_CURVE" else "maxVersion"
            _js_setting(out, rel, index.line_of(m.start()), key, literal[0], f"tls.{m.group(1)}")


def _js_setting(out: _Out, rel: str, line: int, key: str, value: str, shown: str | None = None) -> None:
    what = f"`{shown or key}`"
    if key == "ecdhCurve":
        parsed = parse_group_list(value)
        out.groups(rel, line, shown or key, parsed.groups)
        if parsed.offers_post_quantum is False:
            out.hit(KEX_001, rel, line, _group_evidence(what, value, parsed.groups))
        return
    version = _JS_MAX_VERSIONS.get(value) if key == "maxVersion" else None
    if key == "secureProtocol":
        m = _JS_SECURE_PROTOCOL_RE.fullmatch(value)
        version = _JS_PROTOCOL_VERSIONS[m.group(1)] if m else None
    if version is not None:
        out.hit(KEX_003, rel, line, f"{what} `{_short(value)}` caps TLS at {version}; every hybrid key "
                "exchange (X25519MLKEM768 and the rest) is a TLS 1.3 group, so none is offered.")
        out.protocol(rel, line, shown or key, version=version)


# ---- Go source -----------------------------------------------------------------------------

_GO_HINT_RE = re.compile(r"CurvePreferences|MaxVersion")
# A field as a composite-literal key (`MaxVersion:`) or among an assignment's
# targets (`cfg.MaxVersion =`, `cfg.MinVersion, cfg.MaxVersion =`).
_GO_FIELD_RE = re.compile(r"(?<!\w)(CurvePreferences|MaxVersion)(?=[ \t]*(:(?!=)|=(?!=)|,))")
_GO_CURVE_LIT_RE = re.compile(r"\[\][ \t]*[A-Za-z_]\w*\.CurveID[ \t]*\{")
_GO_CAP_RE = re.compile(r"(?:[A-Za-z_]\w*\.)?(VersionTLS1[012]|VersionSSL30)")
# An assignment's `=`: not `==`, `!=`, `<=`, `>=`, `:=` or an operator's `+=`.
_GO_ASSIGN_RE = re.compile(r"(?<![=!<>:+\-*/%&|^])=(?!=)")
_GO_STATEMENT_BREAK_RE = re.compile(r"[;{}\n]")
_GO_VALUE_TOKEN_RE = re.compile(r"[,;\n(\[{)\]}]")
_GO_VERSIONS = {"VersionTLS12": "1.2", "VersionTLS11": "1.1", "VersionTLS10": "1.0", "VersionSSL30": "SSL 3.0"}
_GO_ELEMENT_RE = re.compile(
    r"(?P<el>(?:[A-Za-z_]\w*\.)?(?:CurveID\(\s*(?P<num>0[xX][0-9a-fA-F]+|\d+)\s*\)|(?P<name>[A-Za-z_]\w*)))"
    r"|(?P<sep>[,\s]+)|(?P<other>.)",
    re.DOTALL,
)
_RS_ELEMENT_RE = re.compile(
    r"(?P<el>(?:[A-Za-z_]\w*::)*(?P<name>[A-Za-z_]\w*))|(?P<sep>[,\s&]+)|(?P<other>.)", re.DOTALL
)


def _literal_groups(
    index: CodeIndex, open_at: int, element_re: re.Pattern[str]
) -> tuple[tuple[TlsGroup, ...], str] | None:
    """The groups a composite literal lists between the bracket at `open_at` and
    its partner, comments skipped, with its elements as written; None when an
    element is anything this module cannot name (a variable, a call, a constant
    it does not know)."""
    close = index.close.get(open_at)
    if close is None:
        return None
    groups: list[TlsGroup] = []
    shown: list[str] = []
    for tok in element_re.finditer(index.text, open_at + 1, close):
        if tok.group("sep") is not None or not index.in_code(tok.start()):
            continue
        if tok.group("other") is not None:
            return None
        num = tok.groupdict().get("num")
        group = _BY_CODEPOINT.get(int(num, 0)) if num else tls_group(tok.group("name"))
        if group is None:
            return None
        groups.append(group)
        shown.append(tok.group("el"))
    return tuple(groups), ", ".join(shown)


class _GoStatements:
    """Where a Go field's value is, read once per file.

    A composite-literal key's value runs to the next `,`, `}` or line break at
    its own bracket depth. An assignment is split once into its targets and its
    values at bracket depth 0, a bracket jumped to its partner, so a field among
    a tuple's targets (`cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, 0`)
    gets the value in its own position, and none when the counts differ (a call
    returning several values). Each statement is split once, however many of its
    targets match, and a value never reads inside another's brackets.
    """

    def __init__(self, index: CodeIndex) -> None:
        self.index = index
        text = index.text
        self.eqs = [m.start() for m in _GO_ASSIGN_RE.finditer(text) if index.in_code(m.start())]
        self.breaks = [m.start() for m in _GO_STATEMENT_BREAK_RE.finditer(text) if index.in_code(m.start())]
        # Per assignment `=`: its targets' starts and ends, and its values, or None.
        self.split: dict[int, tuple[list[int], list[int], list[tuple[int, int]]] | None] = {}

    def spans(self, start: int, stop: int | None, one: bool) -> list[tuple[int, int]] | None:
        """The comma-separated spans from `start` at bracket depth 0, up to `stop`
        or, without one, to the end of the statement (`;`, a line break not
        after a comma or an `=`, or a closer of an enclosing bracket). With
        `one`, the first span alone. None when a bracket never closes."""
        index, text = self.index, self.index.text
        spans: list[tuple[int, int]] = []
        begin = pos = start
        end = len(text) if stop is None else stop
        while True:
            m = _GO_VALUE_TOKEN_RE.search(text, pos, end)
            if m is None:
                spans.append((begin, end))
                break
            at, tok = m.start(), m.group()
            pos = at + 1
            if not index.in_code(at):
                continue
            if tok in "([{":
                close = index.close.get(at)
                if close is None or close >= end:
                    return None
                pos = close + 1
            elif tok == "," and not one:
                spans.append((begin, at))
                begin = pos
            elif tok == "\n" and stop is None and not text[begin:at].strip():
                begin = pos  # a value on the next line, after `=` or `,`: each blank line read once
            else:
                spans.append((begin, at))
                break
        return [(a + len(text[a:b]) - len(text[a:b].lstrip()), b - len(text[a:b]) + len(text[a:b].rstrip()))
                for a, b in spans]

    def value(self, start: int, end: int, key: bool) -> tuple[int, int] | None:
        """The span of the value given to the field at `start:end`."""
        if key:
            colon = self.index.text.index(":", end)
            found = self.spans(colon + 1, None, one=True)
            return found[0] if found else None
        k = bisect_left(self.eqs, end)
        b = bisect_left(self.breaks, end)
        if k == len(self.eqs) or (b < len(self.breaks) and self.breaks[b] < self.eqs[k]):
            return None  # a statement break before any `=`: not an assignment target
        eq = self.eqs[k]
        if eq not in self.split:
            before = bisect_left(self.breaks, start)
            stmt = self.breaks[before - 1] + 1 if before else 0
            targets, values = self.spans(stmt, eq, one=False), self.spans(eq + 1, None, one=False)
            if targets and values and len(targets) == len(values):
                self.split[eq] = ([a for a, _ in targets], [b for _, b in targets], values)
            else:
                self.split[eq] = None
        split = self.split[eq]
        if split is None:
            return None
        starts, ends, values = split
        at = bisect_right(starts, start) - 1
        return values[at] if at >= 0 and ends[at] >= end else None


def _scan_go_source(out: _Out, rel: str, text: str) -> None:
    if not _GO_HINT_RE.search(text):
        return
    index = CodeIndex(text, go=True)
    statements = _GoStatements(index)
    for m in _GO_FIELD_RE.finditer(text):
        if not index.in_code(m.start()):
            continue
        span = statements.value(m.start(), m.end(), key=m.group(2) == ":")
        if span is None:
            continue
        line = index.line_of(m.start())
        if m.group(1) == "MaxVersion":
            _go_cap(out, rel, line, text[span[0]:span[1]])
        else:
            _go_curves(out, rel, line, index, span)


def _go_cap(out: _Out, rel: str, line: int, value: str) -> None:
    """`0` means no cap; a version at or below TLS 1.2 is one."""
    m = _GO_CAP_RE.fullmatch(value)
    if m is not None:
        version = _GO_VERSIONS[m.group(1)]
        out.hit(KEX_003, rel, line, f"`MaxVersion` set to `{value}` caps TLS at {version}; every hybrid key "
                "exchange (X25519MLKEM768 and the rest) is a TLS 1.3 group, so none is offered.")
        out.protocol(rel, line, "MaxVersion", version=version)


def _go_curves(out: _Out, rel: str, line: int, index: CodeIndex, span: tuple[int, int]) -> None:
    lit = _GO_CURVE_LIT_RE.match(index.text, span[0], span[1])
    if lit is None or index.close.get(lit.end() - 1) != span[1] - 1:
        return  # not a whole `[]tls.CurveID{...}` literal: nil, a variable, a call
    read = _literal_groups(index, lit.end() - 1, _GO_ELEMENT_RE)
    if not read or not read[0]:
        return
    groups, shown = read
    out.groups(rel, line, "CurvePreferences", groups)
    if not any(g.post_quantum for g in groups):
        out.hit(KEX_001, rel, line, _group_evidence("`CurvePreferences`", shown, groups)
                + " Go offers only the groups this list names.")


# ---- Go builds: go.mod, //go:debug and main packages -----------------------------------

_GO_IGNORE_TAG_RE = re.compile(r"(?<![!\w])ignore(?!\w)")
_GO_PACKAGE_RE = re.compile(r"package[ \t]+([A-Za-z_]\w*)")
_GO_MINOR_RE = re.compile(r"1\.(\d+)(?:\.\d+)?")
_GO_PRERELEASE_RE = re.compile(r"1\.\d+(?:\.\d+)?(?:rc|beta)\d+")
#: The version gover.DefaultGoModVersion gives a go.mod with no go line.
_NO_GO_LINE_MINOR = 16


@dataclass(frozen=True)
class _Directive:
    key: str
    value: str
    rel: str
    line: int


@dataclass
class _GoHeader:
    package: str | None = None
    ignored: bool = False
    directives: list[_Directive] = field(default_factory=list)


def _go_header(rel: str, text: str) -> _GoHeader:
    """The comments before a Go file's package clause, as go/build reads them:
    its `//go:debug key=value` directives and whether `//go:build` names
    `ignore`, then the package name. Reading stops at the clause."""
    head = _GoHeader()
    pos, line, in_block = 0, 1, False
    while pos < len(text):
        end = text.find("\n", pos)
        end = len(text) if end < 0 else end
        stripped = text[pos:end].strip()
        if in_block:
            close = stripped.find("*/")
            in_block, stripped = (True, "") if close < 0 else (False, stripped[close + 2:].strip())
        elif stripped.startswith("/*"):
            close = stripped.find("*/", 2)
            in_block, stripped = (True, "") if close < 0 else (False, stripped[close + 2:].strip())
        if stripped.startswith("//go:debug") and stripped[10:11] in (" ", "\t"):
            key, eq, value = stripped[11:].strip().partition("=")
            if eq:
                head.directives.append(_Directive(key.strip(), value.strip(), rel, line))
        elif stripped.startswith("//go:build") and _GO_IGNORE_TAG_RE.search(stripped):
            head.ignored = True
        elif stripped and not stripped.startswith("//"):
            m = _GO_PACKAGE_RE.match(stripped)
            head.package = m.group(1) if m else None
            return head
        pos, line = end + 1, line + 1
    return head


@dataclass
class _GoMod:
    rel: str
    module_line: int = 1
    go_line: tuple[str, int] | None = None  # (version as written, line)
    godebug: list[_Directive] = field(default_factory=list)


def _go_mod(rel: str, text: str) -> _GoMod:
    """The go line and `godebug` settings of a go.mod, one directive a line or a
    factored block, read with the CVE pin table's go.mod word reader."""
    mod = _GoMod(rel)
    block = ""
    for m in _GO_MOD_LINE_RE.finditer(text):
        words = _go_mod_words(m.group())
        if not words:
            continue
        if block:
            if words[0] == ")":
                block = ""
                continue
            verb, args = block, words
        else:
            verb, args = words[0], words[1:]
            if args == ["("]:
                block = verb
                continue
        if verb == "go" and args and mod.go_line is None:
            mod.go_line = (args[0], line_at(text, m.start()))
        elif verb == "module" and not block:
            mod.module_line = line_at(text, m.start())
        elif verb == "godebug":
            for arg in args:
                key, eq, value = arg.partition("=")
                if eq:
                    mod.godebug.append(_Directive(key, value, rel, line_at(text, m.start())))
    return mod


def _go_minor(version: str) -> int | None:
    """The minor a Go version sets GODEBUG defaults by, or None when it sets none:
    the go command reads `1.N` and `1.N.P`, and a pre-release such as `1.23rc1`
    gives no defaults (cmd/go/internal/load `godebugForGoVersion`)."""
    m = _GO_MINOR_RE.fullmatch(version)
    return int(m.group(1)) if m else None


@dataclass(frozen=True)
class _Decider:
    """What set one GODEBUG default of a main package: the file, line and words."""
    rel: str
    line: int
    shown: str


def _decisions(mod: _GoMod, directives: list[_Directive]) -> dict[str, _Decider]:
    """The ML-KEM settings a main package is built with turned off, each with what
    decided it, as cmd/go/internal/load `defaultGODEBUG` computes them: go.mod
    `godebug` lines, then the package's `//go:debug` directives, each later one
    winning; a `default=goX` among them replaces the go line's version; the
    version's old values fill in the rest. Only `tlsmlkem` is taken from the
    version (a go line of 1.24 or 1.25 keeps X25519MLKEM768 on); `tlssecpmlkem=0`
    counts only where it is written."""
    settings: dict[str, tuple[str, _Decider]] = {}
    for d in mod.godebug:
        settings[d.key] = (d.value, _Decider(d.rel, d.line, f"`godebug {d.key}={d.value}`"))
    for d in directives:
        settings[d.key] = (d.value, _Decider(d.rel, d.line, f"`//go:debug {d.key}={d.value}`"))
    if mod.go_line is not None:
        version, line = mod.go_line
        minor, by = _go_minor(version), _Decider(mod.rel, line, f"`go {version}`")
    else:
        minor, by = _NO_GO_LINE_MINOR, _Decider(mod.rel, mod.module_line, "no `go` line, which Go reads as 1.16,")
    default = settings.pop("default", None)
    if default is not None:
        version = default[0][2:] if default[0].startswith("go") else default[0]
        if _GO_MINOR_RE.fullmatch(version) or _GO_PRERELEASE_RE.fullmatch(version):
            minor, by = _go_minor(version), default[1]
    out: dict[str, _Decider] = {}
    for key in _GODEBUG_KEYS:
        if key in settings:
            if settings[key][0] == "0":
                out[key] = settings[key][1]
        elif key == "tlsmlkem" and minor is not None and minor < _GODEBUG_CHANGED[key]:
            out[key] = by
    return out


@dataclass
class _GoBuild:
    """Per directory, what its non-test, non-ignored files say: package main, and
    their `//go:debug` directives, in file-name order."""
    main_dirs: dict[str, list[_Directive]] = field(default_factory=dict)

    def add(self, rel: str, head: _GoHeader) -> None:
        if head.package == "main" and not head.ignored:
            directory = _dir_of(rel)
            self.main_dirs.setdefault(directory, []).extend(head.directives)


def _dir_of(rel: str) -> str:
    """The directory of a POSIX path relative to the root, `` for the root."""
    return rel.rpartition("/")[0]


def _ancestors(directory: str) -> Iterator[str]:
    """`a/b/c`, `a/b`, `a`, then `` (the root)."""
    while directory:
        yield directory
        directory = directory.rpartition("/")[0]
    yield ""


def _scan_go_builds(
    out: _Out, build: _GoBuild, mods: dict[str, _GoMod], mod_dirs: set[str], work_dirs: set[str]
) -> None:
    """KEX-002 for each main package whose module, built on its own, gives it
    `tlsmlkem=0` or `tlssecpmlkem=0`, reported once at what decided it. A package
    with a go.work at or above it is built in workspace mode, where go.work's own
    go and godebug lines decide, and is not judged."""
    by_dir = {_dir_of(rel): mod for rel, mod in mods.items()}
    reported: dict[tuple[str, str, int], list[str]] = {}
    deciders: dict[tuple[str, str, int], _Decider] = {}
    for directory, directives in sorted(build.main_dirs.items()):
        chain = list(_ancestors(directory))
        module_dir = next((d for d in chain if d in mod_dirs), None)
        if module_dir not in by_dir or any(d in work_dirs for d in chain):
            continue  # no module, one whose go.mod was not read, or a workspace
        for key, by in _decisions(by_dir[module_dir], directives).items():
            slot = (key, by.rel, by.line)
            reported.setdefault(slot, []).append(directory or ".")
            deciders[slot] = by
    for (key, rel, line), packages in sorted(reported.items(), key=lambda kv: (kv[0][1], kv[0][2], kv[0][0])):
        shown = ", ".join(f"`{p}`" for p in packages[:3]) + (f" and {len(packages) - 3} more" if len(packages) > 3 else "")
        out.hit(KEX_002, rel, line, f"{deciders[(key, rel, line)].shown} gives the main package {shown} "
                f"the default `{key}=0`, which {_GODEBUG_EFFECT[key]}. Go embeds that default in the binary "
                "(`go version -m` shows it as DefaultGODEBUG).")
        out.protocol(rel, line, "DefaultGODEBUG", godebug=f"{key}=0")


# ---- Rust ----------------------------------------------------------------------------------

_RS_HINT_RE = re.compile(r"kx_groups|default_provider")
_RS_KX_RE = re.compile(r"(?<![\w:])kx_groups\s*(?::(?!:)|=(?!=))\s*(?:vec!\s*|&\s*)?\[")
_RS_RING_CALL_RE = re.compile(r"(?<!\w)ring::default_provider\s*\(")
# What makes `ring` in a file rustls' provider module: its full path, a `use` of
# it in a brace list (read up to 256 characters in), or `use rustls::crypto;`.
_RS_RUSTLS_RING_RE = re.compile(
    r"rustls::crypto::ring(?!\w)"
    r"|\buse\s+(?:::)?rustls::crypto::\{[^{}]{0,256}?(?<![\w:])ring(?![\w:])"
    r"|\buse\s+(?:::)?rustls::crypto\s*;"
)
_RING_GROUPS = tuple(g for g in (tls_group("x25519"), tls_group("secp256r1"), tls_group("secp384r1")) if g)
# Rust test code: a function under `#[test]`, `#[tokio::test]` or any other
# `#[...::test]` attribute (arguments allowed), and an item under
# `#[cfg(test)]`, such as a `mod tests { ... }` block. Module files named
# `tests.rs` or `test.rs` are skipped whole.
_RS_TEST_ATTR_RE = re.compile(
    r"#\[[ \t]*(?:(?:[A-Za-z_]\w*::)*test(?:[ \t]*\([^()\]]*\))?|cfg[ \t]*\([ \t]*test[ \t]*\))[ \t]*\]"
)
_RS_ITEM_OPEN_RE = re.compile(r"[{;]")
_RS_TEST_FILES = frozenset({"tests.rs", "test.rs"})


def _rust_test_spans(index: CodeIndex) -> tuple[list[int], list[int]]:
    """Starts and ends, merged and sorted, of the test code in a Rust file: from
    each test attribute to the `}` closing the item it marks. The item opens at
    the first `{` or `;` in code after the attribute (`;` ends an item with no
    body, such as `mod tests;`). The opening positions are found once per file
    and each attribute looks its item up by bisection, so the file is read once."""
    text = index.text
    attrs = [m for m in _RS_TEST_ATTR_RE.finditer(text) if index.in_code(m.start())]
    if not attrs:
        return [], []
    opens = [m.start() for m in _RS_ITEM_OPEN_RE.finditer(text) if index.in_code(m.start())]
    spans: list[tuple[int, int]] = []
    for m in attrs:
        k = bisect_left(opens, m.end())
        if k < len(opens) and text[opens[k]] == "{":
            close = index.close.get(opens[k])
            if close is not None:
                spans.append((m.start(), close))
    starts: list[int] = []
    ends: list[int] = []
    for a, b in sorted(spans):
        if starts and a <= ends[-1]:
            ends[-1] = max(ends[-1], b)
        else:
            starts.append(a)
            ends.append(b)
    return starts, ends


def _in_spans(spans: tuple[list[int], list[int]], pos: int) -> bool:
    k = bisect_right(spans[0], pos) - 1
    return k >= 0 and pos <= spans[1][k]


def _scan_rust(out: _Out, rel: str, text: str) -> None:
    if not _RS_HINT_RE.search(text):
        return
    index = CodeIndex(text, go=True)  # Rust's comments, strings and brackets, read with Go's rules
    out.scanned.add(rel)
    tests = _rust_test_spans(index)
    for m in _RS_KX_RE.finditer(text):
        if not index.in_code(m.start()) or _in_spans(tests, m.start()):
            continue
        read = _literal_groups(index, m.end() - 1, _RS_ELEMENT_RE)
        if not read or not read[0]:
            continue
        groups, shown = read
        line = index.line_of(m.start())
        out.groups(rel, line, "kx_groups", groups)
        if not any(g.post_quantum for g in groups):
            out.hit(KEX_001, rel, line, _group_evidence("rustls `kx_groups`", shown, groups)
                    + " rustls offers only the groups its provider's `kx_groups` lists.")
    if not any(index.in_code(m.start()) for m in _RS_RUSTLS_RING_RE.finditer(text)):
        return
    for m in _RS_RING_CALL_RE.finditer(text):
        if index.in_code(m.start()) and not _in_spans(tests, m.start()):
            line = index.line_of(m.start())
            out.hit(KEX_001, rel, line, "`ring::default_provider()` gives rustls its ring provider, which offers "
                    "X25519, secp256r1 and secp384r1 and no ML-KEM group (rustls 0.22 through 0.23.48; 0.23.48 "
                    "deprecates it for having no post-quantum algorithms).")
            out.groups(rel, line, "ring::default_provider", _RING_GROUPS, listed=False)


# ---- the scan --------------------------------------------------------------------------------


def _scan_sources(out: _Out, root: Path, files: _Files, go_mods: dict[str, str]) -> None:
    build = _GoBuild()
    for path in files.sources:
        rel = _rel(path, root)
        if TEST_FILE_RE.search(rel) or path.name in _RS_TEST_FILES:
            continue
        text = _read(path, SOURCE_MAX_BYTES)
        if text is None:
            continue
        low = path.name.lower()
        if low.endswith(_PY_EXTS):
            _scan_python(out, path, rel, text)
        elif low.endswith(_JS_EXTS):
            _scan_js(out, rel, text)
        elif low.endswith(_GO_EXTS):
            out.scanned.add(rel)
            build.add(rel, _go_header(rel, text))
            _scan_go_source(out, rel, text)
        else:
            _scan_rust(out, rel, text)
    out.scanned.update(go_mods)
    mods = {rel: _go_mod(rel, text) for rel, text in go_mods.items()}
    mod_dirs = {_dir_of(_rel(path, root)) for path in files.go_mods}
    _scan_go_builds(out, build, mods, mod_dirs, files.go_work_dirs)


def _collect(project_root: Path) -> _Out:
    out = _Out()
    files = _files(project_root)
    _scan_env_files(out, project_root, files)
    go_mods: dict[str, str] = {}
    for path in files.go_mods:
        text = _read(path, CONFIG_MAX_BYTES)
        if text is not None:
            go_mods[_rel(path, project_root)] = text
    if _mcp_project(project_root, go_mods):
        _scan_sources(out, project_root, files, go_mods)
    return out


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report post-quantum key exchange switched off in code, runtime settings or go.mod.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    out = _collect(project_root)
    findings = sorted(out.findings, key=lambda f: (f.file_path, f.line_number or 0, f.rule_id, f.evidence))
    return findings, out.scanned


def crypto_assets(project_root: Path) -> list[CryptoAsset]:
    """The TLS groups, version caps and GODEBUG settings the same reads saw, for the
    CBOM: every literal group list read (reported or not), sorted by path, line, name.
    Each asset's properties keep the order they were written in (a list's
    `tlsGroup` values are its preference order); only the assets are sorted."""
    assets = set(_collect(project_root).assets)
    return sorted(assets, key=lambda a: (a.path, a.line or 0, a.name, a.asset_type, a.properties))


__all__ = ["scan", "crypto_assets", "godebug_off", "node_caps_at_12"]

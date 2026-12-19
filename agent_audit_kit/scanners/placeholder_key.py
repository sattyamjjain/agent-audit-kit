"""AAK-AUTH-PLACEHOLDER-KEY-001: a server key that falls back to a placeholder anyone can read.

A server that reads its key from the environment and falls back to a word such as
`replace-me` when the variable is unset runs with a key printed in its own source, and
an env file copied from an example with the key still at its placeholder does the same.
Whoever reads the source or the example sends that key. Agenta's API fell back to
`replace-me` for `AGENTA_AUTH_KEY` from v0.78.0, its example env files shipped the same
value from v0.49.0, and a request carrying it reset passwords and took over
organizations through the admin routes, until v0.133.2 refused a placeholder at startup
(CVE-2026-155908).

Two arms, one rule:

* Python. An assignment at a module's top level or in a class body (pydantic and
  dataclass settings included), also inside `if`, `try` and `with` blocks there but never
  in a function, whose target name matches AAK-MCP-NOAUTH-DEFAULT's secret-name pattern,
  set to `os.getenv(X) or "<word>"` (every operand before the last an `os.getenv` or
  `os.environ.get` call), or to `os.getenv(X, "<word>")` / `os.environ.get(X, "<word>")`
  with the word second or as `default=`. `getenv` and `environ.get` imported bare count
  too. No MCP word is needed.
* Deploy. In a compose file, each service's `environment` (a `${VAR:-<word>}` counts as
  its fallback, as Compose uses it whenever `VAR` is unset) and each env file a service
  names in `env_file`, its path resolved the same way, relative to the compose file's
  folder, read when it is a file inside the project. An env file named `*.example`,
  `*.sample`, `*.template` or `*.dist` is a template and never read: the Python arm reads
  the code that falls back.

`<word>` is one of `_helpers.PLACEHOLDER_SECRET_WORDS`, compared case-insensitively with
the whole value. A name holding `auth`, `admin`, `master` or `root` is CRITICAL, any
other HIGH; a deploy finding is HIGH at most when no service in its compose file
publishes a port beyond loopback or runs on the host's network.
"""

from __future__ import annotations

import ast
import dataclasses
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    PLACEHOLDER_SECRET_WORDS,
    SOURCE_MAX_BYTES,
    compose_yaml_all,
    kept_dirs,
    make_finding,
    parse_python,
    read_text_capped,
    yaml_fields,
)
from agent_audit_kit.scanners.database_default_creds import Var, _exposure, _shown, resolve
from agent_audit_kit.scanners.mcp_noauth_default import _SECRET_NAME_RE, _env_default

RULE_ID = "AAK-AUTH-PLACEHOLDER-KEY-001"

_PRIVILEGED_RE = re.compile(r"auth|admin|master|root", re.IGNORECASE)
_WORD_RE = re.compile(
    "|".join(re.escape(word) for word in sorted(PLACEHOLDER_SECRET_WORDS, key=len, reverse=True)),
    re.IGNORECASE,
)
_ENV_CALLS = frozenset({"os.getenv", "os.environ.get", "getenv", "environ.get"})
_YAML_SUFFIXES = (".yml", ".yaml")
_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")


def _is_placeholder(value: str) -> bool:
    return value.strip().lower() in PLACEHOLDER_SECRET_WORDS


def _severity(name: str, exposed: bool = True) -> Severity:
    return Severity.CRITICAL if exposed and _PRIVILEGED_RE.search(name) else Severity.HIGH


def _finding(rel: str, evidence: str, line: int, severity: Severity,
             related: list[dict] | None = None) -> Finding:
    finding = make_finding(RULE_ID, rel, evidence, line, related)
    if severity != finding.severity:
        finding = dataclasses.replace(finding, severity=severity)
    return finding


# ---- Python ---------------------------------------------------------------------------


def _dotted(node: ast.expr) -> str | None:
    """`os.environ.get` for that attribute chain; None for a longer chain or another shape."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute) and len(parts) < 3:
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def _env_call(node: ast.expr) -> ast.Call | None:
    return node if isinstance(node, ast.Call) and _dotted(node.func) in _ENV_CALLS else None


def _variable(call: ast.Call) -> str:
    first = call.args[0] if call.args else None
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return f"`{first.value[:120]}`"
    return "the variable it reads"


def _placeholder(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and _is_placeholder(node.value):
        return node.value
    return None


def _fallback(value: ast.expr) -> tuple[str, str] | None:
    """(the placeholder, when the code uses it) for a value that falls back to one."""
    if isinstance(value, ast.BoolOp) and isinstance(value.op, ast.Or) and len(value.values) >= 2:
        word = _placeholder(value.values[-1])
        calls = [_env_call(operand) for operand in value.values[:-1]]
        if word is None or any(call is None for call in calls):
            return None
        names = " or ".join(_variable(call) for call in calls if call is not None)
        verb = "is" if len(calls) == 1 else "are each"
        return word, f"whenever {names} {verb} unset or empty"
    call = _env_call(value)
    if call is not None:
        word = _placeholder(_env_default(call))
        if word is not None:
            return word, f"whenever {_variable(call)} is unset"
    return None


def _targets(stmt: ast.stmt) -> list[tuple[str, ast.expr]]:
    if isinstance(stmt, ast.Assign):
        targets, value = stmt.targets, stmt.value
    elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        targets, value = [stmt.target], stmt.value
    else:
        return []
    out: list[tuple[str, ast.expr]] = []
    for target in targets:
        if isinstance(target, ast.Name):
            out.append((target.id, value))
        elif isinstance(target, ast.Attribute):
            out.append((target.attr, value))
    return out


_BLOCK_FIELDS = ("body", "orelse", "finalbody")


def _assignments(tree: ast.Module) -> Iterator[tuple[str, str, ast.expr, int]]:
    """(name, shown name, value, line) for each assignment at the top level or in a class
    body, through `if`, `try` and `with` blocks there; a function's body is never entered."""
    stack: list[tuple[list[ast.stmt], str]] = [(tree.body, "")]
    while stack:
        body, owner = stack.pop()
        for stmt in body:
            if isinstance(stmt, ast.ClassDef):
                stack.append((stmt.body, f"{owner}{stmt.name}."))
                continue
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if isinstance(stmt, (ast.If, ast.Try, ast.With, ast.AsyncWith)) or type(stmt).__name__ == "TryStar":
                for field in _BLOCK_FIELDS:
                    inner = getattr(stmt, field, None)
                    if inner:
                        stack.append((inner, owner))
                for handler in getattr(stmt, "handlers", ()):
                    stack.append((handler.body, owner))
                continue
            for name, value in _targets(stmt):
                yield name, f"{owner}{name}", value, stmt.lineno


def _python_findings(text: str, path: Path, rel: str) -> list[Finding]:
    try:
        tree = parse_python(text, path)
    except (SyntaxError, ValueError):
        return []
    out: list[Finding] = []
    for name, shown, value, line in _assignments(tree):
        if not _SECRET_NAME_RE.search(name):
            continue
        found = _fallback(value)
        if found is None:
            continue
        word, when = found
        out.append(_finding(
            rel,
            f"`{shown[:120]}` falls back to the placeholder `{word[:40]}` {when}, so the server "
            "runs with a key printed in its own source",
            line, _severity(name),
        ))
    return out


# ---- Compose and env files ------------------------------------------------------------


@dataclass(frozen=True)
class _EnvEntry:
    key: str
    value: str
    line: int


def _env_file_entries(text: str) -> list[_EnvEntry]:
    """Secret-named keys an env file sets to a placeholder, as Compose reads the file:
    `KEY=VALUE` lines, `export ` allowed, `#` lines skipped, a quoted value unquoted,
    an unquoted value cut at ` #`; `${VAR:-x}` in an unquoted or double-quoted value
    counts as `x`."""
    out: list[_EnvEntry] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, eq, value = line.partition("=")
        key = key.strip()
        if not eq or not _SECRET_NAME_RE.search(key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == "'":
            resolved: str | None = value[1:-1]
        else:
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            else:
                value = value.split(" #", 1)[0].rstrip()
            resolved = resolve(value) if "$" in value else value
        if resolved is not None and _is_placeholder(resolved):
            out.append(_EnvEntry(key, resolved, number))
    return out


def _environment_entries(node: Node | None) -> list[tuple[str, Var, int]]:
    """A service's `environment`, list or mapping form, with each entry's line."""
    out: list[tuple[str, Var, int]] = []
    if isinstance(node, SequenceNode):
        for item in node.value:
            if isinstance(item, ScalarNode):
                key, eq, raw = str(item.value).partition("=")
                if eq and key.strip():
                    out.append((key.strip(), Var(raw, resolve(raw)), item.start_mark.line + 1))
    elif isinstance(node, MappingNode):
        for key_node, value in node.value:
            if isinstance(key_node, ScalarNode) and isinstance(value, ScalarNode) and value.value != "":
                raw = str(value.value)
                out.append((str(key_node.value), Var(raw, resolve(raw)), key_node.start_mark.line + 1))
    return out


def _env_file_refs(node: Node | None) -> list[tuple[str, int]]:
    """Each `env_file` path as written, with its line: a string, a list of strings, or a
    list of `{path: ...}` mappings."""
    items = node.value if isinstance(node, SequenceNode) else [node] if node is not None else []
    out: list[tuple[str, int]] = []
    for item in items:
        if isinstance(item, MappingNode):
            item = yaml_fields(item).get("path")
        if isinstance(item, ScalarNode) and item.value:
            out.append((str(item.value), item.start_mark.line + 1))
    return out


@dataclass(frozen=True)
class _Exposure:
    exposed: bool
    words: str


def _file_exposure(services: list[tuple[str, dict[str, Node]]]) -> _Exposure:
    for name, fields in services:
        found = _exposure(fields)
        if found is not None:
            return _Exposure(True, f"service `{name[:80]}` there {found[0]}")
    return _Exposure(False, "no service there publishes a port beyond loopback")


@dataclass(frozen=True)
class _Load:
    entries: list[_EnvEntry]
    service: str
    compose: str
    line: int
    exposure: _Exposure


class _Reader:
    """Reads each env file once per scan and reports it once, however many services or
    compose files load it: from the first loader whose compose file publishes a port, else
    the first, so a file N compose files load costs its entries, never N times them."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.real_root = root.resolve()
        self.cache: dict[Path, tuple[str, list[_EnvEntry]] | None] = {}
        self.read: set[str] = set()
        self.loads: dict[str, _Load] = {}

    def load(self, env_rel: str, entries: list[_EnvEntry], service: str, compose: str, line: int,
             exposure: _Exposure) -> None:
        held = self.loads.get(env_rel)
        if held is None or (exposure.exposed and not held.exposure.exposed):
            self.loads[env_rel] = _Load(entries, service, compose, line, exposure)

    def findings(self) -> list[Finding]:
        out: list[Finding] = []
        for env_rel in sorted(self.loads):
            load = self.loads[env_rel]
            service = load.service[:80]
            for entry in load.entries:
                out.append(_finding(
                    env_rel,
                    f"`{entry.key[:120]}` is `{entry.value[:40]}`, a placeholder anyone can read, and "
                    f"service `{service}` in `{load.compose}` loads this file through `env_file`; "
                    f"{load.exposure.words}",
                    entry.line, _severity(entry.key, load.exposure.exposed),
                    [{"file_path": load.compose, "line_number": load.line, "message": f"service `{service}` loads it"}],
                ))
        return out

    def env_file(self, compose_dir: Path, written: str) -> tuple[str, list[_EnvEntry]] | None:
        """(the file's path from the root, its placeholder entries), or None when the
        path is not decided, is a template, or is not a file inside the project."""
        resolved = resolve(written)
        if resolved is None or not resolved.strip():
            return None
        if resolved.strip().lower().endswith(_TEMPLATE_SUFFIXES):
            return None
        path = Path(os.path.normpath(compose_dir / resolved.strip()))
        if path in self.cache:
            return self.cache[path]
        result = None
        try:
            real = path.resolve()
            real.relative_to(self.real_root)
            rel = path.relative_to(self.root).as_posix()
            if path.is_file():
                result = rel, _env_file_entries(read_text_capped(path, CONFIG_MAX_BYTES, errors="replace"))
                self.read.add(rel)
        except (OSError, ValueError):
            result = None
        self.cache[path] = result
        return result


def _compose_findings(text: str, path: Path, rel: str, reader: _Reader) -> list[Finding]:
    try:
        docs = compose_yaml_all(text, path)
    except yaml.YAMLError:
        return []
    out: list[Finding] = []
    for doc in docs:
        if not isinstance(doc, MappingNode):
            continue
        services_node = yaml_fields(doc).get("services")
        if not isinstance(services_node, MappingNode):
            continue
        services = [
            (str(key.value), yaml_fields(service)) for key, service in services_node.value
            if isinstance(key, ScalarNode) and isinstance(service, MappingNode)
        ]
        exposure = _file_exposure(services)
        for name, fields in services:
            for key, var, line in _environment_entries(fields.get("environment")):
                if var.value is None or not _SECRET_NAME_RE.search(key) or not _is_placeholder(var.value):
                    continue
                out.append(_finding(
                    rel,
                    f"service `{name[:80]}`: {_shown({key: var}, key, var.value)}, a placeholder anyone "
                    f"can read; {exposure.words}",
                    line, _severity(key, exposure.exposed),
                ))
            for written, line in _env_file_refs(fields.get("env_file")):
                read = reader.env_file(path.parent, written)
                if read is not None:
                    reader.load(read[0], read[1], name, rel, line, exposure)
    return out


def _strongest(findings: list[Finding]) -> list[Finding]:
    """One finding per place: `ADMIN_TOKEN = API_TOKEN = ...` keeps the more severe."""
    best: dict[tuple[str, int], Finding] = {}
    for finding in findings:
        key = (finding.file_path, finding.line_number or 0)
        held = best.get(key)
        if held is None or finding.severity > held.severity:
            best[key] = finding
    return sorted(best.values(), key=lambda f: (f.file_path, f.line_number or 0))


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report server keys that fall back to a placeholder anyone can read.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    reader = _Reader(project_root)
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = sorted(kept_dirs(dirpath, dirnames, project_root))
        for name in sorted(filenames):
            lower = name.lower()
            is_python = lower.endswith(".py")
            if not is_python and not lower.endswith(_YAML_SUFFIXES):
                continue
            path = Path(dirpath) / name
            try:
                text = read_text_capped(path, SOURCE_MAX_BYTES if is_python else CONFIG_MAX_BYTES,
                                        errors="replace")
            except OSError:
                continue
            rel = path.relative_to(project_root).as_posix()
            if is_python:
                if _WORD_RE.search(text) is None:
                    continue
                scanned.add(rel)
                findings.extend(_python_findings(text, path, rel))
            elif "services" in text and ("env_file" in text or _WORD_RE.search(text) is not None):
                scanned.add(rel)
                findings.extend(_compose_findings(text, path, rel, reader))
    findings.extend(reader.findings())
    return _strongest(findings), scanned | reader.read

"""Fuzz targets for the code that reads untrusted files.

Each target takes the fuzzer's bytes, hands them to one reader the scanners use
on a scanned project's files, and checks that reader's contract: it returns, or
it raises the parse error its callers already catch (`json.JSONDecodeError`,
`yaml.YAMLError`, `TOMLDecodeError`, `SyntaxError`, `UnicodeDecodeError`). A
file a reader refuses (nested too deep, aliases that expand too far, a key too
long to parse in linear time) raises the `Refused*` subclass of that error and
is recorded against its path by `_helpers.refuse`, which is how `run_scan`
reports it as AAK-INTERNAL-SCANNER-FAIL; a refusal is recorded exactly when one
is raised. Any other exception escaping a reader is a bug: in a scan it takes
the whole scanner down, with its findings on every other file. Where Python
ships the parser a reader wraps, the target also checks the reader against it,
so a wrapper that rejects a file the parser reads, or reads it differently, is
reported too.

This module never imports atheris. `tests/test_fuzz_targets.py` runs every
target over its seed corpus and a few thousand pseudo-random inputs on every
CI leg, and each `fuzz/fuzz_<name>.py` harness hands one target to atheris,
which ClusterFuzzLite runs (`.clusterfuzzlite/`). A target signals a broken
property by raising `PropertyViolation`.
"""

from __future__ import annotations

import ast
import atexit
import errno
import json
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable

import yaml

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners import _helpers, _mcp_dialects, mcp_config

tomllib = _helpers.tomllib

#: The path every parse target records a refusal against. No file of this name
#: is read: the parse helpers take the text and name the path only to refuse it.
INPUT = "fuzz-input"

#: The project files `mcp_config_scan` writes its input to, one per client
#: dialect `mcp_config` reads (`surfaces.mcp_dialect_of` gives each its
#: dialect). The input's first byte picks one; the rest is the file.
MCP_CONFIG_FILES = (
    ".mcp.json",
    ".vscode/settings.json",
    ".zed/settings.json",
    ".amp/settings.json",
    ".claude.json",
    ".codex/config.toml",
    ".continue/config.yaml",
    ".goose/config.yaml",
    ".gemini/settings.json",
    "gemini-extension.json",
    "opencode.json",
    "zcode.json",
    "manifest.json",
    "server.json",
    "bundle.mcpb",
)


class PropertyViolation(AssertionError):
    """A reader broke its contract on the fuzzer's input."""


# ---- Shared helpers --------------------------------------------------------------


def _text(data: bytes) -> str:
    """The input decoded as the scanners decode a file they read with
    `errors="replace"`."""
    return data.decode("utf-8", errors="replace")


_WORK: Path | None = None


def _work_dir() -> Path:
    """A directory for the targets that need a real file, made once per process."""
    global _WORK
    if _WORK is None:
        _WORK = Path(tempfile.mkdtemp(prefix="aak-fuzz-"))
        atexit.register(shutil.rmtree, _WORK, True)
    return _WORK


def _depth(value: object) -> int:
    """How deep `value`'s lists and dicts nest, iteratively (0 for a scalar)."""
    deepest = 0
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        item, level = stack.pop()
        if isinstance(item, dict):
            children: Any = item.values()
        elif isinstance(item, list):
            children = item
        else:
            continue
        deepest = max(deepest, level + 1)
        stack.extend((child, level + 1) for child in children)
    return deepest


_NOT_SPACE_RE = re.compile(r"[^ ]+")


def _line_breaks(text: str) -> int:
    return text.count("\n") + text.count("\r")


def _every_value(pairs: list[tuple[str, Any]]) -> dict[int, Any]:
    """An object with every member kept, a repeated key's earlier values too."""
    return dict(enumerate(value for _key, value in pairs))


def _json_depth(text: str) -> int | None:
    """How deep `json.loads` descends into `text`, or None when it rejects it.

    The depth of the value it returns can be less: a repeated key keeps only its
    last value, so `{"a": [[[]]], "a": 1}` nests 4 deep and reads as 1 deep.
    `loads_json` refuses by the depth the parser descends to (`_json_nesting`),
    as that is what overflows it, so the depth is taken with every member kept.
    """
    ok, value = _reference(lambda: json.loads(text, object_pairs_hook=_every_value))
    return _depth(value) if ok else None


def _tree_depth(tree: ast.AST) -> int:
    """The depth of a syntax tree, the module at 1, iteratively."""
    deepest, stack = 0, [(tree, 1)]
    while stack:
        node, level = stack.pop()
        deepest = max(deepest, level)
        stack.extend((child, level + 1) for child in ast.iter_child_nodes(node))
    return deepest


def _same(left: object, right: object) -> bool:
    """Whether two parsed values are the same. `repr` compares NaN with NaN as
    equal, which `==` does not, and every type a JSON, TOML or YAML parser
    builds has a `repr` that shows its value."""
    return left is right or repr(left) == repr(right)


def _reference(parse: Callable[[], Any]) -> tuple[bool, Any]:
    """`(True, value)` when the stdlib parse returns and `(False, exception)` when
    it raises: the outcome a target compares the reader with. Any exception
    counts as a rejection here, so a fault in the stdlib parser itself is
    reported only where the reader lets it out."""
    try:
        return True, parse()
    except Exception as exc:  # every outcome of the reference is data
        return False, exc


def _check_refusals(refused: dict[str, str], raised_refusal: bool, what: str) -> None:
    """A refusal is recorded against `INPUT` exactly when a `Refused*` error was
    raised, so `run_scan` reports every file a reader did not read and no other."""
    if raised_refusal and list(refused) != [INPUT]:
        raise PropertyViolation(f"{what} raised its refusal but recorded {refused!r}")
    if not raised_refusal and refused:
        raise PropertyViolation(f"{what} recorded a refusal it did not raise: {refused!r}")


# ---- Targets ---------------------------------------------------------------------


def read_text_capped(data: bytes) -> None:
    """`read_bytes_capped` stops at its cap and `read_text_capped` reads what
    `Path.read_text` reads.

    The first byte is the cap for `read_bytes_capped` (0 to 255), the rest the
    file: it returns the bytes when they fit and raises `FileNotRead` with
    `EFBIG` when they do not. `read_text_capped` under the config cap returns
    the text `Path.read_text(encoding="utf-8")` returns, or raises the same
    `UnicodeDecodeError`.
    """
    cap, payload = (data[0], data[1:]) if data else (0, b"")
    path = _work_dir() / "read-text-capped"
    path.write_bytes(payload)
    try:
        got = _helpers.read_bytes_capped(path, cap)
    except _helpers.FileNotRead as exc:
        if exc.errno != errno.EFBIG or len(payload) <= cap:
            raise PropertyViolation(f"{len(payload)} bytes under a cap of {cap} refused: {exc}") from exc
    else:
        if len(payload) > cap or got != payload:
            raise PropertyViolation(f"{len(payload)} bytes under a cap of {cap} read as {len(got)}")
    ok, expected = _reference(lambda: path.read_text(encoding="utf-8"))
    try:
        text = _helpers.read_text_capped(path, _helpers.CONFIG_MAX_BYTES)
    except UnicodeDecodeError:
        if ok:
            raise PropertyViolation("read_text_capped failed to decode what read_text decodes") from None
        return
    if not ok or text != expected:
        raise PropertyViolation("read_text_capped read a text read_text does not")


def loads_json(data: bytes) -> None:
    """`loads_json` reads what `json.loads` reads up to `JSON_MAX_NESTING`
    levels and refuses the rest; it rejects only what `json.loads` rejects.

    Where `json.loads` reads the text, the linear depth count `loads_json`
    refuses by (`_json_nesting`) must equal the depth the parser descends to
    (`_json_depth`).
    """
    text = _text(data)
    ok, expected = _reference(lambda: json.loads(text))
    depth = _json_depth(text)
    if depth is not None and _helpers._json_nesting(text) != depth:
        raise PropertyViolation(f"_json_nesting says {_helpers._json_nesting(text)}, the parser {depth}")
    with _helpers.collecting_refusals() as refused:
        try:
            value = _helpers.loads_json(text, INPUT)
        except _helpers.RefusedJSON:
            _check_refusals(refused, True, "loads_json")
            if depth is not None and depth <= _helpers.JSON_MAX_NESTING:
                raise PropertyViolation("loads_json refused JSON within its nesting limit") from None
            return
        except json.JSONDecodeError:
            _check_refusals(refused, False, "loads_json")
            if ok:
                raise PropertyViolation("loads_json rejected JSON json.loads reads") from None
            return
    _check_refusals(refused, False, "loads_json")
    if _depth(value) > _helpers.JSON_MAX_NESTING:
        raise PropertyViolation(f"loads_json read JSON nested {_depth(value)} deep")
    if ok and not _same(value, expected):
        raise PropertyViolation("loads_json read the text differently from json.loads")


def loads_jsonc(data: bytes) -> None:
    """`strip_jsonc` keeps every offset and line break, and `loads_jsonc` reads
    valid JSON as `json.loads` does and JSONC as `json.loads` reads the text
    `strip_jsonc` leaves.

    Every character `strip_jsonc` removes becomes a space and every line break
    stays, so a finding's line in the raw text is its line in the stripped one.
    """
    text = _text(data)
    try:
        stripped: str | None = _helpers.strip_jsonc(text)
    except json.JSONDecodeError:
        stripped = None
    if stripped is not None and stripped != text:
        if len(stripped) != len(text):
            raise PropertyViolation(f"strip_jsonc changed the length from {len(text)} to {len(stripped)}")
        # Every character left unblanked sits where it sat, and no line break
        # was blanked: then every other character became a space.
        for kept in _NOT_SPACE_RE.finditer(stripped):
            if text[kept.start():kept.end()] != kept.group():
                raise PropertyViolation(f"strip_jsonc moved or changed {kept.group()[:40]!r}")
        if _line_breaks(stripped) != _line_breaks(text):
            raise PropertyViolation("strip_jsonc blanked a line break")
    ok, expected = _reference(lambda: json.loads(text))
    depth = _json_depth(text)
    if not ok and stripped is not None:
        ok, expected = _reference(lambda: json.loads(stripped))
        depth = _json_depth(stripped)
    with _helpers.collecting_refusals() as refused:
        try:
            value = _helpers.loads_jsonc(text, INPUT)
        except _helpers.RefusedJSON:
            _check_refusals(refused, True, "loads_jsonc")
            if depth is not None and depth <= _helpers.JSON_MAX_NESTING:
                raise PropertyViolation("loads_jsonc refused JSONC within its nesting limit") from None
            return
        except json.JSONDecodeError:
            _check_refusals(refused, False, "loads_jsonc")
            if ok:
                raise PropertyViolation("loads_jsonc rejected a text json.loads reads") from None
            return
    _check_refusals(refused, False, "loads_jsonc")
    if ok and not _same(value, expected):
        raise PropertyViolation("loads_jsonc read the text differently from json.loads")


def load_yaml(data: bytes) -> None:
    """`load_yaml` reads what `yaml.safe_load` reads, within its nesting and
    alias bounds, and rejects only what `safe_load` rejects.

    Where `safe_load` cannot convert a scalar (a date of month 13, `!!bool
    maybe`) it raises an error that is no `YAMLError`, and `load_yaml` reads
    the scalar's text instead, so only a `YAMLError` from `safe_load` says the
    text is no YAML.
    """
    text = _text(data)
    ok, expected = _reference(lambda: yaml.safe_load(text))
    with _helpers.collecting_refusals() as refused:
        try:
            value = _helpers.load_yaml(text, INPUT)
        except _helpers.RefusedYAML:
            _check_refusals(refused, True, "load_yaml")
            return
        except yaml.YAMLError:
            _check_refusals(refused, False, "load_yaml")
            if ok:
                raise PropertyViolation("load_yaml rejected YAML yaml.safe_load reads") from None
            return
    _check_refusals(refused, False, "load_yaml")
    if ok and not _same(value, expected):
        raise PropertyViolation("load_yaml read the text differently from yaml.safe_load")
    if not ok and isinstance(expected, yaml.YAMLError):
        raise PropertyViolation(f"load_yaml read YAML yaml.safe_load rejects: {expected}")


def loads_toml(data: bytes) -> None:
    """`loads_toml` reads what `tomllib.loads` reads, refuses a key of too many
    dotted parts or a value Python cannot convert, and rejects only what
    `tomllib.loads` rejects."""
    text = _text(data)
    ok, expected = _reference(lambda: tomllib.loads(text))
    with _helpers.collecting_refusals() as refused:
        try:
            value = _helpers.loads_toml(text, INPUT)
        except _helpers.RefusedTOML:
            _check_refusals(refused, True, "loads_toml")
            return
        except tomllib.TOMLDecodeError:
            _check_refusals(refused, False, "loads_toml")
            if ok:
                raise PropertyViolation("loads_toml rejected TOML tomllib reads") from None
            return
    _check_refusals(refused, False, "loads_toml")
    if not ok or not _same(value, expected):
        raise PropertyViolation("loads_toml read the text differently from tomllib")


def parse_python(data: bytes) -> None:
    """`parse_python` returns a module, or raises `SyntaxError`, a refusal
    (`RefusedSource`) among them; and the screen's bound is never below the
    depth of a tree the parser builds.

    The source is the text a scanner reads with `errors="replace"`; an
    odd-length input is handed over as bytes, as `startup_hooks` hands it, so
    the encoding declaration is read too. Before 3.11 a source the screen
    (`_nesting_bound`) passes reaches a parser that can overflow the C stack,
    so a bound below the real depth is a crash on those versions; it is
    checked on every version, since the screen is plain Python.
    """
    source: str | bytes = data if len(data) % 2 else _text(data)
    with _helpers.collecting_refusals() as refused:
        try:
            tree = _helpers.parse_python(source, INPUT)
        except _helpers.RefusedSource:
            _check_refusals(refused, True, "parse_python")
            return
        except SyntaxError:
            _check_refusals(refused, False, "parse_python")
            return
    _check_refusals(refused, False, "parse_python")
    if not isinstance(tree, ast.Module):
        raise PropertyViolation(f"parse_python returned {type(tree).__name__}")
    if isinstance(source, str):
        bound, depth = _helpers._nesting_bound(source), _tree_depth(tree)
        if bound < depth:
            raise PropertyViolation(f"the screen's bound {bound} is below the tree's depth {depth}")


def mcp_servers(data: bytes) -> None:
    """The readers that take a parsed config apart never raise on any value.

    `mcp_server_maps` and `iter_mcp_servers` give only object maps under the
    keys a client reads and only object servers from them; every client
    dialect's `server_maps` reads any parsed value; and `iter_hook_handlers`
    gives `(event, handler)` pairs whose `hook_command` is a string. A JSON value
    stands in for what any of the parsers gives: a reader that assumes a shape
    (a dict where a list sits, a string where a number does) raises here.
    """
    text = _text(data)
    try:
        value = _helpers.loads_jsonc(text, INPUT)
    except json.JSONDecodeError:
        return
    zcode_keys = (_helpers.ZCODE_SERVER_KEY,)
    for name, keys in ((".mcp.json", _helpers.MCP_SERVER_KEYS), ("zcode.json", zcode_keys)):
        maps = _helpers.mcp_server_maps(value, Path(name))
        if any(key not in keys or not isinstance(servers, dict) for key, servers in maps):
            raise PropertyViolation(f"mcp_server_maps gave {[key for key, _ in maps]} for {name}")
    holders = [servers for _key, servers in _helpers.mcp_server_maps(value)]
    for name, server in _helpers.iter_mcp_servers(value):
        if not isinstance(name, str) or not isinstance(server, dict):
            raise PropertyViolation(f"iter_mcp_servers gave {type(name).__name__}, {type(server).__name__}")
        if not any(holder.get(name) is server for holder in holders):
            raise PropertyViolation(f"iter_mcp_servers gave server {name!r} from no map")
    for dialect in sorted(_mcp_dialects._READERS):
        _mcp_dialects.server_maps(value, Path(INPUT), dialect, text)
    hooks = value.get("hooks") if isinstance(value, dict) else value
    for event, handler in _helpers.iter_hook_handlers(hooks):
        if not isinstance(event, str) or not isinstance(handler, dict):
            raise PropertyViolation(f"iter_hook_handlers gave {type(event).__name__}, {type(handler).__name__}")
        if not isinstance(_helpers.hook_command(handler), str):
            raise PropertyViolation("hook_command returned a non-string")


def mcp_config_scan(data: bytes) -> None:
    """The MCP config scanner reads one client config end to end and never raises.

    The first byte picks the file from `MCP_CONFIG_FILES` (every dialect
    `mcp_config` reads, the zipped `.mcpb` bundle among them); the rest is
    written there in an otherwise empty project, and `mcp_config.scan` runs on
    it as `run_scan` runs it, collecting refusals. It returns its findings and
    the files it read, every one of them on that file, and refuses that file or
    none.
    """
    rel = MCP_CONFIG_FILES[data[0] % len(MCP_CONFIG_FILES)] if data else MCP_CONFIG_FILES[0]
    root = _work_dir() / "project"
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data[1:])
    try:
        with _helpers.collecting_refusals() as refused:
            findings, files = mcp_config.scan(root)
    finally:
        path.unlink()
    if not isinstance(findings, list) or not all(isinstance(f, Finding) for f in findings):
        raise PropertyViolation("mcp_config.scan returned something other than a list of findings")
    if not files <= {rel}:
        raise PropertyViolation(f"mcp_config.scan read {sorted(files)} in a project holding only {rel}")
    strays = sorted({f.file_path for f in findings} - {rel})
    if strays:
        raise PropertyViolation(f"mcp_config.scan reported on {strays} in a project holding only {rel}")
    if any(Path(key) != path for key in refused):
        raise PropertyViolation(f"mcp_config.scan refused {sorted(refused)} in a project holding only {rel}")


#: Every target by name: `fuzz/fuzz_<name>.py` hands it to atheris and
#: `fuzz/corpus/<name>/` holds its seeds.
TARGETS: dict[str, Callable[[bytes], None]] = {
    "read_text_capped": read_text_capped,
    "loads_json": loads_json,
    "loads_jsonc": loads_jsonc,
    "load_yaml": load_yaml,
    "loads_toml": loads_toml,
    "parse_python": parse_python,
    "mcp_servers": mcp_servers,
    "mcp_config_scan": mcp_config_scan,
}

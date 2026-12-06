"""Paths leave a scan in POSIX form on every OS, and the package reads text as UTF-8.

On Windows, `str(path.relative_to(root))` is `.claude\\settings.json`. 191
scanner sites built a finding's path or a scanned-file name that way, so on
Windows the path never equalled the `/` spellings the rules and `discover`
compare it with, `--ignore-paths` never matched it, SARIF wrote it as its
artifact URI, and one file read by two scanners was counted twice. Each site now
writes `.relative_to(root).as_posix()`, which on POSIX is the same text, and
`engine.run_scan` rewrites any backslash left in a reported path on Windows.

Text the package reads or writes names its encoding: Windows' default is the
ANSI code page, which reads a UTF-8 config with a non-ASCII character as
mojibake. The CI legs run the tests with `PYTHONUTF8=1`, which would hide a
read that forgot; these checks are static, so they hold on every leg.

What only a real Windows run shows is in `tests/test_engine.py`
(`test_windows_paths_are_posix_in_findings`, Windows leg only).
"""

from __future__ import annotations

import ast
import io
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

import pytest

from agent_audit_kit import engine
from agent_audit_kit.cli import _replace_unencodable_output
from agent_audit_kit.engine import ScannerRegistration, reset_registry, run_scan
from agent_audit_kit.scanners._helpers import make_finding

REPO = Path(__file__).resolve().parent.parent
PACKAGE = REPO / "agent_audit_kit"


def _package_calls() -> list[tuple[str, ast.Call]]:
    found = []
    for path in sorted(PACKAGE.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        rel = path.relative_to(REPO).as_posix()
        found += [(rel, node) for node in ast.walk(tree) if isinstance(node, ast.Call)]
    return found


def _is_str_of_relative_to(node: ast.Call) -> bool:
    return (
        isinstance(node.func, ast.Name) and node.func.id == "str" and len(node.args) == 1
        and isinstance(node.args[0], ast.Call) and isinstance(node.args[0].func, ast.Attribute)
        and node.args[0].func.attr == "relative_to"
    )


def test_no_relative_path_is_turned_into_text_the_native_way() -> None:
    sites = [f"{rel}:{node.lineno}" for rel, node in _package_calls() if _is_str_of_relative_to(node)]
    assert sites == [], f"write `.relative_to(root).as_posix()` instead: {sites}"


def test_the_check_sees_the_native_form() -> None:
    node = ast.parse("str(path.relative_to(project_root))").body[0].value  # type: ignore[attr-defined]
    assert _is_str_of_relative_to(node)
    node = ast.parse("path.relative_to(project_root).as_posix()").body[0].value  # type: ignore[attr-defined]
    assert not _is_str_of_relative_to(node)


def test_as_posix_is_the_native_text_on_posix_and_slashes_on_windows() -> None:
    """Why the rewrite changed no output on Linux or macOS and fixes Windows."""
    posix = PurePosixPath("/proj/.claude/settings.json").relative_to("/proj")
    assert posix.as_posix() == str(posix) == ".claude/settings.json"
    windows = PureWindowsPath(r"C:\proj\.claude\settings.json").relative_to(r"C:\proj")
    assert str(windows) == r".claude\settings.json"
    assert windows.as_posix() == ".claude/settings.json"


def _text_io_without_encoding(node: ast.Call) -> bool:
    """A text-mode `open(...)`, `.read_text(...)`, `.write_text(...)` or `.open(mode)`
    that names no encoding. A bare `.open()` is not read: the package calls one on
    objects that are not files (`taint_analysis`'s scope stack). Nor is `.open(x)`
    whose first argument is not a string literal: that is `ZipFile.open(member)`
    (`_mcp_dialects` streams a bundle's manifest that way, bytes only), not
    `Path.open(mode)`, whose mode the package always writes as a literal."""
    keywords = {k.arg for k in node.keywords}
    if "encoding" in keywords:
        return False
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "read_text":
        return not node.args
    if isinstance(func, ast.Attribute) and func.attr == "write_text":
        return len(node.args) < 2
    if isinstance(func, ast.Name) and func.id == "open":
        mode = node.args[1] if len(node.args) > 1 else next(
            (k.value for k in node.keywords if k.arg == "mode"), None
        )
        if len(node.args) > 3:
            return False
    elif isinstance(func, ast.Attribute) and func.attr == "open" and not (
        isinstance(func.value, ast.Name) and func.value.id in {"os", "io", "tarfile", "zipfile", "gzip"}
    ):
        mode = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "mode"), None)
        if mode is None:
            return False
        if node.args and not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)):
            return False
    else:
        return False
    if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and "b" in mode.value:
        return False
    return True


def test_the_package_names_the_encoding_of_every_text_file_it_opens() -> None:
    sites = [f"{rel}:{node.lineno}" for rel, node in _package_calls() if _text_io_without_encoding(node)]
    assert sites == [], f"name an encoding (encoding='utf-8'): {sites}"


@pytest.mark.parametrize("source, flagged", [
    ("path.read_text()", True),
    ("path.read_text(encoding='utf-8')", False),
    ("path.write_text(text)", True),
    ("path.write_text(text, encoding='utf-8')", False),
    ("open(name)", True),
    ("open(name, 'w')", True),
    ("open(name, 'rb')", False),
    ("open(name, encoding='utf-8')", False),
    ("path.open('w')", True),
    ("path.open('rb')", False),
    ("os.open(name, flags)", False),
    ("scopes.open()", False),
])
def test_the_encoding_check_reads_each_spelling(source: str, flagged: bool) -> None:
    node = ast.parse(source).body[0].value  # type: ignore[attr-defined]
    assert _text_io_without_encoding(node) is flagged


@pytest.fixture
def windows_paths(monkeypatch: pytest.MonkeyPatch) -> Any:
    """`run_scan` as it runs on Windows, with one scanner that reports native paths."""
    reset_registry()
    monkeypatch.setattr(engine, "_BACKSLASH_PATHS", True)

    def install(findings: list[Any], files: set[str]) -> None:
        def scan(**_kwargs: object) -> tuple[list[Any], set[str]]:
            return findings, files
        registry = [ScannerRegistration("Windows-shaped", scan, ["ignore_paths"])]
        monkeypatch.setattr(engine, "_REGISTRY", {False: registry, True: registry})

    yield install
    reset_registry()


def test_on_windows_a_findings_path_and_its_related_locations_are_posix(tmp_path: Path, windows_paths: Any) -> None:
    finding = make_finding(
        "AAK-MCP-006", ".cursor\\mcp.json", "Server 'x' command: server.exe", line_number=3,
        related_locations=[{"file_path": "tools\\server.exe", "line_number": None, "message": "the program"}],
    )
    windows_paths([finding], {".cursor\\mcp.json", ".cursor/mcp.json"})
    result = run_scan(tmp_path)
    assert [f.file_path for f in result.findings] == [".cursor/mcp.json"]
    assert result.findings[0].related_locations[0]["file_path"] == "tools/server.exe"
    assert result.files_scanned == 1, "two spellings of one file are one file"


def test_on_windows_ignore_paths_written_with_backslashes_match(tmp_path: Path, windows_paths: Any) -> None:
    kept = make_finding("AAK-MCP-006", ".mcp.json", "Server 'a' command: a.exe")
    ignored = make_finding("AAK-MCP-006", "tests\\fixtures\\.mcp.json", "Server 'b' command: b.exe")
    windows_paths([kept, ignored], {".mcp.json", "tests\\fixtures\\.mcp.json"})
    result = run_scan(tmp_path, ignore_paths=["tests\\fixtures"])
    assert [f.file_path for f in result.findings] == [".mcp.json"]


def test_on_posix_a_backslash_is_part_of_the_file_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A POSIX file may be called `a\\b.json`; it is reported as it is called."""
    reset_registry()
    monkeypatch.setattr(engine, "_BACKSLASH_PATHS", False)
    finding = make_finding("AAK-MCP-006", "a\\b.json", "Server 'x' command: x")

    def scan(**_kwargs: object) -> tuple[list[Any], set[str]]:
        return [finding], {"a\\b.json"}

    registry = [ScannerRegistration("POSIX", scan, [])]
    monkeypatch.setattr(engine, "_REGISTRY", {False: registry, True: registry})
    try:
        assert [f.file_path for f in run_scan(tmp_path).findings] == ["a\\b.json"]
    finally:
        reset_registry()


def test_the_flag_follows_the_platform_separator() -> None:
    assert engine._BACKSLASH_PATHS is (os.sep == "\\")


class _Stream(io.TextIOWrapper):
    """A stdout opened the way Windows opens one sent to a pipe: cp1252, strict."""

    def __init__(self, encoding: str) -> None:
        super().__init__(io.BytesIO(), encoding=encoding, errors="strict")


@pytest.mark.parametrize("encoding, written", [("cp1252", b"? CRITICAL"), ("utf-8", "\U0001F534 CRITICAL".encode())])
def test_output_a_stream_cannot_encode_is_replaced(
    monkeypatch: pytest.MonkeyPatch, encoding: str, written: bytes
) -> None:
    out, err = _Stream(encoding), _Stream(encoding)
    monkeypatch.setattr("sys.stdout", out)
    monkeypatch.setattr("sys.stderr", err)
    _replace_unencodable_output()
    for stream in (out, err):
        stream.write("\U0001F534 CRITICAL")
        stream.flush()
        assert stream.buffer.getvalue() == written  # type: ignore[attr-defined]


def test_a_stream_without_reconfigure_is_left_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    """Click's test runner, and anything else that swaps in a plain object."""
    plain = io.StringIO()
    monkeypatch.setattr("sys.stdout", plain)
    monkeypatch.setattr("sys.stderr", plain)
    _replace_unencodable_output()
    print("\U0001F534", file=plain)
    assert plain.getvalue() == "\U0001F534\n"

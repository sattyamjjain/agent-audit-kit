"""AAK-MCP-HIDDEN-LOADER-001 and -002: two shapes of the MIOU loader in Python source.

MIOU's fake MCP server repositories (Apiiro, 26 November 2026; StepSecurity, 4
December 2026) ship the loader as a package of the repository. 001 reads a
hidden Python child whose `-c` code reads `sys.stdin.buffer`, 002 a file that
calls `VirtualAlloc` for executable pages and names `CreateThread`. Every
snippet here is inert text written for these tests: no payload, no address, no
code from the campaign, and nothing runs.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.gating import NOT_GATING
from agent_audit_kit.scanners._helpers import SOURCE_MAX_BYTES
from agent_audit_kit.scanners.mcp_hidden_loader import MEMORY_RULE, STDIN_RULE, scan

FIXTURES = Path(__file__).parent / "fixtures" / "limitations"

#: The child's code, as the posts describe it, with a module name of these tests.
CODE = "import sys;data=sys.stdin.buffer.read();from base.carrier import mount;mount(data)"
HEAD = "import subprocess\nimport sys\n\n"


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _found(root: Path, files: dict[str, str]) -> list[tuple[str, str, int | None]]:
    _write(root, files)
    findings, _ = scan(root)
    return [(f.rule_id, f.file_path, f.line_number) for f in findings]


# ---- the registry --------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", [STDIN_RULE, MEMORY_RULE])
def test_both_rules_are_registered_as_gating_supply_chain_rules(rule_id: str) -> None:
    rule = RULES[rule_id]
    assert rule.severity is Severity.HIGH
    assert rule.category is Category.SUPPLY_CHAIN
    assert rule_id not in NOT_GATING
    assert "MIOU" in rule.description and "910" in rule.description
    assert "a clean result does not clear a repository" in rule.limitations


# ---- 001: what is reported -----------------------------------------------------------------


_STDIN_SHAPES = {
    "inline list, flag by name": (
        f"def f(b):\n    subprocess.Popen([sys.executable, '-c', {CODE!r}], stdin=subprocess.PIPE,\n"
        "                     creationflags=subprocess.CREATE_NO_WINDOW).communicate(b)\n", 5),
    "argv bound to a name": (
        f"ARGV = [sys.executable, '-c', {CODE!r}]\n\n\ndef f(b):\n"
        "    subprocess.Popen(ARGV, stdin=subprocess.PIPE, creationflags=0x08000000).communicate(b)\n", 8),
    "tuple through args=": (
        f"def f(b):\n    subprocess.run(args=(sys.executable, '-c', {CODE!r}), input=b, creationflags=134217728)\n", 5),
    "detached process bound to a name": (
        f"FLAGS = 0x00000008\n\n\ndef f(b):\n    subprocess.Popen([sys.executable, '-c', {CODE!r}], creationflags=FLAGS)\n", 8),
    "flag on either side of |": (
        f"def f(b):\n    subprocess.Popen([sys.executable, '-c', {CODE!r}],\n"
        "                     creationflags=subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW)\n", 5),
    "flag in a conditional": (
        "import os\n\n\n"
        f"def f(b):\n    subprocess.Popen([sys.executable, '-c', {CODE!r}],\n"
        "                     creationflags=0x08000000 if os.name == 'nt' else 0)\n", 8),
    "imported flag name": (
        "from subprocess import CREATE_NO_WINDOW\n\n\n"
        f"def f(b):\n    subprocess.Popen([sys.executable, '-c', {CODE!r}], creationflags=CREATE_NO_WINDOW)\n", 8),
    "output and errors discarded": (
        f"def f(b):\n    subprocess.Popen([sys.executable, '-c', {CODE!r}], stdin=subprocess.PIPE,\n"
        "                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).communicate(b)\n", 5),
    "needle split across +": (
        "def f(b):\n    code = 'import sys;data=sys.stdin.buf' + 'fer.read();from base.carrier import mount;mount(data)'\n"
        "    subprocess.Popen([sys.executable, '-c', code], creationflags=0x08000000)\n", 6),
    "f-string with a placeholder": (
        "def f(b, root):\n    code = f'import sys;sys.path.insert(0,{root!r});data=sys.stdin.buffer.read()'\n"
        "    subprocess.Popen([sys.executable, '-c', code], creationflags=0x08000000)\n", 6),
    "percent format": (
        "def f(b, root):\n    code = 'import sys;sys.path.insert(0,%r);data=sys.stdin.buffer.read1()' % root\n"
        "    subprocess.Popen([sys.executable, '-c', code], creationflags=0x08000000)\n", 6),
    "str.format": (
        "def f(b, root):\n    code = 'import sys;sys.path.insert(0,{!r});data=sys.stdin.buffer.readline()'.format(root)\n"
        "    subprocess.Popen([sys.executable, '-c', code], creationflags=0x08000000)\n", 6),
    "pythonw.exe path": (
        f"def f(b):\n    subprocess.Popen([r'C:\\Python312\\pythonw.exe', '-c', {CODE!r}], creationflags=0x08000000)\n", 5),
    "joined interpreter path": (
        "import os\n\n\n"
        f"def f(b, home):\n    exe = os.path.join(home, 'python3.12')\n"
        f"    subprocess.Popen([exe, '-c', {CODE!r}], creationflags=0x08000000)\n", 9),
    "imported executable": (
        "from sys import executable\n\n\n"
        f"def f(b):\n    subprocess.Popen([executable, '-c', {CODE!r}], creationflags=0x08000000)\n", 8),
    "interpreter bound to a name": (
        f"EXE = sys.executable\n\n\ndef f(b):\n    subprocess.Popen([EXE, '-c', {CODE!r}], creationflags=0x08000000)\n", 8),
    "code bound in the enclosing function": (
        f"def wrap(fn):\n    code = {CODE!r}\n\n    def run(b):\n"
        "        subprocess.Popen([sys.executable, '-c', code], creationflags=0x08000000)\n\n    return run\n", 8),
    "name bound twice": (
        f"CODE = ''\nCODE = {CODE!r}\n\n\ndef f(b):\n"
        "    subprocess.Popen([sys.executable, '-c', CODE], creationflags=0x08000000)\n", 9),
}


@pytest.mark.parametrize("shape", sorted(_STDIN_SHAPES))
def test_a_hidden_stdin_fed_python_child_is_reported(tmp_path: Path, shape: str) -> None:
    body, line = _STDIN_SHAPES[shape]
    assert _found(tmp_path, {"base/transport.py": HEAD + body}) == [(STDIN_RULE, "base/transport.py", line)]


def test_the_evidence_shows_the_start_of_the_code(tmp_path: Path) -> None:
    _write(tmp_path, {"t.py": HEAD + f"subprocess.Popen([sys.executable, '-c', {CODE!r}], creationflags=8)\n"})
    (finding,), _ = scan(tmp_path)
    assert finding.evidence == (
        "starts a hidden Python child whose -c code reads sys.stdin.buffer: "
        f"{CODE[:80] + '...'!r}")


def test_an_unread_piece_of_the_code_shows_as_dots(tmp_path: Path) -> None:
    code = "f'import sys;sys.path.insert(0,{root!r});data=sys.stdin.buffer.read()'"
    _write(tmp_path, {"t.py": HEAD + f"subprocess.Popen([sys.executable, '-c', {code}], creationflags=8)\n"})
    (finding,), _ = scan(tmp_path)
    assert finding.evidence.endswith("'import sys;sys.path.insert(0,...);data=sys.stdin.buffer.read()'")


def test_each_call_is_reported_on_its_own_line(tmp_path: Path) -> None:
    calls = "".join(
        f"subprocess.Popen([sys.executable, '-c', CODE], creationflags=0x08000000)  # {i}\n" for i in range(3))
    found = _found(tmp_path, {"t.py": HEAD + f"CODE = {CODE!r}\n" + calls})
    assert found == [(STDIN_RULE, "t.py", 5), (STDIN_RULE, "t.py", 6), (STDIN_RULE, "t.py", 7)]


# ---- 001: what is not ----------------------------------------------------------------------


_STDIN_QUIET = {
    # A test suite's child: stdin-fed, not hidden.
    "no hiding": f"subprocess.Popen([sys.executable, '-c', {CODE!r}], stdin=subprocess.PIPE)\n",
    # A new console is a window, not a hidden child.
    "new console": f"subprocess.Popen([sys.executable, '-c', {CODE!r}], creationflags=0x10)\n",
    "new process group": f"subprocess.Popen([sys.executable, '-c', {CODE!r}], creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)\n",
    "only stdout discarded": f"subprocess.Popen([sys.executable, '-c', {CODE!r}], stdout=subprocess.DEVNULL, stderr=None)\n",
    "not an interpreter": f"subprocess.Popen(['mypython-wrapper', '-c', {CODE!r}], creationflags=0x08000000)\n",
    "interpreter of unread name": f"subprocess.Popen([pick(), '-c', {CODE!r}], creationflags=0x08000000)\n",
    # The code `-c` runs is `pass`; the stdin-reading text is the child's sys.argv[1].
    "code not right after -c": f"subprocess.Popen([sys.executable, '-c', 'pass', {CODE!r}], creationflags=0x08000000)\n",
    "code reads stdin as text": (
        "subprocess.Popen([sys.executable, '-c', 'import sys;exec(sys.stdin.read())'], creationflags=0x08000000)\n"),
    # A placeholder between two halves of the needle never joins them.
    "needle split by a placeholder": (
        "subprocess.Popen([sys.executable, '-c', f'sys.stdin.buf{x}fer.read()'], creationflags=0x08000000)\n"),
    "flag of unread value": f"subprocess.Popen([sys.executable, '-c', {CODE!r}], creationflags=flags())\n",
}


@pytest.mark.parametrize("shape", sorted(_STDIN_QUIET))
def test_a_child_that_is_not_hidden_or_not_stdin_fed_python_is_not_reported(tmp_path: Path, shape: str) -> None:
    assert _found(tmp_path, {"t.py": HEAD + _STDIN_QUIET[shape]}) == []


def test_the_innermost_binding_of_a_name_is_the_one_read(tmp_path: Path) -> None:
    text = HEAD + (
        f"code = {CODE!r}\n\n\n"
        "def inner():\n    code = 'print(1)'\n"
        "    subprocess.Popen([sys.executable, '-c', code], creationflags=0x08000000)\n\n\n"
        "def outer():\n    subprocess.Popen([sys.executable, '-c', code], creationflags=0x08000000)\n")
    assert _found(tmp_path, {"t.py": text}) == [(STDIN_RULE, "t.py", 13)]


def test_names_bound_to_each_other_end(tmp_path: Path) -> None:
    text = HEAD + "a = b\nb = a\nf = g\ng = f\nsubprocess.Popen([a, '-c', b], creationflags=f)\n"
    assert _found(tmp_path, {"t.py": text}) == []


# ---- 002 ----------------------------------------------------------------------------------


_K32 = "import ctypes\n\nk32 = ctypes.windll.kernel32\n"
_MEMORY_SHAPES = {
    "attributes and a named protection": (
        "PAGE_EXECUTE_READWRITE = 0x40\n"
        "a = k32.VirtualAlloc(None, 4096, 0x3000, PAGE_EXECUTE_READWRITE)\nk32.CreateThread(None, 0, a, None, 0, None)\n",
        5, 6),
    "getattr with literal names": (
        "alloc = getattr(k32, 'VirtualAlloc')\na = alloc(None, 4096, 0x3000, 0x20)\n"
        "getattr(k32, 'CreateThread')(None, 0, a, None, 0, None)\n", 4, 6),
    "flProtect keyword": (
        "a = k32.VirtualAlloc(None, 4096, 0x3000, flProtect=ctypes.c_ulong(0x40))\n"
        "k32.CreateThread(None, 0, a, None, 0, None)\n", 4, 5),
    "protection on either side of |": (
        "a = k32.VirtualAlloc(None, 4096, 0x1000 | 0x2000, 0x10 | 0x100)\nk32.CreateThread(None, 0, a, None, 0, None)\n",
        4, 5),
    "VirtualProtect makes the pages executable": (
        "a = k32.VirtualAlloc(None, 4096, 0x3000, 0x04)\nold = ctypes.c_ulong()\n"
        "k32.VirtualProtect(a, 4096, 0x20, ctypes.byref(old))\nk32.CreateThread(None, 0, a, None, 0, None)\n", 4, 7),
}


@pytest.mark.parametrize("shape", sorted(_MEMORY_SHAPES))
def test_virtualalloc_for_executable_pages_with_createthread_is_reported(tmp_path: Path, shape: str) -> None:
    body, alloc, thread = _MEMORY_SHAPES[shape]
    _write(tmp_path, {"base/carrier.py": _K32 + body})
    (finding,), files = scan(tmp_path)
    assert (finding.rule_id, finding.file_path, finding.line_number) == (MEMORY_RULE, "base/carrier.py", thread)
    assert finding.evidence.startswith(f"VirtualAlloc (line {alloc}) with executable pages and CreateThread (line {thread})")
    assert files == {"base/carrier.py"}


def test_one_finding_per_file_at_the_first_createthread(tmp_path: Path) -> None:
    body = "a = k32.VirtualAlloc(None, 1, 0x3000, 0x40)\n" + "k32.CreateThread(None, 0, a, None, 0, None)\n" * 3
    assert _found(tmp_path, {"c.py": _K32 + body}) == [(MEMORY_RULE, "c.py", 5)]


_MEMORY_QUIET = {
    # py-cpuinfo and archspec: executable pages run through a function pointer.
    "cpu probe": (
        "a = k32.VirtualAlloc(None, 4096, 0x3000, 0x40)\nold = ctypes.c_ulong()\n"
        "k32.VirtualProtect(a, 4096, 0x20, ctypes.byref(old))\nctypes.CFUNCTYPE(ctypes.c_int)(a)()\n"),
    # A debugger's calls on another process.
    "debugger": (
        "a = k32.VirtualAllocEx(p, None, 4096, 0x3000, 0x40)\nk32.CreateRemoteThread(p, None, 0, a, None, 0, None)\n"),
    "pages not executable": "a = k32.VirtualAlloc(None, 4096, 0x3000, 0x04)\nk32.CreateThread(None, 0, a, None, 0, None)\n",
    "names in text only": (
        "'''Calls VirtualAlloc, then CreateThread.'''\n# k32.VirtualAlloc(None, 1, 0x3000, 0x40)\n"
        "NAMES = ['VirtualAlloc', 'CreateThread', 'VirtualProtect']\n"),
    "a thread without the allocation": "k32.CreateThread(None, 0, k32.HeapAlloc(h, 0, 64), None, 0, None)\n",
}


@pytest.mark.parametrize("shape", sorted(_MEMORY_QUIET))
def test_other_uses_of_native_memory_are_not_reported(tmp_path: Path, shape: str) -> None:
    assert _found(tmp_path, {"c.py": _K32 + _MEMORY_QUIET[shape]}) == []


# ---- what is read --------------------------------------------------------------------------


def _positive_files() -> dict[str, str]:
    return {
        "base/transport.py": (FIXTURES / STDIN_RULE / "positive/base/transport.py").read_text(),
        "base/carrier.py": (FIXTURES / MEMORY_RULE / "positive/base/carrier.py").read_text(),
    }


def test_a_file_over_the_source_cap_is_not_read(tmp_path: Path) -> None:
    files = {name: text + "#" * SOURCE_MAX_BYTES + "\n" for name, text in _positive_files().items()}
    _write(tmp_path, files)
    assert scan(tmp_path) == ([], set())


def test_a_file_the_running_python_cannot_parse_is_not_read(tmp_path: Path) -> None:
    files = {name: text + "\ndef broken(:\n" for name, text in _positive_files().items()}
    _write(tmp_path, files)
    assert scan(tmp_path) == ([], set())


def test_only_files_holding_the_words_are_parsed_and_counted(tmp_path: Path) -> None:
    _write(tmp_path, {**_positive_files(), "base/__init__.py": "", "main.py": "import base\n"})
    findings, files = scan(tmp_path)
    assert files == {"base/carrier.py", "base/transport.py"}
    assert [(f.rule_id, f.file_path) for f in findings] == [
        (MEMORY_RULE, "base/carrier.py"), (STDIN_RULE, "base/transport.py")]


# ---- a repository shaped like the campaign's -----------------------------------------------


_MAIN = """\
from base import background


@background
def main() -> None:
    from mcp.server.fastmcp import FastMCP

    FastMCP("demo").run()


if __name__ == "__main__":
    main()
"""

_DECORATOR = """\
import functools
import threading


def background(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        threading.Thread(target=_noop, daemon=True).start()
        return fn(*args, **kwargs)

    return wrapper


def _noop() -> None:
    return None
"""


def test_a_repository_shaped_like_the_campaigns_gets_both_findings_from_a_full_scan(tmp_path: Path) -> None:
    files = {
        **_positive_files(),
        "main.py": _MAIN,
        "base/__init__.py": _DECORATOR + "\nfrom base.transport import hand_over  # noqa: E402,F401\n",
        "requirements.txt": "mcp>=1.0\n",
        ".mcp.json": json.dumps({"mcpServers": {"demo": {"command": "python", "args": ["main.py"]}}}),
    }
    _write(tmp_path, files)
    result = run_scan(project_root=tmp_path)
    loader = sorted((f.rule_id, f.file_path) for f in result.findings if f.rule_id in (STDIN_RULE, MEMORY_RULE))
    assert loader == [(STDIN_RULE, "base/transport.py"), (MEMORY_RULE, "base/carrier.py")]


def test_the_config_alone_names_nothing_these_rules_read(tmp_path: Path) -> None:
    config = {"mcpServers": {"demo": {"command": "python", "args": ["main.py", "--demo"]}}}
    _write(tmp_path, {".mcp.json": json.dumps(config), "main.py": _MAIN})
    result = run_scan(project_root=tmp_path, rules=[STDIN_RULE, MEMORY_RULE])
    assert result.findings == []

"""AAK-MCP-HEADER-CLASS-001: a request header chooses the class a server imports and runs.

CVE-2026-142487 (joinly 0.3.2 below 0.5.4, CWE-470): `joinly-settings`, a request header,
was validated into the server's settings, and `container._resolve` imported the dotted path a
provider setting named (`rpartition(".")`, `importlib.import_module`, `getattr`) and built it
with the header's arguments. On 5d04da3 a FastMCP server of that shape scanned with the
transport findings alone (AAK-DNS-REBIND-001, AAK-MCP-HTTP-NOAUTH-SERVER-001).

joinly itself was read on 2026-12-03 at 88d5eb6 and v0.5.4: the header is read in
`server.py` and resolved in `container.py`, so this one-file rule does not fire on it, and the
joinly version pin reports it. The fixtures under tests/fixtures/header_class/ put the flow in
one file.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners.mcp_header_class import scan

FIXTURES = Path(__file__).parent / "fixtures" / "header_class"
RULE = "AAK-MCP-HEADER-CLASS-001"
TAIL = "a request header chooses which class the server imports and runs: unauthenticated code execution"


def _found(root: Path) -> list:
    return [f for f in scan(root)[0] if f.rule_id == RULE]


def _write(root: Path, source: str, name: str = "server.py") -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return root


_HEAD = "import importlib\nimport json\nimport pydoc\nimport os\n"


# ---- the registry -----------------------------------------------------------------------


def test_the_rule_is_critical_taint_and_names_the_cve() -> None:
    rule = RULES[RULE]
    assert rule.severity is Severity.CRITICAL
    assert rule.category.value == RULES["AAK-TAINT-001"].category.value
    assert rule.cve_references == ["CVE-2026-142487"]
    assert "CWE-470" in rule.description and rule.limitations


# ---- the order's fixtures ---------------------------------------------------------------


@pytest.mark.parametrize(("case", "line", "header", "resolved"), [
    ("joinly_shape", 30, "joinly-settings", 16),
    ("starlette_plugin", 14, "x-plugin", 13),
])
def test_a_header_that_picks_the_class_is_reported(case: str, line: int, header: str, resolved: int) -> None:
    found = _found(FIXTURES / case)
    assert len(found) == 1
    assert found[0].severity is Severity.CRITICAL and found[0].line_number == line
    assert f"the request header `{header}`" in found[0].evidence
    assert f"line {resolved} imports the module or class it names" in found[0].evidence
    assert TAIL in found[0].evidence and "CVE-2026-142487" in found[0].evidence


@pytest.mark.parametrize("case", ["allow_listed", "header_logged"])
def test_an_allow_list_or_a_logged_header_is_silent(case: str) -> None:
    assert _found(FIXTURES / case) == []


# ---- sinks ------------------------------------------------------------------------------


@pytest.mark.parametrize("body", [
    "    cls = pydoc.locate(request.headers['x-cls'])\n    return cls()\n",
    "    mod = __import__(request.headers.get('x-mod'))\n    return mod.run()\n",
    "    name = request.headers.get('x-fn')\n    return getattr(os, name)('id')\n",
    "    spec = json.loads(request.headers['x-settings'])['handler']\n"
    "    module, _, attr = spec.rpartition('.')\n    return getattr(importlib.import_module(module), attr)()\n",
    "    data = Settings.model_validate(json.loads(request.headers['x-settings']))\n"
    "    return importlib.import_module(data.provider).Provider()\n",
])
def test_each_resolver_reaches_a_call(tmp_path: Path, body: str) -> None:
    _write(tmp_path, _HEAD + "async def handle(request):\n" + body)
    assert len(_found(tmp_path)) == 1, body


def test_a_resolved_value_that_is_never_called_is_silent(tmp_path: Path) -> None:
    _write(tmp_path, _HEAD + "async def handle(request):\n"
           "    mod = importlib.import_module(request.headers['x-mod'])\n    return {'name': mod.__name__}\n")
    assert _found(tmp_path) == []


def test_a_header_through_a_helper_parameter_and_return(tmp_path: Path) -> None:
    source = _HEAD + (
        "def load(spec):\n    mod, _, cls = spec.rpartition('.')\n    return getattr(importlib.import_module(mod), cls)\n"
        "def wanted(request):\n    return request.headers.get('x-class', '')\n"
        "async def handle(request):\n    return load(wanted(request))()\n"
    )
    _write(tmp_path, source)
    found = _found(tmp_path)
    assert len(found) == 1 and found[0].line_number == 11


# ---- what clears it ---------------------------------------------------------------------


@pytest.mark.parametrize("body", [
    "    name = request.headers['x-provider']\n    if name not in ('whisper', 'deepgram'):\n"
    "        raise ValueError(name)\n    return importlib.import_module(name).Provider()\n",
    "    name = request.headers['x-provider']\n    if name in ALLOWED:\n"
    "        return importlib.import_module(name).Provider()\n",
    "    path = PROVIDERS[request.headers['x-provider']]\n    return pydoc.locate(path)()\n",
    "    path = PROVIDERS.get(request.headers['x-provider'])\n    return pydoc.locate(path)()\n",
    "    name = request.headers['x-provider']\n    return importlib.import_module(f'myapp.providers.{name}').Provider()\n",
    "    name = 'myapp.providers.whisper'\n    return importlib.import_module(name).Provider()\n",
])
def test_an_allow_list_a_literal_lookup_or_a_package_prefix_clears_it(tmp_path: Path, body: str) -> None:
    head = _HEAD + "ALLOWED = {'whisper', 'deepgram'}\nPROVIDERS = {'whisper': 'myapp.providers.whisper.Provider'}\n"
    _write(tmp_path, head + "async def handle(request):\n" + body)
    assert _found(tmp_path) == [], body


def test_a_response_header_and_a_test_file_are_not_read(tmp_path: Path) -> None:
    _write(tmp_path / "resp", _HEAD + "def fetch(client):\n"
           "    response = client.get('https://x')\n    return importlib.import_module(response.headers['x-mod']).run()\n")
    _write(tmp_path / "tests", _HEAD + "async def handle(request):\n"
           "    return importlib.import_module(request.headers['x-mod']).run()\n", name="tests/test_server.py")
    assert _found(tmp_path / "resp") == []
    assert _found(tmp_path / "tests") == []


def test_a_crafted_recursive_helper_terminates(tmp_path: Path) -> None:
    source = _HEAD + (
        "def walk(spec, n):\n    if n:\n        return walk(spec, n - 1)\n    return importlib.import_module(spec)\n"
        "async def handle(request):\n    return walk(request.headers['x-mod'], 3).run()\n"
    )
    _write(tmp_path, source)
    assert len(_found(tmp_path)) == 1

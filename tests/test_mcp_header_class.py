"""AAK-MCP-HEADER-CLASS-001: a request header chooses the class a server imports and runs.

CVE-2026-142487 (joinly 0.3.2 below 0.5.4, CWE-470): `joinly-settings`, a request header,
was validated into the server's settings, and `container._resolve` imported the dotted path a
provider setting named (`rpartition(".")`, `importlib.import_module`, `getattr`) and built it
with the header's arguments. On 5d04da3 a FastMCP server of that shape scanned with the
transport findings alone (AAK-DNS-REBIND-001, AAK-MCP-HTTP-NOAUTH-SERVER-001).

joinly itself was read on 2026-12-03 at 88d5eb6 and v0.5.4: the header is read in
`server.py`, put in a ContextVar by `settings.set_settings`, read back by
`SessionContainer.__init__` into `self._settings`, and resolved in `container.py`. The
one-file rule did not fire on it; the project pass does (server.py line 48, container.py
lines 41 and 172) and stays silent on v0.5.4, whose `_resolve` builds the module name from the
literal package its callers pass. tests/fixtures/header_class/split_settings*/ are that flow,
written fresh; the other fixtures put it in one file.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_header_class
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


# ---- across files -----------------------------------------------------------------------


def _project(root: Path, files: dict[str, str]) -> Path:
    for name, source in files.items():
        _write(root, source, name)
    return root


_SERVER = (
    "import json\n"
    "from app import container\n"
    "\n"
    "async def handle(request):\n"
    "    settings = json.loads(request.headers['x-settings'])\n"
    "    name = settings['provider']\n"
    "    provider = container.resolve(name)\n"
    "    return provider()\n"
)
_CONTAINER = (
    "import importlib\n"
    "\n"
    "def resolve(spec):\n"
    "    module_name, _, class_name = spec.rpartition('.')\n"
    "    module = importlib.import_module(module_name)\n"
    "    return getattr(module, class_name)\n"
)


def test_a_header_resolved_in_another_file_is_reported_once_naming_both(tmp_path: Path) -> None:
    found = _found(_project(tmp_path, {"app/server.py": _SERVER, "app/container.py": _CONTAINER}))
    assert len(found) == 1
    assert found[0].file_path == "app/server.py" and found[0].line_number == 8
    assert found[0].evidence.startswith(
        "line 5 reads the request header `x-settings`, `app/container.py` line 5 imports the module or "
        "class it names, and line 8 calls it: " + TAIL)
    assert [(r["file_path"], r["line_number"]) for r in found[0].related_locations] == [("app/container.py", 5)]


def test_a_class_built_in_the_other_file_is_placed_on_the_header_read(tmp_path: Path) -> None:
    container = _CONTAINER + "\ndef build(spec, args):\n    cls = resolve(spec)\n    return cls(**args)\n"
    server = _SERVER.replace("    provider = container.resolve(name)\n    return provider()\n",
                             "    return container.build(name, settings['args'])\n")
    found = _found(_project(tmp_path, {"app/server.py": server, "app/container.py": container}))
    assert len(found) == 1 and found[0].line_number == 5
    assert "`app/container.py` line 5 imports the module or class it names, and `app/container.py` line 10 calls it" \
        in found[0].evidence
    assert [(r["file_path"], r["line_number"]) for r in found[0].related_locations] == [
        ("app/container.py", 5), ("app/container.py", 10)]


@pytest.mark.parametrize("server_import", [
    "from .container import resolve\n",
    "from . import container\n",
    "from app.container import resolve\n",
    "import app.container as container\n",
])
def test_relative_and_package_imports_are_followed(tmp_path: Path, server_import: str) -> None:
    server = _SERVER.replace("from app import container\n", server_import)
    if "import resolve" in server_import:
        server = server.replace("container.resolve(name)", "resolve(name)")
    assert len(_found(_project(tmp_path, {"app/server.py": server, "app/container.py": _CONTAINER}))) == 1


def test_a_relative_import_counts_up_from_its_package(tmp_path: Path) -> None:
    """`...shared.container` from app/api/v1/ is app/shared/container.py, which no absolute
    reading of `shared.container` from there finds."""
    server = _SERVER.replace("from app import container\n", "from ...shared.container import resolve\n")
    server = server.replace("container.resolve(name)", "resolve(name)")
    files = {"app/api/v1/server.py": server, "app/shared/container.py": _CONTAINER}
    found = _found(_project(tmp_path, files))
    assert len(found) == 1 and "`app/shared/container.py` line 5 imports" in found[0].evidence


@pytest.mark.parametrize(("depth", "fires"), [(4, True), (5, False)])
def test_reexports_are_followed_four_deep(tmp_path: Path, depth: int, fires: bool) -> None:
    """server imports from p0, p0 re-exports from p1, ...: `depth` re-exports, then the def."""
    assert mcp_header_class._REEXPORTS == 4
    server = "from p0 import resolve\n\nasync def handle(request):\n    return resolve(request.headers['x'])()\n"
    files = {"server.py": server, f"p{depth}.py": "import importlib\n\ndef resolve(spec):\n"
             "    return importlib.import_module(spec)\n"}
    files.update({f"p{i}.py": f"from p{i + 1} import resolve\n" for i in range(depth)})
    assert len(_found(_project(tmp_path, files))) == (1 if fires else 0)


def test_an_init_reexport_is_followed(tmp_path: Path) -> None:
    server = _SERVER.replace("from app import container\n", "from app import resolve\n")
    server = server.replace("container.resolve(name)", "resolve(name)")
    files = {"app/__init__.py": "from .container import resolve\n", "app/server.py": server, "app/container.py": _CONTAINER}
    assert len(_found(_project(tmp_path, files))) == 1


_SPLIT = ("    module_name, _, class_name = spec.rpartition('.')\n"
          "    module = importlib.import_module(module_name)\n"
          "    return getattr(module, class_name)\n")


@pytest.mark.parametrize("resolver", [
    "PROVIDERS = {'whisper': 'app.providers.whisper.Whisper'}\n\n"
    "def resolve(spec):\n    if spec not in PROVIDERS:\n        raise ValueError(spec)\n" + _SPLIT,
    "PROVIDERS = {'whisper': 'app.providers.whisper.Whisper'}\n\n"
    "def resolve(spec):\n    spec = PROVIDERS[spec]\n" + _SPLIT,
    "def resolve(spec):\n    module_name = f'app.providers.{spec}'\n"
    "    return getattr(importlib.import_module(module_name), 'Provider')\n",
])
def test_a_check_in_the_resolvers_file_clears_it(tmp_path: Path, resolver: str) -> None:
    container = "import importlib\n\n" + resolver
    assert _found(_project(tmp_path, {"app/server.py": _SERVER, "app/container.py": container})) == [], resolver


def _chain(root: Path, hops: int) -> Path:
    """server.py calls m1.f, which calls m2.f, ... m{hops}.f, which resolves its argument."""
    files = {"server.py": "import m1\n\nasync def handle(request):\n    return m1.f(request.headers['x'])()\n",
             f"m{hops}.py": "import importlib\n\ndef f(spec):\n    return importlib.import_module(spec)\n"}
    for i in range(1, hops):
        files[f"m{i}.py"] = f"import m{i + 1}\n\ndef f(spec):\n    return m{i + 1}.f(spec)\n"
    return _project(root, files)


def test_a_chain_is_followed_two_files_and_no_further(tmp_path: Path) -> None:
    assert mcp_header_class._HOPS == 2
    assert len(_found(_chain(tmp_path / "one", 1))) == 1
    two = _found(_chain(tmp_path / "two", 2))
    assert len(two) == 1 and "`m2.py` line 4 imports" in two[0].evidence
    assert _found(_chain(tmp_path / "three", 3)) == []


def test_an_import_cycle_terminates(tmp_path: Path) -> None:
    files = {
        "server.py": "from a import f\n\nasync def handle(request):\n    return f(request.headers['x'], 3)()\n",
        "a.py": "import importlib\nimport b\n\ndef f(spec, n):\n    if n:\n        return b.g(spec, n - 1)\n"
                "    return importlib.import_module(spec)\n",
        "b.py": "import a\n\ndef g(spec, n):\n    return a.f(spec, n)\n",
    }
    found = _found(_project(tmp_path, files))
    assert len(found) == 1 and "`a.py` line 7 imports" in found[0].evidence


def test_each_header_reading_file_gets_its_own_finding(tmp_path: Path) -> None:
    """The resolver's reading is shared between the two callers; each still gets its finding."""
    container = _CONTAINER + "\ndef build(spec):\n    return resolve(spec)()\n"
    server = "from app import container\n\nasync def handle(request):\n    return container.build(request.headers['x'])\n"
    files = {"app/a.py": server, "app/b.py": server, "app/container.py": container}
    found = _found(_project(tmp_path, files))
    assert sorted((f.file_path, f.line_number) for f in found) == [("app/a.py", 4), ("app/b.py", 4)]


def test_nothing_outside_the_project_tree_is_followed(tmp_path: Path) -> None:
    server = "from plug.loader import load\n\nasync def handle(request):\n    return load(request.headers['x'])()\n"
    loader = "import importlib\n\ndef load(spec):\n    return importlib.import_module(spec)\n"
    site = ".venv/lib/python3.12/site-packages/"
    venv = _project(tmp_path / "venv", {"server.py": server, site + "plug/loader.py": loader,
                                        site + "server.py": server, site + "plug/__init__.py": ""})
    assert _found(venv) == []
    assert len(_found(_project(tmp_path / "local", {"server.py": server, "plug/loader.py": loader}))) == 1


def test_a_star_import_is_not_followed(tmp_path: Path) -> None:
    server = "from loader import *\n\nasync def handle(request):\n    return load(request.headers['x'])()\n"
    loader = "import importlib\n\ndef load(spec):\n    return importlib.import_module(spec)\n"
    assert _found(_project(tmp_path, {"server.py": server, "loader.py": loader})) == []


# ---- through state ----------------------------------------------------------------------


def test_the_joinly_split_shape_is_reported_and_its_fix_is_not() -> None:
    found = _found(FIXTURES / "split_settings")
    assert len(found) == 1
    assert found[0].file_path == "meet/server.py" and found[0].line_number == 19
    assert "`meet/container.py` line 12 imports the module or class it names, and `meet/container.py` line 21" \
        in found[0].evidence
    assert _found(FIXTURES / "split_settings_fixed") == []


def test_state_is_needed_for_the_split_shape() -> None:
    """Without a second pass the container, read first, never sees what the server stored."""
    passes = mcp_header_class._PASSES
    assert passes == 3
    try:
        mcp_header_class._PASSES = 1
        assert _found(FIXTURES / "split_settings") == []
    finally:
        mcp_header_class._PASSES = passes


def test_a_global_set_in_one_file_and_resolved_in_another(tmp_path: Path) -> None:
    registry = ("import importlib\n\nCURRENT = None\n\ndef remember(spec):\n    global CURRENT\n    CURRENT = spec\n"
                "\ndef build():\n    return importlib.import_module(CURRENT).Plugin()\n")
    server = ("from registry import build, remember\n\nasync def handle(request):\n"
              "    remember(request.headers['x-plugin'])\n    return build()\n")
    found = _found(_project(tmp_path, {"server.py": server, "registry.py": registry}))
    assert len(found) == 1 and found[0].line_number == 4


def test_an_attribute_set_in_init_and_resolved_in_a_method(tmp_path: Path) -> None:
    source = _HEAD + (
        "class Runner:\n    def __init__(self, spec):\n        self.spec = spec\n"
        "    def run(self):\n        return importlib.import_module(self.spec).Plugin()\n"
        "async def handle(request):\n    return Runner(request.headers['x-plugin']).run()\n"
    )
    _write(tmp_path, source)
    assert len(_found(tmp_path)) == 1


# ---- what a value carries ---------------------------------------------------------------


@pytest.mark.parametrize(("body", "fires"), [
    ("    try:\n        name = request.headers['x-mod']\n    except KeyError:\n        name = None\n"
     "    return importlib.import_module(name).run()\n", True),
    ("    merged = {}\n    merged['provider'] = request.headers['x-mod']\n"
     "    return importlib.import_module(merged['provider']).run()\n", True),
    ("    mod = f'myapp.plugins.{request.headers[\"x-mod\"]}'\n    return importlib.import_module(mod).run()\n", False),
    ("    return load(request.headers['x-mod'], 'myapp.plugins').run()\n", False),
    ("    return load(request.headers['x-mod'], request.headers['x-base']).run()\n", True),
    # A dict literal's items are read apart as stored ones are.
    ("    chosen = {'plugin': 'myapp.plugins.default', 'caller': request.headers['x-caller']}\n"
     "    return importlib.import_module(chosen['plugin']).run()\n", False),
    ("    chosen = {'plugin': request.headers['x-mod'], 'caller': 'me'}\n"
     "    return importlib.import_module(chosen.get('plugin')).run()\n", True),
    ("    chosen = {'plugin': 'myapp.plugins.default', **json.loads(request.headers['x-settings'])}\n"
     "    return importlib.import_module(chosen['plugin']).run()\n", True),
    # A container bound anew holds none of the items stored into the one it replaced...
    ("    chosen = {}\n    chosen['plugin'] = request.headers['x-mod']\n    chosen = {}\n"
     "    return importlib.import_module(chosen['plugin']).run()\n", False),
    # ...and every item of one built from a header carries it.
    ("    chosen = {}\n    chosen['plugin'] = 'myapp.plugins.default'\n"
     "    chosen = json.loads(request.headers['x-settings'])\n"
     "    return importlib.import_module(chosen['plugin']).run()\n", True),
])
def test_carried_values(tmp_path: Path, body: str, fires: bool) -> None:
    helper = "def load(name, base):\n    return importlib.import_module(f'{base}.{name}')\n"
    _write(tmp_path, _HEAD + helper + "async def handle(request):\n" + body)
    assert len(_found(tmp_path)) == (1 if fires else 0), body


def test_a_parameter_is_not_the_module_name_it_shadows(tmp_path: Path) -> None:
    """`spec` holds a header at module level; `load`'s own `spec` is whatever its callers pass."""
    source = _HEAD + (
        "spec = None\n"
        "def remember(value):\n    global spec\n    spec = value\n"
        "def load(spec):\n    return importlib.import_module(spec).Plugin()\n"
        "async def handle(request):\n    remember(request.headers['x-plugin'])\n    return load('myapp.plugins.fixed')\n"
    )
    _write(tmp_path, source)
    assert _found(tmp_path) == []


def test_a_method_is_read_whatever_other_method_shares_its_name(tmp_path: Path) -> None:
    source = _HEAD + (
        "class Plain:\n    def run(self):\n        return 1\n"
        "class Plugin:\n    def __init__(self, req):\n        self.spec = req.headers['x-plugin']\n"
        "    def run(self):\n        return importlib.import_module(self.spec).Plugin()\n"
    )
    _write(tmp_path, source)
    found = _found(tmp_path)
    assert len(found) == 1 and found[0].line_number == 12


def test_three_passes_carry_state_through_two_stores(tmp_path: Path) -> None:
    """The second pass reads the ContextVar into `self.spec` only after `run` has read it
    empty; the third reads it filled. Two passes stay silent, which pins the bound."""
    files = {
        "server.py": "from state import remember\nfrom worker import Worker\n\nasync def handle(request):\n"
                     "    remember(request.headers['x-plugin'])\n    return Worker()\n",
        "state.py": "from contextvars import ContextVar\n\nCUR = ContextVar('c')\n\ndef remember(value):\n"
                    "    CUR.set(value)\n\ndef current():\n    return CUR.get()\n",
        "worker.py": "import importlib\nfrom state import current\n\nclass Worker:\n    def run(self):\n"
                     "        return importlib.import_module(self.spec).Plugin()\n\n    def setup(self):\n"
                     "        self.spec = current()\n",
    }
    root = _project(tmp_path, files)
    found = _found(root)
    assert len(found) == 1 and found[0].file_path == "server.py" and found[0].line_number == 5
    passes = mcp_header_class._PASSES
    try:
        mcp_header_class._PASSES = 2
        assert _found(root) == []
    finally:
        mcp_header_class._PASSES = passes


# ---- each kind of state, beside what must clear it --------------------------------------


@pytest.mark.parametrize(("case", "place"), [
    ("item_store", ("server.py", 9)),
    ("item_store_other_key", None),        # the header sits under another key than the one imported
    ("contextvar", ("server.py", 8)),
    ("contextvar_allow_listed", None),     # the resolver checks a literal allow-list first
    ("contextvar_dict_lookup", None),      # the resolver maps the name through a literal dict
    ("global_allow_listed", None),         # a global holds the header; the builder refuses others
    ("self_attr", ("server.py", 11)),
    ("self_attr_constant", None),          # the attribute imported holds a constant
    ("self_attr_config", None),            # it comes from the environment and the app's config
    ("two_contextvars", None),             # a cell is its module's, not every `settings`'s
    ("two_classes", None),                 # an attribute is its class's, not every `self.spec`'s
])
def test_state_pairs(case: str, place: tuple[str, int] | None) -> None:
    found = _found(FIXTURES / "state" / case)
    assert [(f.file_path, f.line_number) for f in found] == ([place] if place else []), case


def test_literal_keys_are_read_apart_up_to_the_cap(tmp_path: Path) -> None:
    """Past `_KEYS_PER_CONTAINER` literal keys a store counts for the whole container."""
    cap = mcp_header_class._KEYS_PER_CONTAINER
    assert cap == 16

    def source(keys: int) -> str:
        fills = "".join(f"    chosen['k{i}'] = 'v'\n" for i in range(keys))
        return _HEAD + ("async def handle(request):\n    chosen = {}\n    chosen['plugin'] = 'myapp.plugins.default'\n"
                        + fills + "    chosen['caller'] = request.headers['x-caller']\n"
                        "    return importlib.import_module(chosen['plugin']).Plugin()\n")

    _write(tmp_path / "under", source(cap - 2))
    _write(tmp_path / "over", source(cap - 1))
    assert _found(tmp_path / "under") == []
    assert len(_found(tmp_path / "over")) == 1

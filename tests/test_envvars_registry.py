"""`agent_audit_kit.envvars` lists every environment variable the package reads.

`_registry_walk` reads each module's syntax tree (so a variable named in a
docstring or a comment does not count) and works out the name of every read of
the environment: `os.environ.get(N)`, `os.getenv(N)`, `os.environ[N]`, `N in
os.environ`, through a local holding the environment or an `env`/`environ`
parameter typed `Mapping[str, str]`, with N a literal, a constant, a loop over a
tuple of those, a config entry's default, or the argument of a helper that
passes its parameter on (`surfaces._env(env, "APPDATA")`). A read whose name
cannot be worked out, or that a config chooses, needs a `DYNAMIC_READS` row.
"""

from __future__ import annotations

import textwrap
from collections.abc import Iterable
from pathlib import Path

import pytest

from _registry_walk import ENVIRON, Site, Walker, package_sources
from agent_audit_kit import envvars

REPO = Path(__file__).resolve().parent.parent


def problems(
    sites: list[Site],
    env_vars: Iterable[envvars.EnvVar] = envvars.ENV_VARS,
    dynamic: Iterable[envvars.DynamicRead] = envvars.DYNAMIC_READS,
) -> list[str]:
    """Every way `sites` and the registry disagree, as messages naming what to change."""
    rows = {var.name.casefold(): var for var in env_vars}
    dynamic_rows = {(d.module, d.function): d for d in dynamic}
    found: list[str] = []
    readers: dict[str, set[str]] = {}
    for site in sites:
        where = f"{site.module}:{site.line} ({site.function})"
        if (not site.resolved or site.configurable) and (site.module, site.function) not in dynamic_rows:
            found.append(
                f"{where} reads a variable whose name the code does not fix: add a DynamicRead row to "
                "agent_audit_kit/envvars.py saying where the name comes from"
            )
        for name in site.names:
            readers.setdefault(name.casefold(), set()).add(site.module)
            if name.casefold() not in rows:
                found.append(f"{where} reads {name}: add an EnvVar row to agent_audit_kit/envvars.py")
    used_dynamic = {(s.module, s.function) for s in sites if not s.resolved or s.configurable}
    for key, row in dynamic_rows.items():
        if key not in used_dynamic:
            found.append(f"DynamicRead {key} matches no read the code makes any more: remove it")
        for name in row.names:
            readers.setdefault(name.casefold(), set()).add(row.module)
            if name.casefold() not in rows:
                found.append(f"DynamicRead {key} names {name}, which has no EnvVar row")
    for folded, row in rows.items():
        actual = sorted(readers.get(folded, set()))
        if actual != sorted(row.read_by):
            found.append(f"EnvVar {row.name}: read_by is {sorted(row.read_by)}, the code reads it in {actual}")
    return found


def _sites(sources: dict[str, str]) -> list[Site]:
    return Walker(sources, ENVIRON).sites()


@pytest.fixture(scope="module")
def package_sites() -> list[Site]:
    return _sites(package_sources(REPO))


def test_every_variable_the_package_reads_is_registered(package_sites: list[Site]) -> None:
    assert problems(package_sites) == []


def test_the_walk_sees_the_reads_it_must(package_sites: list[Site]) -> None:
    # One of each shape the package uses today: if the walk stopped seeing one,
    # the registry test would pass while checking less.
    names = {(s.module, n) for s in package_sites for n in s.names}
    assert ("agent_audit_kit.commands.update", "GH_TOKEN") in names  # loop over a literal tuple
    assert ("agent_audit_kit.gate.settings", "AAK_GUARD_DISABLE") in names  # helper + module constant
    assert ("agent_audit_kit.surfaces", "XDG_CONFIG_HOME") in names  # helper over a Mapping parameter
    assert ("agent_audit_kit.discovery", "SOURCE_DATE_EPOCH") in names  # Mapping parameter
    assert ("agent_audit_kit.pq_probe", "https_proxy") in names  # comprehension over a module tuple
    assert ("agent_audit_kit.integrations.sinks.jira", "JIRA_API_TOKEN") in names  # helper in another module
    assert ("agent_audit_kit.feeds", "AAK_NVD_KEYWORD") in names  # module level
    assert ("agent_audit_kit.paths", "AAK_HOME") in names  # read at call time, the one place it is
    assert any(s.function == "npm_cache_dir" and not s.resolved for s in package_sites)  # whole environment


def test_registry_rows_are_unique_and_sorted() -> None:
    folded = [var.name.casefold() for var in envvars.ENV_VARS]
    assert len(folded) == len(set(folded))
    assert folded == sorted(folded)
    for var in envvars.ENV_VARS:
        assert var.purpose.endswith("."), var.name
        assert list(var.read_by) == sorted(var.read_by), var.name
        assert "|" not in var.purpose, var.name  # a table cell
    for read in envvars.DYNAMIC_READS:
        assert list(read.names) == sorted(read.names, key=str.casefold), read
        assert read.how.endswith(".") and "|" not in read.how, read


def test_the_live_passthrough_row_names_every_variable_passed() -> None:
    from agent_audit_kit.live import inventory

    row = next(d for d in envvars.DYNAMIC_READS if d.function == "stdio_env")
    for name in (*inventory.BASE_ENV_NAMES, *inventory.WINDOWS_ENV_NAMES):
        assert f"`{name}`" in row.how, name


def test_get_compares_without_case() -> None:
    assert envvars.get("https_proxy").name == "HTTPS_PROXY"
    with pytest.raises(KeyError):
        envvars.get("AAK_NO_SUCH_VARIABLE")


_SHAPES = {
    "literal get": ('import os\nX = os.environ.get("AAK_NEW_ONE")\n', {"AAK_NEW_ONE"}),
    "getenv": ('import os\ndef f():\n    return os.getenv("AAK_NEW_ONE")\n', {"AAK_NEW_ONE"}),
    "from os import": ('from os import environ, getenv\ndef f():\n    return environ["A1"], getenv("A2")\n', {"A1", "A2"}),
    "subscript": ('import os\ndef f():\n    return os.environ["AAK_NEW_ONE"]\n', {"AAK_NEW_ONE"}),
    "membership": ('import os\ndef f():\n    return "AAK_NEW_ONE" in os.environ\n', {"AAK_NEW_ONE"}),
    "constant": ('import os\nNAME = "AAK_NEW_ONE"\ndef f():\n    return os.environ.get(NAME)\n', {"AAK_NEW_ONE"}),
    "loop": ('import os\ndef f():\n    for n in ("A1", "A2"):\n        os.environ.get(n)\n', {"A1", "A2"}),
    "alias": (
        'import os\ndef f(env=None):\n    env = os.environ if env is None else env\n    return env.get("A1")\n',
        {"A1"},
    ),
    "mapping parameter": (
        'from typing import Mapping\ndef f(env: Mapping[str, str]):\n    return env.get("A1")\n', {"A1"},
    ),
    "helper": (
        'import os\ndef _read(name):\n    return os.environ.get(name) or os.environ.get(name.upper())\n'
        'def f():\n    return _read("a1")\n',
        {"a1"},
    ),
}


@pytest.mark.parametrize("shape", sorted(_SHAPES))
def test_a_new_read_of_each_shape_fails_the_registry(shape: str) -> None:
    source, expected = _SHAPES[shape]
    sites = _sites({"agent_audit_kit.fake": textwrap.dedent(source)})
    assert {n for s in sites for n in s.names} == expected
    assert all(s.resolved for s in sites)
    messages = problems(sites, env_vars=(), dynamic=())
    assert any("add an EnvVar row" in m for m in messages), messages


def test_a_helper_in_another_module_is_followed() -> None:
    sources = {
        "agent_audit_kit.base": "import os\ndef env_value(entry, key, default):\n"
                                "    name = entry.get(key, default)\n    return os.environ.get(name)\n",
        "agent_audit_kit.user": "from agent_audit_kit.base import env_value\n"
                                "def build(entry):\n    return env_value(entry, 'k', 'AAK_DEFAULT')\n",
    }
    sites = _sites(sources)
    assert [(s.module, s.function, sorted(s.names), s.configurable) for s in sites] == [
        ("agent_audit_kit.user", "build", ["AAK_DEFAULT"], True),
    ]
    assert any("DynamicRead" in m for m in problems(sites, env_vars=(), dynamic=()))


def test_a_name_the_code_does_not_fix_needs_a_dynamic_row() -> None:
    source = "import os\ndef f(cfg):\n    return os.environ.get(cfg.name)\n"
    sites = _sites({"agent_audit_kit.fake": source})
    assert [s.resolved for s in sites] == [False]
    assert any("DynamicRead" in m for m in problems(sites, env_vars=(), dynamic=()))
    row = envvars.DynamicRead("agent_audit_kit.fake", "f", (), "The config.")
    assert problems(sites, env_vars=(), dynamic=(row,)) == []


def test_passing_or_writing_the_environment_is_not_a_read() -> None:
    source = (
        "import os, subprocess\ndef f():\n    os.environ['A1'] = 'x'\n    os.environ.pop('A2', None)\n"
        "    subprocess.run(['x'], env=dict(os.environ))\n"
    )
    assert _sites({"agent_audit_kit.fake": source}) == []


def test_a_stale_row_fails() -> None:
    row = envvars.EnvVar("AAK_GONE", "Gone.", ("agent_audit_kit.fake",))
    assert any("AAK_GONE" in m for m in problems([], env_vars=(row,), dynamic=()))

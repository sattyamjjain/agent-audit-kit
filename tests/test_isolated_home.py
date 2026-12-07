"""Tests never read or write the developer's home directory (see `tests/conftest.py`)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from agent_audit_kit import feeds, vuln_db
from agent_audit_kit.paths import DIR_NAME, aak_home


#: The home this process started with, read when pytest imports this module, before
#: any test's isolation is set up. `Path.home()` reads USERPROFILE on Windows and
#: HOME elsewhere, so this holds on every CI leg.
_HOME_AT_IMPORT = Path.home().resolve()


def _real_home() -> Path:
    return _HOME_AT_IMPORT


def _in_the_isolated_home(path: Path) -> bool:
    """Below the test's own home and not in the real home's AAK directory. Not "outside
    the real home": on Windows pytest's temporary directories, the isolated home among
    them, are under the real one (`%USERPROFILE%\\AppData\\Local\\Temp`)."""
    resolved = path.resolve()
    real_aak = _real_home() / DIR_NAME
    return Path.home().resolve() in resolved.parents and real_aak not in (resolved, *resolved.parents)


def test_the_vuln_db_cache_is_not_in_the_real_home() -> None:
    for path in (aak_home(), vuln_db.cached_db_path(), feeds._state_file(), feeds._nvd_cache_path()):
        assert _in_the_isolated_home(path), path
    assert Path.home().resolve() != _real_home()


def test_aak_update_writes_into_the_isolated_home(monkeypatch: pytest.MonkeyPatch) -> None:
    """The download is stubbed; the point is where the file lands."""
    import io
    import json

    published = {"npm": {"left-pad": {"affected": "<1.3.0", "description": "x"}}, "python": {}, "rust": {}}

    def fake_urlopen(*_args: object, **_kwargs: object) -> io.BytesIO:
        return io.BytesIO(json.dumps(published).encode())

    monkeypatch.setattr(vuln_db.urllib.request, "urlopen", fake_urlopen)
    vuln_db.update_database()
    assert json.loads(vuln_db.cached_db_path().read_text()) == published
    assert _in_the_isolated_home(vuln_db.cached_db_path())


def test_every_home_variable_points_into_the_isolated_home() -> None:
    """Windows reads the home from USERPROFILE and keeps per-user data under APPDATA
    and LOCALAPPDATA, Linux under the XDG directories; each points inside the empty
    home, and the variables that move a client's config elsewhere are unset."""
    home = Path(os.environ["HOME"]).resolve()
    assert Path.home().resolve() == home
    assert Path(os.path.expanduser("~")).resolve() == home
    for key in ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"):
        value = Path(os.environ[key]).resolve()
        assert value == home or home in value.parents, key
    for key in ("AAK_HOME", "CODEX_HOME", "COPILOT_HOME", "CLAUDE_CONFIG_DIR", "GEMINI_CLI_SYSTEM_SETTINGS_PATH"):
        assert key not in os.environ, key
    assert home != _real_home()


def test_home_env_gives_a_home_where_each_os_reads_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`_os_legs.home_env` sets HOME, which Linux and macOS read, and USERPROFILE, which
    Windows reads (`ntpath.expanduser`, as `Path.home()` there); a child given HOME alone
    had no home on Windows. Both readers are run here, whatever the OS."""
    import ntpath
    import posixpath

    from _os_legs import home_env

    for name in ("HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    for name, value in home_env(tmp_path).items():
        monkeypatch.setenv(name, value)
    assert posixpath.expanduser("~") == ntpath.expanduser("~") == str(tmp_path)

"""Tests never read or write the developer's home directory (see `tests/conftest.py`)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from agent_audit_kit import feeds, vuln_db


#: The home this process started with, read when pytest imports this module, before
#: any test's isolation is set up. `Path.home()` reads USERPROFILE on Windows and
#: HOME elsewhere, so this holds on every CI leg.
_HOME_AT_IMPORT = Path.home().resolve()


def _real_home() -> Path:
    return _HOME_AT_IMPORT


def test_the_vuln_db_cache_is_not_in_the_real_home() -> None:
    real = _real_home()
    for path in (vuln_db.CACHE_DIR, vuln_db.CACHED_DB, feeds._STATE_DIR, feeds._STATE_FILE, feeds._NVD_CACHE):
        assert real not in path.resolve().parents, path
    assert Path.home().resolve() != real


def test_aak_update_writes_into_the_isolated_home(monkeypatch: pytest.MonkeyPatch) -> None:
    """The download is stubbed; the point is where the file lands."""
    import io
    import json

    published = {"npm": {"left-pad": {"affected": "<1.3.0", "description": "x"}}, "python": {}, "rust": {}}

    def fake_urlopen(*_args: object, **_kwargs: object) -> io.BytesIO:
        return io.BytesIO(json.dumps(published).encode())

    monkeypatch.setattr(vuln_db.urllib.request, "urlopen", fake_urlopen)
    vuln_db.update_database()
    assert json.loads(vuln_db.CACHED_DB.read_text()) == published
    assert _real_home() not in vuln_db.CACHED_DB.resolve().parents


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

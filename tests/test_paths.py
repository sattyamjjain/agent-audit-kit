"""`paths.aak_home()` is the one place AAK's per-user directory is worked out.

The directory was spelt out in five modules, two of which computed it when they
were imported, and only one honoured `AAK_HOME`, so `AAK_HOME=/opt/aak aak scan`
still read the feeds under HOME. These tests hold every site to `aak_home()`,
read at call time, and fail on a module that joins the directory name to a home
directory itself.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from agent_audit_kit import advisory_feed, feeds, malicious_feed, vuln_db
from agent_audit_kit.commands.proxy import pid_file
from agent_audit_kit.integrations.notify import user_notify_config_path
from agent_audit_kit.paths import DIR_NAME, aak_home
from agent_audit_kit.proxy.events import default_log_path
from agent_audit_kit.scanners import runtime_advisories

PACKAGE = Path(__file__).resolve().parent.parent / "agent_audit_kit"


def _joins_the_home_dir(tree: ast.AST) -> list[int]:
    """Lines that join `.agent-audit-kit` to anything but a project root, or pass a
    `~/.agent-audit-kit` path to a call: the per-user directory worked out by hand."""
    lines = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div)
                and isinstance(node.right, ast.Constant) and node.right.value == DIR_NAME
                and not (isinstance(node.left, ast.Name) and node.left.id == "project_root")):
            lines.append(node.lineno)
        elif isinstance(node, ast.Call):
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and (
                        arg.value.startswith("~/" + DIR_NAME) or arg.value == DIR_NAME):
                    lines.append(node.lineno)
    return lines


@pytest.mark.parametrize("source, found", [
    ('Path.home() / ".agent-audit-kit" / "x.json"', True),
    ('(home or Path.home()) / ".agent-audit-kit"', True),
    ('os.path.expanduser("~/.agent-audit-kit/x")', True),
    ('os.path.join(home, ".agent-audit-kit")', True),
    ('project_root / ".agent-audit-kit" / "tool-pins.json"', False),
    ('"""Docs name `~/.agent-audit-kit/` freely."""', False),
    ('Path(".agent-audit-kit.yml")', False),
])
def test_the_detector(source: str, found: bool) -> None:
    assert bool(_joins_the_home_dir(ast.parse(source))) is found


def test_no_module_but_paths_works_out_the_directory() -> None:
    offenders = []
    for path in sorted(PACKAGE.rglob("*.py")):
        if path.name == "paths.py" and path.parent == PACKAGE:
            continue
        for line in _joins_the_home_dir(ast.parse(path.read_text(encoding="utf-8"), str(path))):
            offenders.append(f"{path.relative_to(PACKAGE.parent).as_posix()}:{line}")
    assert offenders == [], f"call paths.aak_home() instead: {offenders}"


def test_aak_home_is_read_when_called(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert aak_home() == Path.home() / ".agent-audit-kit"
    monkeypatch.setenv("AAK_HOME", str(tmp_path / "set-after-import"))
    assert aak_home() == tmp_path / "set-after-import"
    monkeypatch.setenv("AAK_HOME", "")
    assert aak_home() == Path.home() / ".agent-audit-kit"
    monkeypatch.setenv("AAK_HOME", "~/elsewhere")
    assert aak_home() == Path.home() / "elsewhere"


def test_every_per_user_file_follows_aak_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "aak"
    monkeypatch.setenv("AAK_HOME", str(home))
    monkeypatch.delenv("AAK_NVD_CACHE", raising=False)
    sites = {
        "malicious_releases.json": malicious_feed.cache_path(),
        "advisories.json": advisory_feed.cache_path(),
        "runtime_advisories.json": runtime_advisories.cache_path(),
        "vuln_db.json": vuln_db.cached_db_path(),
        "watch-state.json": feeds._state_file(),
        "nvd-cache.json": feeds._nvd_cache_path(),
        "proxy.pid": pid_file(),
        "notify.yaml": user_notify_config_path(),
    }
    assert {name: path for name, path in sites.items()} == {name: home / name for name in sites}
    assert default_log_path(8765).parent == home / "proxy"


def test_a_scan_reads_the_feeds_aak_home_holds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The point of AAK_HOME for an air-gapped CI image: bake the feeds into one
    directory and scan with them, whatever HOME is."""
    home = tmp_path / "opt-aak"
    home.mkdir()
    feed = {"generated_at": "2026-12-06T00:00:00Z", "source": "baked", "entries": [
        {"id": "MAL-T-1", "ecosystem": "PyPI", "name": "aak-paths-evil", "versions": ["1.0.0"]}]}
    (home / "malicious_releases.json").write_text(json.dumps(feed), encoding="utf-8")
    monkeypatch.setenv("AAK_HOME", str(home))
    loaded = malicious_feed.load_feed()
    assert (loaded.origin, loaded.path, loaded.source) == ("cached", home / "malicious_releases.json", "baked")
    assert loaded.match("PyPI", "aak-paths-evil", "1.0.0")

"""Every test-fixture manifest directory carries the generated OSV-Scanner override.

The fixtures pin vulnerable versions on purpose, and OpenSSF Scorecard's Vulnerabilities
check reads each directory's ``osv-scanner.toml``. A fixture added without one puts its
pins back in the project's Scorecard result, so this fails until
``python scripts/sync_osv_ignores.py`` is run.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _module():
    spec = importlib.util.spec_from_file_location("sync_osv_ignores", ROOT / "scripts" / "sync_osv_ignores.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_fixture_manifests_are_marked() -> None:
    found = _module().problems()
    assert not found, "run python scripts/sync_osv_ignores.py:\n" + "\n".join(found[:20])


def test_only_fixtures_are_marked() -> None:
    outside = [
        p for p in ROOT.rglob("osv-scanner.toml")
        if "tests/fixtures" not in p.as_posix() and ".claude" not in p.parts and ".git" not in p.parts
    ]
    assert outside == [], f"a manifest outside tests/fixtures is the project's own: {outside}"


def test_manifest_names(tmp_path: Path) -> None:
    mod = _module()
    for name in ("requirements.txt", "dev-requirements.txt", "requirements-test.txt", "uv.lock",
                 "package-lock.json", "WeatherServer.csproj", "sbom.cdx.json", "go.mod"):
        assert mod.is_manifest(name), name
    for name in ("package.json", "pyproject.toml", "README.md", "osv-scanner.toml"):
        assert not mod.is_manifest(name), name
    project = tmp_path / "fixtures"
    (project / "a").mkdir(parents=True)
    (project / "a" / "uv.lock").write_text("", encoding="utf-8")
    (project / "b").mkdir()
    (project / "b" / mod.CONFIG_NAME).write_text(mod.CONTENT, encoding="utf-8")
    assert mod.write(project) == 2
    assert (project / "a" / mod.CONFIG_NAME).read_text(encoding="utf-8") == mod.CONTENT
    assert not (project / "b" / mod.CONFIG_NAME).exists()
    assert mod.problems(project) == []


def test_scanned_fixtures_stay_scanned() -> None:
    """The TypeScript proxy client's lockfile is installed and run in CI, so OSV and
    Scorecard must keep reporting it: no override beside it, and the lockfile exists."""
    mod = _module()
    for rel in mod.SCANNED_FIXTURES:
        directory = mod.FIXTURES / rel
        assert any(mod.is_manifest(p.name) for p in directory.iterdir()), rel
        assert not (directory / mod.CONFIG_NAME).exists(), rel
        assert directory not in mod.manifest_dirs()

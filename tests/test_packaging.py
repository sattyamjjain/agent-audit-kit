"""The standalone binaries: one table of targets and names (packaging/assets.py),
the spec PyInstaller builds them from, and the lock they are built with.

build-and-attest.yml builds each binary and smoke-tests it on that target's own
runner (packaging/pyinstaller/smoke.py); a test run here has no PyInstaller.
These tests hold the pieces that run depends on:

- the workflow's matrix is TARGETS, runner for runner, and each Linux build
  image is pinned by digest;
- an asset's name is one ASSET_NAME parses, in aqua's `{{.OS}}`/`{{.Arch}}` words;
- the checksums file names exactly the six archives, as `sha256sum` reads it;
- the spec collects the package's modules and data without CLAUDE.md, and every
  package of the taint extra pyproject.toml declares;
- requirements.txt pins everything a binary bundles by version and hash, inside
  pyproject.toml's ranges, and leaves out the verify extra exactly where TARGETS
  says;
- an archive has one top directory and keeps `agent-audit-kit` as a link to
  `aak`, and the smoke test unpacks it;
- the smoke test's child environment finds no Python and no working proxy.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import os
import re
import sys
import tarfile
import zipfile
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.version import Version

try:
    import tomllib
except ModuleNotFoundError:  # 3.9 / 3.10: the project ships tomli for these
    import tomli as tomllib  # type: ignore[no-redef,import-not-found]

REPO = Path(__file__).resolve().parent.parent
PACKAGING = REPO / "packaging"
SPEC = PACKAGING / "pyinstaller" / "aak.spec"
LOCK = PACKAGING / "pyinstaller" / "requirements.txt"
LOCK_IN = PACKAGING / "pyinstaller" / "requirements.in"
BUILD_WORKFLOW = REPO / ".github" / "workflows" / "build-and-attest.yml"
_MANYLINUX = re.compile(r"^quay\.io/pypa/manylinux_2_28_(x86_64|aarch64):[\w.-]+@sha256:[0-9a-f]{64}$")


def _load(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


assets = _load(PACKAGING / "assets.py", "aak_assets")
build = _load(PACKAGING / "pyinstaller" / "build.py", "aak_build")
smoke = _load(PACKAGING / "pyinstaller" / "smoke.py", "aak_smoke")


def _pyproject() -> dict[str, Any]:
    return tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))


def _extra(name: str) -> list[Requirement]:
    return [Requirement(r) for r in _pyproject()["project"]["optional-dependencies"][name]]


def _env(target: Any) -> dict[str, str]:
    """PEP 508 marker values for a CPython 3.12 build on `target`."""
    machine = {
        ("linux", "amd64"): "x86_64", ("linux", "arm64"): "aarch64", ("darwin", "arm64"): "arm64",
        ("darwin", "amd64"): "x86_64", ("windows", "amd64"): "AMD64", ("windows", "arm64"): "ARM64",
    }[(target.os, target.arch)]
    return {
        "sys_platform": {"linux": "linux", "darwin": "darwin", "windows": "win32"}[target.os],
        "platform_system": {"linux": "Linux", "darwin": "Darwin", "windows": "Windows"}[target.os],
        "os_name": "nt" if target.os == "windows" else "posix",
        "platform_machine": machine,
        "python_version": "3.12",
        "python_full_version": "3.12.0",
        "implementation_name": "cpython",
        "platform_python_implementation": "CPython",
    }


def _lock() -> dict[str, tuple[Requirement, list[str]]]:
    """name -> (requirement, its hashes), one entry per pinned distribution."""
    text = LOCK.read_text(encoding="utf-8").replace("\\\n", " ")
    pinned: dict[str, tuple[Requirement, list[str]]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        requirement, *rest = re.split(r"\s+--hash=", line)
        req = Requirement(requirement.strip())
        pinned[req.name.lower()] = (req, [h.split()[0] for h in rest])
    return pinned


def _selected(target: Any) -> set[str]:
    return {name for name, (req, _) in _lock().items() if req.marker is None or req.marker.evaluate(_env(target))}


# ---- the targets ---------------------------------------------------------------------------


def test_the_workflow_builds_every_target_on_its_runner() -> None:
    matrix = yaml.safe_load(BUILD_WORKFLOW.read_text(encoding="utf-8"))["jobs"]["binaries"]["strategy"]["matrix"]
    rows = matrix["include"]
    assert set(matrix) == {"include"}
    assert [(r["os"], r["arch"], r["runner"]) for r in rows] == [(t.os, t.arch, t.runner) for t in assets.TARGETS]
    for row in rows:
        if row["os"] == "linux":
            match = _MANYLINUX.match(row["image"])
            assert match and match.group(1) == {"amd64": "x86_64", "arm64": "aarch64"}[row["arch"]], row
        else:
            assert "image" not in row, row


def test_each_target_ships_the_extras_it_says_and_explains_any_it_leaves_out() -> None:
    assert len(assets.TARGETS) == len(assets.BY_KEY) == 6
    for target in assets.TARGETS:
        assert set(target.extras) <= set(assets.EXTRAS) and {"taint", "pdf"} <= set(target.extras), target
        assert bool(target.note) == (set(target.extras) != set(assets.EXTRAS)), target


def test_the_release_notes_and_install_page_list_each_target_s_extras() -> None:
    """Both tables are written by hand; a target that gains or loses an extra
    changes TARGETS, and these rows with it."""
    release = yaml.safe_load((REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    [body] = [s["with"]["body"] for s in release["jobs"]["github-release"]["steps"] if s.get("name") == "Create release"]
    install = (REPO / "docs" / "install.md").read_text(encoding="utf-8")
    for text in (body, install):
        for target in assets.TARGETS:
            [row] = [line for line in text.splitlines() if line.startswith("|") and f"_{target.key}.{target.ext}`" in line]
            extras = [e.strip() for e in row.rstrip(" |").rsplit("|", 1)[1].split(",")]
            assert extras == list(target.extras), (target.key, row)


@pytest.mark.parametrize("target", assets.TARGETS, ids=lambda t: t.key)
def test_asset_names_parse_back_to_their_target(target: Any) -> None:
    name = target.asset("0.7.0")
    match = assets.ASSET_NAME.match(name)
    assert match, name
    assert (match["version"], match["os"], match["arch"], match["ext"]) == ("0.7.0", target.os, target.arch, target.ext)
    assert name == f"{target.top_dir('0.7.0')}.{target.ext}"
    assert target.ext == ("zip" if target.os == "windows" else "tar.gz")
    assert target.executables == (("aak.exe", "agent-audit-kit.exe") if target.os == "windows" else ("aak", "agent-audit-kit"))
    assert assets.ASSET_NAME.match(target.asset("dry-run"))


@pytest.mark.parametrize("version", ["0.7_0", "", "v0.7.0/x", "../0.7.0"])
def test_a_version_that_would_break_the_name_is_refused(version: str) -> None:
    with pytest.raises(ValueError):
        assets.TARGETS[0].asset(version)
    with pytest.raises(ValueError):
        assets.checksums_name(version)


def test_the_checksums_file_names_exactly_the_six_archives(tmp_path: Path) -> None:
    for index, target in enumerate(assets.TARGETS):
        (tmp_path / target.asset("0.7.0")).write_bytes(bytes([index]) * 100)
    path = assets.write_checksums("0.7.0", tmp_path)
    assert path.name == "agent-audit-kit_0.7.0_checksums.txt" and assets.CHECKSUMS_NAME.match(path.name)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert [line.split("  ", 1)[1] for line in lines] == sorted(t.asset("0.7.0") for t in assets.TARGETS)
    for line in lines:
        digest, name = line.split("  ", 1)
        assert digest == hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()
    assert path.read_bytes().count(b"\r") == 0


def test_the_checksums_file_refuses_a_missing_or_foreign_archive(tmp_path: Path) -> None:
    for target in assets.TARGETS[1:]:
        (tmp_path / target.asset("0.7.0")).write_bytes(b"x")
    with pytest.raises(SystemExit, match="linux_amd64"):
        assets.write_checksums("0.7.0", tmp_path)
    (tmp_path / assets.TARGETS[0].asset("0.7.0")).write_bytes(b"x")
    (tmp_path / assets.TARGETS[0].asset("0.6.9")).write_bytes(b"x")
    with pytest.raises(SystemExit, match="0.6.9"):
        assets.write_checksums("0.7.0", tmp_path)


def test_the_name_command_prints_the_asset() -> None:
    import contextlib
    import io

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert assets.main(["name", "--version", "0.7.0", "--target", "windows_arm64"]) == 0
    assert out.getvalue().strip() == "agent-audit-kit_0.7.0_windows_arm64.zip"


# ---- the spec ------------------------------------------------------------------------------


def _spec_constant(name: str) -> Any:
    tree = ast.parse(SPEC.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f"aak.spec assigns no {name}")


def test_the_spec_collects_every_module_and_data_file_but_claude_md() -> None:
    text = SPEC.read_text(encoding="utf-8")
    assert 'collect_submodules("agent_audit_kit")' in text
    assert 'collect_data_files("agent_audit_kit", excludes=["**/CLAUDE.md"])' in text
    assert 'copy_metadata("agent-audit-kit")' in text
    assert re.search(r'name="aak"', text) and "upx=False" in text and "optimize=0" in text
    assert "aak_entry.py" in text
    entry = (PACKAGING / "pyinstaller" / "aak_entry.py").read_text(encoding="utf-8")
    assert "from agent_audit_kit.cli import main" in entry
    assert _pyproject()["project"]["scripts"]["aak"] == "agent_audit_kit.cli:main"


def test_the_spec_names_every_package_of_each_extra() -> None:
    packages = _spec_constant("EXTRA_PACKAGES")
    assert set(packages) == set(assets.EXTRAS)
    declared = {r.name.lower().replace("-", "_") for r in _extra("taint")}
    assert set(packages["taint"]) == declared
    assert "sigstore" in packages["verify"] and {r.name for r in _extra("verify")} == {"sigstore"}
    assert set(packages["pdf"]) == {r.name for r in _extra("pdf")} == {"reportlab"}


# ---- the lock ------------------------------------------------------------------------------


def test_every_locked_distribution_is_pinned_with_hashes() -> None:
    lock = _lock()
    assert len(lock) > 20
    for name, (req, hashes) in lock.items():
        [spec] = list(req.specifier)
        assert spec.operator == "==", name
        assert hashes and all(re.fullmatch(r"sha256:[0-9a-f]{64}", h) for h in hashes), name


def test_the_lock_pins_pyinstaller_as_requirements_in_does() -> None:
    lock = _lock()
    pins = dict(re.findall(r"^(pyinstaller(?:-hooks-contrib)?)==(\S+)$", LOCK_IN.read_text(encoding="utf-8"), re.M))
    assert set(pins) == {"pyinstaller", "pyinstaller-hooks-contrib"}
    for name, version in pins.items():
        assert str(lock[name][0].specifier) == f"=={version}"


def test_the_lock_satisfies_pyproject_for_everything_a_binary_bundles() -> None:
    lock = _lock()
    py312 = {"python_version": "3.12", "python_full_version": "3.12.0"}
    wanted = [Requirement(r) for r in _pyproject()["project"]["dependencies"]]
    wanted += _extra("taint") + _extra("verify") + _extra("pdf")
    for req in wanted:
        if req.marker is not None and not req.marker.evaluate(py312):
            continue
        assert req.name.lower() in lock, f"requirements.txt does not pin {req.name}"
        [pin] = list(lock[req.name.lower()][0].specifier)
        assert req.specifier.contains(Version(pin.version), prereleases=True), (req, pin.version)


def test_requirements_in_keeps_pyproject_s_verify_floor() -> None:
    [line] = [line for line in LOCK_IN.read_text(encoding="utf-8").splitlines() if line.startswith("sigstore")]
    [declared] = _extra("verify")
    assert Requirement(line).specifier == declared.specifier


@pytest.mark.parametrize("target", assets.TARGETS, ids=lambda t: t.key)
def test_the_lock_installs_each_target_s_extras_and_no_other(target: Any) -> None:
    selected = _selected(target)
    for extra in ("taint", "pdf"):
        assert {r.name.lower() for r in _extra(extra) if r.marker is None or r.marker.evaluate(_env(target))} <= selected
    assert ("sigstore" in selected) == ("verify" in target.extras), (target.key, target.note)
    assert {"pyinstaller", "pyinstaller-hooks-contrib", "click", "pyyaml"} <= selected
    if "verify" not in target.extras:
        assert not {"cryptography", "rfc3161-client", "tuf"} & selected, target.key
    if target.os != "darwin":
        assert "macholib" not in selected
    if target.os != "windows":
        assert "pefile" not in selected


# ---- the archive -------------------------------------------------------------------------


def _fake_build(root: Path, target: Any) -> Path:
    top = root / target.top_dir("0.7.0")
    (top / "_internal" / "agent_audit_kit" / "data").mkdir(parents=True)
    (top / "_internal" / "agent_audit_kit" / "data" / "advisories.json").write_text("{}", encoding="utf-8")
    main, second = target.executables
    (top / main).write_bytes(b"\x7fELF")
    (top / main).chmod(0o755)
    if target.os == "windows":
        (top / second).write_bytes(b"\x7fELF")
    else:
        os.symlink(main, top / second)
    return top


@pytest.mark.skipif(sys.platform == "win32", reason="the archive keeps a symlink, which Windows may not create")
def test_a_tar_archive_has_one_top_directory_and_keeps_the_link(tmp_path: Path) -> None:
    target = assets.BY_KEY["linux_amd64"]
    top = _fake_build(tmp_path / "build", target)
    archive = build.archive(top, tmp_path / target.asset("0.7.0"))
    with tarfile.open(archive) as tf:
        members = {m.name: m for m in tf.getmembers()}
    assert {name.split("/", 1)[0] for name in members} == {top.name}
    link = members[f"{top.name}/agent-audit-kit"]
    assert link.issym() and link.linkname == "aak"
    assert members[f"{top.name}/aak"].mode & 0o111
    assert all(m.uid == 0 and m.gid == 0 and m.uname == "" for m in members.values())
    unpacked = smoke.unpack(archive, tmp_path / "unpacked")
    assert unpacked.name == top.name and os.readlink(unpacked / "agent-audit-kit") == "aak"
    assert (unpacked / "_internal" / "agent_audit_kit" / "data" / "advisories.json").is_file()


def test_a_zip_archive_has_one_top_directory_and_both_names(tmp_path: Path) -> None:
    target = assets.BY_KEY["windows_amd64"]
    top = _fake_build(tmp_path / "build", target)
    archive = build.archive(top, tmp_path / target.asset("0.7.0"))
    with zipfile.ZipFile(archive) as zf:
        names = zf.namelist()
    assert {name.split("/", 1)[0] for name in names} == {top.name}
    assert {f"{top.name}/aak.exe", f"{top.name}/agent-audit-kit.exe"} <= set(names)
    unpacked = smoke.unpack(archive, tmp_path / "unpacked")
    assert (unpacked / "agent-audit-kit.exe").is_file()


def test_unpack_refuses_an_archive_with_two_top_entries(tmp_path: Path) -> None:
    archive = tmp_path / "agent-audit-kit_0.7.0_windows_amd64.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("one/aak.exe", "x")
        zf.writestr("two/aak.exe", "x")
    with pytest.raises(SystemExit, match="2 top-level entries"):
        smoke.unpack(archive, tmp_path / "unpacked")


# ---- the smoke test's environment ---------------------------------------------------------


def test_the_smoke_environment_finds_no_python_and_no_proxy(tmp_path: Path) -> None:
    empty = tmp_path / "empty-path"
    empty.mkdir()
    env = smoke.isolated_env(tmp_path / "home", empty)
    assert env["PATH"] == str(empty)
    import shutil

    assert not [n for n in ("python", "python3", "py") if shutil.which(n, path=env["PATH"])]
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "https_proxy"):
        assert env[name] == smoke.DEAD_PROXY == "http://127.0.0.1:9"
    for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "AAK_HOME", "XDG_CACHE_HOME"):
        assert Path(env[name]).is_dir() and not any(Path(env[name]).iterdir())
        assert Path(env[name]).is_relative_to(tmp_path)
    assert not {"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"} & set(env)


def test_the_smoke_test_reads_its_expectations_from_the_checkout() -> None:
    from agent_audit_kit import SCANNER_COUNT, __version__

    assert smoke._checkout_constant("__version__") == __version__
    assert int(smoke._checkout_constant("SCANNER_COUNT")) == SCANNER_COUNT
    for fixture in (smoke.MCP_FIXTURE, smoke.TAINT_FIXTURE, smoke.SIGNED, Path(str(smoke.SIGNED) + ".sigstore.json")):
        assert fixture.exists(), fixture

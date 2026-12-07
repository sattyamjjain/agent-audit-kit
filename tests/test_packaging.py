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
- the smoke test's child environment finds no Python and no working proxy;
- scripts/render_packaging.py fills the Homebrew formula, the Scoop manifest
  and the three winget manifests from a checksums file with each target's own
  URL and SHA-256, each valid against its package manager's schema (vendored
  under tests/fixtures/packaging_schemas/), and refuses a checksums file that
  does not name exactly this version's six archives, writing nothing;
- the aqua registry draft parses, passes aqua's schema, and its templates name
  TARGETS' archives, directories and checksums file.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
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
render_packaging = _load(REPO / "scripts" / "render_packaging.py", "aak_render_packaging")
SCHEMAS = REPO / "tests" / "fixtures" / "packaging_schemas"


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


# ---- the package-manager channels ---------------------------------------------------------

_VERSION = "0.7.0"
_RELEASE = f"https://github.com/sattyamjjain/agent-audit-kit/releases/download/v{_VERSION}/"
_WINGET = f"winget/{render_packaging.WINGET_DIR}/{_VERSION}"


def _fake_checksums(directory: Path, version: str = _VERSION) -> Path:
    """The checksums file packaging/assets.py writes, for six stand-in archives."""
    directory.mkdir(parents=True, exist_ok=True)
    for index, target in enumerate(assets.TARGETS):
        (directory / target.asset(version)).write_bytes(bytes([index + 1]) * 64)
    return assets.write_checksums(version, directory)


def _digests(path: Path) -> dict[str, str]:
    pairs = (line.split("  ", 1) for line in path.read_text(encoding="utf-8").splitlines())
    return {name: digest for digest, name in pairs}


def _render(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    sums = _fake_checksums(tmp_path / "binaries")
    out = tmp_path / "rendered"
    written = render_packaging.render_all(_VERSION, sums, out)
    assert sorted(p.relative_to(out).as_posix() for p in written) == sorted(
        target.format(version=_VERSION) for _, target in render_packaging.OUTPUTS
    )
    return out, _digests(sums)


def _validate(document: Any, schema_file: str) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((SCHEMAS / schema_file).read_text(encoding="utf-8"))
    validator = jsonschema.validators.validator_for(schema)(schema, format_checker=jsonschema.FormatChecker())
    errors = sorted(validator.iter_errors(document), key=lambda e: [str(p) for p in e.absolute_path])
    assert not errors, [f"{list(e.absolute_path)}: {e.message}" for e in errors]


def _formula_blocks(text: str) -> dict[tuple[str, str], tuple[str, str]]:
    """(os, arch) -> (url, sha256), read from the formula's on_macos/on_linux blocks."""
    found: dict[tuple[str, str], tuple[str, str]] = {}
    os_name = arch = url = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line in ("on_macos do", "on_linux do"):
            os_name = "darwin" if line == "on_macos do" else "linux"
        elif line in ("on_arm do", "on_intel do"):
            arch = "arm64" if line == "on_arm do" else "amd64"
        elif line.startswith("url "):
            url = line.split('"')[1]
        elif line.startswith("sha256 "):
            assert os_name and arch and url, line
            found[(os_name, arch)] = (url, line.split('"')[1])
            url = ""
    return found


def test_the_formula_names_each_unix_archive_with_its_own_sha256(tmp_path: Path) -> None:
    out, sums = _render(tmp_path)
    text = (out / "homebrew" / "Formula" / "agent-audit-kit.rb").read_text(encoding="utf-8")
    expected = {
        (t.os, t.arch): (_RELEASE + t.asset(_VERSION), sums[t.asset(_VERSION)])
        for t in assets.TARGETS
        if t.os != "windows"
    }
    assert len(expected) == 4 and _formula_blocks(text) == expected
    assert "windows" not in text and "@" not in text
    assert "class AgentAuditKit < Formula" in text and f'version "{_VERSION}"' in text and 'license "Apache-2.0"' in text
    assert 'libexec.install Dir["*"]' in text
    assert 'bin.install_symlink libexec/"aak", libexec/"agent-audit-kit"' in text
    assert 'shell_output("#{bin}/aak --version")' in text


@pytest.mark.skipif(shutil.which("ruby") is None, reason="needs ruby to check the formula's syntax")
def test_the_formula_is_valid_ruby(tmp_path: Path) -> None:
    out, _ = _render(tmp_path)
    formula = out / "homebrew" / "Formula" / "agent-audit-kit.rb"
    result = subprocess.run(["ruby", "-c", str(formula)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0 and "Syntax OK" in result.stdout, result.stdout + result.stderr


def test_the_scoop_manifest_names_both_windows_archives_and_updates_from_the_checksums(tmp_path: Path) -> None:
    out, sums = _render(tmp_path)
    manifest = json.loads((out / "scoop" / "bucket" / "agent-audit-kit.json").read_text(encoding="utf-8"))
    _validate(manifest, "scoop/schema.json")
    assert (manifest["version"], manifest["license"], manifest["checkver"]) == (_VERSION, "Apache-2.0", "github")
    assert manifest["bin"] == list(assets.BY_KEY["windows_amd64"].executables)
    assert set(manifest["architecture"]) == set(manifest["autoupdate"]["architecture"]) == {"64bit", "arm64"}
    for scoop_arch, key in (("64bit", "windows_amd64"), ("arm64", "windows_arm64")):
        target = assets.BY_KEY[key]
        assert manifest["architecture"][scoop_arch] == {
            "url": _RELEASE + target.asset(_VERSION),
            "hash": sums[target.asset(_VERSION)],
            "extract_dir": target.top_dir(_VERSION),
        }
        # Scoop fills $version when it updates the manifest itself; filled, it
        # names the same archive and directory.
        update = manifest["autoupdate"]["architecture"][scoop_arch]
        assert update["url"].replace("$version", _VERSION) == _RELEASE + target.asset(_VERSION)
        assert update["extract_dir"].replace("$version", _VERSION) == target.top_dir(_VERSION)
    hash_from = manifest["autoupdate"]["hash"]
    assert hash_from["url"].replace("$version", _VERSION) == "$baseurl/" + assets.checksums_name(_VERSION)
    assert hash_from["regex"] == "$sha256\\s+$basename"


def test_the_winget_manifests_name_both_windows_archives(tmp_path: Path) -> None:
    out, sums = _render(tmp_path)
    base = out / _WINGET
    stem = render_packaging.WINGET_ID
    version = yaml.safe_load((base / f"{stem}.yaml").read_text(encoding="utf-8"))
    installer = yaml.safe_load((base / f"{stem}.installer.yaml").read_text(encoding="utf-8"))
    locale = yaml.safe_load((base / f"{stem}.locale.en-US.yaml").read_text(encoding="utf-8"))
    for document, kind in ((version, "version"), (installer, "installer"), (locale, "defaultLocale")):
        _validate(document, f"winget/manifest.{kind}.1.12.0.json")
        assert document["ManifestVersion"] == "1.12.0" and document["ManifestType"] == kind
        assert document["PackageIdentifier"] == stem
        assert str(document["PackageVersion"]) == _VERSION
    assert version["DefaultLocale"] == locale["PackageLocale"] == "en-US"
    assert locale["License"] == "Apache-2.0"
    assert (installer["InstallerType"], installer["NestedInstallerType"]) == ("zip", "portable")
    # The one-directory build needs _internal\ beside aak.exe, so winget puts the
    # directory on PATH rather than linking the executable out of it.
    assert installer["ArchiveBinariesDependOnPath"] is True
    by_arch = {entry["Architecture"]: entry for entry in installer["Installers"]}
    assert set(by_arch) == {"x64", "arm64"}
    for winget_arch, key in (("x64", "windows_amd64"), ("arm64", "windows_arm64")):
        target, entry = assets.BY_KEY[key], by_arch[winget_arch]
        assert entry["InstallerUrl"] == _RELEASE + target.asset(_VERSION)
        assert entry["InstallerSha256"] == sums[target.asset(_VERSION)].upper()
        assert entry["NestedInstallerFiles"] == [
            {"RelativeFilePath": f"{target.top_dir(_VERSION)}\\aak.exe", "PortableCommandAlias": "aak"},
        ]


def test_every_rendered_url_is_an_archive_of_this_release(tmp_path: Path) -> None:
    """The names come from packaging/assets.py, the table the build and the
    release's `binaries/agent-audit-kit_*` upload use; ASSET_NAME reads them.
    Scoop's autoupdate URLs carry `$version`, which Scoop fills the same way."""
    out, sums = _render(tmp_path)
    pattern = re.compile(r"https://github\.com/sattyamjjain/agent-audit-kit/releases/download/[^\s\"']+")
    urls = {
        url.replace("$version", _VERSION)
        for path in out.rglob("*")
        if path.is_file()
        for url in pattern.findall(path.read_text(encoding="utf-8"))
    }
    names = set()
    for url in urls:
        assert url.startswith(_RELEASE), url
        match = assets.ASSET_NAME.match(url[len(_RELEASE):])
        assert match and match["version"] == _VERSION, url
        names.add(match.group(0))
    assert names == set(sums) == {t.asset(_VERSION) for t in assets.TARGETS}


@pytest.mark.parametrize("damage", ["missing", "foreign", "twice", "malformed"])
def test_a_checksums_file_that_is_not_exactly_this_release_writes_nothing(tmp_path: Path, damage: str) -> None:
    sums = _fake_checksums(tmp_path / "binaries")
    lines = sums.read_text(encoding="utf-8").splitlines(keepends=True)
    if damage == "missing":
        lines = lines[1:]
    elif damage == "foreign":
        lines.append(f"{'0' * 64}  {assets.TARGETS[0].asset('0.6.9')}\n")
    elif damage == "twice":
        lines.append(lines[0])
    else:
        lines[0] = lines[0].replace("  ", " -", 1)
    sums.write_text("".join(lines), encoding="utf-8")
    out = tmp_path / "rendered"
    with pytest.raises(SystemExit):
        render_packaging.render_all(_VERSION, sums, out)
    assert not out.exists()


@pytest.mark.parametrize("version", ["v0.7.0", "0.7_0", "0.6.9"])
def test_a_version_the_checksums_file_does_not_name_writes_nothing(tmp_path: Path, version: str) -> None:
    sums = _fake_checksums(tmp_path / "binaries")
    with pytest.raises((SystemExit, ValueError)):
        render_packaging.render_all(version, sums, tmp_path / "rendered")
    assert not (tmp_path / "rendered").exists()


def test_a_template_naming_an_unknown_value_stops_the_render() -> None:
    with pytest.raises(SystemExit, match="@SHA256_WINDOWS_X86@"):
        render_packaging.render("hash: @SHA256_WINDOWS_X86@\n", {"VERSION": _VERSION}, "test")
    assert render_packaging.render("v@VERSION@ me@example", {"VERSION": _VERSION}, "test") == "v0.7.0 me@example"


def test_the_command_line_prints_each_file_it_wrote(tmp_path: Path) -> None:
    sums = _fake_checksums(tmp_path / "binaries")
    script = REPO / "scripts" / "render_packaging.py"
    result = subprocess.run(
        [sys.executable, str(script), "--version", _VERSION, "--checksums", str(sums), "--out", str(tmp_path / "out")],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    printed = result.stdout.splitlines()
    assert len(printed) == len(render_packaging.OUTPUTS) and all(Path(line).is_file() for line in printed)


# ---- the aqua registry draft ---------------------------------------------------------------

AQUA = PACKAGING / "aqua" / "registry.yaml"


def _aqua_fill(template: str, target: Any, fmt: str) -> str:
    """aqua's Go templates as the draft uses them, for release v0.7.0 (trimV drops the v)."""
    filled = template.replace("{{trimV .Version}}", _VERSION).replace("{{.OS}}", target.os)
    filled = filled.replace("{{.Arch}}", target.arch).replace("{{.Format}}", fmt)
    assert "{{" not in filled, filled
    return filled


def test_the_aqua_draft_parses_and_passes_aqua_s_schema() -> None:
    registry = yaml.safe_load(AQUA.read_text(encoding="utf-8"))
    _validate(registry, "aqua/registry.json")
    [package] = registry["packages"]
    assert (package["type"], package["repo_owner"], package["repo_name"]) == (
        "github_release", "sattyamjjain", "agent-audit-kit",
    )
    # Each archive is attested by build-and-attest.yml (docs/verify.md); aqua checks it.
    assert package["github_artifact_attestations"] == {
        "signer_workflow": "sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml",
    }
    assert (package["checksum"]["type"], package["checksum"]["algorithm"]) == ("github_release", "sha256")
    assert set(package["supported_envs"]) == {t.os for t in assets.TARGETS}


@pytest.mark.parametrize("target", assets.TARGETS, ids=lambda t: t.key)
def test_the_aqua_draft_names_each_target_s_archive_and_executables(target: Any) -> None:
    [package] = yaml.safe_load(AQUA.read_text(encoding="utf-8"))["packages"]
    fmt = package["format"]
    for override in package.get("overrides", []):
        if override.get("goos") == target.os:
            fmt = override.get("format", fmt)
    assert _aqua_fill(package["asset"], target, fmt) == target.asset(_VERSION)
    assert _aqua_fill(package["checksum"]["asset"], target, fmt) == assets.checksums_name(_VERSION)
    # aqua adds .exe to a file's src on Windows (complete_windows_ext).
    sources = {f["name"]: _aqua_fill(f["src"], target, fmt) for f in package["files"]}
    names = [name[: -len(".exe")] if name.endswith(".exe") else name for name in target.executables]
    assert sources == {name: f"{target.top_dir(_VERSION)}/{name}" for name in names}

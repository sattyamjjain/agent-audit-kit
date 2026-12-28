"""Build the standalone binary for the machine this runs on, and archive it.

    python packaging/pyinstaller/build.py --version 0.7.0 \\
        --wheel dist/agent_audit_kit-0.7.0-py3-none-any.whl --out binaries

1. A fresh virtualenv from --python (default: this interpreter), holding
   requirements.txt, installed by hash and from wheels only, and the release's
   wheel, with no dependencies and no index: the binary bundles the bytes the
   release attested, not a rebuild of the checkout.
2. PyInstaller runs aak.spec there, told which extras the target ships.
3. The directory becomes `agent-audit-kit_{version}_{os}_{arch}/` with the second
   name beside `aak`, the project's LICENSE and NOTICE, and under licenses/ the licence
   files of every distribution the build environment held (PyInstaller keeps no
   package metadata, so without them the archive would ship third-party code
   without its notices). Then it is archived as the target's tar.gz or zip.

Prints the archive's path; `packaging/assets.py name` gives its file name, which
is how the release workflow finds it, since a Linux build runs in a container.
Standard library only: it runs before anything is installed.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from types import ModuleType

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SPEC = HERE / "aak.spec"
REQUIREMENTS = HERE / "requirements.txt"
_LICENSE_PREFIXES = ("license", "licence", "copying", "notice", "authors")


def _assets() -> ModuleType:
    """packaging/assets.py, loaded by path (packaging/ is not a package: a
    `packaging` package here would shadow the PyPI one pip and PyInstaller import)."""
    spec = importlib.util.spec_from_file_location("aak_assets", REPO / "packaging" / "assets.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _venv_python(venv: Path) -> Path:
    return venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _run(cmd: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> None:
    print("+ " + " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=str(cwd), env=env, check=True)


def _clean_env(**extra: str) -> dict[str, str]:
    """This process's environment without anything that would put the checkout,
    or another environment, ahead of the virtualenv's own packages."""
    env = {k: v for k, v in os.environ.items() if k not in {"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE"}}
    env.update(extra)
    return env


def collect_licenses(into: Path) -> None:
    """Copy each installed distribution's licence files into `into/<name>/`, and
    the interpreter's own LICENSE. Runs under the build virtualenv's Python
    (`build.py licenses`), so it reads that environment's distributions."""
    import importlib.metadata
    import sysconfig

    into.mkdir(parents=True, exist_ok=True)
    index = []
    for dist in sorted(importlib.metadata.distributions(), key=lambda d: d.metadata["Name"].lower()):
        name = dist.metadata["Name"]
        if name.lower() == "pip":
            continue
        copied = []
        for file in dist.files or []:
            parts = [part.lower() for part in file.parts]
            in_dist_info = any(part.endswith(".dist-info") for part in parts)
            if in_dist_info and (parts[-1].startswith(_LICENSE_PREFIXES) or "licenses" in parts[:-1]):
                source = Path(str(file.locate()))
                if source.is_file():
                    target = into / name / file.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(source, target)
                    copied.append(file.name)
        licence = dist.metadata.get("License-Expression") or dist.metadata.get("License") or ""
        licence = licence.splitlines()[0] if licence else "not stated"
        index.append(f"{name} {dist.version}: {licence}; files: {', '.join(sorted(set(copied))) or 'none in its metadata'}")
    for candidate in (Path(sysconfig.get_paths()["stdlib"]) / "LICENSE.txt", Path(sys.base_prefix) / "LICENSE.txt"):
        if candidate.is_file():
            (into / "Python").mkdir(exist_ok=True)
            shutil.copyfile(candidate, into / "Python" / "LICENSE.txt")
            index.append(f"Python {sys.version.split()[0]}: PSF-2.0; files: LICENSE.txt")
            break
    else:
        index.append(f"Python {sys.version.split()[0]}: PSF-2.0; files: none found in this build of it")
    (into / "INDEX.txt").write_text("\n".join(index) + "\n", encoding="utf-8")


def _entries(top: Path) -> list[Path]:
    """Every path under `top`, `top` first, sorted, links left as links."""
    found = [top]
    for root, dirs, files in os.walk(top):
        dirs.sort()
        for name in sorted(dirs + files):
            found.append(Path(root) / name)
    return sorted(set(found), key=lambda p: p.relative_to(top.parent).as_posix())


def archive(top: Path, dest: Path) -> Path:
    """`top` as a tar.gz (links kept, owners cleared) or, for a `.zip` name, a zip."""
    if dest.name.endswith(".zip"):
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as out:
            for path in _entries(top):
                arcname = path.relative_to(top.parent).as_posix()
                if path.is_dir():
                    out.writestr(arcname + "/", "")
                else:
                    out.write(path, arcname)
        return dest
    with tarfile.open(dest, "w:gz", format=tarfile.PAX_FORMAT) as out:
        for path in _entries(top):
            info = out.gettarinfo(str(path), arcname=path.relative_to(top.parent).as_posix())
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            if info.isreg():
                with path.open("rb") as handle:
                    out.addfile(info, handle)
            else:
                out.addfile(info)
    return dest


def _size(top: Path) -> int:
    return sum(p.lstat().st_size for p in _entries(top) if not p.is_dir() or p.is_symlink())


def build(version: str, wheel: Path, out: Path, python: str, work: Path) -> Path:
    assets = _assets()
    target = assets.host_target()
    top_name = target.top_dir(version)
    if not wheel.is_file():
        raise SystemExit(f"no wheel at {wheel}")

    venv = work / "venv"
    _run([python, "-m", "venv", str(venv)], cwd=work)
    vpy = str(_venv_python(venv))
    env = _clean_env(PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_INPUT="1")
    _run([vpy, "-m", "pip", "install", "--quiet", "--require-hashes", "--only-binary", ":all:",
          "-r", str(REQUIREMENTS)], cwd=work, env=env)
    _run([vpy, "-m", "pip", "install", "--quiet", "--no-deps", "--no-index", str(wheel.resolve())], cwd=work, env=env)

    # From the work directory, never the checkout: `python -m` puts the current
    # directory first on sys.path, where the checkout's agent_audit_kit would be
    # analysed in place of the installed wheel.
    _run([vpy, "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN",
          "--distpath", str(work / "dist"), "--workpath", str(work / "build"), str(SPEC)],
         cwd=work, env=_clean_env(AAK_BINARY_EXTRAS=",".join(target.extras)))

    out.mkdir(parents=True, exist_ok=True)
    top = out / top_name
    if top.exists():
        shutil.rmtree(top)
    shutil.move(str(work / "dist" / "aak"), str(top))
    main_name, second_name = target.executables
    if target.os == "windows":
        shutil.copy2(top / main_name, top / second_name)
    else:
        os.symlink(main_name, top / second_name)
    for name in ("LICENSE", "NOTICE"):
        shutil.copyfile(REPO / name, top / name)
    _run([vpy, str(Path(__file__).resolve()), "licenses", "--into", str(top / "licenses")], cwd=work, env=_clean_env())

    dest = archive(top, out / target.asset(version))
    print(f"{dest.name}: {dest.stat().st_size / 1e6:.1f} MB archived, {_size(top) / 1e6:.1f} MB unpacked", flush=True)
    return dest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command")
    lic = sub.add_parser("licenses", help="(internal) copy this environment's licence files")
    lic.add_argument("--into", required=True, type=Path)
    parser.add_argument("--version", help="the release version, or a dry run's label")
    parser.add_argument("--wheel", type=Path, help="the release's wheel")
    parser.add_argument("--out", type=Path, default=Path("binaries"))
    parser.add_argument("--python", default=sys.executable, help="the interpreter the binary embeds")
    parser.add_argument("--work", type=Path, help="scratch directory (default: a new temporary one)")
    args = parser.parse_args(argv)
    if args.command == "licenses":
        collect_licenses(args.into)
        return 0
    if not args.version or not args.wheel:
        parser.error("--version and --wheel are required")
    work = args.work or Path(tempfile.mkdtemp(prefix="aak-binary-"))
    work.mkdir(parents=True, exist_ok=True)
    print(build(args.version, args.wheel, args.out.resolve(), args.python, work.resolve()))
    return 0


if __name__ == "__main__":
    sys.exit(main())

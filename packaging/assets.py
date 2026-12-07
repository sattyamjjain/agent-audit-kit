"""The standalone binaries' targets and file names, in one table.

The build (packaging/pyinstaller/build.py), the smoke test
(packaging/pyinstaller/smoke.py), the checksums step and the tests read it, and
tests/test_packaging.py holds build-and-attest.yml's matrix to it. Run as a
script, it prints an archive's name or writes the release's checksums file:

    python packaging/assets.py name --version 0.7.0 --target linux_amd64
    python packaging/assets.py checksums --version 0.7.0 --dir binaries

A release asset is `agent-audit-kit_{version}_{os}_{arch}.{tar.gz|zip}` with one
top directory of the same name, aqua's default `{{.OS}}` and `{{.Arch}}` words,
so a registry entry needs no replacements.

Standard library only, and no dataclass: tests load this file by path.
"""

from __future__ import annotations

import argparse
import hashlib
import platform
import re
import sys
from pathlib import Path
from typing import NamedTuple

PROJECT = "agent-audit-kit"
#: The extras a binary can bundle, as pyproject.toml names them.
EXTRAS = ("taint", "verify", "pdf")
#: What a version label may hold: no `_`, which separates the name's fields.
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+-]*$")
ASSET_NAME = re.compile(
    r"^agent-audit-kit_(?P<version>[0-9A-Za-z][0-9A-Za-z.+-]*)"
    r"_(?P<os>linux|darwin|windows)_(?P<arch>amd64|arm64)\.(?P<ext>tar\.gz|zip)$"
)
CHECKSUMS_NAME = re.compile(r"^agent-audit-kit_(?P<version>[0-9A-Za-z][0-9A-Za-z.+-]*)_checksums\.txt$")


class Target(NamedTuple):
    """One binary: the platform it runs on and the runner that builds it."""

    os: str
    arch: str
    runner: str
    extras: tuple[str, ...]
    #: Why an extra is left out; empty when the target has all three.
    note: str = ""

    @property
    def key(self) -> str:
        return f"{self.os}_{self.arch}"

    @property
    def ext(self) -> str:
        return "zip" if self.os == "windows" else "tar.gz"

    @property
    def executables(self) -> tuple[str, str]:
        """`aak` and `agent-audit-kit`: on Windows two copies, elsewhere a link to `aak`."""
        suffix = ".exe" if self.os == "windows" else ""
        return f"aak{suffix}", f"{PROJECT}{suffix}"

    def top_dir(self, version: str) -> str:
        if not VERSION_RE.match(version):
            raise ValueError(f"{version!r} cannot name a release asset: use letters, digits, '.', '+' and '-'")
        return f"{PROJECT}_{version}_{self.key}"

    def asset(self, version: str) -> str:
        return f"{self.top_dir(version)}.{self.ext}"


TARGETS = (
    Target("linux", "amd64", "ubuntu-24.04", EXTRAS),
    Target("linux", "arm64", "ubuntu-24.04-arm", EXTRAS),
    Target("darwin", "arm64", "macos-15", EXTRAS),
    Target(
        "darwin", "amd64", "macos-15-intel", ("taint", "pdf"),
        "no verify extra: cryptography publishes no macOS x86_64 wheel after 48.0.1",
    ),
    Target("windows", "amd64", "windows-2025", EXTRAS),
    Target(
        "windows", "arm64", "windows-11-arm", ("taint", "pdf"),
        "no verify extra: rfc3161-client, which sigstore needs, publishes no Windows arm64 wheel",
    ),
)
BY_KEY = {target.key: target for target in TARGETS}

_OS = {"linux": "linux", "darwin": "darwin", "win32": "windows"}
_ARCH = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}


def host_target() -> Target:
    """The target this interpreter runs as. An x64 Python emulated on an arm64
    machine reads as amd64, which is what it would build."""
    os_name = _OS.get(sys.platform)
    arch = _ARCH.get(platform.machine().lower())
    key = f"{os_name}_{arch}"
    if key not in BY_KEY:
        raise SystemExit(f"no binary target for {sys.platform} on {platform.machine()}")
    return BY_KEY[key]


def checksums_name(version: str) -> str:
    if not VERSION_RE.match(version):
        raise ValueError(f"{version!r} cannot name a release asset")
    return f"{PROJECT}_{version}_checksums.txt"


def write_checksums(version: str, directory: Path) -> Path:
    """`sha256  name` per archive, sorted, as `sha256sum --check` reads it.

    Refuses unless the directory holds exactly the six archives of `version`:
    a release with a target missing, or an archive of another version beside
    them, would otherwise be signed as complete.
    """
    expected = sorted(target.asset(version) for target in TARGETS)
    found = sorted(p.name for p in directory.iterdir() if ASSET_NAME.match(p.name))
    if found != expected:
        missing = sorted(set(expected) - set(found))
        extra = sorted(set(found) - set(expected))
        raise SystemExit(f"{directory}: missing {missing or 'none'}; unexpected {extra or 'none'}")
    lines = []
    for name in expected:
        digest = hashlib.sha256()
        with (directory / name).open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {name}\n")
    out = directory / checksums_name(version)
    # open(), not write_text(newline=...), which Python 3.9 lacks.
    with out.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("".join(lines))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    name = sub.add_parser("name", help="print one target's archive name")
    name.add_argument("--version", required=True)
    name.add_argument("--target", required=True, choices=sorted(BY_KEY))
    checksums = sub.add_parser("checksums", help="write the checksums file for the six archives")
    checksums.add_argument("--version", required=True)
    checksums.add_argument("--dir", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "name":
        print(BY_KEY[args.target].asset(args.version))
    else:
        print(write_checksums(args.version, args.dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())

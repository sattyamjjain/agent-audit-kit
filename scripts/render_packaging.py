#!/usr/bin/env python3
"""Render one release's Homebrew formula, Scoop manifest and winget manifests.

    python scripts/render_packaging.py --version 0.7.0 \\
        --checksums agent-audit-kit_0.7.0_checksums.txt --out rendered

Fills the templates under packaging/ with each standalone binary's URL, SHA-256
and top directory, taking the names from packaging/assets.py and the digests
from the release's checksums file, and writes:

    rendered/homebrew/Formula/agent-audit-kit.rb            (sattyamjjain/homebrew-tap)
    rendered/scoop/bucket/agent-audit-kit.json              (sattyamjjain/scoop-bucket)
    rendered/winget/manifests/s/Sattyamjjain/AgentAuditKit/<version>/*.yaml
                                                            (microsoft/winget-pkgs)

release.yml's homebrew-tap, scoop-bucket and winget jobs run it on the checksums
file the release carries; tests/test_packaging.py runs it on a fake one. The file
must name exactly this version's six archives, each once with a SHA-256, or
nothing is written: a formula that points at an archive the release does not
have, or at other bytes, fails every install through that channel.

A template names a value `@NAME@`. A name this script does not set, or a
placeholder left after rendering, stops it before anything is written. Offline
and standard library only, so a runner's python3 runs it with nothing installed;
packaging/assets.py is loaded by path (packaging/ is not a package).
"""

from __future__ import annotations

import argparse
import functools
import importlib.util
import json
import re
import sys
from pathlib import Path
from types import ModuleType

REPO = Path(__file__).resolve().parent.parent
PACKAGING = REPO / "packaging"
REPOSITORY = "sattyamjjain/agent-audit-kit"
WINGET_ID = "Sattyamjjain.AgentAuditKit"
#: Where microsoft/winget-pkgs keeps the package's manifests, one directory per version.
WINGET_DIR = "manifests/s/Sattyamjjain/AgentAuditKit"
#: Template (under packaging/) -> rendered file (under --out); `{version}` is filled in.
OUTPUTS = (
    ("homebrew/agent-audit-kit.rb.tmpl", "homebrew/Formula/agent-audit-kit.rb"),
    ("scoop/agent-audit-kit.json.tmpl", "scoop/bucket/agent-audit-kit.json"),
    (f"winget/{WINGET_ID}.yaml.tmpl", f"winget/{WINGET_DIR}/{{version}}/{WINGET_ID}.yaml"),
    (f"winget/{WINGET_ID}.installer.yaml.tmpl", f"winget/{WINGET_DIR}/{{version}}/{WINGET_ID}.installer.yaml"),
    (f"winget/{WINGET_ID}.locale.en-US.yaml.tmpl", f"winget/{WINGET_DIR}/{{version}}/{WINGET_ID}.locale.en-US.yaml"),
)
_PLACEHOLDER = re.compile(r"@([A-Z][A-Z0-9_]*)@")
_LINE = re.compile(r"^([0-9a-f]{64}) [ *](\S+)$")


@functools.lru_cache(maxsize=None)
def _assets() -> ModuleType:
    spec = importlib.util.spec_from_file_location("aak_assets", PACKAGING / "assets.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def read_checksums(path: Path, version: str) -> dict[str, str]:
    """Archive name -> SHA-256, for exactly the six archives of `version`.

    Reads the lines `sha256sum` writes (packaging/assets.py `write_checksums`).
    Refuses a malformed line, a name listed twice, a missing archive and an
    archive of another version, naming each.
    """
    assets = _assets()
    expected = {target.asset(version) for target in assets.TARGETS}
    sums: dict[str, str] = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        match = _LINE.match(line.strip())
        if not match:
            raise SystemExit(f"{path.name}:{number}: not a `<sha256>  <file>` line: {line[:80]!r}")
        digest, name = match.groups()
        if name in sums:
            raise SystemExit(f"{path.name}:{number}: {name} is listed twice")
        sums[name] = digest
    missing = sorted(expected - set(sums))
    extra = sorted(set(sums) - expected)
    if missing or extra:
        raise SystemExit(f"{path.name}: missing {missing or 'none'}; unexpected {extra or 'none'}")
    return sums


def values(version: str, sums: dict[str, str]) -> dict[str, str]:
    """Every placeholder a template may name, for this release."""
    assets = _assets()
    tag = f"v{version}"
    found = {"VERSION": version, "TAG": tag}
    for target in assets.TARGETS:
        key = target.key.upper()
        name = target.asset(version)
        found[f"URL_{key}"] = f"https://github.com/{REPOSITORY}/releases/download/{tag}/{name}"
        found[f"SHA256_{key}"] = sums[name]
        found[f"SHA256_UPPER_{key}"] = sums[name].upper()
        found[f"DIR_{key}"] = target.top_dir(version)
    return found


def render(text: str, filled: dict[str, str], source: str) -> str:
    unknown = sorted({name for name in _PLACEHOLDER.findall(text) if name not in filled})
    if unknown:
        raise SystemExit(f"{source}: no value for {', '.join('@' + n + '@' for n in unknown)}")
    rendered = _PLACEHOLDER.sub(lambda m: filled[m.group(1)], text)
    left = _PLACEHOLDER.findall(rendered)
    if left:
        raise SystemExit(f"{source}: a value left a placeholder behind: {left[:3]}")
    return rendered


def render_all(version: str, checksums: Path, out: Path) -> list[Path]:
    """Render every template into `out` and return the files written.

    Everything is rendered and checked in memory first (the Scoop manifest must
    parse as JSON), so a refusal writes nothing.
    """
    if version.startswith("v") and version[1:2].isdigit():
        raise SystemExit(f"--version takes the release without its tag's v: {version[1:]}, not {version}")
    _assets().checksums_name(version)  # refuses a version that cannot name an asset
    filled = values(version, read_checksums(checksums, version))
    pages: list[tuple[Path, str]] = []
    for template, target in OUTPUTS:
        text = render((PACKAGING / template).read_text(encoding="utf-8"), filled, template)
        if target.endswith(".json"):
            json.loads(text)
        pages.append((out / target.format(version=version), text))
    for path, text in pages:
        path.parent.mkdir(parents=True, exist_ok=True)
        # open(), not write_text(newline=...), which Python 3.9 lacks.
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    return [path for path, _ in pages]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True, help="the release, without the tag's v (0.7.0)")
    parser.add_argument("--checksums", required=True, type=Path, help="the release's checksums file")
    parser.add_argument("--out", required=True, type=Path, help="directory to write the rendered files under")
    args = parser.parse_args(argv)
    for path in render_all(args.version, args.checksums, args.out):
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

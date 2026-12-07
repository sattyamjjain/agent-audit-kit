#!/usr/bin/env python3
"""Render the CI templates under ci/ pinned to one release's image digest and wheel hash.

The templates in the repository pin the release by tag (`ghcr.io/...:X.Y.Z`,
`agent-audit-kit==X.Y.Z`), which `scripts/sync_repo_metadata.py --write` moves at
each release cut. A tag can be moved; a digest cannot, but a digest exists only
after the image is pushed, so it cannot be written into the tagged commit. This
script writes the digest-pinned copies instead, for the release to attach:
build-and-attest.yml runs it once the image is pushed, attests the archive, and
release.yml attaches `ci-templates-X.Y.Z.tar.gz` to the GitHub release.

Each file under ci/ is rendered as follows, and nothing else in it changes:

- every image reference, `ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z` or the
  GitLab template's `:${AAK_VERSION}`, becomes `:X.Y.Z@sha256:<digest>`;
- the `<digest>` placeholder in each header's `gh attestation verify` line becomes
  the digest;
- the CircleCI install step, `pip install "agent-audit-kit==X.Y.Z"`, becomes a
  download of that wheel, a `sha256sum --check` against the hash of the wheel the
  release built, and an install of the checked file. (pip's `--require-hashes`
  would need a hash for every dependency too, which no release of this project
  pins.)

It refuses (exit 1) a template that pins another release, an image reference or
pin it does not know how to render, and a rendered YAML file that no longer
parses, so a new template form cannot ship unpinned. The archive is
deterministic: sorted entries, mode 0644, owner 0, and the mtime of
`SOURCE_DATE_EPOCH` (0 when unset).

Usage:
    python scripts/render_ci_templates.py --version 1.2.3 --digest sha256:<64 hex> \\
        --wheel dist/agent_audit_kit-1.2.3-py3-none-any.whl --out ci-templates-1.2.3.tar.gz
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
import re
import sys
import tarfile
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
IMAGE = "ghcr.io/sattyamjjain/agent-audit-kit"

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[A-Za-z0-9.+-]*)$")
_ANY_IMAGE_RE = re.compile(re.escape(IMAGE) + r":(?P<tag>[^\s'\"@]+)(?P<digest>@sha256:[0-9a-f]{64})?")
_PLACEHOLDER = f"oci://{IMAGE}@sha256:<digest>"
_ANY_PIN_RE = re.compile(r"agent-audit-kit==(?P<v>[0-9][^\s'\"]*)")


class RenderError(Exception):
    """A template this script cannot pin; the message names the file."""


def _pip_block(indent: str, version: str, wheel_sha256: str) -> str:
    wheel = f"aak-wheel/agent_audit_kit-{version}-py3-none-any.whl"
    body = indent + "  "
    return (
        f"{indent}command: |\n"
        f'{body}python -m pip download --no-deps --only-binary=:all: --dest aak-wheel "agent-audit-kit=={version}"\n'
        f'{body}echo "{wheel_sha256}  {wheel}" | sha256sum --check -\n'
        f"{body}python -m pip install {wheel}"
    )


def render_text(name: str, text: str, version: str, digest: str, wheel_sha256: str) -> str:
    """`text` (the template `name`) with every pin moved onto `digest` and `wheel_sha256`.

    Raises:
        RenderError: the template pins another release, or a pin form this script does not render.
    """
    for match in _ANY_IMAGE_RE.finditer(text):
        if match.group("tag") not in (version, "${AAK_VERSION}") or match.group("digest"):
            raise RenderError(f"{name}: {match.group(0)} is not the {version} image by tag")
    for match in _ANY_PIN_RE.finditer(text):
        if match.group("v") != version:
            raise RenderError(f"{name}: pins agent-audit-kit=={match.group('v')}, not {version}")
    pinned = f"{IMAGE}:{version}@{digest}"
    out = text.replace(f"{IMAGE}:${{AAK_VERSION}}", pinned)
    out = re.sub(re.escape(f"{IMAGE}:{version}") + r"(?![\w.@-])", pinned, out)
    out = out.replace(_PLACEHOLDER, f"oci://{IMAGE}@{digest}")
    out, installs = re.subn(
        r'(?m)^(?P<indent>[ \t]*)command: pip install "agent-audit-kit==' + re.escape(version) + r'"[ \t]*$',
        lambda m: _pip_block(m.group("indent"), version, wheel_sha256), out,
    )
    # Each rendered install keeps one pin, on its download line; any other is a form not rendered.
    if len(_ANY_PIN_RE.findall(out)) != installs:
        raise RenderError(f"{name}: an agent-audit-kit=={version} pin this script does not render")
    return out


def _check_parses(name: str, text: str) -> None:
    if name.endswith((".yml", ".yaml")):
        try:
            yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise RenderError(f"{name}: no longer parses after rendering: {exc}") from None


def render_tree(root: Path, version: str, digest: str, wheel_sha256: str) -> dict[str, str]:
    """Every file under `root`/ci, rendered, keyed by its path relative to `root`.

    Raises:
        RenderError: a bad argument, or a template that cannot be pinned.
    """
    if not _VERSION_RE.match(version):
        raise RenderError(f"--version {version!r} is not a release version")
    if not _DIGEST_RE.match(digest):
        raise RenderError(f"--digest {digest!r} is not sha256:<64 lowercase hex>")
    if not re.fullmatch(r"[0-9a-f]{64}", wheel_sha256):
        raise RenderError("the wheel's SHA-256 is not 64 lowercase hex characters")
    files = sorted(p for p in (root / "ci").rglob("*") if p.is_file())
    if not files:
        raise RenderError(f"no templates under {root / 'ci'}")
    rendered: dict[str, str] = {}
    for path in files:
        name = path.relative_to(root).as_posix()
        out = render_text(name, path.read_text(encoding="utf-8"), version, digest, wheel_sha256)
        _check_parses(name, out)
        rendered[name] = out
    return rendered


def write_archive(files: dict[str, str], out: Path, mtime: int) -> None:
    """A gzip'd tar of `files`, the same bytes for the same input."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(files):
            data = files[name].encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, mtime
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    with out.open("wb") as fh, gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=mtime) as gz:
        gz.write(raw.getvalue())


def _wheel_sha256(wheel: Path, version: str) -> str:
    if wheel.name != f"agent_audit_kit-{version}-py3-none-any.whl":
        raise RenderError(f"--wheel {wheel.name} is not the {version} wheel")
    return hashlib.sha256(wheel.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--version", required=True, help="The release, X.Y.Z (no v).")
    parser.add_argument("--digest", required=True, help="The pushed image's digest, sha256:<64 hex>.")
    parser.add_argument("--wheel", required=True, type=Path, help="The wheel the release built.")
    parser.add_argument("--out", required=True, type=Path, help="The archive to write (.tar.gz).")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="The checkout holding ci/.")
    args = parser.parse_args(argv)
    try:
        files = render_tree(args.root, args.version, args.digest, _wheel_sha256(args.wheel, args.version))
    except (RenderError, OSError) as exc:
        sys.stderr.write(f"render_ci_templates: {exc}\n")
        return 1
    write_archive(files, args.out, int(os.environ.get("SOURCE_DATE_EPOCH", "0") or 0))
    for name in files:
        sys.stdout.write(f"{name}: pinned to {args.digest}\n")
    sys.stdout.write(f"wrote {args.out}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

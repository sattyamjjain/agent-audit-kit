#!/usr/bin/env python3
"""Build the agent plugin's distribution tree, the root of `agent-audit-kit-plugin`.

`integrations/plugin/` is the source of truth (docs/agent-plugin.md); the release
mirrors it to its own repository, whose root is the plugin, because Gemini's gallery
needs `gemini-extension.json` at a repository root and a marketplace add clones the
whole repository. Two targets:

- `full` (default): every file of the tree, unchanged.
- `codex-directory`: what OpenAI's plugin directory accepts. Plugins with lifecycle
  hooks are not eligible for it (Codex plugin docs), so this target keeps only the
  portable core Codex reads, `plugin.json` without its `extensions."com.openai".hooks`
  key, `mcp.json`, `skills/`, `README.md` and `LICENSE`: no hook file, and no other
  host's manifest pointing at one.

Usage:
    python scripts/build_plugin_dist.py --out DIR [--target full|codex-directory] [--zip FILE]

`--out` must not exist or be an empty directory. `--zip` also writes the tree as a
zip archive with fixed timestamps and sorted entries, so the same tree gives the same
bytes. A symbolic link in the source tree is refused rather than followed.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN = REPO_ROOT / "integrations" / "plugin"

TARGETS = ("full", "codex-directory")
#: The top-level entries the `codex-directory` target keeps.
CODEX_DIRECTORY_KEEP = ("plugin.json", "mcp.json", "skills", "README.md", "LICENSE")
#: Files no target copies: editor and OS litter, never part of the plugin.
_SKIP_NAMES = frozenset({".DS_Store", "__pycache__", "Thumbs.db"})
#: A zip entry's timestamp: the earliest a zip can record, the same on every build.
_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)


def source_files(source: Path = PLUGIN) -> list[Path]:
    """Every file of the plugin tree, relative to it, sorted.

    Raises:
        SystemExit: the tree holds a symbolic link.
    """
    out: list[Path] = []
    for item in sorted(source.rglob("*")):
        relative = item.relative_to(source)
        if any(part in _SKIP_NAMES for part in relative.parts):
            continue
        if item.is_symlink():
            raise SystemExit(f"refusing {relative.as_posix()}: a symbolic link in the plugin tree")
        if item.is_file():
            out.append(relative)
    return out


def _selected(files: list[Path], target: str) -> list[Path]:
    if target == "full":
        return files
    return [f for f in files if f.parts[0] in CODEX_DIRECTORY_KEEP]


def _without_hooks(text: str) -> str:
    """`plugin.json` with `extensions."com.openai".hooks` removed."""
    doc = json.loads(text)
    openai = doc.get("extensions", {}).get("com.openai", {})
    openai.pop("hooks", None)
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def build(out: Path, target: str = "full", source: Path = PLUGIN) -> list[Path]:
    """Write the `target` tree into `out`; the files written, relative to it.

    Raises:
        SystemExit: an unknown target, or `out` exists and is not an empty directory.
    """
    if target not in TARGETS:
        raise SystemExit(f"unknown target {target!r}; choose one of {', '.join(TARGETS)}")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise SystemExit(f"{out} exists and is not an empty directory")
    files = _selected(source_files(source), target)
    for relative in files:
        dest = out / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        if target == "codex-directory" and relative == Path("plugin.json"):
            dest.write_text(_without_hooks((source / relative).read_text(encoding="utf-8")), encoding="utf-8")
        else:
            shutil.copyfile(source / relative, dest)
    return files


def write_zip(tree: Path, files: list[Path], archive: Path) -> None:
    """Zip `files` of `tree` into `archive`, deterministically."""
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for relative in sorted(files, key=lambda p: p.as_posix()):
            info = zipfile.ZipInfo(relative.as_posix(), date_time=_ZIP_EPOCH)
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, (tree / relative).read_bytes())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--out", required=True, type=Path, help="Directory to write the tree into.")
    parser.add_argument("--target", default="full", choices=TARGETS)
    parser.add_argument("--zip", type=Path, default=None, help="Also write the tree as this zip archive.")
    args = parser.parse_args(argv)
    files = build(args.out, args.target)
    if args.zip is not None:
        write_zip(args.out, files, args.zip)
    print(f"wrote {len(files)} files to {args.out} ({args.target})"
          + (f" and {args.zip}" if args.zip is not None else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())

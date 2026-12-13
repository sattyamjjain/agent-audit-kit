#!/usr/bin/env python3
"""Build the agent plugin's distribution tree, the root of `agent-audit-kit-plugin`.

`integrations/plugin/` is the source of truth (docs/agent-plugin.md); the release
mirrors it to its own repository, whose root is the plugin, because Gemini's gallery
needs `gemini-extension.json` at a repository root and a marketplace add clones the
whole repository. Three targets:

- `full` (default): every file of the tree, unchanged.
- `codex-directory`: what OpenAI's plugin directory accepts. Plugins with lifecycle
  hooks are not eligible for it (Codex plugin docs), so this target keeps only the
  portable core Codex reads, `plugin.json` without its `extensions."com.openai".hooks`
  key, `mcp.json`, `skills/`, `README.md` and `LICENSE`: no hook file, and no other
  host's manifest pointing at one.
- `codex-skills`: the skills alone, for the public directory, which also leaves out a
  plugin that starts a local MCP server. It keeps `plugin.json` with no `hooks`,
  `mcpServers` or `lspServers` key at any depth, `skills/` and `LICENSE`, and adds what
  the listing needs: a short description of at most 30 characters and an icon
  (`assets/logo.png`, the VS Code extension's mark) in `extensions."com.openai".interface`,
  and a README written for this edition in place of the full plugin's.

Usage:
    python scripts/build_plugin_dist.py --out DIR [--target full|codex-directory|codex-skills] [--zip FILE]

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
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN = REPO_ROOT / "integrations" / "plugin"

TARGETS = ("full", "codex-directory", "codex-skills")
#: The top-level entries the `codex-directory` target keeps.
CODEX_DIRECTORY_KEEP = ("plugin.json", "mcp.json", "skills", "README.md", "LICENSE")
#: The top-level entries `codex-skills` copies; it writes its own README.md and adds the icon.
CODEX_SKILLS_KEEP = ("plugin.json", "skills", "LICENSE")
_KEEP = {"codex-directory": CODEX_DIRECTORY_KEEP, "codex-skills": CODEX_SKILLS_KEEP}
#: The icon `codex-skills` ships, the project's 256x256 mark, and its path in the package.
ICON = REPO_ROOT / "vscode-extension" / "images" / "icon.png"
ICON_AS = Path("assets") / "logo.png"
#: What `codex-skills` sets in `extensions."com.openai".interface`: the directory listing
#: takes a short description of at most 30 characters, and an icon.
CODEX_SKILLS_INTERFACE = {
    "shortDescription": "Offline agent security checks",
    "logo": f"./{ICON_AS.as_posix()}",
    "composerIcon": f"./{ICON_AS.as_posix()}",
}
#: Keys the `codex-skills` manifest carries at no depth: no hook and no local server.
_HOOK_AND_SERVER_KEYS = frozenset({"hooks", "mcpServers", "lspServers"})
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
    return [f for f in files if f.parts[0] in _KEEP[target]]


def _without_hooks(text: str) -> str:
    """`plugin.json` with `extensions."com.openai".hooks` removed."""
    doc = json.loads(text)
    openai = doc.get("extensions", {}).get("com.openai", {})
    openai.pop("hooks", None)
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def _drop_keys(value: Any, keys: frozenset[str]) -> Any:
    """`value`, a parsed JSON document, without any object member named in `keys`."""
    if isinstance(value, dict):
        return {k: _drop_keys(v, keys) for k, v in value.items() if k not in keys}
    if isinstance(value, list):
        return [_drop_keys(v, keys) for v in value]
    return value


def _skills_only(text: str) -> str:
    """`plugin.json` with no hook or server key, and the directory listing's interface fields."""
    doc = _drop_keys(json.loads(text), _HOOK_AND_SERVER_KEYS)
    openai = doc.setdefault("extensions", {}).setdefault("com.openai", {})
    openai.setdefault("interface", {}).update(CODEX_SKILLS_INTERFACE)
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


_MANIFEST = {"codex-directory": _without_hooks, "codex-skills": _skills_only}


def _summary(skill_md: Path) -> str:
    """The first sentence of a SKILL.md's one-line `description:` in its front matter.

    Raises:
        SystemExit: the front matter has no such line.
    """
    lines = skill_md.read_text(encoding="utf-8").splitlines()
    end = lines.index("---", 1) if lines[:1] == ["---"] and "---" in lines[1:] else 0
    for line in lines[1:end]:
        if line.startswith("description: "):
            return line[len("description: "):].split(". ")[0].rstrip(".") + "."
    raise SystemExit(f"{skill_md}: no one-line description in its front matter")


def skills_readme(source: Path, files: list[Path]) -> str:
    """The `codex-skills` README: its skills, how they run, and where the hooks and server are."""
    manifest = json.loads((source / "plugin.json").read_text(encoding="utf-8"))
    version, docs = manifest["version"], manifest["homepage"]
    skills = [f"- `{f.parts[1]}`: {_summary(source / f)}"
              for f in files if len(f.parts) == 3 and f.parts[0] == "skills" and f.name == "SKILL.md"]
    return "\n".join([
        "# AgentAuditKit skills",
        "",
        "Agent Skills from AgentAuditKit, a security scanner for agent configuration:",
        "",
        *skills,
        "",
        f"Each skill runs AgentAuditKit {version} with uv (`uvx agent-audit-kit=={version}`).",
        "uv downloads that release once, on first use. After that every check runs offline",
        "and nothing leaves the machine.",
        "",
        f"This edition has no hooks and no MCP server. The full plugin has both ({docs}).",
        "In a project, `aak integrate codex` writes the MCP server into its Codex config,",
        "and `aak integrate codex --experimental-hooks` adds the config-gate hooks too.",
    ]) + "\n"


def _add_skills_extras(out: Path, source: Path, files: list[Path]) -> list[Path]:
    """Write the `codex-skills` README and icon into `out`; their paths, relative to it.

    Raises:
        SystemExit: the icon is a symbolic link.
    """
    if ICON.is_symlink():
        raise SystemExit(f"refusing {ICON}: a symbolic link")
    (out / ICON_AS).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ICON, out / ICON_AS)
    (out / "README.md").write_text(skills_readme(source, files), encoding="utf-8")
    return [Path("README.md"), ICON_AS]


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
        rewrite = _MANIFEST.get(target) if relative == Path("plugin.json") else None
        if rewrite is not None:
            dest.write_text(rewrite((source / relative).read_text(encoding="utf-8")), encoding="utf-8")
        else:
            shutil.copyfile(source / relative, dest)
    if target == "codex-skills":
        files = sorted([*files, *_add_skills_extras(out, source, files)])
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

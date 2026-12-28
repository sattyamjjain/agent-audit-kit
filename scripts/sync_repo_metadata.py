#!/usr/bin/env python3
"""Sync repo-level metadata with the shipped release.

Five jobs:

1. Rewrite every `sattyamjjain/agent-audit-kit@vX.Y.Z` reference, pre-commit
   `rev:`, pinned `ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z` image, pinned
   `uvx agent-audit-kit@X.Y.Z` run, `agent-audit-kit==X.Y.Z` requirement, GitLab
   template `AAK_VERSION: "X.Y.Z"`, tag-pinned CI template URL, Azure Pipelines
   repository `ref: refs/tags/vX.Y.Z` and Agent Skill `aak-version: "X.Y.Z"` in
   README.md + docs/**/*.md + the Markdown under integrations/ (PLUGIN_TREE) +
   the agent plugin's JSON files + the copy-paste examples in EXAMPLE_FILES +
   every CI template under ci/ to the version recorded in pyproject.toml.
2. Keep CITATION.cff's `version` / `date-released` on the shipped release.
3. Generate the target GitHub repo-description string so CI can
   `gh repo edit --description "$(python scripts/sync_repo_metadata.py --description)"`.
4. Keep the editor extensions on the release's version: the VS Code extension's
   `package.json`, and the Zed extension's `extension.toml`, `Cargo.toml` and
   `Cargo.lock` (`EDITOR_VERSION_FIELDS`).
5. Keep the agent plugin's manifests and the MCP Registry entry on the release's
   version, one JSON pointer per field (`PLUGIN_VERSION_FIELDS`).

On (2): CITATION.cff carried a comment reading "Bump `version` and `date-released`
with each release", which is an instruction to a human and was therefore obeyed
until it wasn't. It sat at 0.3.83 / 2026-08-17 while the repo shipped 0.3.93 --
ten releases of drift on the file GitHub renders as "Cite this repository", i.e.
the one surface whose entire purpose is telling a stranger which version they
measured. Nothing checked it: test_version_consistency covers pyproject,
__version__, the README pins and the tag, and stops there.

Neither field is hand-written now. `version` comes from pyproject, and
`date-released` from the CHANGELOG's dated heading for exactly that version --
the release date is already written down there, so asking a human to retype it
somewhere else only creates a second place to be wrong.


Pre-commit use: `python scripts/sync_repo_metadata.py --check` exits
non-zero if README / docs disagree with the live pyproject version.
`--write` rewrites on disk. `--description` prints the canonical
repo-description and exits.

Hard constraints:
- Never auto-edit docs/launch/release-notes-v*.md — those are historical
  artifacts and should pin the version they documented.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

try:  # Python 3.11+ stdlib
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]


REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = REPO_ROOT / "pyproject.toml"
README = REPO_ROOT / "README.md"
DOCS_DIR = REPO_ROOT / "docs"
AAK_PKG = REPO_ROOT / "agent_audit_kit" / "__init__.py"

_REPO_REF_RE = re.compile(r"sattyamjjain/agent-audit-kit@v\d+\.\d+\.\d+")
# Pre-commit `rev:` strings under a `repos:` block. We only rewrite a
# `rev: vX.Y.Z` line when the surrounding YAML names this repo — a bare
# `rev: v1.2.3` could belong to any hook in the README's example list.
_PRECOMMIT_BLOCK_RE = re.compile(
    r"(?P<prefix>repo:\s*https://github\.com/sattyamjjain/agent-audit-kit\s*\n\s*rev:\s*)"
    r"v\d+\.\d+\.\d+"
)
_HISTORY_STEM_RE = re.compile(r"release-notes-v\d+\.\d+\.\d+")
# A pinned image. Image tags carry no `v` (release.yml strips it), and only a
# version tag is rewritten: `:latest`, `:nightly` and a `:<tag>` placeholder are
# left alone. docs/gitlab-ci.md sat on `:0.2.0` until 0.6.9 because nothing here
# looked at image tags at all.
_IMAGE_TAG_RE = re.compile(r"ghcr\.io/sattyamjjain/agent-audit-kit:\d+\.\d+\.\d+")
_IMAGE = "ghcr.io/sattyamjjain/agent-audit-kit"
# A pinned one-off run, `uvx agent-audit-kit@1.2.3`. The quick start runs the
# newest release unpinned; a page that pins one is moved like an image tag.
_UVX_PIN_RE = re.compile(r"(uvx\s+agent-audit-kit@)\d+\.\d+\.\d+")
# The GitLab template's release pin and the tag-pinned include that fetches it.
# The template sat on `AAK_VERSION: "0.3.0"` through 0.6.39 because neither
# pattern was here: nothing a release ran ever looked at the file. The include
# names the tag rather than main because the release PR merges before the tag's
# image exists, so main's template can name an image tag nobody can pull yet.
_GITLAB_VERSION_RE = re.compile(r'(AAK_VERSION:\s*")\d+\.\d+\.\d+(")')
# The Agent Skills under integrations/plugin/skills/ run one release, `uvx
# agent-audit-kit==X.Y.Z <command>`, name it in `compatibility` and grant exactly
# those command lines in `allowed-tools`, and record it in `metadata` as
# `aak-version: "X.Y.Z"`. A skill left on the previous release after a cut would
# run commands and flags that release does not have, so every pin moves here.
_REQUIREMENT_PIN_RE = re.compile(r"(agent-audit-kit==)\d+\.\d+\.\d+")
_SKILL_VERSION_RE = re.compile(r'(aak-version:\s*")\d+\.\d+\.\d+(")')
_RAW_TAG_RE = re.compile(
    r"(raw\.githubusercontent\.com/sattyamjjain/agent-audit-kit/)v\d+\.\d+\.\d+(/ci/)"
)
# The Azure Pipelines template is used from a repository resource that names
# this repository and a release tag (`ref: refs/tags/vX.Y.Z` on the next line).
_AZURE_REF_RE = re.compile(
    r"(name:\s*sattyamjjain/agent-audit-kit[ \t]*\r?\n[ \t#]*ref:\s*refs/tags/)v\d+\.\d+\.\d+"
)

CITATION = REPO_ROOT / "CITATION.cff"
CHANGELOG = REPO_ROOT / "CHANGELOG.md"

# Top-level keys only. `preferred-citation` carries its own `version:` (the
# report's, which moves when a measurement changes, not when the software ships),
# so an unanchored pattern would rewrite the report's identity on every release --
# the exact confusion the file's header comment exists to prevent.
_CFF_VERSION_RE = re.compile(r'(?m)^version:\s*"[^"]*"')
_CFF_DATE_RE = re.compile(r'(?m)^date-released:\s*"[^"]*"')


def _release_date(version: str) -> str | None:
    """The date on the CHANGELOG heading for ``version``, or None if undated.

    Returns None for a version that exists only under `## [Unreleased]`, which is
    the honest answer: a release that has not happened has no release date, and
    inventing today's would put a lie in the citation metadata.
    """
    if not CHANGELOG.is_file():
        return None
    m = re.search(
        rf"^##\s*\[{re.escape(version)}\]\s*-\s*(\d{{4}}-\d{{2}}-\d{{2}})\s*$",
        CHANGELOG.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    return m.group(1) if m else None


def _citation_drift(version: str) -> list[str]:
    """Human-readable descriptions of every stale field in CITATION.cff."""
    if not CITATION.is_file():
        return []
    text = CITATION.read_text(encoding="utf-8")
    out: list[str] = []
    m = _CFF_VERSION_RE.search(text)
    if m and m.group(0) != f'version: "{version}"':
        out.append(f"CITATION.cff {m.group(0)!r} should be 'version: \"{version}\"'")
    date = _release_date(version)
    d = _CFF_DATE_RE.search(text)
    if date and d and d.group(0) != f'date-released: "{date}"':
        out.append(
            f"CITATION.cff {d.group(0)!r} should be 'date-released: \"{date}\"' "
            f"(the CHANGELOG heading for {version})"
        )
    return out


def _rewrite_citation(version: str) -> bool:
    if not CITATION.is_file():
        return False
    text = CITATION.read_text(encoding="utf-8")
    new = _CFF_VERSION_RE.sub(f'version: "{version}"', text, count=1)
    date = _release_date(version)
    if date:
        new = _CFF_DATE_RE.sub(f'date-released: "{date}"', new, count=1)
    if new != text:
        CITATION.write_text(new, encoding="utf-8")
        return True
    return False


# The editor extensions ride the release train. Each one starts the AAK release
# of its own version when the CLI on PATH is another one (`uvx
# agent-audit-kit==<its version> inspect-ide --serve`), so its version is AAK's and
# moves in the release PR with everything else here. One pattern per field, each
# matching exactly the field it moves (`v`): the manifest's top-level version, not
# a dependency's. The VS Code lockfile states the manifest's version twice, at its
# top and in its root package entry: `npm ci` reads neither, but `npm install`
# rewrites both, so a lockfile left behind would turn up changed in a contributor's
# next build.
EDITOR_VERSION_FIELDS: tuple[tuple[Path, re.Pattern[str]], ...] = (
    (REPO_ROOT / "vscode-extension" / "package.json", re.compile(r'(?m)^  "version": "(?P<v>[^"\n]*)",$')),
    (
        REPO_ROOT / "vscode-extension" / "package-lock.json",
        re.compile(r'\A\{\n  "name": "agent-audit-kit",\n  "version": "(?P<v>[^"\n]*)",\n'),
    ),
    (
        REPO_ROOT / "vscode-extension" / "package-lock.json",
        re.compile(r'(?m)^    "": \{\n      "name": "agent-audit-kit",\n      "version": "(?P<v>[^"\n]*)",$'),
    ),
    (REPO_ROOT / "editors" / "zed" / "extension.toml", re.compile(r'(?m)^version = "(?P<v>[^"\n]*)"$')),
    (
        REPO_ROOT / "editors" / "zed" / "Cargo.toml",
        re.compile(r'(?m)\A\[package\]\n(?:(?!\[)[^\n]*\n)*?version = "(?P<v>[^"\n]*)"$'),
    ),
    (
        REPO_ROOT / "editors" / "zed" / "Cargo.lock",
        re.compile(r'(?m)^name = "agent_audit_kit_lsp"\nversion = "(?P<v>[^"\n]*)"$'),
    ),
)


def _shown(path: Path) -> str:
    try:
        return path.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def _editor_drift(version: str) -> list[str]:
    """A line per editor version field that is missing or names another version."""
    out: list[str] = []
    for path, pattern in EDITOR_VERSION_FIELDS:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            out.append(f"{_shown(path)} is missing")
            continue
        m = pattern.search(text)
        if m is None:
            out.append(f"{_shown(path)} has no version field where this script looks for one")
        elif m.group("v") != version:
            out.append(f"{_shown(path)} version {m.group('v')!r} should be {version!r}")
    return out


def _rewrite_editor_versions(version: str) -> list[Path]:
    """Set every editor version field to ``version``; the files changed."""
    changed: list[Path] = []
    for path, pattern in EDITOR_VERSION_FIELDS:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        m = pattern.search(text)
        if m is None or m.group("v") == version:
            continue
        path.write_text(text[: m.start("v")] + version + text[m.end("v"):], encoding="utf-8")
        changed.append(path)
    return changed


# The agent plugin (integrations/plugin/, docs/agent-plugin.md) states the release in
# a manifest field per host, and the MCP Registry entry in two version fields and its
# image tag. A manifest left on the previous release after a cut would offer users an
# older plugin than its pins run, so each field moves here. A row is the file, a JSON
# pointer (RFC 6901) to the field, and the value the field holds, `{v}` standing for
# the release. `--write` rewrites a file as `json.dumps(indent=2)` writes it, which is
# how each one is committed (`tests/test_plugin_tree.py` holds that).
_PLUGIN_DIR = REPO_ROOT / "integrations" / "plugin"
_REGISTRY_ENTRY_PATH = REPO_ROOT / "integrations" / "mcp-registry" / "server.json"
PLUGIN_VERSION_FIELDS: tuple[tuple[Path, str, str], ...] = (
    (_PLUGIN_DIR / "plugin.json", "/version", "{v}"),
    (_PLUGIN_DIR / ".claude-plugin" / "plugin.json", "/version", "{v}"),
    (_PLUGIN_DIR / ".cursor-plugin" / "plugin.json", "/version", "{v}"),
    (_PLUGIN_DIR / "gemini-extension.json", "/version", "{v}"),
    (_PLUGIN_DIR / ".github" / "plugin" / "marketplace.json", "/metadata/version", "{v}"),
    (_PLUGIN_DIR / ".github" / "plugin" / "marketplace.json", "/plugins/0/version", "{v}"),
    (_REGISTRY_ENTRY_PATH, "/version", "{v}"),
    (_REGISTRY_ENTRY_PATH, "/packages/0/version", "{v}"),
    (_REGISTRY_ENTRY_PATH, "/packages/1/identifier", "ghcr.io/sattyamjjain/agent-audit-kit:{v}"),
)


def _pointer_slot(doc: Any, pointer: str) -> tuple[Any, Any]:
    """(container, slot) of the field `pointer` names in `doc`.

    Raises:
        KeyError, IndexError, TypeError, ValueError: the pointer names no field.
    """
    parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer.split("/")[1:]]
    if not parts:
        raise ValueError("an empty pointer names the whole document")
    node = doc
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]
    slot: Any = int(parts[-1]) if isinstance(node, list) else parts[-1]
    _ = node[slot]  # raises when the field is absent
    return node, slot


def _plugin_drift(version: str) -> list[str]:
    """A line per plugin or registry version field that is missing or names another release."""
    out: list[str] = []
    for path, pointer, template in PLUGIN_VERSION_FIELDS:
        want = template.format(v=version)
        try:
            node, slot = _pointer_slot(json.loads(path.read_text(encoding="utf-8")), pointer)
        except OSError:
            out.append(f"{_shown(path)} is missing")
            continue
        except (KeyError, IndexError, TypeError, ValueError):
            out.append(f"{_shown(path)} has no field at {pointer}")
            continue
        if node[slot] != want:
            out.append(f"{_shown(path)} {pointer} {node[slot]!r} should be {want!r}")
    return out


def _rewrite_plugin_versions(version: str) -> list[Path]:
    """Set every plugin and registry version field to the release; the files changed."""
    by_file: dict[Path, list[tuple[str, str]]] = defaultdict(list)
    for path, pointer, template in PLUGIN_VERSION_FIELDS:
        by_file[path].append((pointer, template.format(v=version)))
    changed: list[Path] = []
    for path, fields in by_file.items():
        try:
            text = path.read_text(encoding="utf-8")
            doc = json.loads(text)
            for pointer, want in fields:
                node, slot = _pointer_slot(doc, pointer)
                node[slot] = want
        except (OSError, KeyError, IndexError, TypeError, ValueError):
            continue  # `--check` names the file
        new = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        if new != text:
            path.write_text(new, encoding="utf-8")
            changed.append(path)
    return changed


def _read_version() -> str:
    with PYPROJECT.open("rb") as fh:
        data = tomllib.load(fh)
    return str(data["project"]["version"])


def _read_rule_count() -> int:
    text = AAK_PKG.read_text(encoding="utf-8")
    m = re.search(r"RULE_COUNT\s*=\s*(\d+)", text)
    if not m:
        raise RuntimeError("RULE_COUNT not found in agent_audit_kit/__init__.py")
    return int(m.group(1))


# Directories whose files are dated artifacts: they record what was true at a
# named point and must keep pinning the version they documented.
#
# The module docstring has always stated that principle, but it was implemented
# for exactly one filename pattern (`release-notes-v*.md`), so every release
# quietly rewrote `@vX.Y.Z` inside launch collateral and dated preset docs --
# editing a published social thread to quote a version it never quoted.
# `scripts/check_counts.py` already treats these same paths as frozen; the two
# guards now agree instead of one freezing a file the other rewrites.
_FROZEN_DIR_PARTS: tuple[str, ...] = (
    "changelog/archive/",  # frozen changelog history
    "presets/",            # "shipped in vX" dated preset facts
    "launch/",             # dated launch collateral (threads, posts, blog drafts)
)


def _is_frozen(path: Path) -> bool:
    """Dated artifacts keep the version they documented."""
    if _HISTORY_STEM_RE.search(path.stem):
        return True
    posix = path.as_posix()
    return any(part in posix for part in _FROZEN_DIR_PARTS)


# Copy-paste examples outside README and docs/ that pin a release. Nothing
# rewrote them, so by 0.6.20 the Action example still pinned v0.3.34 and the
# pre-commit example v0.2.0: the two files a new user is most likely to copy
# verbatim. Listing them here puts them under the same --check as the README.
EXAMPLE_FILES: tuple[Path, ...] = (
    REPO_ROOT / "examples" / "ci-integration" / "github-actions-sarif.yml",
    REPO_ROOT / "examples" / "ci-integration" / "pre-commit-config.yaml",
    REPO_ROOT / "integrations" / "mcp-registry" / "server.json",
    REPO_ROOT / "integrations" / "megalinter" / "mega-linter-plugin-agent-audit-kit"
    / "agent-audit-kit.megalinter-descriptor.yml",
)
# The CI templates a user includes, applies or copies whole (GitLab, Azure
# Pipelines, Jenkins, Bitbucket, CircleCI, Tekton): every file under ci/, each
# pinning the release by image tag, `AAK_VERSION`, `agent-audit-kit==`, a raw
# include URL or an Azure repository ref. A new template is covered by being there.
CI_DIR = REPO_ROOT / "ci"


def _ci_files() -> list[Path]:
    return sorted(p for p in CI_DIR.rglob("*") if p.is_file()) if CI_DIR.is_dir() else []

# The MCP Registry entry names the release twice besides its image tag: the entry's
# own `version` and the PyPI package's. Only in that file is every `"version"` a
# release of AgentAuditKit, so the pattern is applied to it alone.
_REGISTRY_ENTRY = "server.json"
# The MCP client snippets in docs/mcp-server.md pass the pinned package to uvx as one
# quoted argv word (`"agent-audit-kit@0.6.39"` in JSON and TOML), which the uvx
# pattern above, written for a command line, does not see.
_QUOTED_PIN_RE = re.compile(r'(["\']agent-audit-kit@)\d+\.\d+\.\d+(["\'])')
_JSON_VERSION_RE = re.compile(r'("version"\s*:\s*")\d+\.\d+\.\d+(")')


# The assistant integrations (the Agent Skills, and the plugin that will bundle
# them) pin the release in Markdown; every `.md` below this directory is read.
PLUGIN_TREE = REPO_ROOT / "integrations"


def _iter_docs() -> list[Path]:
    out: list[Path] = [README] if README.is_file() else []
    if DOCS_DIR.is_dir():
        out.extend(p for p in DOCS_DIR.rglob("*.md") if not _is_frozen(p))
    if PLUGIN_TREE.is_dir():
        out.extend(sorted(p for p in PLUGIN_TREE.rglob("*.md") if not _is_frozen(p)))
    # The plugin's JSON files run the release (`uvx agent-audit-kit==X.Y.Z ...` in its
    # MCP, LSP and hook files); scripts/gen_plugin_files.py renders the same pins, so
    # its `--check` stays clean after `--write`.
    if _PLUGIN_DIR.is_dir():
        out.extend(sorted(_PLUGIN_DIR.rglob("*.json")))
    out.extend(p for p in EXAMPLE_FILES if p.is_file())
    out.extend(_ci_files())
    return out


def _rewrite(doc: Path, target_ref: str, target_version: str) -> tuple[bool, int]:
    text = doc.read_text(encoding="utf-8")
    new_text, n_action = _REPO_REF_RE.subn(target_ref, text)
    new_text, n_rev = _PRECOMMIT_BLOCK_RE.subn(
        lambda m: f"{m.group('prefix')}v{target_version}",
        new_text,
    )
    new_text, n_image = _IMAGE_TAG_RE.subn(f"{_IMAGE}:{target_version}", new_text)
    new_text, n_uvx = _UVX_PIN_RE.subn(lambda m: f"{m.group(1)}{target_version}", new_text)
    new_text, n_gitlab = _GITLAB_VERSION_RE.subn(
        lambda m: f"{m.group(1)}{target_version}{m.group(2)}", new_text
    )
    new_text, n_raw = _RAW_TAG_RE.subn(
        lambda m: f"{m.group(1)}v{target_version}{m.group(2)}", new_text
    )
    new_text, n_azure = _AZURE_REF_RE.subn(lambda m: f"{m.group(1)}v{target_version}", new_text)
    new_text, n_quoted = _QUOTED_PIN_RE.subn(lambda m: f"{m.group(1)}{target_version}{m.group(2)}", new_text)
    new_text, n_requirement = _REQUIREMENT_PIN_RE.subn(lambda m: f"{m.group(1)}{target_version}", new_text)
    new_text, n_skill = _SKILL_VERSION_RE.subn(lambda m: f"{m.group(1)}{target_version}{m.group(2)}", new_text)
    n_json = 0
    if doc.name == _REGISTRY_ENTRY:
        new_text, n_json = _JSON_VERSION_RE.subn(lambda m: f"{m.group(1)}{target_version}{m.group(2)}", new_text)
    total = (
        n_action + n_rev + n_image + n_uvx + n_gitlab + n_raw + n_azure + n_json + n_quoted + n_requirement + n_skill
    )
    if total and new_text != text:
        doc.write_text(new_text, encoding="utf-8")
        return True, total
    return False, 0


def _drifts(text: str, target_ref: str, target_version: str, name: str = "") -> bool:
    """True when ``text`` (of the file ``name``) pins any release other than ``target_version``."""
    if name == _REGISTRY_ENTRY and any(
        not m.group(0).endswith(f'{target_version}"') for m in _JSON_VERSION_RE.finditer(text)
    ):
        return True
    target_rev = f"v{target_version}"
    target_image = f"{_IMAGE}:{target_version}"
    target_gitlab = f'"{target_version}"'
    target_raw = f"/{target_rev}/ci/"
    return (
        any(m.group(0) != target_ref for m in _REPO_REF_RE.finditer(text))
        or any(not m.group(0).endswith(target_rev) for m in _PRECOMMIT_BLOCK_RE.finditer(text))
        or any(m.group(0) != target_image for m in _IMAGE_TAG_RE.finditer(text))
        or any(not m.group(0).endswith(f"@{target_version}") for m in _UVX_PIN_RE.finditer(text))
        or any(m.group(0)[1:-1] != f"agent-audit-kit@{target_version}" for m in _QUOTED_PIN_RE.finditer(text))
        or any(not m.group(0).endswith(target_gitlab) for m in _GITLAB_VERSION_RE.finditer(text))
        or any(not m.group(0).endswith(target_raw) for m in _RAW_TAG_RE.finditer(text))
        or any(not m.group(0).endswith(f"refs/tags/{target_rev}") for m in _AZURE_REF_RE.finditer(text))
        or any(m.group(0) != f"agent-audit-kit=={target_version}" for m in _REQUIREMENT_PIN_RE.finditer(text))
        or any(not m.group(0).endswith(f'"{target_version}"') for m in _SKILL_VERSION_RE.finditer(text))
    )


def _check(target_ref: str, target_version: str) -> list[Path]:
    return [
        doc for doc in _iter_docs()
        if _drifts(doc.read_text(encoding="utf-8"), target_ref, target_version, doc.name)
    ]


def _description_string() -> str:
    """The canonical GitHub repo description.

    Delegates to ``render_repo_metadata.render()`` rather than composing a second
    string. Until 2026-09-01 it built its own, and the two disagreed: this module
    is what ``sync-repo-metadata.yml`` would WRITE, while ``description-liveness``
    in release.yml compares the live value against ``render_repo_metadata``. So
    the automation and its own checker wanted different text, and the only reason
    that never produced a permanently red gate is that the write step has never
    run -- it needs a METADATA_SYNC_TOKEN that does not exist. Two latent bugs
    were cancelling each other out.

    ``.github/repo-metadata.yml`` holds the template; every count in it is
    substituted from code there, so nothing needs re-deriving here.
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "_render_repo_metadata", Path(__file__).resolve().parent / "render_repo_metadata.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return str(module.render())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="exit 1 if pins drift")
    mode.add_argument("--write", action="store_true", help="rewrite README+docs")
    mode.add_argument(
        "--description",
        action="store_true",
        help="print the canonical GitHub repo description and exit",
    )
    args = parser.parse_args(argv)

    version = _read_version()
    target_ref = f"sattyamjjain/agent-audit-kit@v{version}"

    if args.description:
        sys.stdout.write(_description_string() + "\n")
        return 0

    if args.check:
        drift = _check(target_ref, version)
        cff = _citation_drift(version)
        editors = _editor_drift(version)
        plugin = _plugin_drift(version)
        if not drift and not cff and not editors and not plugin:
            return 0
        if drift:
            sys.stderr.write(
                "pin drift: docs reference a version other than "
                f"{target_ref!r}:\n"
            )
            for doc in drift:
                sys.stderr.write(f"  - {doc.relative_to(REPO_ROOT)}\n")
        for line in cff + editors + plugin:
            sys.stderr.write(f"  - {line}\n")
        sys.stderr.write(
            "Run `python scripts/sync_repo_metadata.py --write` to fix.\n"
        )
        return 1

    # --write
    total = 0
    for doc in _iter_docs():
        wrote, n = _rewrite(doc, target_ref, version)
        if wrote:
            sys.stdout.write(
                f"{doc.relative_to(REPO_ROOT)}: {n} rewrite(s) → {target_ref}\n"
            )
            total += n
    if _rewrite_citation(version):
        date = _release_date(version)
        sys.stdout.write(
            f"CITATION.cff: version → {version}"
            + (f", date-released → {date}\n" if date else " (no dated CHANGELOG heading yet)\n")
        )
        total += 1
    for path in _rewrite_editor_versions(version):
        sys.stdout.write(f"{_shown(path)}: version → {version}\n")
        total += 1
    for path in _rewrite_plugin_versions(version):
        sys.stdout.write(f"{_shown(path)}: version fields → {version}\n")
        total += 1
    if total == 0:
        sys.stdout.write("no changes needed.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

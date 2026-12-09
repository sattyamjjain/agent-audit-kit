#!/usr/bin/env python3
"""Other clients' hook files: the code-search sample, its pins and the blind sheet.

The plan on this directory's RESULTS.md: up to 150 hook files per client, for each
client whose hook files AAK-HOOK-001..009 read (`surfaces.CLIENTS`, the project rows
of kind `hooks` that `hook_injection` reads, Claude Code's own left out), every HIGH
or CRITICAL finding on them a row of the blind sheet. The search, selection, pins,
cache, sheet and import are `benchmarks/code_search_sample.py`; this file says what
is searched for, which paths are kept and how a repository is scanned
(`measure.measure`, the dialect reader and `hook_injection`'s handler checks).

A Codex plugin's or a Gemini CLI extension's `hooks/hooks.json` is found from its
manifest (`.codex-plugin/plugin.json`, `gemini-extension.json`), whose folder is then
asked for `hooks/hooks.json` at the same commit: a search for `hooks/hooks.json`
alone returns Claude Code plugins. The manifest is pinned beside it (role `context`),
because `hook_injection` reads the file only at a plugin root it recognises.

    python benchmarks/hook_files/sample.py draw            # network: search, select, pin
    python benchmarks/hook_files/sample.py fetch           # network: fill the cache from manifest.json
    python benchmarks/hook_files/sample.py scan --write    # offline: sample.json
    python benchmarks/hook_files/sample.py blind-sheet /outside/hook-files-blind-sheet.csv
    python benchmarks/hook_files/sample.py import-verdicts /outside/sheet.csv --rater NAME
    python benchmarks/hook_files/sample.py tally
"""

from __future__ import annotations

import re
import sys
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Any

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent_audit_kit import surfaces  # noqa: E402
from agent_audit_kit.scanners._helpers import SKIP_DIRS  # noqa: E402
from agent_audit_kit.scanners._hook_dialects import is_cline_script  # noqa: E402

from benchmarks import code_search_sample as css  # noqa: E402
from benchmarks.hook_files import measure  # noqa: E402

#: Each client's project hook files that `hook_injection` reads, from the surface table.
PATTERNS: dict[str, tuple[str, ...]] = {}
for _row in surfaces.rows(scope="project"):
    if _row.kind == "hooks" and "hook_injection" in _row.readers and _row.client != "claude-code":
        PATTERNS.setdefault(_row.client, ())
        PATTERNS[_row.client] += (_row.pattern,)
GROUPS: tuple[str, ...] = tuple(PATTERNS)
PER_CLIENT = 150
PER_REPO = 3
SEED = "aak-hook-files/2026-12-09"

QUERIES: list[tuple[str, str, int]] = [
    ("cursor", "filename:hooks.json path:.cursor", 3),
    ("vscode-copilot", "path:.github/hooks extension:json", 3),
    ("vscode-copilot", "filename:settings.json path:.github/copilot hooks", 1),
    ("vscode-copilot", "filename:settings.local.json path:.github/copilot hooks", 1),
    ("windsurf", "filename:hooks.json path:.windsurf", 2),
    ("gemini-cli", "filename:settings.json path:.gemini hooks", 3),
    ("kiro", "path:.kiro/hooks extension:json", 2),
    ("kiro", "path:.kiro/hooks extension:hook", 2),
    ("openai-codex", "filename:hooks.json path:.codex", 2),
    ("openai-codex", "filename:config.toml path:.codex hooks", 2),
    ("devin-desktop", "filename:hooks.v1.json path:.devin", 2),
    ("devin-desktop", "filename:config.json path:.devin hooks", 1),
    ("cline", "path:.clinerules/hooks", 3),
]
#: Plugin manifests whose folder may hold a `hooks/hooks.json`: (client, query, pages, manifest name).
PLUGIN_QUERIES: list[tuple[str, str, int, str]] = [
    ("gemini-cli", "filename:gemini-extension.json", 3, "gemini-extension.json"),
    ("openai-codex", "filename:plugin.json path:.codex-plugin", 3, ".codex-plugin/plugin.json"),
]
_PLUGIN_HOOKS = "hooks/hooks.json"
METHOD = (
    "GitHub code search (REST, best match, forks excluded) for each query in `queries`, the "
    "first `pages` pages of 100; plugin hook files through their manifests (sample.py "
    "PLUGIN_QUERIES). A hit is kept when its path is one of its client's hook rows in "
    "surfaces.CLIENTS (exact, at the repository root; a plugin's hooks/hooks.json at any "
    "depth outside SKIP_DIRS; a Cline script with no extension); then deduplicated by blob "
    "SHA, at most per_repo files of a repository and per_group files a client, each cut in "
    "seed order; each file fetched at the hit's commit and refused unless its git blob SHA "
    "is the hit's."
)


def _matches(rel: str, pattern: str) -> bool:
    """Whether a repository path is the file a surface row names at the repository root."""
    if pattern.startswith("**/"):
        return rel == pattern[3:] or rel.endswith("/" + pattern[3:])
    parts, want = PurePosixPath(rel).parts, PurePosixPath(pattern).parts
    return len(parts) == len(want) and all(fnmatchcase(p, w) for p, w in zip(parts, want))


def keep(hit: css.Hit) -> bool:
    """A hook file of the hit's client, where a scan of the repository reads it."""
    parts = PurePosixPath(hit.path).parts
    if any(p in SKIP_DIRS for p in parts[:-1]):
        return False
    if hit.group == "cline" and not is_cline_script(parts[-1]):
        return False
    return any(_matches(hit.path, p) for p in PATTERNS.get(hit.group, ()))


def plugin_hits(responses: Path) -> list[css.Hit]:
    """Each plugin manifest's `hooks/hooks.json`, when its folder has one at that commit (network)."""
    candidates: list[tuple[str, css.Hit, str]] = []
    for client, query, pages, manifest_name in PLUGIN_QUERIES:
        for item in css.search(query, pages, responses):
            hit = css.hit_of(item, client, query)
            if hit is None or not (hit.path == manifest_name or hit.path.endswith("/" + manifest_name)):
                continue
            root = hit.path[: len(hit.path) - len(manifest_name)]
            candidates.append((root + _PLUGIN_HOOKS, hit, query + " (hooks/hooks.json beside it)"))

    def probe(c: tuple[str, css.Hit, str]) -> css.Hit | None:
        rel, hit, label = c
        status, blob = css.http_get(css.raw_url(hit.repo, hit.commit, rel))
        if status != 200:
            return None
        return css.Hit(hit.group, hit.repo, hit.commit, rel, css.git_blob_sha(blob), label)

    with ThreadPoolExecutor(max_workers=8) as pool:
        return [h for h in pool.map(probe, candidates) if h is not None]


def context(hit: css.Hit) -> list[str]:
    """The plugin manifest beside a plugin's `hooks/hooks.json`."""
    if not hit.path.endswith(_PLUGIN_HOOKS) or not hit.query.endswith("(hooks/hooks.json beside it)"):
        return []
    root = hit.path[: len(hit.path) - len(_PLUGIN_HOOKS)]
    return [root + ("gemini-extension.json" if hit.group == "gemini-cli" else ".codex-plugin/plugin.json")]


def scan(project: Path, group: str) -> list[dict[str, Any]]:
    """Every HIGH or CRITICAL hook finding `measure.py` lists on one repository's staged files."""
    found = measure.measure([project])["findings"]
    assert isinstance(found, list)
    return [{"path": h["file"], "line": h["line"], "rule_id": h["rule"], "severity": h["severity"],
             "evidence_sha256": h["evidence_sha256"]} for h in found]


SPEC = css.Sample(
    name="hook-files", here=_HERE, groups=GROUPS, queries=QUERIES, keep=keep, scan=scan,
    on_sheet=lambda f: True, decision_heading=re.compile(r"^## Decision rule \(pre-registered\)"),
    method=METHOD, seed=SEED, per_group={}, default_cap=PER_CLIENT, per_repo=PER_REPO,
    extra_hits=plugin_hits, context=context,
)


if __name__ == "__main__":
    raise SystemExit(css.main(SPEC))

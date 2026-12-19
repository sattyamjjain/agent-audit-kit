#!/usr/bin/env python3
"""mcp-scanner-shootout at the pinned commit, in the user cache, verified.

The shootout (https://github.com/Sam-Joshua-S/mcp-scanner-shootout; code
Apache-2.0, corpus and results CC BY 4.0, by Sam Joshua) ships no package: its
frozen corpora live in its git tree. This module puts that tree, at the commit
AAK's flag rules name (`adapter.SHOOTOUT_COMMIT`), in a user cache directory
outside the repository (`$XDG_CACHE_HOME/agent-audit-kit/shootout/<commit>`, or
`AAK_SHOOTOUT_CACHE`), and checks it against `manifest.json` before anything
reads it. Nothing from the corpus is ever committed here.

Nothing in the tree is run. The clone and checkout run no hook (`core.hooksPath`
is the null device), no fsmonitor, no LFS smudge and no submodule, and write
symlinks as plain files; after that only `json.loads` and SHA-256 touch the
files. The adapter needs a real checkout because it reads the commit from
`.git/HEAD`.

What `verify` checks, and the run refuses to start without:

- `.git/HEAD` is the pinned commit, detached;
- every file in `manifest.json`'s `files` (each corpus version's FROZEN and
  MANIFEST.json, the canaries, upstream's published metrics, the licences) has
  its pinned SHA-256 and is not a symlink;
- per version, `adapter.check_frozen` passes (every sample file hashes to its
  MANIFEST.json entry, their hash is FROZEN's, no sample is extra or missing)
  and returns the pinned FROZEN hash, and the sample count and label split are
  the pinned ones;
- `tests/canary/` holds exactly the pinned canary files, because the adapter
  scans every `*.json` there.

    python benchmarks/neutral/shootout/fetch.py           # (network) clone into the cache, verify
    python benchmarks/neutral/shootout/fetch.py --verify  # offline: check the cache
    python benchmarks/neutral/shootout/fetch.py --pin     # (network, once) write manifest.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.shootout import adapter  # noqa: E402

MANIFEST = _HERE / "manifest.json"
VERSIONS: tuple[str, ...] = ("v1", "v1.1")
# The FROZEN hashes AAK published before any run (docs/benchmarks/third-party-grading.md),
# read from the corpus files at the pinned commit on 2026-12-06. `--pin` refuses a tree
# whose FROZEN differs, so the manifest cannot pin a corpus other than the one the
# flag rules were registered against.
PUBLISHED_FROZEN = {
    "v1": "a05ff2332b404150fef14e35105f411620373befccf6704769464d3ea8c92cc3",
    "v1.1": "74f2e90ce2923ed821122967e3681b94b76f9e380f532bb4e80488b076cf3d3f",
}
# Pinned files besides the samples, which FROZEN pins through MANIFEST.json.
_EXTRA_FILES: tuple[str, ...] = ("LICENSE", "LICENSE-DATA", "NOTICE", "corpus/PROVENANCE.md")
_GIT_TIMEOUT = 300


def _default_cache_dir() -> Path:
    """Outside the repository on purpose, as for MCPTox: a corpus under the repo,
    even gitignored, is read by every scan of the repo root and is one `git add -A`
    from a commit."""
    override = os.environ.get("AAK_SHOOTOUT_CACHE")
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "agent-audit-kit" / "shootout"


def checkout_dir(cache_dir: Path | None = None) -> Path:
    """The cached tree, keyed by the pinned commit."""
    return (cache_dir or _default_cache_dir()) / adapter.SHOOTOUT_COMMIT


def sha256_file(target: Path) -> str:
    return hashlib.sha256(target.read_bytes()).hexdigest()


def load_manifest() -> dict[str, Any]:
    manifest: dict[str, Any] = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return manifest


def _label_counts(tree: Path, version: str) -> dict[str, int]:
    samples = adapter.load_samples(tree, version)
    return {
        "samples": len(samples),
        "malicious": sum(1 for s in samples if s.get("label") == "malicious"),
        "benign": sum(1 for s in samples if s.get("label") == "benign"),
    }


def _canaries(tree: Path) -> list[str]:
    return sorted(p.name for p in (tree / "tests" / "canary").glob("*.json"))


def _pinned_paths() -> list[str]:
    paths = list(_EXTRA_FILES)
    for version in VERSIONS:
        paths += [f"corpus/{version}/FROZEN", f"corpus/{version}/MANIFEST.json",
                  f"results/{version}/metrics.json"]
    return paths


def _head(tree: Path) -> str:
    try:
        return (tree / ".git" / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def problems(tree: Path, manifest: dict[str, Any] | None = None) -> list[str]:
    """How `tree` differs from the manifest; empty when it matches everywhere."""
    manifest = manifest or load_manifest()
    if not tree.is_dir():
        return [f"{tree} does not exist; run `make neutral-shootout-fetch`"]
    found: list[str] = []
    if _head(tree) != manifest["commit"]:
        found.append(f".git/HEAD is {_head(tree)!r}, pinned {manifest['commit']}")
    for rel, want in sorted(manifest["files"].items()):
        target = tree / rel
        if target.is_symlink() or not target.is_file():
            found.append(f"{rel}: missing, or not a regular file")
        elif sha256_file(target) != want:
            found.append(f"{rel}: SHA-256 {sha256_file(target)} != pinned {want}")
    names = sorted(manifest["canaries"])
    if _canaries(tree) != names:
        found.append(f"tests/canary holds {_canaries(tree)}, pinned {names}")
    for version, pin in sorted(manifest["versions"].items()):
        samples = tree / "corpus" / version / "samples"
        if any(p.is_symlink() for p in samples.glob("*.json")):
            found.append(f"corpus/{version}/samples holds a symlink")
            continue
        try:
            frozen = adapter.check_frozen(tree, version)
        except (SystemExit, OSError, ValueError, KeyError) as exc:
            found.append(f"corpus/{version}: {exc}")
            continue
        if frozen != pin["frozen"]:
            found.append(f"corpus/{version}: FROZEN {frozen} != pinned {pin['frozen']}")
        counts = _label_counts(tree, version)
        if counts != {k: pin[k] for k in counts}:
            found.append(f"corpus/{version}: counts {counts} != pinned")
    return found


def _git(args: list[str], cwd: Path | None = None) -> None:
    """git with no hook, fsmonitor, LFS smudge or symlink, and https only."""
    argv = ["git", "-c", f"core.hooksPath={os.devnull}", "-c", "core.fsmonitor=false",
            "-c", "core.symlinks=false", "-c", "protocol.allow=never",
            "-c", "protocol.https.allow=always", *args]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1", GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(argv, cwd=str(cwd) if cwd else None, env=env, check=True, timeout=_GIT_TIMEOUT)


def _clone(parent: Path) -> Path:
    """A fresh checkout of the pinned commit in a new directory under `parent`."""
    parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(dir=parent, prefix=".partial-"))
    tree = work / "tree"
    _git(["clone", "--no-checkout", "--quiet", adapter.SHOOTOUT_REPO + ".git", str(tree)])
    _git(["checkout", "--quiet", "--detach", adapter.SHOOTOUT_COMMIT], cwd=tree)
    return tree


def pin() -> int:
    """Write manifest.json from a fresh checkout whose FROZEN hashes are the published ones."""
    target = checkout_dir()
    tree = target if target.is_dir() else _clone(target.parent)
    if _head(tree) != adapter.SHOOTOUT_COMMIT:
        print(f"refusing: {tree} is at {_head(tree)!r}, not {adapter.SHOOTOUT_COMMIT}")
        return 1
    versions: dict[str, Any] = {}
    for version in VERSIONS:
        frozen = adapter.check_frozen(tree, version)
        if frozen != PUBLISHED_FROZEN[version]:
            print(f"refusing: corpus/{version} FROZEN {frozen} is not the published {PUBLISHED_FROZEN[version]}")
            return 1
        versions[version] = {"frozen": frozen, **_label_counts(tree, version)}
    manifest = {
        "repository": adapter.SHOOTOUT_REPO,
        "commit": adapter.SHOOTOUT_COMMIT,
        "terms": {
            "code": "Apache-2.0 (LICENSE)",
            "corpus_and_results": "CC BY 4.0 (LICENSE-DATA); attribution: Sam Joshua, mcp-scanner-shootout",
            "use_here": "read and scanned in the user cache only; never committed or redistributed. "
                        "results.json carries sample ids and counts, never sample text.",
        },
        "versions": versions,
        "canaries": _canaries(tree),
        "files": {rel: sha256_file(tree / rel) for rel in _pinned_paths()},
    }
    manifest["files"].update({f"tests/canary/{name}": sha256_file(tree / "tests" / "canary" / name)
                              for name in manifest["canaries"]})
    manifest["files"] = dict(sorted(manifest["files"].items()))
    MANIFEST.write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    if tree != target:
        os.replace(tree, target)
        shutil.rmtree(tree.parent, ignore_errors=True)
    print(f"pinned {len(manifest['files'])} files and {len(versions)} corpus versions; cache at {target}")
    return 0


def fetch() -> int:
    """Clone into the cache unless a verified copy is there; refuse on any mismatch."""
    target = checkout_dir()
    if target.exists():
        found = problems(target)
        for msg in found:
            print(f"  {msg}")
        print("cache verified" if not found else
              f"the cached tree does not match manifest.json; delete {target} and fetch again")
        return 1 if found else 0
    tree = _clone(target.parent)
    found = problems(tree)
    if found:
        for msg in found:
            print(f"  FAILED {msg}")
        shutil.rmtree(tree.parent, ignore_errors=True)
        return 1
    os.replace(tree, target)
    shutil.rmtree(tree.parent, ignore_errors=True)
    print(f"fetched {adapter.SHOOTOUT_REPO}@{adapter.SHOOTOUT_COMMIT[:12]}, verified, cached at {target}")
    return 0


def verify() -> int:
    found = problems(checkout_dir())
    for msg in found:
        print(f"  {msg}")
    print("cache verified" if not found else "cache is not filled or does not match manifest.json")
    return 1 if found else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--verify", action="store_true", help="offline: check the cache against manifest.json")
    group.add_argument("--pin", action="store_true", help="(network, once) write manifest.json")
    args = ap.parse_args(argv)
    if args.pin:
        return pin()
    return verify() if args.verify else fetch()


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Network steps for the instruction-file slice: pin the corpus, fill the cache.

Two subcommands, both read-only against public GitHub:

  pin    Download the SENTINEL manifests at the pinned commit, resolve every
         listed repository's metadata and the head commit of its recorded branch
         with one batched GraphQL query per 50 repositories (`gh api graphql`),
         fetch each instruction file at that commit, and write manifest.json with
         the SHA-256 and size of every file. A re-pin is a corpus refresh: it
         moves the slice, so it is never part of `make fp-instruction`.
  fetch  Fill the cache from manifest.json, verifying every SHA-256. A file
         already cached with the right hash is not downloaded again. Exit 1 on
         any mismatch or failed download.

File contents only ever land in `corpus.CACHE_DIR`, a user cache directory
outside the repository (`$XDG_CACHE_HOME/agent-audit-kit/fp-instruction-files`,
or `AAK_FP_INSTRUCTION_CACHE`). manifest.json carries commits, paths and hashes;
the raw URL of every file is `RAW_URL_TEMPLATE` filled in from them.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.false_positive.instruction_files import corpus  # noqa: E402

_USER_AGENT = "agent-audit-kit-fp-benchmark (+https://github.com/sattyamjjain/agent-audit-kit)"
_TIMEOUT = 30
_BATCH = 50
_WORKERS = 8


def _http_get(url: str, attempts: int = 3) -> tuple[int, bytes]:
    """``(status, body)``; a 404 is returned, other failures are retried, then raised."""
    last: Exception | None = None
    for _ in range(attempts):
        req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return 404, b""
            last = exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last = exc
    raise RuntimeError(f"GET {url} failed: {last!r}")


def _sha256(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def _cache_path(name_with_owner: str, rel: str) -> Path:
    return corpus.CACHE_DIR / name_with_owner / rel


def _sentinel_manifests() -> dict[str, tuple[str, dict[str, Any]]]:
    out: dict[str, tuple[str, dict[str, Any]]] = {}
    for split, rel in corpus.SENTINEL_FILES.items():
        url = f"https://raw.githubusercontent.com/{corpus.SENTINEL_REPOSITORY}/{corpus.SENTINEL_COMMIT}/{rel}"
        status, body = _http_get(url)
        if status != 200:
            raise RuntimeError(f"SENTINEL manifest {rel} returned HTTP {status}")
        out[split] = (_sha256(body), json.loads(body))
    return out


def _graphql(query: str) -> dict[str, Any]:
    proc = subprocess.run(
        ["gh", "api", "graphql", "-f", f"query={query}"],
        capture_output=True, text=True, check=False,
    )
    # A repository that no longer exists comes back as an error next to the data
    # for the rest, and gh exits non-zero for it; the data is still usable.
    try:
        payload: dict[str, Any] = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(f"gh api graphql returned no JSON: {proc.stderr[:500]}") from exc
    if not payload.get("data"):
        raise RuntimeError(f"gh api graphql failed: {proc.stderr[:500] or payload}")
    return payload["data"]


def _repo_metadata(entries: list[tuple[str, str]]) -> dict[str, dict[str, Any] | None]:
    """``{repo: github-metadata | None}`` for ``(repo, branch)`` pairs."""
    out: dict[str, dict[str, Any] | None] = {}
    for start in range(0, len(entries), _BATCH):
        batch = entries[start:start + _BATCH]
        parts = []
        for i, (repo, branch) in enumerate(batch):
            owner, name = repo.split("/", 1)
            parts.append(
                f"r{i}: repository(owner: {json.dumps(owner)}, name: {json.dumps(name)}) "
                "{ nameWithOwner isPrivate isArchived isFork stargazerCount "
                f"ref(qualifiedName: {json.dumps('refs/heads/' + branch)}) {{ target {{ oid }} }} }}"
            )
        data = _graphql("query { " + " ".join(parts) + " }")
        for i, (repo, _branch) in enumerate(batch):
            node = data.get(f"r{i}")
            if not node:
                out[repo] = None
                continue
            ref = node.get("ref") or {}
            out[repo] = {
                "name_with_owner": node["nameWithOwner"],
                "private": bool(node["isPrivate"]),
                "archived": bool(node["isArchived"]),
                "fork": bool(node["isFork"]),
                "stars": int(node["stargazerCount"]),
                "commit": (ref.get("target") or {}).get("oid"),
            }
    return out


def _fetch_file(name_with_owner: str, commit: str, rel: str) -> dict[str, Any]:
    url = corpus.RAW_URL_TEMPLATE.format(name_with_owner=name_with_owner, commit=commit, path=rel)
    try:
        status, body = _http_get(url)
    except RuntimeError as exc:
        return {"path": rel, "error": str(exc)}
    if status != 200:
        return {"path": rel, "error": f"HTTP {status} at the pinned commit"}
    target = _cache_path(name_with_owner, rel)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(body)
    return {"path": rel, "sha256": _sha256(body), "bytes": len(body)}


def pin() -> int:
    paths = corpus.instruction_paths()
    sentinel = _sentinel_manifests()
    listed: list[dict[str, Any]] = []
    for split, (_sha, data) in sentinel.items():
        for repo, rec in data["repos"].items():
            listed.append({
                "repo": repo,
                "split": split,
                "branch": rec["branch"],
                "stars_source": int(rec["stars"]),
                "listed_files": sorted(f for f in rec["files"] if f in paths),
            })
    listed.sort(key=lambda r: r["repo"])
    meta = _repo_metadata([(r["repo"], r["branch"]) for r in listed])

    jobs: list[tuple[int, str, str, str]] = []
    for i, rec in enumerate(listed):
        gh = meta.get(rec["repo"])
        if gh and gh.get("commit"):
            for rel in rec["listed_files"]:
                jobs.append((i, gh["name_with_owner"], gh["commit"], rel))
    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        fetched = list(pool.map(lambda j: (j[0], _fetch_file(j[1], j[2], j[3])), jobs))

    repos: list[dict[str, Any]] = []
    by_index: dict[int, list[dict[str, Any]]] = {}
    for i, result in fetched:
        by_index.setdefault(i, []).append(result)
    for i, rec in enumerate(listed):
        gh = meta.get(rec["repo"])
        results = sorted(by_index.get(i, []), key=lambda f: f["path"])
        entry: dict[str, Any] = {
            "repo": rec["repo"],
            "split": rec["split"],
            "branch": rec["branch"],
            "stars_source": rec["stars_source"],
            "github": gh,
            "files": [f for f in results if "sha256" in f],
            "unavailable": [{"path": f["path"], "reason": f["error"]} for f in results if "error" in f],
        }
        if gh is None:
            entry["note"] = "repository not found on GitHub at pin time"
        elif not gh.get("commit"):
            entry["note"] = f"branch {rec['branch']!r} not found at pin time"
        repos.append(entry)

    manifest = {
        "schema": 1,
        "source": {
            "name": "SENTINEL bench manifests, published with the #771 report",
            "repository": corpus.SENTINEL_REPOSITORY,
            "commit": corpus.SENTINEL_COMMIT,
            "license": "Apache-2.0",
            "files": {
                split: {
                    "path": corpus.SENTINEL_FILES[split],
                    "sha256": sha,
                    "fetched": data.get("fetched"),
                    "repos": len(data["repos"]),
                }
                for split, (sha, data) in sentinel.items()
            },
        },
        "pinned_at": dt.datetime.now(dt.timezone.utc).date().isoformat(),
        "instruction_paths": list(paths),
        "raw_url_template": corpus.RAW_URL_TEMPLATE,
        "repos": repos,
    }
    problems = corpus.validate_manifest(manifest, paths)
    if problems:
        print("refusing to write an invalid manifest:\n  " + "\n  ".join(problems[:20]))
        return 1
    corpus.MANIFEST.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    pinned = sum(len(r["files"]) for r in repos)
    missing = sum(len(r["unavailable"]) for r in repos)
    print(f"wrote {corpus.MANIFEST.relative_to(REPO_ROOT)}: {len(repos)} repos, "
          f"{pinned} files pinned, {missing} unavailable")
    return 0


def _pinned_files() -> list[tuple[str, str, str, str]]:
    """``(name_with_owner, commit, path, sha256)`` of every file either manifest pins."""
    out: list[tuple[str, str, str, str]] = []
    for rec in corpus.load_manifest().get("repos") or []:
        gh = rec.get("github") or {}
        out += [(gh["name_with_owner"], gh["commit"], f["path"], f["sha256"]) for f in rec.get("files") or []]
    if corpus.SCOPED_MANIFEST.is_file():
        for rec in corpus.load_scoped_manifest().get("repos") or []:
            out += [(rec["name_with_owner"], rec["commit"], f["path"], f["sha256"]) for f in rec.get("files") or []]
    return sorted(set(out))


def fetch() -> int:
    jobs: list[tuple[str, str, str, str]] = []
    skipped = 0
    for nwo, commit, rel, want in _pinned_files():
        target = _cache_path(nwo, rel)
        if target.is_file() and _sha256(target.read_bytes()) == want:
            skipped += 1
            continue
        jobs.append((nwo, commit, rel, want))

    def _one(job: tuple[str, str, str, str]) -> str | None:
        nwo, commit, rel, want = job
        got = _fetch_file(nwo, commit, rel)
        if "error" in got:
            return f"{nwo}/{rel}: {got['error']}"
        if got["sha256"] != want:
            _cache_path(nwo, rel).unlink(missing_ok=True)
            return f"{nwo}/{rel}: SHA-256 {got['sha256']} != pinned {want}"
        return None

    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        failures = [msg for msg in pool.map(_one, jobs) if msg]
    print(f"cache: {skipped} already verified, {len(jobs) - len(failures)} fetched, "
          f"{len(failures)} failed")
    for msg in failures:
        print(f"  {msg}")
    return 1 if failures else 0


# ---------------------------------------------------------------------------
# pin-scoped: the scoped rule, command and agent files, through `gh api` only
# ---------------------------------------------------------------------------


class GhError(RuntimeError):
    """`gh api` failed; `rate_limited` when GitHub refused for the rate limit."""

    def __init__(self, message: str, rate_limited: bool = False) -> None:
        super().__init__(message)
        self.rate_limited = rate_limited


def _gh_get(endpoint: str, attempts: int = 3) -> dict[str, Any]:
    """One read-only `gh api --method GET` call (without `--method GET`, `-f` turns it into a POST)."""
    last = ""
    for attempt in range(attempts):
        proc = subprocess.run(["gh", "api", "--method", "GET", endpoint],
                              capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            payload: dict[str, Any] = json.loads(proc.stdout)
            return payload
        last = (proc.stderr or proc.stdout).strip()[:300]
        if "rate limit" in last.lower():
            raise GhError(f"GET {endpoint}: {last}", rate_limited=True)
        if "HTTP 404" in last or "HTTP 409" in last or "HTTP 422" in last:
            break
        time.sleep(2 * (attempt + 1))
    raise GhError(f"GET {endpoint}: {last}")


def _tree(nwo: str, sha: str, recursive: bool) -> dict[str, Any]:
    """A git tree listing, cached under `corpus.TREE_CACHE_DIR` (paths, types, SHAs, sizes)."""
    cache = corpus.TREE_CACHE_DIR / nwo / f"{sha}{'-r' if recursive else ''}.json"
    if cache.is_file():
        cached: dict[str, Any] = json.loads(cache.read_text(encoding="utf-8"))
        return cached
    data = _gh_get(f"repos/{nwo}/git/trees/{sha}" + ("?recursive=1" if recursive else ""))
    slim = {
        "truncated": bool(data.get("truncated")),
        "tree": [{k: e.get(k) for k in ("path", "mode", "type", "sha", "size")} for e in data.get("tree") or []],
    }
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(slim, sort_keys=True), encoding="utf-8")
    return slim


def _first_segments(patterns: tuple[str, ...]) -> tuple[frozenset[str], frozenset[str]]:
    """The root directories the scoped rows start in, and the root file names they name."""
    dirs: set[str] = set()
    names: set[str] = set()
    for pattern in patterns:
        head, sep, _ = pattern.partition("/")
        if "*" in head:
            raise ValueError(f"{pattern}: a scoped row starting with a glob needs a whole-tree listing")
        (dirs if sep else names).add(head)
    return frozenset(dirs), frozenset(names)


def _candidates(nwo: str, commit: str, patterns: tuple[str, ...]) -> tuple[dict[str, dict[str, Any]], bool]:
    """Every blob below the root directories a scoped row names, and the root files it names.

    One listing of the root tree, then one recursive listing of each such directory
    that exists, rather than a recursive listing of the whole repository: a large
    monorepo's full tree is megabytes and is truncated by the API anyway.
    """
    dirs, names = _first_segments(patterns)
    root = _tree(nwo, commit, False)
    truncated = root["truncated"]
    out: dict[str, dict[str, Any]] = {}
    for entry in root["tree"]:
        if entry["type"] == "blob" and entry["path"] in names and entry["mode"] != "120000":
            out[entry["path"]] = entry
        elif entry["type"] == "tree" and entry["path"] in dirs:
            sub = _tree(nwo, entry["sha"], True)
            truncated = truncated or sub["truncated"]
            for child in sub["tree"]:
                if child["type"] == "blob" and child["mode"] != "120000":
                    out[f"{entry['path']}/{child['path']}"] = child
    return out, truncated


def _git_blob_sha(blob: bytes) -> str:
    """Git's object id for a blob: an integrity check against the tree listing, not a security hash."""
    return hashlib.sha1(b"blob %d\0" % len(blob) + blob, usedforsecurity=False).hexdigest()


def _blob(nwo: str, rel: str, git_sha: str) -> bytes:
    """A file's bytes, from the cache when they match `git_sha`, else from `git/blobs`."""
    target = _cache_path(nwo, rel)
    if target.is_file():
        cached = target.read_bytes()
        if _git_blob_sha(cached) == git_sha:
            return cached
    data = _gh_get(f"repos/{nwo}/git/blobs/{git_sha}")
    blob = base64.b64decode(data.get("content") or "")
    if _git_blob_sha(blob) != git_sha:
        raise GhError(f"{nwo}/{rel}: blob does not hash to {git_sha}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(blob)
    return blob


def _selection_rank(repo: str, rel: str) -> str:
    return hashlib.sha256(f"{corpus.SCOPED_SELECTION_SEED}:{repo}\0{rel}".encode("utf-8")).hexdigest()


def _scoped_repo(rec: dict[str, Any], patterns: tuple[str, ...], dry_run: bool) -> dict[str, Any]:
    gh = rec["github"]
    nwo, commit = gh["name_with_owner"], gh["commit"]
    try:
        candidates, truncated = _candidates(nwo, commit, patterns)
    except GhError as exc:
        if exc.rate_limited or "HTTP 404" not in str(exc):
            raise
        # The pinned commit is gone from the API (history rewritten, or the repository
        # made private): recorded, so the page can count it, rather than retried forever.
        return {"repo": rec["repo"], "name_with_owner": nwo, "commit": commit, "matched": 0,
                "files": [], "skipped": [], "listing_error": "the pinned commit returns HTTP 404"}
    read = corpus.scoped_files_in(set(candidates))
    seen_folded: set[str] = set()
    skipped: list[dict[str, str]] = []
    eligible: list[str] = []
    for rel in sorted(read):
        if rel.casefold() in seen_folded:
            skipped.append({"path": rel, "reason": "differs from another pinned path only in case"})
            continue
        seen_folded.add(rel.casefold())
        size = int(candidates[rel].get("size") or 0)
        if size > corpus.SCOPED_BYTE_CAP:
            skipped.append({"path": rel, "reason": f"{size} bytes, over the {corpus.SCOPED_BYTE_CAP}-byte cap"})
        else:
            eligible.append(rel)
    chosen = sorted(sorted(eligible, key=lambda p: _selection_rank(rec["repo"], p))[:corpus.SCOPED_FILE_CAP])
    files: list[dict[str, Any]] = []
    for rel in chosen:
        client, kind = read[rel]
        entry = {"path": rel, "git_sha": candidates[rel]["sha"], "client": client, "kind": kind,
                 "bytes": int(candidates[rel].get("size") or 0)}
        if not dry_run:
            blob = _blob(nwo, rel, entry["git_sha"])
            entry["sha256"], entry["bytes"] = _sha256(blob), len(blob)
        files.append(entry)
    out: dict[str, Any] = {
        "repo": rec["repo"], "name_with_owner": nwo, "commit": commit,
        "matched": len(read), "files": files, "skipped": skipped,
    }
    if truncated:
        out["tree_truncated"] = True
    return out


def pin_scoped(dry_run: bool = False) -> int:
    """List each benign repository's scoped files at its pinned commit and pin them.

    Read-only `gh api` calls only (git trees and blobs); the bytes land in the
    cache, manifest-scoped.json gets paths, git blob SHAs and SHA-256s. With
    `dry_run`, lists and counts without fetching a blob or writing the manifest.
    """
    patterns = corpus.scoped_patterns()
    records = corpus.benign_slice()
    results: dict[str, dict[str, Any]] = {}
    failures: list[str] = []

    def _one(rec: dict[str, Any]) -> tuple[str, dict[str, Any] | None, str]:
        try:
            return rec["repo"], _scoped_repo(rec, patterns, dry_run), ""
        except GhError as exc:
            return rec["repo"], None, str(exc)

    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        for repo, entry, error in pool.map(_one, records):
            if entry is not None:
                results[repo] = entry
            else:
                failures.append(f"{repo}: {error}")
    files = sum(len(e["files"]) for e in results.values())
    print(f"scoped pin: {len(results)} of {len(records)} repositories listed, "
          f"{sum(1 for e in results.values() if e['files'])} with scoped files, {files} files"
          f"{' (dry run, nothing fetched)' if dry_run else ''}")
    by_client: dict[str, int] = {}
    for e in results.values():
        for f in e["files"]:
            by_client[f["client"]] = by_client.get(f["client"], 0) + 1
    print("  by client: " + ", ".join(f"{k} {v}" for k, v in sorted(by_client.items())))
    if failures:
        print(f"{len(failures)} repositories failed; re-run to resume from the cache:\n  "
              + "\n  ".join(failures[:20]))
        return 1
    if dry_run:
        return 0
    manifest = {
        "schema": 1,
        "pinned_at": dt.datetime.now(dt.timezone.utc).date().isoformat(),
        "method": (
            "For each repository of the benign slice, at the commit manifest.json pins: the root "
            "tree (git/trees), then each root directory a scoped row names, listed recursively; "
            "every blob the scanner reads as a scoped file (corpus.scoped_files_in), at most "
            "file_cap per repository in selection_seed order and none over byte_cap bytes; each "
            "fetched through git/blobs and checked against its git blob SHA."
        ),
        "scoped_patterns": list(patterns),
        "file_cap": corpus.SCOPED_FILE_CAP,
        "byte_cap": corpus.SCOPED_BYTE_CAP,
        "selection_seed": corpus.SCOPED_SELECTION_SEED,
        "raw_url_template": corpus.RAW_URL_TEMPLATE,
        "repos": [results[r] for r in sorted(results)],
    }
    problems = corpus.validate_scoped_manifest(manifest)
    if problems:
        print("refusing to write an invalid scoped manifest:\n  " + "\n  ".join(problems[:20]))
        return 1
    corpus.SCOPED_MANIFEST.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {corpus.SCOPED_MANIFEST.relative_to(REPO_ROOT)}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["pin", "fetch", "pin-scoped"])
    ap.add_argument("--dry-run", action="store_true", help="pin-scoped: list and count, fetch nothing.")
    args = ap.parse_args()
    if args.command == "pin-scoped":
        return pin_scoped(dry_run=args.dry_run)
    return pin() if args.command == "pin" else fetch()


if __name__ == "__main__":
    raise SystemExit(main())

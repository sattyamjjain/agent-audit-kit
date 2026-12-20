"""Code-search samples for blind verdict sheets: draw, pin, fetch, scan, sheet, import.

Three measurements take a rater's verdicts on files other people commit: other
clients' hook files (`hook_files/`), the settings helpers (`settings_helpers/`) and
the held data-flow arms (`taint_polyglot/`). Only GitHub code search finds those
files, so each benchmark's `sample.py` says what it searches for, which paths it
keeps and which findings go to the sheet, and this module does the rest the same
way for all three, after the scoped instruction-file sample (#37):

* ``search`` (network, ``gh api``): one query, page by page, every page saved under
  the user cache so a re-run resumes, paced for code search's 10 requests a minute
  and its secondary limit (``Retry-After`` or "try again in Ns").
* ``Hit`` and ``select``: a hit's repository, commit (from its ``html_url``), path and
  git blob SHA; duplicates by blob SHA dropped across every group, at most
  ``per_repo`` files of a repository in a group, and at most ``per_group`` files a
  group, chosen in an order drawn from a hash of each hit, so the cut is not code
  search's ranking.
* ``pin`` (network): each kept file from raw.githubusercontent.com at its commit,
  refused unless its git blob SHA is the hit's; ``manifest.json`` records repository,
  commit, path, blob SHA, SHA-256 and size. Contents land only in the user cache
  (``cache_dir``), never in the repository.
* ``fetch`` (network) refills the cache from the manifest; ``cache_problems`` and
  ``validate_manifest`` check it offline.
* ``staged``: one temporary project root per group and repository holding exactly
  its pinned files, which the benchmark's scan reads.
* ``write_sheet``: the blind CSV, outside the repository (or at a path git ignores
  there), one row per finding:
  repository, commit, path, line, the rule's id and title, a link, the matched line
  and three lines either side. No severity, no evidence, no message, no proposed
  verdict; rows in an order drawn from a hash of each finding.
* ``import_verdicts``: all or nothing, from a filled sheet into ``verdicts.json``,
  under the RESULTS.md decision rule whose SHA-256 it records; ``tally`` counts them.
* ``private_entries``: a sample whose findings name possible vulnerabilities in
  other people's servers (the data-flow arms) commits no repository, path or line
  for a finding. Its ``sample.json`` holds the counts, a digest of the full entry
  list (``entries_digest``) and an opaque index of finding ids, groups and rules
  (``public_sample``); the full entries live in the user cache beside the pinned
  files (``Sample.entries_cache``), re-derived from them and checked against that
  digest (``full_sample``); its ``verdicts.json`` keeps ids, groups, rules and
  verdict codes (``public_verdicts``), the notes staying in the cache copy. That is
  the disclosure ledger's rule (``benchmarks/disclosure_ledger.json``): a server's
  rule ids are published only after a private notice and its wait, or a fix.

No function here makes a verdict up: the sheet's ``verdict`` and ``note`` columns
are written empty and read back only from the rater's filled sheet, and the
import records who the rater is.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import date
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable, Iterator, NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks import adjudication as shared  # noqa: E402

RAW_URL_TEMPLATE = "https://raw.githubusercontent.com/{repo}/{commit}/{path}"
BLOB_URL_TEMPLATE = "https://github.com/{repo}/blob/{commit}/{path}"
VERDICTS = ("true_positive", "false_positive", "ambiguous")
ROLES = ("sample", "context")
SHEET_COLUMNS = (
    "n", "group", "repo", "commit", "path", "line", "rule_id", "rule_title", "url",
    "matched_line", "context", "finding_id", "verdict", "note",
)
KEY_FIELDS = ("group", "repo", "path", "line", "rule_id", "evidence_sha256")
CONTEXT_LINES = 3
#: A matched or context line longer than this is cut for the sheet (minified text).
LINE_CAP = 400
_USER_AGENT = "agent-audit-kit-verdict-sample (+https://github.com/sattyamjjain/agent-audit-kit)"
_HTML_URL = re.compile(r"^https://github\.com/([^/]+/[^/]+)/blob/([0-9a-f]{40})/")
_SHA1 = re.compile(r"^[0-9a-f]{40}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_RETRY_IN = re.compile(r"try again in (\d+)", re.IGNORECASE)
#: Seconds between two code searches: 10 a minute, with room for the other sessions on the token.
SEARCH_GAP = 7.0

Key = tuple[str, str, str, int, str, str]


def cache_dir(name: str) -> Path:
    """`$XDG_CACHE_HOME/agent-audit-kit/<name>` (or `AAK_<NAME>_CACHE`), outside the repository."""
    override = os.environ.get("AAK_" + name.upper().replace("-", "_") + "_CACHE")
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "agent-audit-kit" / name


def git_blob_sha(blob: bytes) -> str:
    """The git object id of a file's bytes, which code search reports and the manifest pins."""
    return hashlib.sha1(b"blob %d\0" % len(blob) + blob).hexdigest()


def sha256(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def seeded_rank(seed: str, *parts: object) -> str:
    """A fixed pseudo-random order: SHA-256 of the seed and the parts."""
    return sha256((seed + ":" + "\0".join(str(p) for p in parts)).encode("utf-8"))


def repo_dir(cache: Path, group: str, repo: str) -> Path:
    return cache / group / repo.replace("/", "__")


# ---------------------------------------------------------------------------
# Code search (network)
# ---------------------------------------------------------------------------


def _split_response(out: str) -> tuple[int, dict[str, str], str]:
    head, _, body = re.split(r"(\r?\n\r?\n)", out, maxsplit=1) if re.search(r"\r?\n\r?\n", out) else (out, "", "")
    lines = head.splitlines()
    status = int(lines[0].split()[1]) if lines and lines[0].startswith("HTTP") else 0
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return status, headers, body


def _search_page(query: str, page: int, per_page: int) -> tuple[int, dict[str, str], str]:
    proc = subprocess.run(
        ["gh", "api", "-i", "-X", "GET", "search/code", "-f", f"q={query}",
         "-f", f"per_page={per_page}", "-f", f"page={page}"],
        capture_output=True, text=True, timeout=120,
    )
    return _split_response(proc.stdout)


def search(query: str, pages: int, responses: Path, per_page: int = 100,
           log: Callable[[str], None] = print) -> list[dict[str, Any]]:
    """Every item code search returns for `query` on its first `pages` pages.

    Each page's JSON is kept under `responses` (keyed by query, page and page size),
    so a re-run reads it instead of searching again. Stops early on a short page or
    at the 1,000-result cap. Waits out the primary limit (`x-ratelimit-reset`) and
    the secondary one (`Retry-After`, or "try again in Ns" in the body).
    """
    responses.mkdir(parents=True, exist_ok=True)
    items: list[dict[str, Any]] = []
    for page in range(1, pages + 1):
        if page * per_page > 1000 + per_page - 1:
            break
        key = seeded_rank("search", query, page, per_page)[:24]
        saved = responses / f"{key}.json"
        if saved.is_file():
            data = json.loads(saved.read_text(encoding="utf-8"))
        else:
            data = None
            for attempt in range(12):
                time.sleep(SEARCH_GAP)
                status, headers, body = _search_page(query, page, per_page)
                if status == 200:
                    data = json.loads(body)
                    if headers.get("x-ratelimit-remaining") == "0":
                        wait = max(0, int(headers.get("x-ratelimit-reset", "0")) - int(time.time())) + 1
                        log(f"  primary limit: sleeping {wait}s")
                        time.sleep(min(wait, 120))
                    break
                if status == 422:
                    data = {"items": [], "total_count": 0, "stopped": body[:200]}
                    break
                found = _RETRY_IN.search(body)
                wait = int(headers.get("retry-after") or (found.group(1) if found else 0) or 30 * (attempt + 1))
                log(f"  {query!r} page {page}: HTTP {status}, sleeping {wait}s")
                time.sleep(min(wait, 900))
            if data is None:
                raise RuntimeError(f"code search kept failing for {query!r} page {page}")
            saved.write_text(json.dumps(data), encoding="utf-8")
        page_items = data.get("items") or []
        items.extend(page_items)
        log(f"  {query!r} page {page}: {len(page_items)} items (total_count {data.get('total_count')})")
        if len(page_items) < per_page:
            break
    return items


class Hit(NamedTuple):
    """One code-search result, as the manifest will pin it."""

    group: str
    repo: str
    commit: str
    path: str
    blob_sha: str
    query: str


def hit_of(item: dict[str, Any], group: str, query: str) -> Hit | None:
    """The hit, or None for a fork or an item whose `html_url` names no commit."""
    repository = item.get("repository") or {}
    match = _HTML_URL.match(str(item.get("html_url") or ""))
    if repository.get("fork") or match is None or not _SHA1.match(str(item.get("sha") or "")):
        return None
    return Hit(group, str(repository.get("full_name") or match.group(1)), match.group(2),
               str(item.get("path") or ""), str(item["sha"]), query)


def select(hits: Iterable[Hit], seed: str, per_group: int, per_repo: int,
           keep: Callable[[Hit], bool] = lambda h: True) -> tuple[list[Hit], dict[str, Counter[str]]]:
    """The hits a sample keeps, and per group why the others were dropped.

    In order: `keep` (the benchmark's exact-path and scope test), a blob SHA seen
    before in any group, more than `per_repo` files of one repository in a group,
    then at most `per_group` a group, each cut taken in `seed` order.
    """
    dropped: dict[str, Counter[str]] = {}
    seen_blobs: set[str] = set()
    seen_paths: set[tuple[str, str, str]] = set()
    by_group: dict[str, list[Hit]] = {}
    ranked = sorted(hits, key=lambda h: seeded_rank(seed, h.group, h.repo, h.path, h.blob_sha))
    for hit in ranked:
        why = dropped.setdefault(hit.group, Counter())
        if (hit.group, hit.repo, hit.path) in seen_paths:
            why["listed by two queries"] += 1
            continue
        seen_paths.add((hit.group, hit.repo, hit.path))
        if not keep(hit):
            why["outside the sample's paths"] += 1
            continue
        if hit.blob_sha in seen_blobs:
            why["same blob as a kept file"] += 1
            continue
        group = by_group.setdefault(hit.group, [])
        if sum(1 for h in group if h.repo == hit.repo) >= per_repo:
            why[f"over {per_repo} files of one repository"] += 1
            continue
        if len(group) >= per_group:
            why[f"over the {per_group}-file cap"] += 1
            continue
        seen_blobs.add(hit.blob_sha)
        group.append(hit)
    kept = [h for g in sorted(by_group) for h in sorted(by_group[g], key=lambda h: (h.repo, h.path))]
    return kept, dropped


def http_get(url: str, attempts: int = 3) -> tuple[int, bytes]:
    """`(status, body)`; a 404 is returned, other failures are retried, then raised."""
    last: Exception | None = None
    for _ in range(attempts):
        req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return 404, b""
            last = exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last = exc
    raise RuntimeError(f"GET {url} failed: {last!r}")


def raw_url(repo: str, commit: str, rel: str) -> str:
    return RAW_URL_TEMPLATE.format(repo=repo, commit=commit, path=urllib.parse.quote(rel))


def _store(cache: Path, group: str, repo: str, rel: str, blob: bytes) -> None:
    target = repo_dir(cache, group, repo) / PurePosixPath(rel)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(blob)


def pin(hits: list[Hit], cache: Path, byte_cap: int,
        context: Callable[[Hit], list[str]] | None = None,
        log: Callable[[str], None] = print) -> tuple[list[dict[str, Any]], Counter[str]]:
    """Fetch every hit at its commit into the cache and return the manifest's file entries.

    A file whose git blob SHA is not the hit's, or larger than `byte_cap`, is left
    out and counted. `context(hit)` names files beside it the scan needs (a plugin's
    manifest); each that exists at the commit is pinned with role `context`.
    """
    failures: Counter[str] = Counter()

    def one(hit: Hit) -> list[dict[str, Any]]:
        status, blob = http_get(raw_url(hit.repo, hit.commit, hit.path))
        if status != 200:
            failures[f"HTTP {status}"] += 1
            return []
        if git_blob_sha(blob) != hit.blob_sha:
            failures["blob SHA differs from the hit"] += 1
            return []
        if len(blob) > byte_cap:
            failures[f"over {byte_cap} bytes"] += 1
            return []
        _store(cache, hit.group, hit.repo, hit.path, blob)
        out = [_entry(hit.group, hit.repo, hit.commit, hit.path, blob, "sample", hit.query)]
        for rel in (context(hit) if context else []):
            st, extra = http_get(raw_url(hit.repo, hit.commit, rel))
            if st == 200 and len(extra) <= byte_cap:
                _store(cache, hit.group, hit.repo, rel, extra)
                out.append(_entry(hit.group, hit.repo, hit.commit, rel, extra, "context", ""))
        return out

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(one, hits))
    entries = [e for chunk in results for e in chunk]
    seen: set[tuple[str, str, str]] = set()
    unique = []
    for e in sorted(entries, key=lambda e: (e["group"], e["repo"], e["path"], e["role"] != "sample")):
        k = (e["group"], e["repo"], e["path"])
        if k not in seen:
            seen.add(k)
            unique.append(e)
    log(f"pinned {sum(1 for e in unique if e['role'] == 'sample')} files; left out: {dict(failures)}")
    return unique, failures


def _entry(group: str, repo: str, commit: str, rel: str, blob: bytes, role: str, query: str) -> dict[str, Any]:
    entry: dict[str, Any] = {"group": group, "repo": repo, "commit": commit, "path": rel,
                             "blob_sha": git_blob_sha(blob), "sha256": sha256(blob), "bytes": len(blob),
                             "role": role}
    if query:
        entry["query"] = query
    return entry


# ---------------------------------------------------------------------------
# The manifest (offline)
# ---------------------------------------------------------------------------


def load_json(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def validate_manifest(manifest: dict[str, Any], groups: Iterable[str]) -> list[str]:
    """Every structural problem: unknown groups, unsafe paths, malformed pins, duplicates."""
    problems: list[str] = []
    known = set(groups)
    if manifest.get("schema") != 1:
        problems.append(f"schema {manifest.get('schema')!r} is not 1")
    if manifest.get("raw_url_template") != RAW_URL_TEMPLATE:
        problems.append("raw_url_template is not the one fetch uses")
    seen: set[tuple[str, str, str]] = set()
    blobs: Counter[str] = Counter()
    commits: dict[tuple[str, str], str] = {}
    for f in manifest.get("files") or []:
        where = f"{f.get('group')} {f.get('repo')} {f.get('path')}"
        if f.get("group") not in known:
            problems.append(f"{where}: unknown group")
        repo = str(f.get("repo", ""))
        if repo.count("/") != 1 or ".." in repo or repo.startswith("/"):
            problems.append(f"{where}: repository is not owner/name")
        rel = str(f.get("path", ""))
        p = PurePosixPath(rel)
        if not p.parts or p.is_absolute() or ".." in p.parts or "\\" in rel:
            problems.append(f"{where}: unsafe path")
        if not _SHA1.match(str(f.get("commit", ""))):
            problems.append(f"{where}: commit is not a full SHA-1")
        if not _SHA1.match(str(f.get("blob_sha", ""))):
            problems.append(f"{where}: blob_sha is not a full SHA-1")
        if not _SHA256.match(str(f.get("sha256", ""))):
            problems.append(f"{where}: sha256 is not a SHA-256")
        if not isinstance(f.get("bytes"), int) or f["bytes"] < 0:
            problems.append(f"{where}: bytes is not a size")
        if f.get("role") not in ROLES:
            problems.append(f"{where}: role {f.get('role')!r}")
        k = (str(f.get("group")), repo, rel)
        if k in seen:
            problems.append(f"{where}: listed twice")
        seen.add(k)
        if commits.setdefault((str(f.get("group")), repo), str(f.get("commit"))) != f.get("commit"):
            problems.append(f"{where}: a second commit for one repository in one group")
        if f.get("role") == "sample":
            blobs[str(f.get("blob_sha"))] += 1
    problems += [f"blob {b} is pinned {n} times as a sample" for b, n in sorted(blobs.items()) if n > 1]
    return problems


def cache_problems(manifest: dict[str, Any], cache: Path) -> list[str]:
    """Pinned files missing from the cache or not matching their SHA-256."""
    problems: list[str] = []
    for f in manifest.get("files") or []:
        target = repo_dir(cache, f["group"], f["repo"]) / PurePosixPath(f["path"])
        if not target.is_file():
            problems.append(f"{f['group']} {f['repo']}/{f['path']}: not cached")
        elif sha256(target.read_bytes()) != f["sha256"]:
            problems.append(f"{f['group']} {f['repo']}/{f['path']}: SHA-256 does not match the pin")
    return problems


def fetch(manifest: dict[str, Any], cache: Path, log: Callable[[str], None] = print) -> int:
    """Fill the cache from the manifest, verifying every SHA-256; 1 on any failure."""
    todo = [f for f in manifest.get("files") or []
            if not (repo_dir(cache, f["group"], f["repo"]) / PurePosixPath(f["path"])).is_file()
            or sha256((repo_dir(cache, f["group"], f["repo"]) / PurePosixPath(f["path"])).read_bytes()) != f["sha256"]]

    def one(f: dict[str, Any]) -> str:
        try:
            status, blob = http_get(raw_url(f["repo"], f["commit"], f["path"]))
        except RuntimeError as exc:
            return f"{f['repo']}/{f['path']}: {exc}"
        if status != 200:
            return f"{f['repo']}/{f['path']}: HTTP {status}"
        if sha256(blob) != f["sha256"] or git_blob_sha(blob) != f["blob_sha"]:
            return f"{f['repo']}/{f['path']}: differs from the pin; not written"
        _store(cache, f["group"], f["repo"], f["path"], blob)
        return ""

    with ThreadPoolExecutor(max_workers=8) as pool:
        failures = [m for m in pool.map(one, todo) if m]
    for message in failures:
        log(f"  {message}")
    log(f"fetch: {len(todo) - len(failures)} written, {len(failures)} failed, into {cache}")
    return 1 if failures else 0


@contextmanager
def staged(manifest: dict[str, Any], cache: Path) -> Iterator[Path]:
    """A temporary tree `<group>/<owner>__<repo>/` holding exactly the pinned files.

    Raises:
        ValueError: A pinned file is missing from the cache or differs from its pin.
    """
    problems = cache_problems(manifest, cache)
    if problems:
        raise ValueError(f"{len(problems)} pinned file(s) missing or wrong in the cache: {problems[0]}")
    tmp = Path(tempfile.mkdtemp(prefix="aak-verdict-sample-"))
    try:
        for f in manifest.get("files") or []:
            source = repo_dir(cache, f["group"], f["repo"]) / PurePosixPath(f["path"])
            target = repo_dir(tmp, f["group"], f["repo"]) / PurePosixPath(f["path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        yield tmp
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def projects(manifest: dict[str, Any]) -> list[tuple[str, str]]:
    """Every `(group, repo)` the manifest pins a sample file for, sorted."""
    return sorted({(f["group"], f["repo"]) for f in manifest.get("files") or [] if f["role"] == "sample"})


def evidence_sha256(evidence: str | None) -> str:
    return sha256((evidence or "").strip().encode("utf-8"))


# ---------------------------------------------------------------------------
# The blind sheet
# ---------------------------------------------------------------------------


def finding_id(entry: dict[str, Any]) -> str:
    """A short opaque id for a finding: the first 16 hex digits of its key's SHA-256."""
    return sha256("\0".join(str(entry[k]) for k in KEY_FIELDS).encode("utf-8"))[:16]


def _clip(text: str) -> str:
    return text if len(text) <= LINE_CAP else text[:LINE_CAP] + " [cut]"


def _cell(text: str) -> str:
    """Keep a spreadsheet from reading third-party text as a formula."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def excerpt(lines: list[str], line: int) -> tuple[str, str]:
    """The matched line and a numbered window of `CONTEXT_LINES` either side."""
    if 1 <= line <= len(lines):
        lo, hi, matched = max(1, line - CONTEXT_LINES), min(len(lines), line + CONTEXT_LINES), lines[line - 1]
    else:
        lo, hi, matched = 1, min(len(lines), 2 * CONTEXT_LINES + 1), ""
    window = [f"{i:>5} {'>' if i == line else ' '} {_clip(lines[i - 1])}" for i in range(lo, hi + 1)]
    return _clip(matched), "\n".join(window)


def sheet_rows(sample: dict[str, Any], manifest: dict[str, Any], cache: Path, seed: str) -> list[dict[str, Any]]:
    """One blind row per sampled finding, in `seed` order, with text from the cache.

    Raises:
        ValueError: A finding's file is not pinned, or not cached as pinned.
    """
    from agent_audit_kit.rules.builtin import RULES

    pins = {(f["group"], f["repo"], f["path"]): f for f in manifest.get("files") or []}
    entries = sorted(sample.get("entries") or [], key=lambda e: seeded_rank(seed, finding_id(e)))
    rows = []
    for n, e in enumerate(entries, 1):
        pinned = pins.get((e["group"], e["repo"], e["path"]))
        if pinned is None:
            raise ValueError(f"{e['repo']}/{e['path']}: not pinned in the manifest")
        source = repo_dir(cache, e["group"], e["repo"]) / PurePosixPath(e["path"])
        blob = source.read_bytes() if source.is_file() else b""
        if sha256(blob) != pinned["sha256"]:
            raise ValueError(f"{e['repo']}/{e['path']}: not cached as pinned (run fetch)")
        matched, context = excerpt(blob.decode("utf-8", errors="replace").splitlines(), int(e["line"]))
        rule = RULES.get(e["rule_id"])
        anchor = f"#L{e['line']}" if int(e["line"]) > 0 else ""
        rows.append({
            "n": n, "group": e["group"], "repo": e["repo"], "commit": pinned["commit"], "path": e["path"],
            "line": e["line"], "rule_id": e["rule_id"], "rule_title": rule.title if rule else "",
            "url": BLOB_URL_TEMPLATE.format(repo=e["repo"], commit=pinned["commit"],
                                            path=urllib.parse.quote(e["path"])) + anchor,
            "matched_line": matched, "context": context, "finding_id": finding_id(e),
            "verdict": "", "note": "",
        })
    return rows


def kept_out_of_git(path: Path) -> bool:
    """Whether a file of third-party text at `path` stays out of every commit: outside the
    repository, or inside it at a path git ignores (a maintainer's `.claude/sessions/`)."""
    if not shared.inside_repo(path):
        return True
    proc = subprocess.run(["git", "-C", str(REPO_ROOT), "check-ignore", "-q", str(path.resolve())],
                          capture_output=True, check=False)
    return proc.returncode == 0


def write_sheet(rows: list[dict[str, Any]], out: Path) -> Path:
    """Write the CSV sheet; refuse a path git could commit or one not ending in `.csv`."""
    if not kept_out_of_git(out):
        raise ValueError("refusing to write third-party text inside the repository where git can commit it")
    if out.suffix.lower() != ".csv":
        raise ValueError(f"{out.name}: the sheet is a .csv file")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(SHEET_COLUMNS))
        writer.writeheader()
        for r in rows:
            writer.writerow({**r, **{c: _cell(str(r[c])) for c in ("rule_title", "matched_line", "context")}})
    return out


# ---------------------------------------------------------------------------
# Verdicts
# ---------------------------------------------------------------------------


def import_verdicts(sheet: Path, sample: dict[str, Any], existing: dict[str, Any] | None, *,
                    rater: str, run_date: str, decision_sha256: str | None,
                    second_look: bool = False) -> dict[str, Any]:
    """The verdicts document after importing a filled sheet; all or nothing.

    A row is matched to the sample by its `finding_id`. Refused, with every reason:
    a sheet git could commit, no decision rule on the page (or one changed since
    the first import), another rater's document, a row the sample does not list or a
    sampled finding with no row, a code other than `VERDICTS`, and a verdict already
    set that changes without `second_look` (which keeps the first as `blind_verdict`).
    An empty `verdict` cell leaves the finding pending.

    Raises:
        ValueError: With one line per problem.
    """
    problems: list[str] = []
    if not kept_out_of_git(sheet):
        problems.append("the sheet is inside the repository where git can commit it; keep third-party text out")
    if not rater.strip():
        problems.append("--rater is empty")
    try:
        date.fromisoformat(run_date)
    except ValueError:
        problems.append(f"run date {run_date!r} is not YYYY-MM-DD")
    if decision_sha256 is None:
        problems.append("RESULTS.md has no pre-registered decision rule; commit it before importing a verdict")
    doc = existing or {"rater": None, "run_date": None, "blind": True, "decision_rule_sha256": None, "verdicts": []}
    if doc.get("decision_rule_sha256") not in (None, decision_sha256):
        problems.append("the decision rule on RESULTS.md changed after verdicts were imported")
    if doc.get("rater") not in (None, rater):
        problems.append(f"verdicts.json holds {doc['rater']}'s verdicts; a second rater's sheet is compared, not imported")
    by_id = {finding_id(e): e for e in sample.get("entries") or []}
    old = {v["finding_id"]: v for v in doc.get("verdicts") or []}
    rows = shared.read_sheet(sheet, ("finding_id", "verdict", "note"))
    seen: set[str] = set()
    new: dict[str, dict[str, Any]] = {}
    for i, row in enumerate(rows, 1):
        fid = row["finding_id"]
        label = f"sheet row {row.get('n') or i}"
        if fid in seen:
            problems.append(f"{label}: finding {fid} is listed twice")
            continue
        seen.add(fid)
        if fid not in by_id:
            problems.append(f"{label}: finding {fid} is not in the sample")
            continue
        verdict = row["verdict"] or None
        if verdict is not None and verdict not in VERDICTS:
            problems.append(f"{label}: {verdict!r} is not one of {', '.join(VERDICTS)}")
            continue
        before = (old.get(fid) or {}).get("verdict")
        entry = {**{k: by_id[fid][k] for k in KEY_FIELDS}, "finding_id": fid, "verdict": verdict,
                 "note": row["note"]}
        if before is not None and verdict != before:
            if not second_look:
                problems.append(f"{label}: already {before}; re-import with --second-look to revise it")
                continue
            entry.update(blind_verdict=(old[fid].get("blind_verdict") or before), revised=True)
        elif fid in old and old[fid].get("revised"):
            entry.update(blind_verdict=old[fid]["blind_verdict"], revised=True)
        new[fid] = entry
    missing = sorted(set(by_id) - seen)
    if missing:
        problems.append(f"{len(missing)} sampled finding(s) have no row on the sheet (first: {missing[0]})")
    if problems:
        raise ValueError("\n".join(problems))
    order = [finding_id(e) for e in sample.get("entries") or []]
    return {
        "_comment": ("The verdicts of the rater `rater` names on the sampled findings, imported from the "
                     "blind sheet by sample.py import-verdicts. Never written by a scan."),
        "rater": rater, "run_date": run_date, "blind": not second_look and doc.get("blind", True),
        "decision_rule_sha256": decision_sha256, "verdicts": [new[f] for f in order],
    }


def tally(verdicts: Iterable[dict[str, Any]], by: Callable[[dict[str, Any]], str]) -> dict[str, dict[str, Any]]:
    """Per `by(verdict)`: counts, pending, and the point precision with its Wilson 95% interval
    (ambiguous verdicts count against it). Precision is absent while nothing is judged."""
    from benchmarks.false_positive.stats import wilson_interval

    out: dict[str, dict[str, Any]] = {}
    for v in verdicts:
        c = out.setdefault(by(v), {"n": 0, "true_positive": 0, "false_positive": 0, "ambiguous": 0, "pending": 0})
        c["n"] += 1
        c[v["verdict"] if v.get("verdict") in VERDICTS else "pending"] += 1
    for c in out.values():
        judged = c["n"] - c["pending"]
        if judged:
            c["precision"] = c["true_positive"] / judged
            c["precision_ci"] = list(wilson_interval(c["true_positive"], judged))
    return dict(sorted(out.items()))


# ---------------------------------------------------------------------------
# Samples whose findings stay private
# ---------------------------------------------------------------------------

#: What a private sample commits of each finding: an opaque id, its group and its rule.
INDEX_FIELDS = ("finding_id", "group", "rule_id")
#: What a private sample's committed verdicts keep: no key field, no note.
PUBLIC_VERDICT_FIELDS = ("finding_id", "group", "rule_id", "verdict", "blind_verdict", "revised")


def entries_digest(entries: Iterable[dict[str, Any]]) -> str:
    """SHA-256 of the entries, sorted by their key, as canonical JSON."""
    canon = sorted(entries, key=lambda e: tuple(str(e[k]) for k in KEY_FIELDS))
    return sha256(json.dumps(canon, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def public_sample(sample: dict[str, Any]) -> dict[str, Any]:
    """The committed form of a private sample: every count, the digest of the full
    entries and an index of opaque finding ids with their group and rule, in id order,
    so nothing in it names a repository, a path or a line."""
    entries = sample.get("entries") or []
    out = {k: v for k, v in sample.items() if k != "entries"}
    out["_comment"] = (
        "The findings a person judges, drawn by sample.py scan from the files manifest.json pins. "
        "They may name vulnerabilities in other people's servers, so this file holds counts, the "
        "SHA-256 of the full entry list (entries_sha256) and opaque finding ids; the entries "
        "themselves stay in the user cache beside the pinned files (disclosure_ledger.json's rule). "
        "Derived, never hand-edited, and it holds no verdict.")
    out["entries_sha256"] = entries_digest(entries)
    out["index"] = sorted(({k: (finding_id(e) if k == "finding_id" else e[k]) for k in INDEX_FIELDS}
                           for e in entries), key=lambda r: r["finding_id"])
    return out


def public_verdicts(doc: dict[str, Any]) -> dict[str, Any]:
    """The committed form of a private sample's verdicts: ids, groups, rules and verdict
    codes in id order; the keys and the notes, free text that may name a server, stay
    in the cache copy."""
    out = {k: v for k, v in doc.items() if k != "verdicts"}
    out["_comment"] = (
        "The verdicts of the rater `rater` names on the sampled findings, imported from the blind sheet "
        "by sample.py import-verdicts, keyed by opaque finding id. The findings' locations and the notes stay in "
        "the user cache (verdicts-full.json). Never written by a scan.")
    out["verdicts"] = sorted(({k: v[k] for k in PUBLIC_VERDICT_FIELDS if k in v} for v in doc.get("verdicts") or []),
                             key=lambda v: v["finding_id"])
    return out


# ---------------------------------------------------------------------------
# One driver for the three samples
# ---------------------------------------------------------------------------


class Sample:
    """What one benchmark's `sample.py` declares; `main` does the rest.

    Args:
        name: The cache directory's name under `$XDG_CACHE_HOME/agent-audit-kit/`.
        here: The benchmark's directory (manifest.json, sample.json, verdicts.json, RESULTS.md).
        groups: The sample's groups (clients, kinds of settings file, language arms).
        queries: `(group, query, pages)` per code search.
        keep: Whether a hit is a file the sample means (exact path, scope).
        scan: `(project_root, group)` -> findings (`path`, `line`, `rule_id`, `severity`,
            `evidence_sha256`) on one staged repository.
        on_sheet: Whether a finding goes to the blind sheet.
        decision_heading: The RESULTS.md heading of the pre-registered decision rule.
        method: How the sample was drawn, recorded in the manifest.
        seed: Seeds the selection and the sheet order.
        per_group: The most files a group keeps (a group not named keeps `default_cap`).
        per_repo: The most files of one repository in one group.
        sheet_cap: The most findings a group puts on the sheet, a seeded sample beyond it
            (None: every finding).
        extra_hits: `(responses_dir) -> hits` found other than by a plain search (network).
        context: Files beside a hit the scan needs, pinned with role `context`.
        content_keep: `(group, text)` -> whether a fetched file holds what the sample
            means (a key code search cannot match exactly); when given, every kept hit
            is pinned first and the cap is taken over the files that pass.
        byte_cap: A file over this many bytes is left out.
        private_entries: Commit no repository, path or line for a finding: `sample.json`
            and `verdicts.json` hold counts, digests and opaque ids, and the full entries
            and notes stay in the user cache (`entries_cache`, `verdicts_cache`).
    """

    def __init__(self, *, name: str, here: Path, groups: tuple[str, ...],
                 queries: list[tuple[str, str, int]], keep: Callable[[Hit], bool],
                 scan: Callable[[Path, str], list[dict[str, Any]]], on_sheet: Callable[[dict[str, Any]], bool],
                 decision_heading: re.Pattern[str], method: str, seed: str, per_group: dict[str, int],
                 default_cap: int, per_repo: int, sheet_cap: int | None = None,
                 extra_hits: Callable[[Path], list[Hit]] | None = None,
                 context: Callable[[Hit], list[str]] | None = None,
                 content_keep: Callable[[str, str], bool] | None = None, byte_cap: int = 512_000,
                 private_entries: bool = False) -> None:
        self.name, self.here, self.groups, self.queries = name, here, groups, queries
        self.keep, self.scan, self.on_sheet = keep, scan, on_sheet
        self.decision_heading, self.method, self.seed = decision_heading, method, seed
        self.per_group, self.default_cap, self.per_repo, self.sheet_cap = per_group, default_cap, per_repo, sheet_cap
        self.extra_hits, self.context, self.content_keep, self.byte_cap = extra_hits, context, content_keep, byte_cap
        self.private_entries = private_entries

    @property
    def manifest_json(self) -> Path:
        return self.here / "manifest.json"

    @property
    def sample_json(self) -> Path:
        return self.here / "sample.json"

    @property
    def verdicts_json(self) -> Path:
        return self.here / "verdicts.json"

    @property
    def page(self) -> Path:
        return self.here / "RESULTS.md"

    @property
    def entries_cache(self) -> Path:
        """A private sample's full entries, in the user cache beside the pinned files."""
        return self.cache() / "sample-entries.json"

    @property
    def verdicts_cache(self) -> Path:
        """A private sample's verdicts with their keys and notes, in the user cache."""
        return self.cache() / "verdicts-full.json"

    def cache(self) -> Path:
        return cache_dir(self.name)

    def decision_sha256(self) -> str | None:
        return shared.section_sha256(self.page.read_text(encoding="utf-8"), self.decision_heading)


def draw(spec: Sample, today: str, log: Callable[[str], None] = print) -> dict[str, Any]:
    """Search, select and pin; return the manifest (network)."""
    responses = spec.cache() / "_code-search"
    hits: list[Hit] = []
    queries = []
    for group, query, pages in spec.queries:
        items = search(query, pages, responses, log=log)
        hits.extend(h for h in (hit_of(i, group, query) for i in items) if h is not None)
        queries.append({"group": group, "q": query, "pages": pages, "items": len(items)})
    if spec.extra_hits is not None:
        extra = spec.extra_hits(responses)
        hits.extend(extra)
        for q in sorted({h.query for h in extra}):
            queries.append({"group": next(h.group for h in extra if h.query == q), "q": q, "pages": 0,
                            "items": sum(1 for h in extra if h.query == q)})
    kept, dropped = select(hits, spec.seed, 10 ** 9, spec.per_repo, spec.keep)
    if spec.content_keep is None:
        files, failures = pin(_capped(spec, kept, dropped), spec.cache(), spec.byte_cap, spec.context, log=log)
    else:
        # The key a sample means is only known once the file is read: pin every kept hit,
        # drop the files without it, then take the cap.
        files, failures = pin(kept, spec.cache(), spec.byte_cap, spec.context, log=log)
        meant = []
        for f in files:
            text = (repo_dir(spec.cache(), f["group"], f["repo"]) / PurePosixPath(f["path"])).read_text(
                encoding="utf-8", errors="replace")
            if f["role"] == "sample" and not spec.content_keep(f["group"], text):
                dropped.setdefault(f["group"], Counter())["no key the sample reads"] += 1
                continue
            meant.append(f)
        as_hits = [Hit(f["group"], f["repo"], f["commit"], f["path"], f["blob_sha"], f.get("query", ""))
                   for f in meant if f["role"] == "sample"]
        chosen = {(h.group, h.repo, h.path) for h in _capped(spec, as_hits, dropped)}
        repos = {(g, r) for g, r, _ in chosen}
        files = [f for f in meant if (f["group"], f["repo"], f["path"]) in chosen
                 or (f["role"] == "context" and (f["group"], f["repo"]) in repos)]
    return {
        "schema": 1,
        "sample": spec.name,
        "drawn_at": today,
        "method": spec.method,
        "seed": spec.seed,
        "per_group": {g: spec.per_group.get(g, spec.default_cap) for g in spec.groups},
        "per_repo": spec.per_repo,
        "byte_cap": spec.byte_cap,
        "raw_url_template": RAW_URL_TEMPLATE,
        "queries": queries,
        "dropped": {g: dict(sorted(c.items())) for g, c in sorted(dropped.items()) if c},
        "not_pinned": dict(sorted(failures.items())),
        "files": files,
    }


def _capped(spec: Sample, hits: list[Hit], dropped: dict[str, Counter[str]]) -> list[Hit]:
    """At most the group's cap of `hits` per group, in seed order."""
    out: list[Hit] = []
    for group in spec.groups:
        mine = sorted((h for h in hits if h.group == group),
                      key=lambda h: seeded_rank(spec.seed, h.group, h.repo, h.path, h.blob_sha))
        cap = spec.per_group.get(group, spec.default_cap)
        out.extend(mine[:cap])
        if len(mine) > cap:
            dropped.setdefault(group, Counter())[f"over the {cap}-file cap"] += len(mine) - cap
    return out


def _by_group_rule(rows: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for f in rows:
        group = out.setdefault(f["group"], {})
        group[f["rule_id"]] = group.get(f["rule_id"], 0) + 1
    return {g: dict(sorted(r.items())) for g, r in sorted(out.items())}


def _key_text(f: dict[str, Any]) -> tuple[str, ...]:
    return tuple(str(f[k]) for k in KEY_FIELDS)


def scan_sample(spec: Sample, manifest: dict[str, Any]) -> dict[str, Any]:
    """Scan every staged repository and draw the sheet's findings (offline, deterministic)."""
    from benchmarks.feed_snapshot import pinned_feeds

    findings: dict[tuple[str, ...], dict[str, Any]] = {}
    with staged(manifest, spec.cache()) as root, pinned_feeds():
        for group, repo in projects(manifest):
            for f in spec.scan(repo_dir(root, group, repo), group):
                entry = {"group": group, "repo": repo, "path": f["path"], "line": int(f["line"] or 0),
                         "rule_id": f["rule_id"], "severity": f["severity"],
                         "evidence_sha256": f["evidence_sha256"]}
                findings[_key_text(entry)] = entry
    ordered = [findings[k] for k in sorted(findings)]
    entries: list[dict[str, Any]] = []
    for group in spec.groups:
        mine = [f for f in ordered if f["group"] == group and spec.on_sheet(f)]
        if spec.sheet_cap is not None and len(mine) > spec.sheet_cap:
            chosen = sorted(mine, key=lambda f: seeded_rank(spec.seed, finding_id(f)))[:spec.sheet_cap]
            mine = sorted(chosen, key=_key_text)
        entries.extend(mine)
    pinned = [f for f in manifest.get("files") or [] if f["role"] == "sample"]
    return {
        "_comment": ("The findings a person judges, drawn by sample.py scan from the files manifest.json "
                     "pins. Derived, never hand-edited, and it holds no verdict: verdicts reach "
                     "verdicts.json only through sample.py import-verdicts."),
        "manifest_sha256": sha256(json.dumps(manifest.get("files") or [], sort_keys=True).encode("utf-8")),
        "seed": spec.seed,
        "sheet_cap": spec.sheet_cap,
        "files_by_group": dict(sorted(Counter(f["group"] for f in pinned).items())),
        "repos_by_group": dict(sorted(Counter(g for g, _ in projects(manifest)).items())),
        "findings": _by_group_rule(ordered),
        "on_sheet": _by_group_rule(entries),
        "rows": len(entries),
        "entries": entries,
    }


def committed_sample(spec: Sample, sample: dict[str, Any]) -> dict[str, Any]:
    """What `sample.json` holds of a sample: all of it, or its public form when private."""
    return public_sample(sample) if spec.private_entries else sample


def full_sample(spec: Sample, manifest: dict[str, Any]) -> dict[str, Any]:
    """The sample with its entries, for the sheet and the import.

    A private sample's entries come from the cache copy when it matches the committed
    `sample.json` (its counts and its digest), else are re-derived from the pinned files
    and saved there once they match.

    Raises:
        ValueError: `sample.json` is missing, the pinned files are not all cached, or the
            cache derives another sample than the committed one.
    """
    if not spec.sample_json.is_file():
        raise ValueError("sample.json is missing: run sample.py scan --write")
    committed = load_json(spec.sample_json)
    if not spec.private_entries:
        return committed
    if spec.entries_cache.is_file():
        cached = load_json(spec.entries_cache)
        if public_sample(cached) == committed:
            return cached
    missing = cache_problems(manifest, spec.cache())
    if missing:
        raise ValueError(f"{len(missing)} pinned file(s) are not cached as pinned: run sample.py fetch")
    fresh = scan_sample(spec, manifest)
    if public_sample(fresh) != committed:
        raise ValueError("the cached files derive another sample than sample.json: a moved sample is "
                         "judged again, never merged by hand")
    _save(spec.entries_cache, fresh)
    return fresh


def _save(target: Path, data: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_dump(data), encoding="utf-8")


def _dump(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def _parser(name: str) -> Any:
    import argparse

    ap = argparse.ArgumentParser(description=f"The {name} verdict sample.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("draw", help="(network) search, select and pin; writes manifest.json")
    d.add_argument("--redraw", action="store_true", help="replace an existing manifest (moves the sample)")
    sub.add_parser("fetch", help="(network) fill the cache from manifest.json, verifying every SHA-256")
    s = sub.add_parser("scan", help="scan the cache; a summary, --write sample.json, or --check it")
    s.add_argument("--write", action="store_true")
    s.add_argument("--check", action="store_true")
    b = sub.add_parser("blind-sheet", help="write the blind CSV sheet outside the repository")
    b.add_argument("out", type=Path)
    i = sub.add_parser("import-verdicts", help="copy a filled sheet's verdicts into verdicts.json")
    i.add_argument("sheet", type=Path)
    i.add_argument("--rater", required=True)
    i.add_argument("--date", default=date.today().isoformat())
    i.add_argument("--second-look", action="store_true")
    sub.add_parser("tally", help="print the verdict counts and precision per group and rule")
    return ap


def _scan_cli(spec: Sample, manifest: dict[str, Any], write: bool, check: bool) -> int:
    missing = cache_problems(manifest, spec.cache())
    if missing:
        if check:
            print(f"{spec.name} sample: NOT CHECKED, {len(missing)} pinned file(s) missing from the cache "
                  "(run sample.py fetch). This is a skip, not a pass.")
            return 0
        print("cache is incomplete (run sample.py fetch):\n  " + "\n  ".join(missing[:20]))
        return 1
    full = scan_sample(spec, manifest)
    fresh = _dump(committed_sample(spec, full))
    if check:
        if (spec.sample_json.read_text(encoding="utf-8") if spec.sample_json.is_file() else "") != fresh:
            print(f"{spec.name} sample.json is stale: a moved sample is judged again, never merged by hand")
            return 1
        if spec.private_entries:
            _save(spec.entries_cache, full)
        print(f"{spec.name} sample.json is up to date"
              + (" (entries digest and counts re-derived from the cache)" if spec.private_entries else ""))
        return 0
    if write:
        spec.sample_json.write_text(fresh, encoding="utf-8")
        if spec.private_entries:
            _save(spec.entries_cache, full)
    data = json.loads(fresh)
    print(json.dumps({k: data[k] for k in ("files_by_group", "repos_by_group", "findings", "on_sheet", "rows")},
                     indent=2))
    return 0


def _import_cli(spec: Sample, sample: dict[str, Any], args: Any) -> int:
    existing = load_json(spec.verdicts_json) if spec.verdicts_json.is_file() else None
    try:
        doc = import_verdicts(args.sheet, sample, existing, rater=args.rater, run_date=args.date,
                              decision_sha256=spec.decision_sha256(), second_look=args.second_look)
    except ValueError as exc:
        print(f"refused, nothing imported:\n{exc}")
        return 1
    if spec.private_entries:
        _save(spec.verdicts_cache, doc)
        spec.verdicts_json.write_text(_dump(public_verdicts(doc)), encoding="utf-8")
    else:
        spec.verdicts_json.write_text(_dump(doc), encoding="utf-8")
    judged = sum(1 for v in doc["verdicts"] if v["verdict"])
    print(f"imported {judged} of {len(doc['verdicts'])} verdicts into {spec.verdicts_json.name}")
    return 0


def main(spec: Sample, argv: list[str] | None = None) -> int:
    """The `sample.py` command line: draw, fetch, scan, blind-sheet, import-verdicts, tally."""
    args = _parser(spec.name).parse_args(argv)
    if args.cmd == "draw":
        if spec.manifest_json.is_file() and not args.redraw:
            print(f"{spec.manifest_json.name} exists; a redraw moves the sample (--redraw)")
            return 1
        manifest = draw(spec, date.today().isoformat())
        spec.manifest_json.write_text(_dump(manifest), encoding="utf-8")
        print(f"wrote {spec.manifest_json} ({len(manifest['files'])} files)")
        return 0
    manifest = load_json(spec.manifest_json)
    problems = validate_manifest(manifest, spec.groups)
    if problems:
        print("manifest.json is malformed:\n  " + "\n  ".join(problems[:20]))
        return 2
    if args.cmd == "fetch":
        return fetch(manifest, spec.cache())
    if args.cmd == "scan":
        return _scan_cli(spec, manifest, args.write, args.check)
    if not spec.sample_json.is_file():
        print("sample.json is missing: run sample.py scan --write")
        return 1
    if args.cmd == "tally":
        return _tally_cli(spec)
    try:
        sample = full_sample(spec, manifest)
    except ValueError as exc:
        print(f"refused: {exc}")
        return 1
    if args.cmd == "blind-sheet":
        rows = sheet_rows(sample, manifest, spec.cache(), spec.seed + "/sheet")
        print(f"wrote {write_sheet(rows, args.out)} ({len(rows)} rows)")
        return 0
    return _import_cli(spec, sample, args)


def _tally_cli(spec: Sample) -> int:
    """The counts from the committed files alone: every form keeps each verdict's group and rule."""
    sample = load_json(spec.sample_json)
    rows = sample["index"] if spec.private_entries else sample["entries"]
    verdicts = load_json(spec.verdicts_json)["verdicts"] if spec.verdicts_json.is_file() else [
        {"group": r["group"], "rule_id": r["rule_id"], "verdict": None} for r in rows]
    print(json.dumps({"by_group": tally(verdicts, lambda v: v["group"]),
                      "by_group_and_rule": tally(verdicts, lambda v: f"{v['group']} {v['rule_id']}")}, indent=2))
    return 0

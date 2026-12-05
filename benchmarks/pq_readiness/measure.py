#!/usr/bin/env python3
"""Post-quantum readiness rules: re-derive the precision receipts from the frozen sample.

`manifest.json` pins every file of the sample by repository, commit, path and git
blob SHA; `verdicts.json` holds one verdict, set by reading the file, per finding
the rules raised on it. This script scans each repository's frozen copy with the
real engine (`agent_audit_kit.engine.run_scan`, what `aak scan` drives), keeps the
`AAK-PQC-*` findings, joins them to the verdicts and writes `results.json`: per
rule the hits, true and false positives, precision and its Wilson 95% interval,
and the false-negative observations.

The frozen copies live in a user cache outside the repository
(`$XDG_CACHE_HOME/agent-audit-kit/pq-readiness`, or `AAK_PQ_READINESS_CACHE`),
never in it: a scan of this repository must not read third-party files. By
default nothing is fetched. `--fetch` downloads each pinned file from
raw.githubusercontent.com at its commit and refuses any whose git blob SHA
differs from the pin.

No script writes a verdict. A finding with no verdict, or a verdict for a finding
the scan no longer raises, stops the run: re-adjudicate by hand.

    python benchmarks/pq_readiness/measure.py --fetch    # network, once
    python benchmarks/pq_readiness/measure.py            # summary
    python benchmarks/pq_readiness/measure.py --write    # results.json
    python benchmarks/pq_readiness/measure.py --check    # drift guard (skips without the cache)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.false_positive.stats import pct, wilson_interval  # noqa: E402

MANIFEST_JSON = _HERE / "manifest.json"
VERDICTS_JSON = _HERE / "verdicts.json"
RESULTS_JSON = _HERE / "results.json"

#: The rules this benchmark measures, in report order. AAK-PQC-PROBE-001 needs the
#: network (`--probe-tls`) and is out of scope for a static sample.
RULES: tuple[str, ...] = (
    "AAK-PQC-KEX-001",
    "AAK-PQC-KEX-002",
    "AAK-PQC-KEX-003",
    "AAK-PQC-KEX-004",
    "AAK-PQC-KEX-005",
    "AAK-PQC-JOSE-001",
    "AAK-PQC-CERT-001",
)
VERDICTS = frozenset({"true_positive", "false_positive", "ambiguous"})
FN_VERDICTS = frozenset({"false_negative", "out_of_scope", "correct_silence"})
#: Where a finding's file sits, judged by reading it: code or config the project
#: runs (`app`), an example or template it ships, a test fixture, a vendored copy of
#: another project, or documentation.
WHERE = frozenset({"app", "example", "test", "vendored", "docs"})
KEY_FIELDS = ("repo", "path", "line", "rule_id")
_USER_AGENT = "agent-audit-kit-pq-readiness-benchmark (+https://github.com/sattyamjjain/agent-audit-kit)"


def _default_cache_dir() -> Path:
    override = os.environ.get("AAK_PQ_READINESS_CACHE")
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "agent-audit-kit" / "pq-readiness"


def git_blob_sha(blob: bytes) -> str:
    """The git object id of a file's bytes, which the manifest pins."""
    return hashlib.sha1(b"blob %d\0" % len(blob) + blob).hexdigest()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _repo_dir(cache: Path, repo: str) -> Path:
    return cache / repo.replace("/", "__")


def load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


# ---- the manifest ------------------------------------------------------------------------


def validate_manifest(manifest: dict[str, Any]) -> list[str]:
    """Every structural problem: unsafe paths, malformed pins, duplicates."""
    problems: list[str] = []
    seen: set[str] = set()
    for rec in manifest.get("repos") or []:
        repo = rec.get("repo", "")
        if repo in seen:
            problems.append(f"{repo}: listed twice")
        seen.add(repo)
        if repo.count("/") != 1 or ".." in repo:
            problems.append(f"{repo!r}: not owner/name")
        commit = rec.get("commit", "")
        if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
            problems.append(f"{repo}: commit {commit!r} is not a full SHA-1")
        paths: set[str] = set()
        for f in rec.get("files") or []:
            p = PurePosixPath(f.get("path", ""))
            if not p.parts or p.is_absolute() or ".." in p.parts or "\\" in f.get("path", ""):
                problems.append(f"{repo}: unsafe path {f.get('path')!r}")
            if f.get("path") in paths:
                problems.append(f"{repo}: {f.get('path')} listed twice")
            paths.add(f.get("path", ""))
            blob = f.get("blob_sha", "")
            if len(blob) != 40 or any(c not in "0123456789abcdef" for c in blob):
                problems.append(f"{repo}: {f.get('path')}: blob_sha {blob!r} is not a full SHA-1")
            if f.get("role") not in ("sample", "context"):
                problems.append(f"{repo}: {f.get('path')}: role {f.get('role')!r}")
        if not any(f.get("role") == "sample" for f in rec.get("files") or []):
            problems.append(f"{repo}: no sample file")
        if not rec.get("mcp_basis"):
            problems.append(f"{repo}: no MCP or agent basis recorded")
    return problems


def cache_problems(manifest: dict[str, Any], cache: Path) -> list[str]:
    """Pinned files missing from the cache or not matching their blob SHA, and
    files in a repository's frozen copy that the manifest does not pin."""
    problems: list[str] = []
    for rec in manifest["repos"]:
        root = _repo_dir(cache, rec["repo"])
        pinned = {f["path"] for f in rec["files"]}
        for f in rec["files"]:
            target = root / f["path"]
            if not target.is_file():
                problems.append(f"{rec['repo']}/{f['path']}: not cached")
            elif git_blob_sha(target.read_bytes()) != f["blob_sha"]:
                problems.append(f"{rec['repo']}/{f['path']}: blob SHA does not match the pin")
        if root.is_dir():
            for path in sorted(root.rglob("*")):
                if path.is_file() and path.relative_to(root).as_posix() not in pinned:
                    problems.append(f"{rec['repo']}/{path.relative_to(root).as_posix()}: in the cache but not pinned")
    return problems


def fetch(manifest: dict[str, Any], cache: Path) -> int:
    """Download every pinned file at its commit; exit status 1 on any failure or mismatch."""
    template = manifest["raw_url_template"]
    failures = 0
    for rec in manifest["repos"]:
        root = _repo_dir(cache, rec["repo"])
        for f in rec["files"]:
            target = root / PurePosixPath(f["path"])
            if target.is_file() and git_blob_sha(target.read_bytes()) == f["blob_sha"]:
                continue
            url = template.format(repo=rec["repo"], commit=rec["commit"], path=urllib.parse.quote(f["path"]))
            try:
                req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
                with urllib.request.urlopen(req, timeout=30) as resp:
                    blob = resp.read()
            except (urllib.error.URLError, OSError) as exc:
                print(f"  {rec['repo']}/{f['path']}: {exc}")
                failures += 1
                continue
            if git_blob_sha(blob) != f["blob_sha"]:
                print(f"  {rec['repo']}/{f['path']}: blob SHA differs from the pin; not written")
                failures += 1
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob)
    print(f"fetch: {failures} failure(s) into {cache}")
    return 1 if failures else 0


# ---- the scan ----------------------------------------------------------------------------


def scan_repo(rec: dict[str, Any], cache: Path) -> list[dict[str, Any]]:
    """Every AAK-PQC finding the engine raises on one repository's frozen copy.

    The copy is scanned from a temporary directory holding exactly the pinned
    files at their repository paths, so nothing else in the cache leaks in."""
    from agent_audit_kit.engine import run_scan

    tmp = Path(tempfile.mkdtemp(prefix="aak-pq-readiness-"))
    try:
        for f in rec["files"]:
            blob = (_repo_dir(cache, rec["repo"]) / f["path"]).read_bytes()
            target = tmp / PurePosixPath(f["path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob)
        result = run_scan(tmp)
        return [
            {
                "repo": rec["repo"],
                "path": f.file_path,
                "line": int(f.line_number or 0),
                "rule_id": f.rule_id,
                "evidence_sha256": _sha256((f.evidence or "").strip()),
            }
            for f in result.findings
            if f.rule_id in RULES
        ]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def scan_all(manifest: dict[str, Any], cache: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for rec in manifest["repos"]:
        findings.extend(scan_repo(rec, cache))
    findings.sort(key=lambda f: (RULES.index(f["rule_id"]), f["repo"], f["path"], f["line"], f["evidence_sha256"]))
    return findings


# ---- the join ----------------------------------------------------------------------------


def key(entry: dict[str, Any]) -> tuple[Any, ...]:
    return tuple(entry[k] for k in KEY_FIELDS)


def join_problems(findings: list[dict[str, Any]], verdicts: dict[str, Any]) -> list[str]:
    """Why the verdicts do not cover exactly the findings the scan raised."""
    problems: list[str] = []
    entries = verdicts.get("verdicts") or []
    judged = Counter(key(v) for v in entries)
    raised = Counter(key(f) for f in findings)
    for k, n in sorted(judged.items()):
        if n > 1:
            problems.append(f"verdict listed {n} times: {k}")
    for k in sorted(set(raised) - set(judged)):
        problems.append(f"finding without a verdict: {k}")
    for k in sorted(set(judged) - set(raised)):
        problems.append(f"verdict for a finding the scan does not raise: {k}")
    evidence = {key(f): f["evidence_sha256"] for f in findings}
    for v in entries:
        if v.get("verdict") not in VERDICTS:
            problems.append(f"verdict {v.get('verdict')!r} is not one of {sorted(VERDICTS)}: {key(v)}")
        if key(v) in evidence and v.get("evidence_sha256") != evidence[key(v)]:
            problems.append(f"evidence changed since adjudication: {key(v)}")
        if not (v.get("note") or "").strip():
            problems.append(f"verdict without a reason: {key(v)}")
        if v.get("where") not in WHERE:
            problems.append(f"where {v.get('where')!r} is not one of {sorted(WHERE)}: {key(v)}")
    for o in verdicts.get("fn_observations") or []:
        if o.get("verdict") not in FN_VERDICTS:
            problems.append(f"fn_observation verdict {o.get('verdict')!r}: {o.get('repo')}/{o.get('path')}")
        if o.get("rule_id") not in RULES:
            problems.append(f"fn_observation rule {o.get('rule_id')!r}: {o.get('repo')}/{o.get('path')}")
    return problems


def rule_figures(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Hits, true and false positives, precision and its Wilson 95% interval for one
    rule's verdicts. Ambiguous verdicts count in the denominator only."""
    tp = sum(1 for v in entries if v["verdict"] == "true_positive")
    fp = sum(1 for v in entries if v["verdict"] == "false_positive")
    return {
        **count_figures(len(entries), tp, fp),
        "repos": len({v["repo"] for v in entries}),
        "true_positive_by_where": dict(sorted(Counter(v["where"] for v in entries if v["verdict"] == "true_positive").items())),
    }


def count_figures(hits: int, tp: int, fp: int) -> dict[str, Any]:
    """Precision and its Wilson 95% interval from counts."""
    low, high = wilson_interval(tp, hits)
    return {
        "hits": hits,
        "true_positive": tp,
        "false_positive": fp,
        "ambiguous": hits - tp - fp,
        "precision": round(tp / hits, 4) if hits else None,
        "precision_pct": pct(tp / hits) if hits else None,
        "wilson95": [round(low, 4), round(high, 4)] if hits else None,
        "wilson95_pct": [pct(low), pct(high)] if hits else None,
    }


def derive(manifest: dict[str, Any], verdicts: dict[str, Any]) -> dict[str, Any]:
    """results.json from the manifest and the verdicts alone (the scan is checked
    against the verdicts separately, by `join_problems`)."""
    entries = verdicts.get("verdicts") or []
    fn = verdicts.get("fn_observations") or []
    per_rule: dict[str, Any] = {}
    for rule in RULES:
        mine = [v for v in entries if v["rule_id"] == rule]
        fig = rule_figures(mine)
        fig["by_arm"] = {
            arm: rule_figures([v for v in mine if v.get("arm") == arm])
            for arm in sorted({v.get("arm", "") for v in mine})
        }
        obs = [o for o in fn if o["rule_id"] == rule]
        fig["fn_observations"] = dict(sorted(Counter(o["verdict"] for o in obs).items()))
        fig["sample_files"] = sum(
            1 for r in manifest["repos"] for f in r["files"]
            if f["role"] == "sample" and rule in (f.get("rules") or [])
        )
        per_rule[rule] = fig
    repos = manifest["repos"]
    return {
        "tool": "agent-audit-kit",
        "retrieved": manifest["retrieved"],
        "rater": verdicts.get("rater"),
        "run_date": verdicts.get("run_date"),
        "repos": len(repos),
        "files": sum(len(r["files"]) for r in repos),
        "sample_files": sum(1 for r in repos for f in r["files"] if f["role"] == "sample"),
        "mcp_basis": dict(sorted(Counter(b for r in repos for b in r["mcp_basis"]).items())),
        "findings": len(entries),
        "rules": per_rule,
        "false_positives": sorted(
            ({k: v[k] for k in (*KEY_FIELDS, "arm", "where", "note")} for v in entries if v["verdict"] != "true_positive"),
            key=lambda v: (RULES.index(v["rule_id"]), v["repo"], v["path"], v["line"]),
        ),
        "fn_observations": sorted(
            ({k: o.get(k) for k in ("rule_id", "repo", "path", "line", "verdict", "note")} for o in fn),
            key=lambda o: (RULES.index(o["rule_id"]), o["repo"], o["path"], o["line"] or 0),
        ),
        "earlier_runs": [
            {**{k: v for k, v in run.items() if k != "rules"},
             "rules": {rule: count_figures(*run["rules"][rule]) for rule in RULES}}
            for run in verdicts.get("earlier_runs") or []
        ],
    }


# ---- RESULTS.md ---------------------------------------------------------------------------

_ROW_RE = re.compile(r"(?m)^\|\s*`(AAK-PQC-[A-Z0-9-]+)`\s*\|([^\n]*)$")
_PERCENT_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d)?%)")
_INTERVAL_RE = re.compile(r"\[(\d{1,3}(?:\.\d)?%),\s*(\d{1,3}(?:\.\d)?%)\]")


RESULT_SECTION = "Result"
BEFORE_AFTER_SECTION = "Before and after the fixes"


def _body(text: str) -> str:
    """The page without its `## History` section, which keeps old runs' notes."""
    m = re.search(r"(?m)^## History\b", text)
    return text[: m.start()] if m else text


def _section(text: str, heading: str) -> str:
    """The text of the `## heading` section, up to the next `## ` heading."""
    m = re.search(rf"(?m)^## {re.escape(heading)}[ \t]*$", text)
    if not m:
        return ""
    rest = text[m.end():]
    n = re.search(r"(?m)^## ", rest)
    return rest[: n.start()] if n else rest


def _table_rows(section: str, width: int, problems: list[str]) -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for m in _ROW_RE.finditer(section):
        if m.group(1) in rows:
            problems.append(f"RESULTS.md: two table rows for {m.group(1)}")
        rows[m.group(1)] = [c.strip().replace("*", "") for c in m.group(2).split("|")][:width]
    return rows


def _cells(fig: dict[str, Any], interval: bool) -> list[str]:
    cells = [str(fig["hits"]), str(fig["true_positive"]), str(fig["false_positive"])]
    if not fig["hits"]:
        return cells + ["n/a"] * (2 if interval else 1)
    cells.append(fig["precision_pct"])
    if interval:
        cells.append(f"[{fig['wilson95_pct'][0]}, {fig['wilson95_pct'][1]}]")
    return cells


def page_problems(text: str, data: dict[str, Any]) -> list[str]:
    """Each statement on RESULTS.md that results.json does not support.

    The table under `## Result` must give every measured rule a row whose hits,
    true and false positives, precision and interval are results.json's. When
    results.json carries an earlier run, the table under `## Before and after the
    fixes` must give every rule that run's hits, true and false positives and
    precision, then the current ones. Every other percentage and bracketed
    interval on the page (outside `## History`) must be one results.json states
    for a rule, an arm or an earlier run."""
    problems: list[str] = []
    body = _body(text)
    earlier = data.get("earlier_runs") or []
    figures = [data["rules"][r] for r in RULES] + [a for r in RULES for a in data["rules"][r]["by_arm"].values()]
    figures += [run["rules"][r] for run in earlier for r in RULES]
    percents = {f["precision_pct"] for f in figures if f["precision_pct"]}
    percents |= {p for f in figures if f["wilson95_pct"] for p in f["wilson95_pct"]}
    intervals = {tuple(f["wilson95_pct"]) for f in figures if f["wilson95_pct"]}
    tables: list[tuple[str, int, dict[str, list[str]]]] = [
        (RESULT_SECTION, 5, {r: _cells(data["rules"][r], True) for r in RULES}),
    ]
    if earlier:
        tables.append((BEFORE_AFTER_SECTION, 8, {
            r: _cells(earlier[-1]["rules"][r], False) + _cells(data["rules"][r], False) for r in RULES
        }))
    for heading, width, want in tables:
        section = _section(body, heading)
        if not section:
            problems.append(f"RESULTS.md: no `## {heading}` section")
            continue
        rows = _table_rows(section, width, problems)
        for rule in RULES:
            if rule not in rows:
                problems.append(f"RESULTS.md: no {rule} row under `## {heading}`")
            elif rows[rule] != want[rule]:
                problems.append(f"RESULTS.md: {rule} row under `## {heading}` says {rows[rule]}, "
                                f"results.json says {want[rule]}")
    spans = []
    for m in _INTERVAL_RE.finditer(body):
        spans.append(m.span())
        if (m.group(1), m.group(2)) not in intervals:
            problems.append(f"RESULTS.md: interval [{m.group(1)}, {m.group(2)}] is not one results.json states")
    for m in _PERCENT_RE.finditer(body):
        if any(a <= m.start() < b for a, b in spans) or body[max(0, m.start() - 7):m.start()] == "Wilson ":
            continue  # inside a checked interval, or the confidence level itself
        if m.group(1) not in percents:
            problems.append(f"RESULTS.md: '{m.group(1)}' is not a precision or bound results.json states")
    return problems


def render(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def summary(data: dict[str, Any]) -> str:
    rows = [f"{data['repos']} repositories, {data['sample_files']} sample files, {data['findings']} findings"]
    for rule, fig in data["rules"].items():
        if fig["hits"]:
            rows.append(
                f"  {rule}: {fig['hits']} hits, {fig['true_positive']} TP, {fig['false_positive']} FP, "
                f"precision {fig['precision_pct']} [{fig['wilson95_pct'][0]}, {fig['wilson95_pct'][1]}]"
            )
        else:
            rows.append(f"  {rule}: no hits")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fetch", action="store_true", help="(network) download the pinned files into the cache first")
    ap.add_argument("--write", action="store_true", help="(re)write results.json")
    ap.add_argument("--check", action="store_true", help="exit 1 if results.json is stale")
    ap.add_argument("--cache", default=None, help="cache directory (default: the user cache)")
    args = ap.parse_args(argv)

    cache = Path(args.cache).expanduser() if args.cache else _default_cache_dir()
    manifest, verdicts = load(MANIFEST_JSON), load(VERDICTS_JSON)
    problems = validate_manifest(manifest)
    if problems:
        print("manifest.json is invalid:\n  " + "\n  ".join(problems))
        return 1
    if args.fetch and fetch(manifest, cache):
        return 1
    problems = cache_problems(manifest, cache)
    if problems:
        if args.check:
            print(f"pq-readiness: NOT CHECKED, {len(problems)} pinned file(s) missing or wrong in {cache} "
                  "(run `measure.py --fetch`). This is a skip, not a pass.")
            return 0
        print("the cache is incomplete (run `measure.py --fetch`):\n  " + "\n  ".join(problems[:20]))
        return 1

    findings = scan_all(manifest, cache)
    problems = join_problems(findings, verdicts)
    if problems:
        print("verdicts.json does not match the scan; re-adjudicate by hand:\n  " + "\n  ".join(problems[:40]))
        return 1
    data = derive(manifest, verdicts)
    blob = render(data)
    if args.check:
        if not RESULTS_JSON.is_file() or RESULTS_JSON.read_text(encoding="utf-8") != blob:
            print("pq-readiness: results.json is stale; run `measure.py --write`")
            return 1
        print("pq-readiness: results.json is up to date")
        return 0
    if args.write:
        RESULTS_JSON.write_text(blob, encoding="utf-8")
        print(f"wrote {RESULTS_JSON.relative_to(REPO_ROOT)}")
    print(summary(data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

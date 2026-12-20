#!/usr/bin/env python3
"""Precision on real MCP configs (W4 part d): the sample, its private manifest, the blind sheet.

The plan is RESULTS.md's pre-registered section: MCP client config files that
people commit at the paths AAK reads, found with GitHub code search, at most
`PER_GROUP` files in each of five groups, from repositories that are not in the
State of MCP crawl, scanned once with every rule; every HIGH or CRITICAL finding
except AAK-MCP-001 is a row of the blind sheet its rater judges (item 6 names the
rater: an AI one, whose figures say they are AI-rated). The search,
selection, pins, cache, scan driver and import are the house tool,
`benchmarks/code_search_sample.py`; this file says what is searched for, which
paths are kept and how a repository is scanned, and adds three things:

* **A private manifest.** The manifest names repositories, and some of them are
  MCP servers, so it lives in the user cache beside the pinned files
  (`$XDG_CACHE_HOME/agent-audit-kit/neutral-real-configs/manifest.json`) and only
  its SHA-256 is committed, in `sample.json`. Findings stay private the same way
  (`private_entries`): `sample.json` holds counts, a digest and opaque ids.
* **A redacted sheet.** `blind-sheet` masks credential-shaped values in the
  matched line and its context with AAK's own redactor (`redact_evidence`); the
  link on each row opens the file at its pinned commit. A Markdown twin is
  written beside the CSV for reading.
* **`results.json`**, derived from `sample.json`, `verdicts.json` once imported
  and RESULTS.md (`results --write`), and the `-check` twin (`check`):
  results.json is what they give, the page's sample and result blocks are what
  results.json gives, and the decision rule still hashes to what results.json
  recorded before the draw. With verdicts, results.json publishes the precision
  the plan names (items 7 and 8) and how the rows cluster by file. With the
  cache, `check` also re-derives `sample.json` and the clustering; without it,
  that part says NOT CHECKED.

    python benchmarks/neutral/real_configs/run.py draw            # network: search, select, pin
    python benchmarks/neutral/real_configs/run.py fetch           # network: refill the cache
    python benchmarks/neutral/real_configs/run.py scan --write    # offline: sample.json
    python benchmarks/neutral/real_configs/run.py results --write # offline: results.json + page block
    python benchmarks/neutral/real_configs/run.py blind-sheet /outside/real-configs-sheet.csv
    python benchmarks/neutral/real_configs/run.py import-verdicts /outside/sheet.csv --rater NAME
    python benchmarks/neutral/real_configs/run.py tally
    python benchmarks/neutral/real_configs/run.py check           # make neutral-real-configs-check
    python benchmarks/neutral/real_configs/run.py remeasure --write  # after a fix: the same rows, before and after

`draw` reads the State of MCP crawl to leave its repositories out:
`$AAK_STATE_OF_MCP_CRAWL`, else `benchmarks/data` (gitignored, local only).
"""

from __future__ import annotations

import json
import os
import re
import sys
from functools import lru_cache
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent_audit_kit import surfaces  # noqa: E402
from agent_audit_kit.scanners._helpers import SKIP_DIRS  # noqa: E402

from benchmarks import adjudication as shared  # noqa: E402
from benchmarks import code_search_sample as css  # noqa: E402
from scripts.gen_accuracy_page import summary_rows  # noqa: E402

RESULTS_JSON = HERE / "results.json"
PAGE = HERE / "RESULTS.md"
NAME = "neutral-real-configs"
SEED = "aak-neutral-real-configs/2026-12-19"
PER_GROUP = 100
PER_REPO = 1
#: Counted and reported, never put on the sheet: its own study is benchmarks/aak_mcp_001.
OFF_SHEET = frozenset({"AAK-MCP-001"})
ON_SHEET_SEVERITIES = frozenset({"critical", "high"})
DECISION_HEADING = re.compile(r"^## Decision rule and analysis plan \(pre-registered\)")
SAMPLE_START, SAMPLE_END = "<!-- sample:start (run.py results --write) -->", "<!-- sample:end -->"
RESULT_START, RESULT_END = "<!-- result:start (run.py results --write) -->", "<!-- result:end -->"
VERDICTS_JSON = HERE / "verdicts.json"
REMEASURE_JSON = HERE / "remeasure.json"
# How every re-measure figure is labelled: the fix was read from the rows it is measured on.
LABEL = "tuned on the rated sample, not held out"
#: A rater named with this text gave AI-rated verdicts, and every figure from them says so.
AI_RATER_MARK = "AI rater"
#: Item 7: a rule gets its own rate with this many rows; item 8: and a verdict on the bar.
RULE_MIN_ROWS = 10
#: Item 8's bar: point precision, ambiguous counted against.
BAR = 0.8
_STATUS_RE = re.compile(r"^\*\*Status: (\w+)\*\*", re.MULTILINE)

#: Each group's clients in `surfaces.CLIENTS`; their project rows of kind `mcp` are the paths kept.
CLIENTS: dict[str, tuple[str, ...]] = {
    "claude-code": ("claude-code",),
    "cursor": ("cursor",),
    "vscode": ("vscode-copilot",),
    "claude-desktop": ("claude-desktop",),
    "other-clients": ("roo-code", "windsurf", "kiro", "amazon-q", "gemini-cli", "kilo-code"),
}
GROUPS: tuple[str, ...] = tuple(CLIENTS)
QUERIES: list[tuple[str, str, int]] = [
    ("claude-code", "mcpServers filename:.mcp.json", 5),
    ("cursor", "mcpServers path:.cursor filename:mcp.json", 3),
    ("vscode", "servers path:.vscode filename:mcp.json", 3),
    ("claude-desktop", "mcpServers filename:claude_desktop_config.json", 3),
    ("other-clients", "mcpServers path:.roo filename:mcp.json", 1),
    ("other-clients", "mcpServers path:.windsurf filename:mcp.json", 1),
    ("other-clients", "mcpServers path:.kiro/settings filename:mcp.json", 1),
    ("other-clients", "mcpServers path:.amazonq filename:mcp.json", 1),
    ("other-clients", "mcpServers path:.gemini filename:settings.json", 1),
    ("other-clients", "mcpServers path:.kilocode filename:mcp.json", 1),
]
METHOD = (
    "GitHub code search (REST, best match, forks excluded) for each query in `queries`, the first "
    "`pages` pages of 100. A hit is kept when its path is one of its group's project MCP config rows "
    "in surfaces.CLIENTS at the repository root and its repository is not in the State of MCP crawl "
    "(benchmarks/data, matched by owner_repo); then deduplicated by blob SHA, one file a repository in "
    "a group, at most per_group files a group, each cut in seed order; each file fetched at the hit's "
    "commit and refused unless its git blob SHA is the hit's."
)


def _patterns(group: str) -> tuple[str, ...]:
    return tuple(r.pattern for r in surfaces.rows(scope="project")
                 if r.kind == "mcp" and r.client in CLIENTS[group] and r.readers)


PATTERNS: dict[str, tuple[str, ...]] = {g: _patterns(g) for g in GROUPS}


def _matches(rel: str, pattern: str) -> bool:
    """Whether a repository path is the file a surface row names at the repository root."""
    parts, want = PurePosixPath(rel).parts, PurePosixPath(pattern).parts
    return len(parts) == len(want) and all(fnmatchcase(p, w) for p, w in zip(parts, want))


@lru_cache(maxsize=1)
def crawl_keys() -> frozenset[str]:
    """`owner_repo` of every file in the State of MCP crawl (the crawler's file names).

    Raises:
        SystemExit: The crawl is not on this machine, so the held-out filter cannot run.
    """
    crawl = Path(os.environ.get("AAK_STATE_OF_MCP_CRAWL") or REPO_ROOT / "benchmarks" / "data")
    names = sorted(crawl.glob("*.mcp.json")) if crawl.is_dir() else []
    if not names:
        raise SystemExit(f"the State of MCP crawl is not at {crawl}; set AAK_STATE_OF_MCP_CRAWL. The "
                         "draw leaves its repositories out, so it does not run without it.")
    return frozenset(re.sub(r"^\d{4}_", "", p.name[: -len(".mcp.json")]) for p in names)


def keep(hit: css.Hit) -> bool:
    """A config file of the hit's group where a scan reads it, from a repository the crawl lacks."""
    if any(p in SKIP_DIRS for p in PurePosixPath(hit.path).parts[:-1]):
        return False
    if not any(_matches(hit.path, p) for p in PATTERNS.get(hit.group, ())):
        return False
    return hit.repo.replace("/", "_") not in crawl_keys()


def scan(project: Path, group: str) -> list[dict[str, Any]]:
    """Every HIGH or CRITICAL finding a default scan raises on one staged repository's files."""
    from agent_audit_kit.engine import run_scan

    out = []
    for f in run_scan(project).findings:
        if f.severity.value not in ON_SHEET_SEVERITIES or not (project / f.file_path).is_file():
            continue
        out.append({"path": PurePosixPath(Path(f.file_path).as_posix()).as_posix(),
                    "line": int(f.line_number or 0), "rule_id": f.rule_id, "severity": f.severity.value,
                    "evidence_sha256": css.evidence_sha256(f.evidence)})
    return out


def on_sheet(finding: dict[str, Any]) -> bool:
    return finding["severity"] in ON_SHEET_SEVERITIES and finding["rule_id"] not in OFF_SHEET


class PrivateManifestSample(css.Sample):
    """The house sample, with its manifest in the user cache: it names repositories."""

    @property
    def manifest_json(self) -> Path:
        return self.cache() / "manifest.json"


SPEC = PrivateManifestSample(
    name=NAME, here=HERE, groups=GROUPS, queries=QUERIES, keep=keep, scan=scan, on_sheet=on_sheet,
    decision_heading=DECISION_HEADING, method=METHOD, seed=SEED, per_group={}, default_cap=PER_GROUP,
    per_repo=PER_REPO, private_entries=True,
)


# ---------------------------------------------------------------------------
# Version pins: the split the page reports
# ---------------------------------------------------------------------------


def pin_rule_ids() -> tuple[frozenset[str], str]:
    """The version-pin rule ids and where they came from (see the plan, item 7)."""
    try:
        from agent_audit_kit.rules import pins  # type: ignore[attr-defined]
    except ImportError:
        from agent_audit_kit.scanners import container_image_pins, jvm_mcp_sdk_pins, mcp_cve_pins_2026_07

        rows = (*mcp_cve_pins_2026_07._PINS, *mcp_cve_pins_2026_07._REPO_PINS,
                *container_image_pins._PINS, *jvm_mcp_sdk_pins._PINS)
        return frozenset(str(getattr(r, "rule_id")) for r in rows), "the four pin tables (agent_audit_kit/rules/pins.py absent)"
    return frozenset(pins.pin_rule_ids()), "agent_audit_kit.rules.pins.pin_rule_ids()"


# ---------------------------------------------------------------------------
# results.json and the page's sample block
# ---------------------------------------------------------------------------


def _load(path: Path) -> dict[str, Any] | None:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _total(by_group_rule: dict[str, dict[str, int]], test: Any = lambda r: True) -> int:
    return sum(n for rules in by_group_rule.values() for r, n in rules.items() if test(r))


def provenance() -> dict[str, Any]:
    """What scanned the sample: the AAK version, the git tree of agent_audit_kit/ and its digest."""
    import subprocess

    from agent_audit_kit import __version__
    from benchmarks.mcptox.run import package_digest

    tree = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD:agent_audit_kit"],
                          capture_output=True, text=True, check=True).stdout.strip()
    manifest = css.load_json(SPEC.manifest_json)
    pins, pin_source = pin_rule_ids()
    repos = {f["repo"] for f in manifest["files"] if f.get("role") == "sample"}
    return {"aak_version": __version__, "agent_audit_kit_tree": tree, "package_digest": package_digest(),
            "drawn_date": manifest["drawn_at"], "distinct_repos": len(repos), "pin_source": pin_source,
            "pin_rule_ids_sha256": _pin_digest(pins)}


def _pin_digest(pins: frozenset[str]) -> str:
    return css.sha256("\n".join(sorted(pins)).encode("utf-8"))


def repin(results: dict[str, Any]) -> dict[str, Any]:
    """A copy of results.json whose pin split will be re-read from today's pin set.

    For one case only: the pin set gained rules (`agent_audit_kit/rules/pins.py`
    landing, say) after the scan and before the first verdict. The scan, the sheet
    and the rest of the provenance stay as recorded; History must say it was done.
    """
    if VERDICTS_JSON.is_file():
        raise SystemExit("verdicts exist: the pin split is fixed now")
    out = json.loads(json.dumps(results))
    pins, source = pin_rule_ids()
    (out.get("sample") or {}).pop("sheet_pin_rules", None)
    if out.get("provenance"):
        out["provenance"].update(pin_source=source, pin_rule_ids_sha256=_pin_digest(pins))
    return out


# ---------------------------------------------------------------------------
# Verdicts: the precision the plan publishes (items 7 and 8)
# ---------------------------------------------------------------------------


def _reading(tp: int, den: int) -> dict[str, Any] | None:
    """One reading of precision, with its Wilson 95% interval; None with nothing to divide by."""
    from benchmarks.false_positive.stats import wilson_interval

    if not den:
        return None
    low, high = wilson_interval(tp, den)
    return {"numerator": tp, "denominator": den, "value": round(tp / den, 6),
            "ci_low": round(low, 6), "ci_high": round(high, 6)}


def counts(verdicts: list[dict[str, Any]]) -> dict[str, Any]:
    """A slice's verdict counts and both readings of its precision (item 7).

    `precision` counts ambiguous rows against, the plan's reading;
    `precision_ambiguous_left_out` is the second reading, beside it.
    """
    c: dict[str, Any] = {"rows": 0, **{v: 0 for v in css.VERDICTS}, "pending": 0}
    for v in verdicts:
        c["rows"] += 1
        c[v["verdict"] if v.get("verdict") in css.VERDICTS else "pending"] += 1
    judged = c["rows"] - c["pending"]
    c["precision"] = _reading(c["true_positive"], judged)
    c["precision_ambiguous_left_out"] = _reading(c["true_positive"], judged - c["ambiguous"])
    return c


def below_bar(c: dict[str, Any]) -> bool:
    """Item 8: 10 or more judged rows and point precision under 80%, ambiguous counted against."""
    p = c.get("precision")
    return bool(p) and p["denominator"] >= RULE_MIN_ROWS and 5 * p["numerator"] < 4 * p["denominator"]


def precision(verdicts: list[dict[str, Any]], pin_rules: set[str]) -> dict[str, Any]:
    """results.json's `precision` block: all rows, detection rules, version pins, each group and
    each rule, with the rules failing the bar. A rule with fewer than `RULE_MIN_ROWS` rows keeps
    its counts and gets no rate and no verdict on the bar (item 8)."""
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for v in verdicts:
        by_rule.setdefault(v["rule_id"], []).append(v)
    rules = {}
    for rule_id, rows in sorted(by_rule.items()):
        c = counts(rows)
        if c["rows"] < RULE_MIN_ROWS:
            c["precision"] = c["precision_ambiguous_left_out"] = None
        rules[rule_id] = c
    return {
        "all": counts(verdicts),
        "detection_rules": counts([v for v in verdicts if v["rule_id"] not in pin_rules]),
        "version_pins": counts([v for v in verdicts if v["rule_id"] in pin_rules]),
        "by_group": {g: counts([v for v in verdicts if v["group"] == g]) for g in GROUPS},
        "by_rule": rules,
        "failing_bar": sorted(r for r, c in rules.items() if below_bar(c)),
    }


def clustering(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """How the sheet's rows cluster by file (item 7), from the private entries, as counts alone.

    The Wilson interval treats rows as independent; rows from one file are not, so the
    page says how many files and repositories the rows come from and how many rows each
    file gave.
    """
    files: dict[tuple[str, str, str], list[str]] = {}
    for e in entries:
        files.setdefault((e["group"], e["repo"], e["path"]), []).append(e["rule_id"])
    by_rows: dict[int, int] = {}
    for rules in files.values():
        by_rows[len(rules)] = by_rows.get(len(rules), 0) + 1
    rule_rows: dict[str, int] = {}
    rule_files: dict[str, int] = {}
    for rules in files.values():
        for r in set(rules):
            rule_files[r] = rule_files.get(r, 0) + 1
        for r in rules:
            rule_rows[r] = rule_rows.get(r, 0) + 1
    return {
        "rows": len(entries),
        "distinct_files": len(files),
        "distinct_repositories": len({repo for _g, repo, _p in files}),
        "files_by_rows": {str(n): by_rows[n] for n in sorted(by_rows)},
        "distinct_files_by_rule": {r: rule_files[r] for r in sorted(rule_files) if rule_rows[r] >= RULE_MIN_ROWS},
    }


def fresh_clustering() -> dict[str, Any] | None:
    """`clustering` of the cached entries, or None when the cache cannot give them."""
    if not SPEC.manifest_json.is_file():
        return None
    try:
        sample = css.full_sample(SPEC, css.load_json(SPEC.manifest_json))
    except ValueError:
        return None
    return clustering(sample.get("entries") or [])


def fresh_on_sheet_keys() -> set[tuple[str, ...]] | None:
    """The key of every finding the current code puts on the sheet's terms (HIGH or CRITICAL,
    AAK-MCP-001 aside) on the pinned files, or None when the cache cannot give them."""
    if not SPEC.manifest_json.is_file():
        return None
    manifest = css.load_json(SPEC.manifest_json)
    if css.cache_problems(manifest, SPEC.cache()):
        return None
    from benchmarks.feed_snapshot import pinned_feeds

    keys: set[tuple[str, ...]] = set()
    with css.staged(manifest, SPEC.cache()) as root, pinned_feeds():
        for group, repo in css.projects(manifest):
            for f in SPEC.scan(css.repo_dir(root, group, repo), group):
                entry = {"group": group, "repo": repo, "path": f["path"], "line": int(f["line"] or 0),
                         "rule_id": f["rule_id"], "severity": f["severity"],
                         "evidence_sha256": f["evidence_sha256"]}
                if SPEC.on_sheet(entry):
                    keys.add(css._key_text(entry))
    return keys


def remeasure(entries: list[dict[str, Any]], verdicts: list[dict[str, Any]], rules: list[str],
              fresh: set[tuple[str, ...]], run_date: str) -> dict[str, Any]:
    """The plan's exit route for a rule below the bar: the same sample, scanned again by the fixed
    code, with before and after counts.

    A sampled finding the code still raises keeps its verdict; one it no longer raises leaves
    the after counts and is counted by its verdict, so a fix that silenced a true positive shows.
    A finding the code raises that the sheet never held (the sheet held every finding, so it is
    new) has no verdict: a rule with one does not meet the bar until it is judged. The fix was
    made by reading these rows, so the after counts are tuned on the rated sample, not held out,
    and release no hold: a held rule leaves `HELD` only on a sample its fix was not tuned on. ``others_moved`` names
    any other rule whose findings on the sample changed: its verdicts no longer describe what
    the code raises, so the check fails until that rule is judged again.
    """
    by_id = {v["finding_id"]: v for v in verdicts}
    sampled = {css._key_text(e) for e in entries}
    rule_at = css.KEY_FIELDS.index("rule_id")
    out: dict[str, Any] = {}
    for rule_id in rules:
        mine = [e for e in entries if e["rule_id"] == rule_id]
        before = [by_id[css.finding_id(e)] for e in mine]
        after = [by_id[css.finding_id(e)] for e in mine if css._key_text(e) in fresh]
        gone = [by_id[css.finding_id(e)]["verdict"] for e in mine if css._key_text(e) not in fresh]
        new = sum(1 for k in fresh if k[rule_at] == rule_id and k not in sampled)
        a = counts(after)
        meets = (not new and a["precision"] is not None and a["precision"]["denominator"] >= RULE_MIN_ROWS
                 and not below_bar(a))
        out[rule_id] = {"before": counts(before), "after": a,
                        "no_longer_reported": {v: gone.count(v) for v in css.VERDICTS},
                        "new_unjudged": new, "meets_bar": meets}
    others = sorted({k[rule_at] for k in fresh ^ sampled if k[rule_at] not in rules})
    return {
        "others_moved": others,
        "_comment": ("The rules below the bar, re-measured on the same sample after a fix (run.py remeasure "
                     f"--write, from the user cache): {LABEL}. The fix was made by reading these rows, so "
                     "the after figure says the fix removed what it was aimed at, and whether it removed anything "
                     "else; it releases no hold."),
        "label": LABEL,
        "run_date": run_date,
        "held_out": False,
        "tuned_on_this_sample": True,
        "rules": out,
    }


def _rater_label(verdicts: dict[str, Any]) -> str:
    return "AI-rated" if AI_RATER_MARK in verdicts["rater"] else f"rated by {verdicts['rater']}"


def _measured_rows(doc: dict[str, Any], verdicts: dict[str, Any], n: int) -> list[dict[str, Any]]:
    """The accuracy page's rows: all rows, detection rules and version pins (item 10)."""
    label = _rater_label(verdicts)
    off = ", ".join(sorted(OFF_SHEET))
    out = []
    for key, what in (("all", f"findings other than {off}"),
                      ("detection_rules", f"detection-rule findings other than {off}"),
                      ("version_pins", "version-pin findings")):
        c = doc["precision"][key]
        p, q = c["precision"], c["precision_ambiguous_left_out"]
        if p is None:
            continue
        second = (f"{q['numerator']} / {q['denominator']} with ambiguous rows left out" if q
                  else "every judged row ambiguous")
        out.append({
            "corpus": "Real MCP configs from public repositories (code-search sample)",
            "metric": f"HIGH/CRITICAL {what} judged true positive (precision, {label}, ambiguous counted against)",
            "status": "measured", "run_date": verdicts["run_date"], "n": n, "unit": "configs",
            "numerator": p["numerator"], "denominator": p["denominator"], "value": p["value"],
            "ci_low": p["ci_low"], "ci_high": p["ci_high"], "held_out": True, "tuned": False,
            "note": f"{label} by {verdicts['rater']}; {second}",
        })
    return out


def build_results(page: str, sample: dict[str, Any] | None, previous: dict[str, Any] | None,
                  fresh: dict[str, Any] | None = None, verdicts: dict[str, Any] | None = None,
                  fresh_clusters: dict[str, Any] | None = None) -> dict[str, Any]:
    """results.json from the page's decision rule and the committed sample.json (None before the draw).

    What describes the pre-registration and the draw (the decision rule's hash, the
    provenance, which sheet rules are version pins) is carried over from ``previous``
    once recorded, so a later pin-set or package change cannot rewrite it; ``fresh``
    supplies the provenance the first time, right after the scan.

    With ``verdicts`` (verdicts.json), the status is measured and the precision
    block, the clustering of the rows by file (carried over once recorded, as it is
    fixed by the draw; ``fresh_clusters`` the first time) and the accuracy page's
    measured rows are added.
    """
    prev = previous or {}
    decision = prev.get("decision_rule_sha256") or shared.section_sha256(page, DECISION_HEADING)
    doc: dict[str, Any] = {
        "_comment": ("W4 part d of the programme order of 19 Dec 2026, derived by run.py results --write "
                     "from sample.json, verdicts.json once imported, and RESULTS.md. Names no repository "
                     "or server. The verdicts' rater is named in `verdicts`."),
        "schema": 1,
        "corpus": "real_configs",
        "decision_rule_heading": "Decision rule and analysis plan (pre-registered)",
        "decision_rule_sha256": decision,
        "status": "waiting",
        "waiting_for": ["the approval of the decision rule ('rules ok')",
                        "the rater's blind verdicts on the sheet"],
    }
    if sample is None:
        doc.update(provenance=None, sample=None)
        reason, n = "the sample is not drawn yet", None
    else:
        recorded = prev.get("sample") or {}
        same_draw = recorded.get("manifest_sha256") == sample["manifest_sha256"]
        prov = prev.get("provenance") if same_draw and prev.get("provenance") else fresh
        sheet = sample["on_sheet"]
        sheet_rules = sorted({r for rules in sheet.values() for r in rules})
        if same_draw and "sheet_pin_rules" in recorded:
            pin_rules = set(recorded["sheet_pin_rules"])
        else:
            pin_rules = set(pin_rule_ids()[0]) & set(sheet_rules)
        doc.update(
            provenance=prov,
            sample={
                "manifest_sha256": sample["manifest_sha256"],
                "files": sum(sample["files_by_group"].values()),
                "files_by_group": sample["files_by_group"],
                "high_critical_findings": _total(sample["findings"]),
                "off_sheet": {r: _total(sample["findings"], lambda x, r=r: x == r) for r in sorted(OFF_SHEET)},
                "sheet_rows": sample["rows"],
                "sheet_rows_by_group": {g: sum(r.values()) for g, r in sheet.items()},
                "sheet_rows_version_pins": _total(sheet, lambda r: r in pin_rules),
                "sheet_rows_detection": _total(sheet, lambda r: r not in pin_rules),
                "sheet_rules": len(sheet_rules),
                "sheet_pin_rules": sorted(pin_rules),
            },
        )
        drawn = (prov or {}).get("drawn_date")
        reason = (f"blind sheet of {sample['rows']} findings drawn {drawn} waits on its verdicts "
                  "and the approval of the decision rule")
        n = sum(sample["files_by_group"].values())
        if verdicts is not None:
            doc["status"] = "measured"
            doc.pop("waiting_for")
            doc["verdicts"] = {"rater": verdicts["rater"], "run_date": verdicts["run_date"],
                               "blind": verdicts.get("blind"), "ai_rated": AI_RATER_MARK in verdicts["rater"],
                               "decision_rule_sha256": verdicts.get("decision_rule_sha256")}
            doc["precision"] = precision(verdicts["verdicts"], pin_rules)
            doc["clustering"] = (prev.get("clustering") if same_draw and prev.get("clustering")
                                 else fresh_clusters)
            doc["summary_rows"] = _measured_rows(doc, verdicts, n)
            return doc
    doc["summary_rows"] = [{
        "corpus": "Real MCP configs from public repositories (code-search sample)",
        "metric": f"HIGH/CRITICAL findings other than {', '.join(sorted(OFF_SHEET))} judged true positive (precision)",
        "status": "waiting", "run_date": None, "n": n, "unit": "configs",
        "numerator": None, "denominator": None, "value": None, "ci_low": None, "ci_high": None,
        "held_out": True, "tuned": False, "note": reason,
    }]
    return doc


def sample_block(results: dict[str, Any]) -> str:
    """The page's sample section body, written from results.json alone."""
    s = results.get("sample")
    if not s:
        return "\n".join([SAMPLE_START, "", "Not drawn yet.", "", SAMPLE_END])
    prov = results.get("provenance") or {}
    lines = [SAMPLE_START, "",
             f"Drawn {prov.get('drawn_date', 'on an unrecorded date')}: {s['files']:,} config files from "
             f"{prov.get('distinct_repos', 'an unrecorded number of')} repositories "
             f"(manifest SHA-256 `{s['manifest_sha256'][:16]}`, kept in the user cache), "
             f"{s['high_critical_findings']:,} HIGH or CRITICAL findings.", "",
             "| Group | Files | Sheet rows |", "|---|---:|---:|"]
    for g in GROUPS:
        lines.append(f"| {g} | {s['files_by_group'].get(g, 0):,} | {s['sheet_rows_by_group'].get(g, 0):,} |")
    lines.append(f"| all | {s['files']:,} | {s['sheet_rows']:,} |")
    off = ", ".join(f"{r} {n:,}" for r, n in s["off_sheet"].items())
    lines += ["",
              f"Sheet rows: {s['sheet_rows']:,} from {s['sheet_rules']:,} rules, "
              f"{s['sheet_rows_detection']:,} from detection rules and {s['sheet_rows_version_pins']:,} from "
              f"version pins (pin set: {prov.get('pin_source', 'unrecorded')}). Counted, not on the "
              f"sheet: {off}. Scanned by AAK {prov.get('aak_version', 'unrecorded')} (package digest "
              f"`{str(prov.get('package_digest', 'unrecorded'))[:16]}`).",
              "", SAMPLE_END]
    return "\n".join(lines)


def _pct(r: dict[str, Any] | None) -> str:
    return "none" if r is None else f"{100 * r['value']:.1f}%"


def _ci(r: dict[str, Any] | None) -> str:
    return "none" if r is None else f"[{100 * r['ci_low']:.1f}%, {100 * r['ci_high']:.1f}%]"


def _slice_row(name: str, c: dict[str, Any], empty: str = "none") -> str:
    p, q = c["precision"], c["precision_ambiguous_left_out"]
    rate = empty if p is None else f"{p['numerator']} / {p['denominator']} = {_pct(p)}"
    second = empty if q is None else f"{q['numerator']} / {q['denominator']} = {_pct(q)}"
    return (f"| {name} | {c['rows']} | {c['true_positive']} | {c['false_positive']} | {c['ambiguous']} "
            f"| {rate} | {_ci(p)} | {second} | {_ci(q)} |")


def result_block(results: dict[str, Any], held: frozenset[str] = frozenset(),
                 again: dict[str, Any] | None = None) -> str:
    """The page's result section body, written from results.json and, once a failing rule was
    fixed, remeasure.json (``again``); ``held`` is `rules.gating.NOT_GATING`, so a failing rule
    reads as held once its change has merged, and as gating again once it leaves `HELD`."""
    prec, v = results.get("precision"), results.get("verdicts")
    if not prec or not v:
        return "\n".join([RESULT_START, "", "No verdict is imported, so there is no result yet.", "", RESULT_END])
    who = ("AI-rated: every verdict is the AI rater's, not a person's, and the rater is not independent of "
           "the rules it judges" if v["ai_rated"] else f"Rated by {v['rater']}")
    head = ("| Slice | Rows | TP | FP | Ambiguous | Precision | 95% interval | Ambiguous left out "
            "| 95% interval |")
    a = prec["all"]["precision"]
    lines = [RESULT_START, "",
             f"Precision on all {prec['all']['rows']} rows: {a['numerator']} / {a['denominator']} = {_pct(a)}, "
             f"95% interval {_ci(a)}, ambiguous rows counted against ({_rater_label(v)}).", "",
             f"{who}. Rater: {v['rater']}, verdicts imported {v['run_date']}. Precision counts ambiguous "
             "rows against (the plan's reading); the second reading leaves them out.", "",
             head, "|---|---:|---:|---:|---:|---|---|---|---|",
             _slice_row("all rows", prec["all"]),
             _slice_row("detection rules", prec["detection_rules"]),
             _slice_row("version pins", prec["version_pins"])]
    lines += [_slice_row(f"group: {g}", prec["by_group"][g]) for g in GROUPS]
    lines += ["", f"Per rule: a rate for each rule with {RULE_MIN_ROWS} or more rows (item 7), and only "
              "counts below that, with no verdict on the bar (item 8).", "",
              head.replace("| Slice |", "| Rule |"), "|---|---:|---:|---:|---:|---|---|---|---|"]
    lines += [_slice_row(f"`{r}`", c, "counts only" if c["rows"] < RULE_MIN_ROWS else "none")
              for r, c in prec["by_rule"].items()]
    cl = results.get("clustering")
    lines.append("")
    if cl:
        spread = ", ".join(f"{files} file{'s' if files != 1 else ''} with {rows} "
                           f"row{'s' if rows != '1' else ''}" for rows, files in cl["files_by_rows"].items())
        per_rule = "; ".join(f"`{r}`'s {prec['by_rule'][r]['rows']} rows come from {n} files"
                             for r, n in cl["distinct_files_by_rule"].items())
        lines.append(f"Clustering: {cl['rows']} rows from {cl['distinct_files']} files in "
                     f"{cl['distinct_repositories']} repositories ({spread}). The intervals treat rows as "
                     "independent; rows from one file are not, so the real uncertainty is wider."
                     + (f" {per_rule}." if per_rule else ""))
    else:
        lines.append("Clustering: not recorded (run `run.py results --write` with the cache).")
    failing = prec["failing_bar"]
    lines.append("")
    if not failing:
        lines.append(f"No rule with {RULE_MIN_ROWS} or more judged rows is below the 80% bar (item 8).")
    else:
        again_rules = (again or {}).get("rules") or {}
        for r in failing:
            if r in held and r in again_rules:
                state = ("is in `HELD` in `agent_audit_kit/rules/gating.py`: it was fixed and this sample "
                         f"re-measured (below), a figure {LABEL}, so it stays held, reporting at its severity "
                         "and failing no build, until the fix is measured on a sample it was not tuned on")
            elif r in held:
                state = ("is in `HELD` in `agent_audit_kit/rules/gating.py`: it reports at its severity and "
                         "fails no build, until it is fixed and this sample re-measured with before and after "
                         "counts")
            else:
                state = ("moves to `HELD` in `agent_audit_kit/rules/gating.py` in a change made after this "
                         "result is merged")
            lines.append(f"Failing the bar (item 8): `{r}`, {_pct(prec['by_rule'][r]['precision'])} on "
                         f"{prec['by_rule'][r]['precision']['denominator']} judged rows, {state}.")
    if again:
        lines += ["", f"Re-measured after a fix, {again['run_date']}, {LABEL}: the same rows, scanned "
                  "again by the fixed code. The fix was made by reading these rows, so the after figure shows what "
                  "the fix removed and whether it removed a true positive, not how the rule does on configs it "
                  "has not seen.", "",
                  f"| Rule | Before | 95% interval | After ({LABEL}) | 95% interval | No longer reported "
                  "(TP / FP / ambiguous) | New, not judged | 80% bar on this sample |",
                  "|---|---|---|---|---|---|---:|---|"]
        for r, c in again["rules"].items():
            b, a, g = c["before"]["precision"], c["after"]["precision"], c["no_longer_reported"]
            lines.append(f"| `{r}` | {_frac(b)} | {_ci(b)} | {_frac(a)} | {_ci(a)} | {g['true_positive']} / "
                         f"{g['false_positive']} / {g['ambiguous']} | {c['new_unjudged']} | "
                         f"{'met' if c['meets_bar'] else 'not met'} |")
    lines += ["", RESULT_END]
    return "\n".join(lines)


def _frac(r: dict[str, Any] | None) -> str:
    return "none" if not r else f"{r['numerator']} / {r['denominator']} = {_pct(r)}"


def _between(page: str, start_mark: str, end_mark: str) -> str | None:
    start, end = page.find(start_mark), page.find(end_mark)
    return None if start < 0 or end < start else page[start:end + len(end_mark)]


def page_with_block(page: str, block: str, start_mark: str = SAMPLE_START, end_mark: str = SAMPLE_END) -> str:
    start, end = page.find(start_mark), page.find(end_mark)
    if start < 0 or end < start:
        raise ValueError(f"RESULTS.md has no {start_mark} ... {end_mark} markers")
    return page[:start] + block + page[end + len(end_mark):]


def _held() -> frozenset[str]:
    from agent_audit_kit.rules.gating import NOT_GATING

    return frozenset(NOT_GATING)


def problems(page: str, results: dict[str, Any], sample: dict[str, Any] | None,
             verdicts: dict[str, Any] | None = None) -> list[str]:
    """How results.json, the page, sample.json and verdicts.json disagree (empty when they agree)."""
    out = []
    want = build_results(page, sample, results, verdicts=verdicts)
    if results != want:
        out.append("results.json is not what sample.json, verdicts.json and RESULTS.md give: "
                   "run `run.py results --write`")
    if verdicts is not None:
        if verdicts.get("decision_rule_sha256") != results.get("decision_rule_sha256"):
            out.append("verdicts.json was imported under another decision rule than results.json records")
        index = sorted(r["finding_id"] for r in (sample or {}).get("index") or [])
        if sorted(v["finding_id"] for v in verdicts.get("verdicts") or []) != index:
            out.append("verdicts.json does not judge exactly the findings sample.json lists")
    if _between(page, RESULT_START, RESULT_END) != result_block(results, _held(), _load(REMEASURE_JSON)):
        out.append("RESULTS.md's result block is not what results.json gives: run `run.py results --write`")
    digest = shared.section_sha256(page, DECISION_HEADING)
    if digest is None:
        out.append("RESULTS.md has no pre-registered decision rule section")
    elif digest != results.get("decision_rule_sha256"):
        out.append("the pre-registered decision rule changed after its hash was recorded")
    start, end = page.find(SAMPLE_START), page.find(SAMPLE_END)
    if start < 0 or end < start or page[start:end + len(SAMPLE_END)] != sample_block(results):
        out.append("RESULTS.md's sample block is not what results.json gives: run `run.py results --write`")
    m = _STATUS_RE.search(page)
    if m is None or m.group(1) != results.get("status"):
        out.append(f"RESULTS.md's status line is not results.json's status ({results.get('status')})")
    try:
        summary_rows(results, "results.json")
    except ValueError as exc:
        out.append(str(exc))
    if sample is not None and not results.get("provenance"):
        out.append("results.json records no provenance for the drawn sample")
    if verdicts is None and results.get("status") != "waiting":
        out.append("no verdicts.json, so the status must be waiting")
    return out


def _results_cli(argv: list[str]) -> int:
    page = PAGE.read_text(encoding="utf-8")
    sample = _load(SPEC.sample_json)
    current = _load(RESULTS_JSON)
    verdicts = _load(VERDICTS_JSON)
    if "--write" in argv:
        if "--repin" in argv and current:
            current = repin(current)
        fresh = provenance() if sample is not None and SPEC.manifest_json.is_file() else None
        clusters = fresh_clustering() if verdicts is not None else None
        doc = build_results(page, sample, current, fresh, verdicts=verdicts, fresh_clusters=clusters)
        RESULTS_JSON.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        page = page_with_block(page, sample_block(doc))
        PAGE.write_text(page_with_block(page, result_block(doc, _held(), _load(REMEASURE_JSON)),
                                        RESULT_START, RESULT_END), encoding="utf-8")
        print(f"wrote {RESULTS_JSON.relative_to(REPO_ROOT)} and the sample and result blocks of RESULTS.md")
        return 0
    found = problems(page, current or {}, sample, verdicts)
    if found:
        print("real_configs: " + "\n  ".join(found))
        return 1
    print("real_configs: results.json, RESULTS.md and sample.json agree; the decision rule is unchanged")
    return 0


def _fresh_remeasure() -> dict[str, Any] | None:
    """remeasure.json as the current code gives it, or None when the cache cannot give it."""
    results, verdicts = _load(RESULTS_JSON), _load(VERDICTS_JSON)
    if not results or not verdicts or not SPEC.manifest_json.is_file():
        return None
    try:
        sample = css.full_sample(SPEC, css.load_json(SPEC.manifest_json))
    except ValueError:
        return None
    fresh = fresh_on_sheet_keys()
    if fresh is None:
        return None
    from datetime import date

    recorded = _load(REMEASURE_JSON)
    run_date = recorded["run_date"] if recorded else date.today().isoformat()
    return remeasure(sample.get("entries") or [], verdicts["verdicts"],
                     (results.get("precision") or {}).get("failing_bar") or [], fresh, run_date)


def _remeasure_cli(argv: list[str]) -> int:
    fresh = _fresh_remeasure()
    if fresh is None:
        print("real_configs remeasure: NOT CHECKED, it needs results.json, verdicts.json and the user cache "
              "(run.py fetch). This is a skip, not a pass.")
        return 1 if "--write" in argv else 0
    if "--write" in argv:
        if "--date" in argv:
            fresh["run_date"] = argv[argv.index("--date") + 1]
        REMEASURE_JSON.write_text(json.dumps(fresh, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {REMEASURE_JSON.relative_to(REPO_ROOT)}; run `run.py results --write` for the page")
        return 0
    if fresh != _load(REMEASURE_JSON):
        print("real_configs: remeasure.json is not what the current code gives on the cached sample: "
              "run `run.py remeasure --write`")
        return 1
    if fresh["others_moved"]:
        print("real_configs: rules outside the re-measure moved on the sample, so their verdicts no longer "
              f"describe what the code raises: {', '.join(fresh['others_moved'])}")
        return 1
    print("real_configs: remeasure.json is what the current code gives on the cached sample")
    return 0


def _check_cli() -> int:
    status = _results_cli([])
    if not SPEC.manifest_json.is_file():
        print(f"real_configs sample.json and clustering: NOT CHECKED, no manifest in {SPEC.cache()} (it is "
              "private; run.py fetch needs it). This is a skip, not a pass.")
        return status
    recorded = (_load(RESULTS_JSON) or {}).get("clustering")
    if recorded is not None and recorded != fresh_clustering():
        print("real_configs: results.json's clustering is not what the cached entries give")
        status = 1
    if REMEASURE_JSON.is_file():
        # The sample stays as drawn, with its verdicts; what the code raises on it now is the
        # re-measure's to say, so a fresh scan is compared there, not with sample.json.
        return status or _remeasure_cli([])
    return status or css.main(SPEC, ["scan", "--check"])


def _blind_sheet_cli(out: Path) -> int:
    """The house sheet with credential-shaped values masked, and a Markdown twin."""
    from agent_audit_kit.redaction import redact_evidence

    manifest = css.load_json(SPEC.manifest_json)
    bad = css.validate_manifest(manifest, SPEC.groups)
    if bad:
        print("manifest.json is malformed:\n  " + "\n  ".join(bad[:20]))
        return 2
    try:
        sample = css.full_sample(SPEC, manifest)
    except ValueError as exc:
        print(f"refused: {exc}")
        return 1
    rows = css.sheet_rows(sample, manifest, SPEC.cache(), SPEC.seed + "/sheet")
    for r in rows:
        r["matched_line"] = redact_evidence(r["matched_line"])
        r["context"] = "\n".join(redact_evidence(line) for line in r["context"].split("\n"))
    path = css.write_sheet(rows, out)
    md = [f"# Real MCP configs: blind sheet ({len(rows)} rows)", "",
          "Third-party text, credential-shaped values masked (`***`). Keep this file and its CSV out of "
          "the repository. Judge each row by RESULTS.md's decision rule; open the link for a masked value.",
          "", "Verdicts: `true_positive`, `false_positive`, `ambiguous`. Fill the CSV's `verdict` and "
          "`note` columns, then run `run.py import-verdicts <csv> --rater <name>`.", ""]
    for r in rows:
        md += [f"## {r['n']}. `{r['rule_id']}`: {r['rule_title']}", "",
               f"`{r['repo']}` `{r['path']}`:{r['line']}, pinned at {r['url']}", "",
               "```text", r["context"], "```", "", f"finding `{r['finding_id']}`. Verdict: ____  Note: ____", ""]
    path.with_suffix(".md").write_text("\n".join(md), encoding="utf-8")
    print(f"wrote {path} and {path.with_suffix('.md')} ({len(rows)} rows)")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["results"]:
        return _results_cli(args[1:])
    if args[:1] == ["check"]:
        return _check_cli()
    if args[:1] == ["remeasure"]:
        return _remeasure_cli(args[1:])
    if args[:1] == ["blind-sheet"] and len(args) == 2:
        return _blind_sheet_cli(Path(args[1]))
    return css.main(SPEC, args)


if __name__ == "__main__":
    raise SystemExit(main())

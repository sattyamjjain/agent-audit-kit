#!/usr/bin/env python3
"""Precision on real MCP configs (W4 part d): the sample, its private manifest, the blind sheet.

The plan is RESULTS.md's pre-registered section: MCP client config files that
people commit at the paths AAK reads, found with GitHub code search, at most
`PER_GROUP` files in each of five groups, from repositories that are not in the
State of MCP crawl, scanned once with every rule; every HIGH or CRITICAL finding
except AAK-MCP-001 is a row of the blind sheet a person judges. The search,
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
* **`results.json`**, derived from `sample.json` and RESULTS.md (`results
  --write`), and the `-check` twin (`check`): results.json is what they give,
  the page's sample block is what results.json gives, and the decision rule
  still hashes to what results.json recorded before the draw. With the cache,
  `check` also re-derives `sample.json`; without it, that part says NOT CHECKED.

    python benchmarks/neutral/real_configs/run.py draw            # network: search, select, pin
    python benchmarks/neutral/real_configs/run.py fetch           # network: refill the cache
    python benchmarks/neutral/real_configs/run.py scan --write    # offline: sample.json
    python benchmarks/neutral/real_configs/run.py results --write # offline: results.json + page block
    python benchmarks/neutral/real_configs/run.py blind-sheet /outside/real-configs-sheet.csv
    python benchmarks/neutral/real_configs/run.py import-verdicts /outside/sheet.csv --rater NAME
    python benchmarks/neutral/real_configs/run.py tally
    python benchmarks/neutral/real_configs/run.py check           # make neutral-real-configs-check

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
    if (HERE / "verdicts.json").is_file():
        raise SystemExit("verdicts exist: the pin split is fixed now")
    out = json.loads(json.dumps(results))
    pins, source = pin_rule_ids()
    (out.get("sample") or {}).pop("sheet_pin_rules", None)
    if out.get("provenance"):
        out["provenance"].update(pin_source=source, pin_rule_ids_sha256=_pin_digest(pins))
    return out


def build_results(page: str, sample: dict[str, Any] | None, previous: dict[str, Any] | None,
                  fresh: dict[str, Any] | None = None) -> dict[str, Any]:
    """results.json from the page's decision rule and the committed sample.json (None before the draw).

    What describes the pre-registration and the draw (the decision rule's hash, the
    provenance, which sheet rules are version pins) is carried over from ``previous``
    once recorded, so a later pin-set or package change cannot rewrite it; ``fresh``
    supplies the provenance the first time, right after the scan.
    """
    prev = previous or {}
    decision = prev.get("decision_rule_sha256") or shared.section_sha256(page, DECISION_HEADING)
    doc: dict[str, Any] = {
        "_comment": ("W4 part d of the programme order of 19 Dec 2026, derived by run.py results --write "
                     "from sample.json and RESULTS.md. Names no repository or server. No verdict exists "
                     "until run.py import-verdicts writes verdicts.json from a filled sheet."),
        "schema": 1,
        "corpus": "real_configs",
        "decision_rule_heading": "Decision rule and analysis plan (pre-registered)",
        "decision_rule_sha256": decision,
        "status": "waiting",
        "waiting_for": ["Sattyam's approval of the decision rule ('rules ok')",
                        "Sattyam's blind verdicts on the sheet"],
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
        reason = (f"blind sheet of {sample['rows']} findings drawn {drawn} waits on Sattyam's verdicts "
                  "and his approval of the decision rule")
        n = sum(sample["files_by_group"].values())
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


def page_with_block(page: str, block: str) -> str:
    start, end = page.find(SAMPLE_START), page.find(SAMPLE_END)
    if start < 0 or end < start:
        raise ValueError("RESULTS.md has no sample block markers")
    return page[:start] + block + page[end + len(SAMPLE_END):]


def problems(page: str, results: dict[str, Any], sample: dict[str, Any] | None) -> list[str]:
    """How results.json, the page and sample.json disagree (empty when they agree)."""
    out = []
    want = build_results(page, sample, results)
    if results != want:
        out.append("results.json is not what sample.json and RESULTS.md give: run `run.py results --write`")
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
    if not (HERE / "verdicts.json").is_file() and results.get("status") != "waiting":
        out.append("no verdicts.json, so the status must be waiting")
    return out


def _results_cli(argv: list[str]) -> int:
    page = PAGE.read_text(encoding="utf-8")
    sample = _load(SPEC.sample_json)
    current = _load(RESULTS_JSON)
    if "--write" in argv:
        if "--repin" in argv and current:
            current = repin(current)
        fresh = provenance() if sample is not None and SPEC.manifest_json.is_file() else None
        doc = build_results(page, sample, current, fresh)
        RESULTS_JSON.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        PAGE.write_text(page_with_block(page, sample_block(doc)), encoding="utf-8")
        print(f"wrote {RESULTS_JSON.relative_to(REPO_ROOT)} and the sample block of RESULTS.md")
        return 0
    found = problems(page, current or {}, sample)
    if found:
        print("real_configs: " + "\n  ".join(found))
        return 1
    print("real_configs: results.json, RESULTS.md and sample.json agree; the decision rule is unchanged")
    return 0


def _check_cli() -> int:
    status = _results_cli([])
    if not SPEC.manifest_json.is_file():
        print(f"real_configs sample.json: NOT CHECKED, no manifest in {SPEC.cache()} (it is private; "
              "run.py fetch needs it). This is a skip, not a pass.")
        return status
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
    if args[:1] == ["blind-sheet"] and len(args) == 2:
        return _blind_sheet_cli(Path(args[1]))
    return css.main(SPEC, args)


if __name__ == "__main__":
    raise SystemExit(main())

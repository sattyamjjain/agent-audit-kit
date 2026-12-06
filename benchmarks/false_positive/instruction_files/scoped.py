"""Scoped instruction files: scan, sample, run summary and status for the RESULTS.md section.

AAK-AGENT-001 to -006 read each client's rule, command and agent files, GEMINI.md,
TOML command and agent prompts and the prompts of prompt hooks (the
`scoped-instructions` family of `surfaces.CLIENTS`), and report there at INFO while
`rules.gating.MEASURING` holds them. This module measures them on the scoped files
of the benign slice's repositories, pinned at the same commits in
`manifest-scoped.json` (`fetch.py pin-scoped`), without moving a root-file number:
the root manifest, results and adjudication are not touched.

* `run_scoped` scans each repository's scoped files alone with the real engine and
  records every finding with its registry severity (looked up in `RULES`, so the
  INFO shipping does not hide what is measured) and the client and kind of its file.
* `draw_sample` picks what a person adjudicates: every finding whose registry
  severity is HIGH or CRITICAL, whichever rule raised it, and for each MEDIUM or
  LOW measured rule at most `SAMPLE_SIZE` findings in an order drawn from
  `SAMPLE_SEED`. It never writes a verdict, and `sample-scoped.json` has no
  verdict field: verdicts reach `adjudication-scoped.json` only through
  `run.py --scoped --import-verdicts`.
* `render_run` writes the "Scoped run" subsection from the two files, and
  `render_status` the status once every sampled finding has a verdict, so the page
  states nothing the files do not (`scripts/check_fp_instruction_page.py`).

Committed output carries no third-party text: findings are keyed by repository,
path, line and rule, with a SHA-256 of the evidence.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

RESULTS_JSON = _HERE / "results-scoped.json"
SAMPLE_JSON = _HERE / "sample-scoped.json"
#: Human verdicts. Written only by `run.py --scoped --import-verdicts`, never by a run.
ADJUDICATION_JSON = _HERE / "adjudication-scoped.json"

#: The rules `MEASURING["scoped-instructions"]` started with. Fixed here rather than
#: read from `MEASURING`, which shrinks as rules leave it.
MEASURED_RULES: tuple[str, ...] = tuple(f"AAK-AGENT-00{i}" for i in range(1, 7))
#: For a MEDIUM or LOW rule, at most this many findings are adjudicated.
SAMPLE_SIZE = 50
SAMPLE_SEED = "aak-fp-instruction/scoped-sample"
_HIGH_CRIT = frozenset({"critical", "high"})
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
KEY_FIELDS = ("repo", "path", "line", "rule_id")
ENTRY_FIELDS = (*KEY_FIELDS, "split", "client", "kind", "severity", "registry_severity", "evidence_sha256")

SECTION_HEADING = re.compile(r"^## Scoped instruction files\b")
RUN_HEADING = re.compile(r"^### Scoped run\b")
DECISION_HEADING = re.compile(r"^### Scoped decision rule\b")
STATUS_HEADING = re.compile(r"^### Scoped status\b")


def _sha256(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def registry_severity(rule_id: str, shipped: str) -> str:
    """The severity the registry gives `rule_id`, or the shipped one for an id it lacks."""
    from agent_audit_kit.rules.builtin import RULES

    rule = RULES.get(rule_id)
    return rule.severity.value if rule is not None else shipped


def _sort_key(f: dict[str, Any]) -> tuple[Any, ...]:
    return (_SEV_RANK[f["registry_severity"]], f["rule_id"], f["repo"], f["path"], f["line"], f["evidence_sha256"])


def _ranked(counter: Counter[str]) -> dict[str, int]:
    return dict(sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])))


def run_scoped(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Scan each repository's scoped files and summarise every finding.

    Args:
        records: `corpus.scoped_slice()` records (each file carries its client and kind).

    Raises:
        run.CacheIncomplete: A pinned file is missing or differs from its pin.
    """
    from benchmarks.false_positive.instruction_files import corpus, run
    from benchmarks.feed_snapshot import pinned_feeds

    where = {(r["repo"], f["path"]): (f["client"], f["kind"]) for r in records for f in r["files"]}
    findings: list[dict[str, Any]] = []
    with pinned_feeds():
        for rec in records:
            for f in run._scan_repo(rec):
                client, kind = where.get((f["repo"], f["path"]), ("", ""))
                findings.append({**f, "client": client, "kind": kind,
                                 "registry_severity": registry_severity(f["rule_id"], f["severity"])})
    findings.sort(key=_sort_key)
    measured = [f for f in findings if f["rule_id"] in MEASURED_RULES]
    other_hc = [f for f in findings if f["rule_id"] not in MEASURED_RULES and f["registry_severity"] in _HIGH_CRIT]
    files = [f for r in records for f in r["files"]]
    digest = _sha256(json.dumps(
        sorted([f["rule_id"], f["repo"], f["path"], f["line"], f["severity"], f["evidence_sha256"]] for f in findings),
        ensure_ascii=False,
    ).encode("utf-8"))
    return {
        "tool": "agent-audit-kit",
        "benign_slice_predicate": corpus.PREDICATE,
        "measured_rules": list(MEASURED_RULES),
        "slice_n": len(records),
        "files_scanned": len(files),
        "files_by_client": dict(sorted(Counter(f["client"] for f in files).items())),
        "files_by_kind": dict(sorted(Counter(f["kind"] for f in files).items())),
        "total_findings": len(findings),
        "severity_buckets": {k: sum(1 for f in findings if f["severity"] == k) for k in _SEV_RANK},
        "findings_by_rule": _ranked(Counter(f["rule_id"] for f in findings)),
        "measured_by_rule": {
            r: {
                "findings": sum(1 for f in measured if f["rule_id"] == r),
                "repos": len({f["repo"] for f in measured if f["rule_id"] == r}),
                "registry_severity": registry_severity(r, "info"),
            }
            for r in MEASURED_RULES
        },
        "measured_by_kind": dict(sorted(Counter(f["kind"] for f in measured).items())),
        "other_high_critical_by_rule": _ranked(Counter(f["rule_id"] for f in other_hc)),
        "scanner_failures": sum(1 for f in findings if f["rule_id"] == "AAK-INTERNAL-SCANNER-FAIL"),
        "finding_set_digest": digest,
        "measured": [{k: f[k] for k in ENTRY_FIELDS} for f in measured],
        "other_high_critical": [{k: f[k] for k in ENTRY_FIELDS} for f in other_hc],
    }


def key_of(entry: dict[str, Any]) -> tuple[str, str, int, str]:
    return (str(entry["repo"]), str(entry["path"]), int(entry["line"]), str(entry["rule_id"]))


def _rank(key: tuple[str, str, int, str]) -> str:
    return _sha256(f"{SAMPLE_SEED}:{key[0]}\0{key[1]}\0{key[2]}\0{key[3]}".encode("utf-8"))


def draw_sample(results: dict[str, Any]) -> dict[str, Any]:
    """The findings a person adjudicates, drawn from `results` without looking at any text.

    For each measured rule: every finding when its registry severity is HIGH or
    CRITICAL; for a MEDIUM or LOW one, all of them when there are `SAMPLE_SIZE` or
    fewer, else the first `SAMPLE_SIZE` in `SAMPLE_SEED` order. Every finding of
    another rule whose registry severity is HIGH or CRITICAL is listed too, for the
    record: it decides nothing about `MEASURING`. Deterministic: a re-run over the
    same results draws the same entries. No entry carries a verdict.
    """
    rules: dict[str, dict[str, Any]] = {}
    entries: list[dict[str, Any]] = []
    for rule_id in MEASURED_RULES:
        found = [f for f in results["measured"] if f["rule_id"] == rule_id]
        severity = registry_severity(rule_id, "info")
        if severity in _HIGH_CRIT or len(found) <= SAMPLE_SIZE:
            chosen, how = found, "all"
        else:
            chosen, how = sorted(found, key=lambda f: _rank(key_of(f)))[:SAMPLE_SIZE], "seeded sample"
        rules[rule_id] = {"registry_severity": severity, "findings": len(found),
                          "sampled": len(chosen), "how": how, "measured": True}
        entries.extend(chosen)
    for rule_id in sorted({f["rule_id"] for f in results["other_high_critical"]}):
        found = [f for f in results["other_high_critical"] if f["rule_id"] == rule_id]
        rules[rule_id] = {"registry_severity": registry_severity(rule_id, found[0]["severity"]),
                          "findings": len(found), "sampled": len(found), "how": "all", "measured": False}
        entries.extend(found)
    entries.sort(key=_sort_key)
    return {
        "_comment": (
            "The scoped-file findings a person adjudicates, drawn by scoped.draw_sample from "
            "results-scoped.json. Derived, never hand-edited, and it holds no verdict: verdicts "
            "reach adjudication-scoped.json only through run.py --scoped --import-verdicts."
        ),
        "sample_size": SAMPLE_SIZE,
        "seed": SAMPLE_SEED,
        "results_digest": results["finding_set_digest"],
        "rules": rules,
        "entries": [{k: e[k] for k in ENTRY_FIELDS} for e in entries],
    }


def document(sample: dict[str, Any], adjudication: dict[str, Any] | None = None) -> dict[str, Any]:
    """The adjudication document the scoped import path works on.

    `adjudication-scoped.json` when one exists (it holds a person's verdicts), else
    the sample's entries with a null verdict each, in memory: nothing on disk holds a
    verdict until an import writes one.
    """
    if adjudication is not None:
        return adjudication
    return {
        "_comment": (
            "Human adjudication of the scoped-file sample (sample-scoped.json). Written only by "
            "run.py --scoped --import-verdicts, from the blind sheet a person filled in."
        ),
        "rater": None,
        "run_date": None,
        "tuned": False,
        "tuned_note": (
            "The AAK-AGENT matchers were reworked on these repositories' root instruction files "
            "(#771, #869); their scoped files were first scanned for this measurement."
        ),
        "verdicts": [
            {**{k: e[k] for k in (*KEY_FIELDS, "registry_severity", "evidence_sha256")}, "verdict": None, "note": ""}
            for e in sample["entries"]
        ],
    }


def load_document() -> dict[str, Any]:
    sample = json.loads(SAMPLE_JSON.read_text(encoding="utf-8"))
    existing = (json.loads(ADJUDICATION_JSON.read_text(encoding="utf-8"))
                if ADJUDICATION_JSON.is_file() else None)
    return document(sample, existing)


def coverage_problems(sample: dict[str, Any], adjudication: dict[str, Any] | None) -> list[str]:
    """`adjudication-scoped.json`, when present, must list exactly the sample's findings."""
    if adjudication is None:
        return []
    want = {key_of(e): e["evidence_sha256"] for e in sample.get("entries") or []}
    have = [key_of(v) for v in adjudication.get("verdicts") or []]
    problems: list[str] = []
    if len(have) != len(set(have)):
        problems.append("adjudication-scoped.json lists a finding twice")
    if set(have) != set(want):
        problems.append(
            f"adjudication-scoped.json does not match sample-scoped.json ({len(set(want) - set(have))} "
            f"sampled finding(s) without an entry, {len(set(have) - set(want))} entry(ies) the sample "
            "no longer has); the sample moved under verdicts, so re-adjudicate what it lists"
        )
    for v in adjudication.get("verdicts") or []:
        if want.get(key_of(v), v.get("evidence_sha256")) != v.get("evidence_sha256"):
            problems.append(f"{v['repo']} {v['path']}:{v['line']} {v['rule_id']}: evidence hash differs from the sample")
    return problems


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------


def _n(k: int) -> str:
    return f"{k:,}"


def _plural(k: int, one: str, many: str | None = None) -> str:
    return f"{k:,} {one if k == 1 else (many or one + 's')}"


def render_run(results: dict[str, Any], sample: dict[str, Any], summary: dict[str, Any]) -> str:
    """The "Scoped run" subsection, from the pin summary, the run and the sample."""
    from benchmarks.false_positive.instruction_files.corpus import SCOPED_FILE_CAP

    lines = [
        "### Scoped run",
        "",
        "Written by `run.py --scoped --write` from `manifest-scoped.json`, `results-scoped.json` "
        "and `sample-scoped.json`; `make fp-instruction-check` holds it to exactly that.",
        "",
        f"{_n(summary['repos_listed'])} of the slice's {_n(summary['repos'])} repositories were listed at "
        f"their pinned commits ({_plural(summary['repos'] - summary['repos_listed'], 'commit')} the API no "
        f"longer serves), and {_n(summary['repos_with_files'])} keep at least one scoped file: "
        f"{_n(summary['matched'])} files in all, {_n(summary['files'])} of them pinned "
        f"({_plural(summary['repos_capped'], 'repository', 'repositories')} over the {SCOPED_FILE_CAP}-file "
        f"cap, {_plural(summary['skipped'], 'file')} skipped for size or case, "
        f"{_plural(summary['trees_truncated'], 'tree listing')} truncated).",
        "",
        "| Client | Files |",
        "|--------|------:|",
        *[f"| {client} | {_n(k)} |" for client, k in sorted(summary["files_by_client"].items(),
                                                           key=lambda kv: (-kv[1], kv[0]))],
        "",
        "| Kind of file | Files |",
        "|--------------|------:|",
        *[f"| {kind} | {_n(k)} |" for kind, k in sorted(summary["files_by_kind"].items(),
                                                       key=lambda kv: (-kv[1], kv[0]))],
        "",
        f"The engine raises {_n(results['total_findings'])} findings on them "
        f"({_n(results['scanner_failures'])} scanner failures). The six measured rules, at the "
        "severity the registry gives them (they ship at INFO here), and what is adjudicated:",
        "",
        "| Rule | Registry severity | Findings | Repositories | Adjudicated | How chosen |",
        "|------|:-----------------:|---------:|-------------:|------------:|------------|",
    ]
    for rule_id in MEASURED_RULES:
        m = results["measured_by_rule"][rule_id]
        s = sample["rules"][rule_id]
        how = "every finding" if s["how"] == "all" else f"seeded sample of {s['sampled']}"
        lines.append(f"| `{rule_id}` | {m['registry_severity'].upper()} | {_n(m['findings'])} | "
                     f"{_n(m['repos'])} | {_n(s['sampled'])} | {how} |")
    # Sorted here, not trusted to the dict: results-scoped.json is written with sorted keys,
    # so the committed file and a fresh run hold these in different orders.
    others = dict(sorted(((r, k) for r, k in results["findings_by_rule"].items() if r not in MEASURED_RULES),
                         key=lambda kv: (-kv[1], kv[0])))
    recorded = sorted(r for r, info in sample["rules"].items() if not info["measured"])
    lines += ["", f"{_n(len(sample['entries']))} findings go to the blind sheet (sample seed `{sample['seed']}`)."]
    if others:
        lines += [
            "",
            "Other rules, which ship at their own severity here and are outside `MEASURING`: "
            + ", ".join(f"`{r}` {_n(k)}" for r, k in others.items()) + "."
            + (" Their findings at a registry severity of HIGH or CRITICAL ("
               + ", ".join(f"`{r}`" for r in recorded)
               + ") are on the sheet too, for the record; those verdicts decide nothing here." if recorded else ""),
        ]
    return "\n".join(lines) + "\n"


def render_status(adjudication: dict[str, Any], sample: dict[str, Any]) -> str:
    """The scoped status subsection once every sampled finding has a verdict.

    Raises:
        ValueError: While any verdict is null.
    """
    from agent_audit_kit.rules.gating import MEASURING
    from benchmarks.false_positive.instruction_files.adjudicate import PRECISION_BAR, tally
    from benchmarks.false_positive.stats import pct

    verdicts = adjudication.get("verdicts") or []
    t = tally(verdicts)
    if not verdicts or t["overall"]["pending"]:
        raise ValueError(f"{t['overall']['pending']} of {t['overall']['n']} scoped verdicts are not set; "
                         "no status is written until all are")
    held = MEASURING.get("scoped-instructions", frozenset())
    lines = [
        "### Scoped status: adjudicated",
        "",
        f"Every one of the {len(verdicts)} sampled findings has a verdict, given "
        f"{'blind ' if adjudication.get('blind') else ''}by {adjudication.get('rater') or 'an unnamed rater'} "
        f"on {adjudication.get('run_date') or 'an unrecorded date'}. Precision counts an ambiguous verdict "
        f"against the rule; the bar is a point precision of at least {float(PRECISION_BAR):.2f}.",
        "",
        "| Rule | Findings | Adjudicated | True positive | False positive | Ambiguous "
        "| Precision (Wilson 95% CI) | Meets the bar | In `MEASURING` |",
        "|------|---------:|------------:|--------------:|---------------:|----------:"
        "|---------------------------|:-------------:|:--------------:|",
    ]
    for rule_id in [*MEASURED_RULES, *sorted(r for r in sample["rules"] if r not in MEASURED_RULES)]:
        c = t["by_rule"].get(rule_id)
        findings = sample["rules"][rule_id]["findings"]
        staying = ("yes" if rule_id in held else "no") if rule_id in MEASURED_RULES else "not measured here"
        if c is None:
            lines.append(f"| `{rule_id}` | {findings} | 0 | 0 | 0 | 0 | no finding | no | {staying} |")
            continue
        figure = f"{pct(c['precision'])} [{pct(c['precision_ci'][0])}, {pct(c['precision_ci'][1])}]"
        lines.append(
            f"| `{rule_id}` | {findings} | {c['n']} | {c['true_positive']} | {c['false_positive']} | "
            f"{c['ambiguous']} | {figure} | {'yes' if c['meets_bar'] else 'no'} | {staying} |"
        )
    return "\n".join(lines) + "\n"


def allowed_figures(adjudication: dict[str, Any] | None) -> tuple[set[str], set[tuple[str, str]]]:
    """Every percentage and interval the scoped status may print (none while pending)."""
    from benchmarks.false_positive.instruction_files.adjudicate import tally
    from benchmarks.false_positive.stats import pct

    if adjudication is None:
        return set(), set()
    percentages: set[str] = set()
    intervals: set[tuple[str, str]] = set()
    for c in tally(adjudication.get("verdicts") or [])["by_rule"].values():
        if "precision" in c:
            lo, hi = c["precision_ci"]
            percentages |= {pct(c["precision"]), pct(lo), pct(hi)}
            intervals.add((pct(lo), pct(hi)))
    return percentages, intervals

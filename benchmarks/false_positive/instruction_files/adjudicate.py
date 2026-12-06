"""Blind adjudication of the instruction-file slice: sheet, import, agreement, status.

``run.py`` lists every HIGH/CRITICAL finding on the benign slice and
``adjudication.json`` holds one null verdict per finding. This module is the
path a person's verdicts take from there to RESULTS.md, and it never makes a
verdict up:

* ``--blind-sheet PATH.csv`` writes one row per finding, outside the
  repository: repository, path, line, rule and its title, the matched line and
  three lines either side from the local cache, and the evidence hash. It shows
  no severity and no proposed verdict, and the rows come in an order drawn from
  a hash of each finding, not grouped by rule or severity, so nothing on the
  sheet anchors the rater. A Markdown twin beside it is for reading.
* ``--import-verdicts PATH.csv --rater NAME`` copies the filled ``verdict`` and
  ``note`` cells into ``adjudication.json``. It is all or nothing: one bad row
  refuses the whole sheet. It refuses a code other than true_positive,
  false_positive or ambiguous, a finding the file does not list, an evidence
  hash that differs from the file's or that the cache no longer produces (the
  scan is re-run on the sheet's repositories), a sheet inside the repository,
  a second rater's sheet, a changed verdict without ``--second-look``, and any
  import while RESULTS.md has no pre-registered gate decision rule. It records
  the rater, the date, ``"blind": true`` and the decision rule's SHA-256; the
  page check fails if the rule's words change after that.
* ``--compare-proposals`` measures agreement between the blind verdicts and the
  proposals in ``adjudication-worksheet.md``: the count, Cohen's kappa and the
  rows that differ. ``--second-look`` then lets the rater revise; each revised
  row keeps its ``blind_verdict`` and gets ``"revised": true``, so the page can
  say how many verdicts moved after the comparison.
* ``--agreement OTHER.csv`` is the same comparison against a second rater's
  filled sheet, which is never imported.
* ``--write-status`` replaces RESULTS.md's status section, once every verdict
  is set, with per-rule and overall counts, the false-positive rate and the
  precision with Wilson 95% intervals, and whether each rule meets the
  pre-registered bar. ``scripts/check_fp_instruction_page.py`` holds the
  section to exactly this text, so the status cannot say anything the verdicts
  do not.

Every flag takes ``--scoped`` to work on the scoped rule, command and agent
files instead (``scoped.py``): the sheet lists ``sample-scoped.json``, the
import writes ``adjudication-scoped.json`` under the page's scoped decision
rule, and ``--write-status`` writes the scoped status. ``adjudication.json`` is
neither read nor written then.
"""

from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import date, datetime, timezone
from fractions import Fraction
from pathlib import Path
from typing import Any, Callable, Iterable

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks import adjudication as shared  # noqa: E402
from benchmarks.false_positive.stats import pct, wilson_interval  # noqa: E402

PAGE = _HERE / "RESULTS.md"
ADJUDICATION_JSON = _HERE / "adjudication.json"
WORKSHEET = _HERE / "adjudication-worksheet.md"

VERDICTS = ("true_positive", "false_positive", "ambiguous")
_VERDICT_SET = frozenset(VERDICTS)
KEY_FIELDS = ("repo", "path", "line", "rule_id")
#: The pre-registered bar: point precision, ambiguous verdicts in the denominator.
PRECISION_BAR = Fraction(4, 5)
#: Seeds the sheet order. Fixed, so a re-written sheet lists the rows in the same order.
SHEET_SEED = "aak-fp-instruction/blind-sheet"
CONTEXT_LINES = 3
#: A matched or context line longer than this is cut for the sheet (minified text).
LINE_CAP = 1000

SHEET_COLUMNS = (
    "n", "repo", "path", "line", "rule_id", "rule_title", "url",
    "matched_line", "context", "evidence_sha256", "verdict", "note",
)
_IMPORT_COLUMNS = ("repo", "path", "line", "rule_id", "evidence_sha256", "verdict", "note")

STATUS_HEADING = re.compile(r"^## Status\b")
DECISION_HEADING = re.compile(r"^## Gate decision rule\b")
_ROW_RE = re.compile(r"^\|\s*\d+\s*\|")
_FILE_LINE_RE = re.compile(r"^`([^`]+)`:(\d+)$")
_UNESCAPED_PIPE = re.compile(r"(?<!\\)\|")

Key = tuple[str, str, int, str]


class ImportRefused(ValueError):
    """The sheet cannot be imported; ``problems`` says why, one line each."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("\n".join(problems))
        self.problems = problems


def key_of(entry: dict[str, Any]) -> Key:
    return (str(entry["repo"]), str(entry["path"]), int(entry["line"]), str(entry["rule_id"]))


def _rank(key: Key) -> str:
    return hashlib.sha256(f"{SHEET_SEED}:{key[0]}\0{key[1]}\0{key[2]}\0{key[3]}".encode("utf-8")).hexdigest()


def _clip(text: str) -> str:
    return text if len(text) <= LINE_CAP else text[:LINE_CAP] + " [cut]"


def _cell(text: str) -> str:
    """Keep a spreadsheet from reading third-party text as a formula."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _excerpt(lines: list[str], line: int) -> tuple[str, str]:
    """The matched line and a numbered window of ``CONTEXT_LINES`` either side."""
    if 1 <= line <= len(lines):
        lo, hi, matched = max(1, line - CONTEXT_LINES), min(len(lines), line + CONTEXT_LINES), lines[line - 1]
    else:
        lo, hi, matched = 1, min(len(lines), 2 * CONTEXT_LINES + 1), ""
    window = [f"{i:>5} {'>' if i == line else ' '} {_clip(lines[i - 1])}" for i in range(lo, hi + 1)]
    return _clip(matched), "\n".join(window)


# ---------------------------------------------------------------------------
# The blind sheet
# ---------------------------------------------------------------------------


def sheet_rows(adjudication: dict[str, Any], records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One blind row per adjudication entry, in hash order, with text from the cache.

    Raises:
        ValueError: An entry names a repository or file the slice does not pin.
        run.CacheIncomplete: A pinned file is missing or differs from its pin.
    """
    from agent_audit_kit.rules.builtin import RULES
    from benchmarks.false_positive.instruction_files import run

    by_repo = {r["repo"]: r for r in records}
    entries = sorted(adjudication.get("verdicts") or [], key=lambda e: _rank(key_of(e)))
    unknown = sorted({e["repo"] for e in entries} - set(by_repo))
    if unknown:
        raise ValueError(f"not in the benign slice: {', '.join(unknown)}")
    problems = run.cache_problems([by_repo[r] for r in sorted({e["repo"] for e in entries})])
    if problems:
        raise run.CacheIncomplete("; ".join(problems[:5]))
    rows = []
    for n, e in enumerate(entries, 1):
        rec = by_repo[e["repo"]]
        if e["path"] not in {f["path"] for f in rec.get("files") or []}:
            raise ValueError(f"{e['repo']}: {e['path']} is not a pinned file")
        text = run._cached(rec, e["path"]).read_text(encoding="utf-8", errors="replace")
        matched, context = _excerpt(text.splitlines(), int(e["line"]))
        rule = RULES.get(e["rule_id"])
        gh = rec["github"]
        anchor = f"#L{e['line']}" if e["line"] else ""
        rows.append({
            "n": n,
            "repo": e["repo"],
            "path": e["path"],
            "line": e["line"],
            "rule_id": e["rule_id"],
            "rule_title": rule.title if rule else "",
            "url": f"https://github.com/{gh['name_with_owner']}/blob/{gh['commit']}/{e['path']}{anchor}",
            "matched_line": matched,
            "context": context,
            "evidence_sha256": e["evidence_sha256"],
            "verdict": "",
            "note": "",
        })
    return rows


def _sheet_markdown(rows: list[dict[str, Any]], scoped: bool = False) -> str:
    what = "scoped rule, command and agent files" if scoped else "slice"
    leave = ("" if scoped else ", and leave `adjudication-worksheet.md`, which proposes verdicts, "
             "unread until yours are imported")
    out = [
        f"# Instruction-file {what}: blind adjudication sheet",
        "",
        f"{len(rows)} findings, in an order drawn from a hash of each finding (seed "
        f"`{SHEET_SEED}`), not by rule or severity. Third-party text: keep this file and "
        f"its CSV twin out of the repository{leave}.",
        "",
        "Verdicts: `true_positive` (the file really contains what the rule says), "
        "`false_positive` (AAK is wrong), `ambiguous` (defensible either way). Fill the "
        "`verdict` and `note` columns of the CSV, then run "
        f"`run.py {'--scoped ' if scoped else ''}--import-verdicts <csv> --rater <name>`.",
        "",
    ]
    for r in rows:
        out += [
            f"## {r['n']}. `{r['rule_id']}`: {r['rule_title']}",
            "",
            f"`{r['repo']}` `{r['path']}`:{r['line']}, pinned at {r['url']}",
            "",
            "```text",
            r["context"],
            "```",
            "",
            "Verdict: ____  Note: ____",
            "",
        ]
    return "\n".join(out)


def write_blind_sheet(adjudication: dict[str, Any], records: list[dict[str, Any]],
                      out: Path, scoped: bool = False) -> tuple[Path, Path]:
    """Write the CSV sheet and its Markdown twin; refuse a path inside the repository.

    Raises:
        ValueError: The path is inside the repository or does not end in ``.csv``.
    """
    if shared.inside_repo(out):
        raise ValueError("refusing to write third-party text inside the repository")
    if out.suffix.lower() != ".csv":
        raise ValueError(f"{out.name}: the sheet is a .csv file (its Markdown twin goes beside it)")
    rows = sheet_rows(adjudication, records)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(SHEET_COLUMNS))
        writer.writeheader()
        for r in rows:
            writer.writerow({**r, "rule_title": _cell(r["rule_title"]),
                             "matched_line": _cell(r["matched_line"])})
    md = out.with_suffix(".md")
    md.write_text(_sheet_markdown(rows, scoped), encoding="utf-8")
    return out, md


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------


def fresh_evidence(records: list[dict[str, Any]]) -> set[tuple[Any, ...]]:
    """``(repo, path, line, rule_id, evidence_sha256)`` of every finding a scan of
    the cache raises on these repositories now, against the pinned feeds.

    Raises:
        run.CacheIncomplete: A pinned file is missing or differs from its pin.
    """
    from benchmarks.false_positive.instruction_files import run
    from benchmarks.feed_snapshot import pinned_feeds

    out: set[tuple[Any, ...]] = set()
    with pinned_feeds():
        for rec in records:
            for f in run._scan_repo(rec):
                out.add((f["repo"], f["path"], f["line"], f["rule_id"], f["evidence_sha256"]))
    return out


def _row_problems(rows: list[dict[str, str]], index: dict[Key, dict[str, Any]],
                  second_look: bool) -> tuple[list[str], list[tuple[str, Key, str, str]]]:
    """Per-row checks; returns the problems and the rows that carry a verdict."""
    problems: list[str] = []
    judged: list[tuple[str, Key, str, str]] = []
    seen: set[Key] = set()
    for i, row in enumerate(rows, 1):
        label = f"sheet row {row.get('n') or i}"
        try:
            k: Key = (row["repo"], row["path"], int(row["line"]), row["rule_id"])
        except ValueError:
            problems.append(f"{label}: line {row['line']!r} is not a number")
            continue
        if k in seen:
            problems.append(f"{label}: {k[0]} {k[1]}:{k[2]} {k[3]} is listed twice")
            continue
        seen.add(k)
        entry = index.get(k)
        if entry is None:
            problems.append(f"{label}: {k[0]} {k[1]}:{k[2]} {k[3]} is not a finding adjudication.json lists")
            continue
        verdict = row["verdict"]
        if not verdict:
            continue
        if verdict not in _VERDICT_SET:
            problems.append(f"{label}: {verdict!r} is not one of {', '.join(VERDICTS)}")
            continue
        if row["evidence_sha256"] != entry.get("evidence_sha256"):
            problems.append(f"{label}: its evidence hash is not the one adjudication.json records; "
                            "the sheet was written for another run, so write a new one")
            continue
        old = entry.get("verdict")
        if old is None and second_look:
            problems.append(f"{label}: --second-look revises verdicts already given blind, and this "
                            "finding has none yet; import it blind first")
        elif old is not None and old != verdict and not second_look:
            problems.append(f"{label}: adjudication.json already says {old}; re-import with "
                            "--second-look to revise a verdict after a comparison")
        judged.append((label, k, verdict, row.get("note", "")))
    return problems, judged


def _header_problems(adjudication: dict[str, Any], rater: str, run_date: str,
                     decision_sha256: str | None) -> list[str]:
    """Checks on the import as a whole: rater, date and the pre-registered rule."""
    problems: list[str] = []
    if not rater.strip():
        problems.append("--rater is empty")
    try:
        date.fromisoformat(run_date)
    except ValueError:
        problems.append(f"run date {run_date!r} is not YYYY-MM-DD")
    if decision_sha256 is None:
        problems.append("RESULTS.md has no pre-registered gate decision rule; commit it before "
                        "importing any verdict")
    elif adjudication.get("decision_rule_sha256") not in (None, decision_sha256):
        problems.append("the gate decision rule on RESULTS.md changed after verdicts were imported")
    if adjudication.get("rater") not in (None, rater):
        problems.append(f"adjudication.json holds {adjudication['rater']}'s verdicts; compare a second "
                        "rater's sheet with --agreement instead of importing it")
    return problems


def _cache_problems(judged: list[tuple[str, Key, str, str]], index: dict[Key, dict[str, Any]],
                    records: list[dict[str, Any]],
                    rescan: Callable[[list[dict[str, Any]]], set[tuple[Any, ...]]]) -> list[str]:
    """Each judged finding must still come out of a scan of the cache, evidence and all."""
    from benchmarks.false_positive.instruction_files import run

    by_repo = {r["repo"]: r for r in records}
    repos = sorted({k[0] for _, k, _, _ in judged})
    missing = [r for r in repos if r not in by_repo]
    try:
        if missing:
            raise run.CacheIncomplete(f"not in the benign slice: {', '.join(missing)}")
        fresh = rescan([by_repo[r] for r in repos])
    except run.CacheIncomplete as exc:
        return [f"the cache cannot confirm the findings ({exc}); run `make fp-instruction-fetch`"]
    return [
        f"{label}: a scan of the cache no longer raises this finding with this evidence; "
        "re-run the slice and adjudicate what it lists"
        for label, k, _, _ in judged if (*k, index[k]["evidence_sha256"]) not in fresh
    ]


def _apply(judged: list[tuple[str, Key, str, str]], index: dict[Key, dict[str, Any]]) -> Counter[str]:
    """Write the judged verdicts into ``index``'s entries; a revision keeps the blind verdict."""
    counts: Counter[str] = Counter()
    for _, k, verdict, note in judged:
        entry = index[k]
        old = entry.get("verdict")
        if old == verdict:
            counts["unchanged"] += 1
            if note:
                entry["note"] = note
            continue
        if old is None:
            counts["set"] += 1
        else:
            counts["revised"] += 1
            entry.setdefault("blind_verdict", old)
            entry["revised"] = entry["blind_verdict"] != verdict
            if not entry["revised"]:
                del entry["blind_verdict"], entry["revised"]
        entry["verdict"] = verdict
        entry["note"] = note
    return counts


def import_verdicts(
    sheet: Path,
    adjudication: dict[str, Any],
    records: list[dict[str, Any]],
    *,
    rater: str,
    run_date: str,
    decision_sha256: str | None,
    second_look: bool = False,
    rescan: Callable[[list[dict[str, Any]]], set[tuple[Any, ...]]] = fresh_evidence,
) -> tuple[dict[str, Any], Counter[str]]:
    """Copy a filled sheet's verdicts into a copy of ``adjudication``. All or nothing.

    Args:
        sheet: The filled CSV, outside the repository.
        adjudication: The current ``adjudication.json`` document (not modified).
        records: The benign-slice records, for the cache check.
        rater: Who gave the verdicts.
        run_date: ``YYYY-MM-DD``, the day they were given.
        decision_sha256: ``section_sha256`` of RESULTS.md's gate decision rule,
            None when the page has none.
        second_look: Revise verdicts already given, after a comparison.
        rescan: Re-derives the findings from the cache (a test passes a stub).

    Returns:
        The updated document and counts of rows ``set``, ``revised`` and ``unchanged``.

    Raises:
        ImportRefused: With every problem found; nothing is imported.
    """
    if shared.inside_repo(sheet):
        raise ImportRefused(["the sheet is inside the repository; it holds third-party text, "
                             "so keep it outside and import it from there"])
    try:
        rows = shared.read_sheet(sheet, _IMPORT_COLUMNS)
    except ValueError as exc:
        raise ImportRefused([str(exc)]) from exc
    doc = copy.deepcopy(adjudication)
    index = {key_of(e): e for e in doc.get("verdicts") or []}
    row_problems, judged = _row_problems(rows, index, second_look)
    problems = _header_problems(adjudication, rater, run_date, decision_sha256) + row_problems
    if not problems and judged:
        problems = _cache_problems(judged, index, records, rescan)
    if problems:
        raise ImportRefused(problems)
    prior = any(e.get("verdict") is not None for e in adjudication.get("verdicts") or [])
    counts = _apply(judged, index)
    doc["rater"] = rater
    if counts["set"]:
        doc["run_date"] = run_date
    if counts["revised"]:
        doc["second_look_date"] = run_date
    doc["blind"] = bool(adjudication.get("blind")) if prior else True
    doc["decision_rule_sha256"] = decision_sha256
    return doc, counts


# ---------------------------------------------------------------------------
# Agreement
# ---------------------------------------------------------------------------


def first_look(adjudication: dict[str, Any]) -> dict[Key, str]:
    """Each set verdict as it was given blind, before any second look."""
    return {
        key_of(e): str(e.get("blind_verdict") or e["verdict"])
        for e in adjudication.get("verdicts") or [] if e.get("verdict") is not None
    }


def parse_proposals(worksheet: str) -> dict[Key, str]:
    """The proposed verdict per finding from the worksheet's Rows table.

    Columns: #, repository, ``file``:line, rule, severity, matched line,
    proposed, why. Pipes inside the matched line are escaped; the proposal is
    the seventh cell, so an unescaped pipe in the last cell does not move it.
    """
    out: dict[Key, str] = {}
    for line in worksheet.splitlines():
        if not _ROW_RE.match(line):
            continue
        cells = [c.strip() for c in _UNESCAPED_PIPE.split(line)][1:-1]
        if len(cells) < 8:
            continue
        loc = _FILE_LINE_RE.match(cells[2])
        if not loc or cells[6] not in _VERDICT_SET:
            continue
        out[(cells[1].strip("`"), loc.group(1), int(loc.group(2)), cells[3].strip("`"))] = cells[6]
    return out


def sheet_verdicts(sheet: Path, adjudication: dict[str, Any]) -> dict[Key, str]:
    """A second rater's filled sheet as ``{key: verdict}``, validated, never imported.

    Raises:
        ValueError: A bad code, an unknown finding, a changed evidence hash or a
            sheet inside the repository.
    """
    if shared.inside_repo(sheet):
        raise ValueError("the sheet is inside the repository; keep it outside")
    index = {key_of(e): e for e in adjudication.get("verdicts") or []}
    problems, judged = _row_problems(shared.read_sheet(sheet, _IMPORT_COLUMNS),
                                     {k: {**e, "verdict": None} for k, e in index.items()}, False)
    if problems:
        raise ValueError("\n".join(problems))
    return {k: v for _, k, v, _ in judged}


def _print_agreement(label: str, result: dict[str, Any]) -> None:
    print(f"{label}: {result['agree']} of {result['n']} agree, Cohen's kappa "
          f"{shared.format_kappa(result['kappa'])}")
    for k, a, b in result["disagreements"]:
        print(f"  {k[0]} {k[1]}:{k[2]} {k[3]}: {a} vs {b}")
    if result["only_first"] or result["only_second"]:
        print(f"  ({result['only_first']} rated only in adjudication.json, "
              f"{result['only_second']} only on the other side)")


# ---------------------------------------------------------------------------
# Tally and status
# ---------------------------------------------------------------------------


def _counts(entries: list[dict[str, Any]]) -> dict[str, Any]:
    c = Counter(e.get("verdict") for e in entries)
    n = len(entries)
    tp, fp, amb = c["true_positive"], c["false_positive"], c["ambiguous"]
    out: dict[str, Any] = {"n": n, "true_positive": tp, "false_positive": fp, "ambiguous": amb,
                           "pending": n - tp - fp - amb}
    if n and not out["pending"]:
        out["fp_rate"], out["fp_ci"] = fp / n, wilson_interval(fp, n)
        out["precision"], out["precision_ci"] = tp / n, wilson_interval(tp, n)
        out["meets_bar"] = Fraction(tp, n) >= PRECISION_BAR
    return out


def tally(verdicts: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts, rates and intervals, overall and per rule. A rate exists only
    when every verdict in its group is set.

    Precision is true positives over all adjudicated findings, so an ambiguous
    verdict counts against it; the false-positive rate is false positives over
    the same denominator (``../triage.md``).
    """
    rules = sorted({str(e["rule_id"]) for e in verdicts})
    return {
        "overall": _counts(verdicts),
        "by_rule": {r: _counts([e for e in verdicts if e["rule_id"] == r]) for r in rules},
    }


def allowed_figures(verdicts: list[dict[str, Any]]) -> tuple[set[str], set[tuple[str, str]]]:
    """Every percentage and interval the adjudicated status may print."""
    t = tally(verdicts)
    percentages: set[str] = set()
    intervals: set[tuple[str, str]] = set()
    for c in (t["overall"], *t["by_rule"].values()):
        if "fp_rate" not in c:
            continue
        for rate, (lo, hi) in ((c["fp_rate"], c["fp_ci"]), (c["precision"], c["precision_ci"])):
            percentages |= {pct(rate), pct(lo), pct(hi)}
            intervals.add((pct(lo), pct(hi)))
    return percentages, intervals


def _n(k: int, one: str, many: str) -> str:
    return f"{k} {one if k == 1 else many}"


def _figure(rate: float, ci: tuple[float, float]) -> str:
    return f"{pct(rate)} [{pct(ci[0])}, {pct(ci[1])}]"


def _rule_table(t: dict[str, Any], held: Iterable[str]) -> list[str]:
    """One row per rule, then the note that applies the bar and names unmeasured held rules."""
    lines = [
        "| Rule | Findings | True positive | False positive | Ambiguous | FP rate (Wilson 95% CI) "
        "| Precision (Wilson 95% CI) | Meets the bar |",
        "|------|---------:|--------------:|---------------:|----------:|------------------------|"
        "---------------------------|:-------------:|",
    ]
    for rule, c in t["by_rule"].items():
        lines.append(
            f"| `{rule}` | {c['n']} | {c['true_positive']} | {c['false_positive']} | {c['ambiguous']} | "
            f"{_figure(c['fp_rate'], c['fp_ci'])} | {_figure(c['precision'], c['precision_ci'])} | "
            f"{'yes' if c['meets_bar'] else 'no'} |"
        )
    note = f"The last column applies the gate decision rule below: a precision of at least {float(PRECISION_BAR):.2f}."
    unmeasured = sorted(set(held) - set(t["by_rule"]))
    if unmeasured:
        note += (" Held in `NOT_GATING` but with no HIGH or CRITICAL finding on the slice, so measured "
                 f"at zero findings rather than at a precision: {', '.join(f'`{r}`' for r in unmeasured)}.")
    return lines + ["", note]


def _revision_lines(adjudication: dict[str, Any], proposals: dict[Key, str] | None) -> list[str]:
    """Agreement with the worksheet at first look, and how many verdicts moved after it."""
    revised = sum(1 for e in adjudication.get("verdicts") or [] if e.get("revised"))
    moved = _n(revised, "verdict was", "verdicts were")
    a = shared.agreement(first_look(adjudication), proposals or {})
    if not a["n"]:
        return ["", f"{moved} revised on a second look; the counts above are the final verdicts."] if revised else []
    line = (f"The proposed verdicts in [`adjudication-worksheet.md`](adjudication-worksheet.md), written "
            f"before this adjudication, agreed with {a['agree']} of {a['n']} "
            f"{'blind ' if adjudication.get('blind') else ''}verdicts (Cohen's kappa "
            f"{shared.format_kappa(a['kappa'])}).")
    line += (f" {moved} revised after that comparison (`--second-look`); the counts above are the final "
             "verdicts." if revised else " No verdict was revised after that comparison.")
    return ["", line]


def render_status(adjudication: dict[str, Any], proposals: dict[Key, str] | None = None,
                  held: Iterable[str] | None = None) -> str:
    """The RESULTS.md status section for a fully adjudicated slice.

    Raises:
        ValueError: While any verdict is null or not a known code.
    """
    verdicts = adjudication.get("verdicts") or []
    t = tally(verdicts)
    o = t["overall"]
    if not verdicts or o["pending"]:
        raise ValueError(f"{o['pending']} of {o['n']} verdicts are not set; no status is written until all are")
    if held is None:
        from agent_audit_kit.rules.gating import NOT_GATING

        held = NOT_GATING
    blind = bool(adjudication.get("blind"))
    how = ("They came from the sheet `run.py --blind-sheet` writes, which shows no severity and no "
           "proposed verdict, through `run.py --import-verdicts`." if blind else
           "They were entered in `adjudication.json` by hand, not through the blind sheet.")
    lines = [
        "## Status: adjudicated",
        "",
        f"Every one of the {o['n']} HIGH/CRITICAL findings has a verdict, given "
        f"{'blind ' if blind else ''}by {adjudication.get('rater') or 'an unnamed rater'} on "
        f"{adjudication.get('run_date') or 'an unrecorded date'}: "
        f"{_n(o['true_positive'], 'true positive', 'true positives')}, "
        f"{_n(o['false_positive'], 'false positive', 'false positives')} and {o['ambiguous']} ambiguous. "
        f"{how}",
        f"The false-positive rate on instruction files is **{pct(o['fp_rate'])}** (Wilson 95% CI "
        f"[{pct(o['fp_ci'][0])}, {pct(o['fp_ci'][1])}]); precision, with an ambiguous verdict counted "
        f"against it, is {pct(o['precision'])} (Wilson 95% CI [{pct(o['precision_ci'][0])}, "
        f"{pct(o['precision_ci'][1])}]).",
        "",
        *_rule_table(t, held),
        *_revision_lines(adjudication, proposals),
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Command line (run.py hands these flags over)
# ---------------------------------------------------------------------------


def add_arguments(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--blind-sheet", metavar="PATH.csv", default=None,
                    help="Write the blind adjudication sheet (CSV, plus a .md twin) outside the repository.")
    ap.add_argument("--import-verdicts", metavar="PATH.csv", default=None,
                    help="Import the verdicts from a filled blind sheet into adjudication.json (needs --rater).")
    ap.add_argument("--rater", default=None, help="Who gave the verdicts being imported.")
    ap.add_argument("--run-date", default=None, help="YYYY-MM-DD the verdicts were given (default: today, UTC).")
    ap.add_argument("--second-look", action="store_true",
                    help="With --import-verdicts: revise verdicts already given, after a comparison.")
    ap.add_argument("--compare-proposals", action="store_true",
                    help="Agreement and Cohen's kappa between the blind verdicts and the worksheet's proposals.")
    ap.add_argument("--agreement", metavar="PATH.csv", default=None,
                    help="Agreement and Cohen's kappa between adjudication.json and a second rater's sheet.")
    ap.add_argument("--write-status", action="store_true",
                    help="Replace RESULTS.md's status section from the verdicts (once every verdict is set).")
    ap.add_argument("--scoped", action="store_true",
                    help="Work on the scoped-file sample (sample-scoped.json, adjudication-scoped.json, "
                         "the 'Scoped instruction files' section) instead of the root findings.")


def wants(args: argparse.Namespace) -> bool:
    return bool(args.blind_sheet or args.import_verdicts or args.compare_proposals
                or args.agreement or args.write_status)


def _shown(path: Path) -> str:
    """The path relative to the repository when it is inside it."""
    return str(path.relative_to(REPO_ROOT)) if shared.inside_repo(path) else str(path)


def _proposals() -> dict[Key, str] | None:
    return parse_proposals(WORKSHEET.read_text(encoding="utf-8")) if WORKSHEET.is_file() else None


def _write_status(adjudication: dict[str, Any]) -> int:
    page = PAGE.read_text(encoding="utf-8")
    recorded = adjudication.get("decision_rule_sha256")
    if recorded and shared.section_sha256(page, DECISION_HEADING) != recorded:
        print("refusing: the gate decision rule on RESULTS.md changed after the verdicts were imported",
              file=sys.stderr)
        return 1
    try:
        section = render_status(adjudication, _proposals())
    except ValueError as exc:
        print(f"refusing: {exc}", file=sys.stderr)
        return 1
    PAGE.write_text(shared.replace_section(page, STATUS_HEADING, section), encoding="utf-8")
    print(f"wrote the status section of {_shown(PAGE)}")
    return 0


def _write_scoped_status(adjudication: dict[str, Any]) -> int:
    from benchmarks.false_positive.instruction_files import scoped

    page = PAGE.read_text(encoding="utf-8")
    recorded = adjudication.get("decision_rule_sha256")
    if recorded and shared.section_sha256(page, scoped.DECISION_HEADING) != recorded:
        print("refusing: the scoped decision rule on RESULTS.md changed after the verdicts were imported",
              file=sys.stderr)
        return 1
    try:
        section = scoped.render_status(adjudication, json.loads(scoped.SAMPLE_JSON.read_text(encoding="utf-8")))
    except ValueError as exc:
        print(f"refusing: {exc}", file=sys.stderr)
        return 1
    PAGE.write_text(shared.replace_section(page, scoped.STATUS_HEADING, section), encoding="utf-8")
    print(f"wrote the scoped status section of {_shown(PAGE)}")
    return 0


def _scoped_target() -> tuple[dict[str, Any], Path, re.Pattern[str], Callable[[], list[dict[str, Any]]], list[str]]:
    """The scoped sample's document, where its verdicts go, its rule's heading, its
    records, and any disagreement between the sample and the verdicts already held."""
    from benchmarks.false_positive.instruction_files import corpus, scoped

    sample = json.loads(scoped.SAMPLE_JSON.read_text(encoding="utf-8"))
    held = (json.loads(scoped.ADJUDICATION_JSON.read_text(encoding="utf-8"))
            if scoped.ADJUDICATION_JSON.is_file() else None)
    return (scoped.document(sample, held), scoped.ADJUDICATION_JSON, scoped.DECISION_HEADING,
            corpus.scoped_slice, scoped.coverage_problems(sample, held))


def _import(args: argparse.Namespace, adjudication: dict[str, Any], target: Path,
            decision: re.Pattern[str], records: Callable[[], list[dict[str, Any]]]) -> int:
    """``--import-verdicts``: the sheet into ``target``, under the rule ``decision`` heads."""
    if not args.rater:
        print("--import-verdicts needs --rater NAME", file=sys.stderr)
        return 2
    try:
        doc, counts = import_verdicts(
            Path(args.import_verdicts), adjudication, records(),
            rater=args.rater,
            run_date=args.run_date or datetime.now(timezone.utc).date().isoformat(),
            decision_sha256=shared.section_sha256(PAGE.read_text(encoding="utf-8"), decision),
            second_look=args.second_look,
        )
    except ImportRefused as exc:
        print("refusing the import, nothing written:\n  " + "\n  ".join(exc.problems), file=sys.stderr)
        return 1
    target.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    left = sum(1 for e in doc["verdicts"] if e.get("verdict") is None)
    print(f"imported into {_shown(target)}: {counts['set']} set, "
          f"{counts['revised']} revised, {counts['unchanged']} unchanged; {left} still pending")
    return 0


def cli(args: argparse.Namespace) -> int:
    """Run the adjudication flag ``run.py`` was given. Exit 0, 1 refused, 2 usage.

    With ``--scoped`` every flag works on the scoped-file sample instead: the sheet
    lists ``sample-scoped.json``, verdicts go to ``adjudication-scoped.json`` (the
    import creates it; nothing else writes it) under the scoped decision rule, and
    ``--write-status`` writes the scoped status. ``adjudication.json`` is not read.
    """
    from benchmarks.false_positive.instruction_files import corpus, run

    if getattr(args, "scoped", False):
        adjudication, target, decision, records, stale = _scoped_target()
        if stale:
            print("refusing:\n  " + "\n  ".join(stale), file=sys.stderr)
            return 1
    else:
        adjudication = json.loads(ADJUDICATION_JSON.read_text(encoding="utf-8"))
        target, decision, records = ADJUDICATION_JSON, DECISION_HEADING, corpus.benign_slice
    scoped_flag = bool(getattr(args, "scoped", False))
    if args.blind_sheet:
        try:
            csv_path, md_path = write_blind_sheet(adjudication, records(), Path(args.blind_sheet), scoped_flag)
        except (ValueError, run.CacheIncomplete) as exc:
            print(f"refusing: {exc}", file=sys.stderr)
            return 1
        print(f"wrote {csv_path} and {md_path} ({len(adjudication['verdicts'])} findings, blind order)")
        return 0
    if args.import_verdicts:
        return _import(args, adjudication, target, decision, records)
    if args.compare_proposals:
        if scoped_flag:
            print("the scoped sample has no worksheet of proposed verdicts; nothing to compare")
            return 0
        mine = first_look(adjudication)
        if not mine:
            print("no verdict is set yet; nothing to compare")
            return 0
        _print_agreement("blind verdicts vs worksheet proposals", shared.agreement(mine, _proposals() or {}))
        return 0
    if args.agreement:
        try:
            other = sheet_verdicts(Path(args.agreement), adjudication)
            _print_agreement(f"{target.name} vs second rater", shared.agreement(first_look(adjudication), other))
        except ValueError as exc:
            print(f"refusing: {exc}", file=sys.stderr)
            return 1
        return 0
    return _write_scoped_status(adjudication) if scoped_flag else _write_status(adjudication)

#!/usr/bin/env python3
"""Write docs/explanation/accuracy.md: every accuracy figure AAK publishes, in one table.

The table has the columns the programme order of 19 Dec 2026 names: corpus, run date,
n, metric, value, interval, held out or not, tuned or not. No figure on the page is
typed by hand. Each row is read, when the page is generated, from one of two places:

1. ``EXISTING``: AAK's own published measurements, read from their committed files.
   The benign-slice false-positive benchmark (``benchmarks/false_positive/``:
   ``results.json``, the hand verdicts in ``adjudication.json``) and MCPTox recall
   (``benchmarks/mcptox/results.json``). Their run dates come from the "Run date"
   line of each RESULTS.md, and whether they are tuned from the files themselves
   (``adjudication.json`` ``tuned``, MCPTox's ``untuned``). Neither is held out:
   each says so in its RESULTS.md, and the generator fails if the sentence it
   relies on is no longer there.
2. Every ``benchmarks/neutral/<corpus>/results.json``: its ``summary_rows`` list.
   A new neutral corpus appears on the page as soon as its results.json exists.

Summary-row schema (each entry of a neutral results.json's top-level ``summary_rows``)::

    corpus       str         display name; names no server
    run_date     str|None    YYYY-MM-DD of the run (of the check, on a row with no rate); None if never run
    n            int|None    how many items the corpus slice holds; None while not known
    metric       str         what the rate measures, e.g. "recall, default flag rule"
    value        float|None  numerator / denominator, 0..1; None when the row has no rate
    numerator    int|None    the rate's k
    denominator  int|None    the rate's n, > 0 when there is a rate
    ci_low       float|None  Wilson 95% interval, low end; None when the row has no rate
    ci_high      float|None  Wilson 95% interval, high end
    held_out     bool        the corpus was not used to change a rule before the run
    tuned        bool        rules were changed with this corpus in view, or match it by construction
    note         str         optional on a rate; on a row with no rate, required: why there is none
    status       str         optional: "measured", "waiting", "failed" or "null"; without it a row
                             with a value is measured and one without is shown as "no rate"
    unit         str         optional: what n counts ("samples", "configs", ...)

A measured row needs integers 0 <= numerator <= denominator, denominator > 0, and its
value, ci_low and ci_high, when given, must equal what this script computes from the
two counts (Wilson 95%) within 5e-4. A row with no rate carries no value or interval
and no counts that would give one.

A "null" row is a run that ran and produced no rate (nothing to judge, say), and a
"failed" row one that broke; both stay on the page beside the measured rows. The
interval is always recomputed here with ``benchmarks/false_positive/stats.py``, never
copied, so a page cannot show an interval its counts do not give.

Usage:
    python scripts/gen_accuracy_page.py            # write the page
    python scripts/gen_accuracy_page.py --check    # exit 1 if it differs, or a row is malformed
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any, Callable, NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.false_positive.stats import pct, wilson_interval  # noqa: E402

PAGE = REPO_ROOT / "docs" / "explanation" / "accuracy.md"
NEUTRAL = REPO_ROOT / "benchmarks" / "neutral"
BLOB = "https://github.com/sattyamjjain/agent-audit-kit/blob/main/"
STATUSES = ("measured", "waiting", "failed", "null")
#: How a row that states no status and has no value is shown.
NO_RATE = "no rate"
_RUN_DATE_RE = re.compile(r"Run date \*\*(\d{4}-\d{2}-\d{2})\*\*")
#: A recorded value or interval end may differ from the recomputed one by this much (rounding).
TOLERANCE = 5e-4


class Row(NamedTuple):
    """One line of the table, every figure already read from a file."""

    corpus: str
    link: str
    run_date: str | None
    n: int | None
    unit: str
    metric: str
    status: str
    numerator: int | None
    denominator: int | None
    held_out: bool
    tuned: bool
    note: str


# ---------------------------------------------------------------------------
# The summary-row schema
# ---------------------------------------------------------------------------


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _date_problem(v: Any) -> str | None:
    if not isinstance(v, str):
        return "run_date is not a YYYY-MM-DD string"
    try:
        date.fromisoformat(v)
    except ValueError:
        return f"run_date {v!r} is not YYYY-MM-DD"
    return None


def _figure_problems(row: dict[str, Any]) -> list[str]:
    """The numerator, denominator and any recorded value or interval of a measured row."""
    k, d = row.get("numerator"), row.get("denominator")
    if not (isinstance(k, int) and isinstance(d, int)) or isinstance(k, bool) or isinstance(d, bool) \
            or d <= 0 or not 0 <= k <= d:
        return [f"a measured row needs integers 0 <= numerator <= denominator, denominator > 0 "
                f"(got {k!r} / {d!r})"]
    low, high = wilson_interval(k, d)
    problems = []
    for key, want in (("value", k / d), ("ci_low", low), ("ci_high", high)):
        got = row.get(key)
        if got is None:
            continue
        if not isinstance(got, (int, float)) or isinstance(got, bool) or abs(got - want) > TOLERANCE:
            problems.append(f"{key} {got!r} is not {want:.6f}, which {k} / {d} gives")
    return problems


def row_status(row: dict[str, Any]) -> str:
    """The row's status: the one it states, else measured when it has a value, else "no rate"."""
    if "status" in row:
        return row["status"]
    return "measured" if row.get("value") is not None else NO_RATE


def _no_rate_problems(row: dict[str, Any], status: str) -> list[str]:
    """A row that states no rate: a reason, and nothing that would give one."""
    problems = []
    if not isinstance(row.get("note"), str) or not row["note"].strip():
        problems.append(f"a {status} row says why in its note")
    if any(row.get(k) is not None for k in ("value", "ci_low", "ci_high")):
        problems.append(f"a {status} row carries no value or interval")
    k, d = row.get("numerator"), row.get("denominator")
    if (isinstance(d, int) and d > 0) or (k is not None and k != 0):
        problems.append(f"a {status} row has no counts that give a rate (got {k!r} / {d!r})")
    if row.get("run_date") is not None:
        bad = _date_problem(row["run_date"])
        if bad:
            problems.append(bad)
    if row.get("n") is not None and (not _is_int(row["n"]) or row["n"] < 0):
        problems.append("n is not a non-negative integer")
    return problems


def row_problems(row: Any) -> list[str]:
    """Why a ``summary_rows`` entry breaks the schema in the module docstring (empty when it does not)."""
    if not isinstance(row, dict):
        return ["a summary row is not an object"]
    problems: list[str] = []
    for key in ("corpus", "metric"):
        if not isinstance(row.get(key), str) or not row[key].strip():
            problems.append(f"{key} is missing or empty")
    if "status" in row and row["status"] not in STATUSES:
        return problems + [f"status {row['status']!r} is not one of {', '.join(STATUSES)}"]
    status = row_status(row)
    for key in ("held_out", "tuned"):
        if not isinstance(row.get(key), bool):
            problems.append(f"{key} is not true or false")
    for key in ("unit", "note"):
        if row.get(key) is not None and not isinstance(row[key], str):
            problems.append(f"{key} is not a string")
    if status != "measured":
        return problems + _no_rate_problems(row, status)
    bad_date = _date_problem(row.get("run_date"))
    if bad_date:
        problems.append(bad_date)
    if not _is_int(row.get("n")) or row["n"] < 0:
        problems.append("n is not a non-negative integer")
    return problems + _figure_problems(row)


def summary_rows(results: dict[str, Any], label: str) -> list[dict[str, Any]]:
    """A results document's ``summary_rows``, refusing a missing list or a malformed row.

    Raises:
        ValueError: With one line per problem, each naming ``label``.
    """
    rows = results.get("summary_rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{label}: no summary_rows list (the schema is in scripts/gen_accuracy_page.py)")
    problems = [f"{label} summary_rows[{i}]: {p}" for i, r in enumerate(rows) for p in row_problems(r)]
    if problems:
        raise ValueError("\n".join(problems))
    return rows


# ---------------------------------------------------------------------------
# Reading the rows
# ---------------------------------------------------------------------------


def _load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{_shown(path)}: not a JSON object")
    return data


def _shown(path: Path) -> str:
    """A path relative to the repository when it is inside it, for messages."""
    try:
        return path.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def run_date_of(page: Path) -> str:
    """The "Run date **YYYY-MM-DD**" a RESULTS.md states.

    Raises:
        ValueError: When the page states none.
    """
    m = _RUN_DATE_RE.search(page.read_text(encoding="utf-8"))
    if m is None:
        raise ValueError(f"{_shown(page)}: no 'Run date **YYYY-MM-DD**' line")
    return m.group(1)


def _require_sentence(page: Path, sentence: str, claim: str) -> None:
    """Fail unless the page still says ``sentence`` (whitespace and blockquote marks ignored)."""
    lines = (re.sub(r"^\s*>\s?", "", line) for line in page.read_text(encoding="utf-8").splitlines())
    if sentence not in " ".join(" ".join(lines).split()):
        raise ValueError(f"{_shown(page)} no longer says {sentence!r}, which is what "
                         f"the accuracy page relies on to call it {claim}; re-read it and update EXISTING")


def _fp_rows(root: Path) -> list[Row]:
    here = root / "benchmarks" / "false_positive"
    results, adjudication = _load(here / "results.json"), _load(here / "adjudication.json")
    page = here / "RESULTS.md"
    verdicts = adjudication.get("verdicts") or []
    if len(verdicts) != results["high_critical_findings"]:
        raise ValueError("benchmarks/false_positive: adjudication.json judges "
                         f"{len(verdicts)} findings, results.json lists {results['high_critical_findings']}")
    _require_sentence(page, "Post-#475", "not held out (its History shows a rule fixed on its own findings)")
    tuned = adjudication["tuned"]
    if not isinstance(tuned, bool):
        raise ValueError("benchmarks/false_positive/adjudication.json: tuned is not true or false")
    common: dict[str, Any] = dict(corpus="Benign MCP Registry configs (AAK's benign slice)",
                  link=BLOB + "benchmarks/false_positive/RESULTS.md", run_date=run_date_of(page),
                  n=results["benign_slice_n"], unit="configs", status="measured", held_out=False,
                  tuned=tuned, note="")
    false_positives = sum(1 for v in verdicts if v.get("verdict") == "false_positive")
    judged = Row(metric="HIGH/CRITICAL findings judged false positive (hand verdicts)",
                 numerator=false_positives, denominator=len(verdicts), **common)
    if not verdicts:
        # A run that raised no HIGH/CRITICAL finding has nothing to judge: 0 / 0 is no rate.
        judged = judged._replace(numerator=None, denominator=None, status=NO_RATE,
                                 note="the slice raised no HIGH/CRITICAL finding, so there is none to judge")
    return [
        judged,
        Row(metric="configs with a HIGH/CRITICAL finding",
            numerator=results["configs_with_high_critical"], denominator=results["benign_slice_n"], **common),
    ]


def _mcptox_rows(root: Path) -> list[Row]:
    here = root / "benchmarks" / "mcptox"
    results = _load(here / "results.json")
    page = here / "RESULTS.md"
    _require_sentence(page, "this is not a held-out number", "not held out")
    untuned = results["untuned"]
    if not isinstance(untuned, bool):
        raise ValueError("benchmarks/mcptox/results.json: untuned is not true or false")
    counts, m = results["dataset"]["counts"], results["measurement"]
    common: dict[str, Any] = dict(corpus="MCPTox (public poisoned-tool set)", link=BLOB + "benchmarks/mcptox/RESULTS.md",
                  run_date=run_date_of(page), status="measured", held_out=False, tuned=not untuned, note="")
    out = []
    for block, n, unit, metric in (
        (m["malicious"]["any_rule"], counts["malicious_cases"], "poisoned tools",
         "poisoned tools with any finding (recall)"),
        (m["malicious"]["at_or_above"]["high"], counts["malicious_cases"], "poisoned tools",
         "poisoned tools with a HIGH or CRITICAL finding"),
        (m["benign"]["any_rule"], counts["benign_cases"], "clean tools", "clean tools with any finding"),
        (m["benign"]["at_or_above"]["high"], counts["benign_cases"], "clean tools",
         "clean tools with a HIGH or CRITICAL finding"),
    ):
        k, d = block["k"], block["n"]
        low, high = wilson_interval(k, d)
        recorded = block.get("wilson95") or [low, high]
        if abs(recorded[0] - low) > TOLERANCE or abs(recorded[1] - high) > TOLERANCE:
            raise ValueError(f"benchmarks/mcptox/results.json: the interval recorded for {k} / {d} is not Wilson's")
        out.append(Row(n=n, unit=unit, metric=metric, numerator=k, denominator=d, **common))
    return out


#: AAK's own published measurements, in page order. Each reads its committed files.
EXISTING: tuple[Callable[[Path], list[Row]], ...] = (_fp_rows, _mcptox_rows)


def neutral_rows(root: Path) -> list[Row]:
    """The ``summary_rows`` of every ``benchmarks/neutral/<corpus>/results.json``, by folder name.

    Raises:
        ValueError: A results.json without a valid ``summary_rows`` list.
    """
    out: list[Row] = []
    base = root / "benchmarks" / "neutral"
    for results_json in sorted(base.glob("*/results.json")) if base.is_dir() else []:
        rel = results_json.relative_to(root).as_posix()
        for r in summary_rows(_load(results_json), rel):
            out.append(Row(
                corpus=r["corpus"], link=BLOB + rel.rsplit("/", 1)[0] + "/RESULTS.md",
                run_date=r.get("run_date"), n=r.get("n"), unit=r.get("unit") or "", metric=r["metric"],
                status=row_status(r), numerator=r.get("numerator"), denominator=r.get("denominator"),
                held_out=r["held_out"], tuned=r["tuned"], note=(r.get("note") or "").strip(),
            ))
    return out


def all_rows(root: Path = REPO_ROOT) -> list[Row]:
    """The neutral corpora first, then AAK's own measurements."""
    return neutral_rows(root) + [row for read in EXISTING for row in read(root)]


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _value(row: Row) -> tuple[str, str]:
    """The value and interval cells."""
    if row.status == "measured":
        k, d = row.numerator, row.denominator
        assert k is not None and d is not None
        low, high = wilson_interval(k, d)
        return f"{k:,} / {d:,} = {pct(k / d)}", f"[{pct(low)}, {pct(high)}]"
    return f"{row.status}: {_cell(row.note)}", "none"


def _run_date(row: Row) -> str:
    if row.run_date is None:
        return "not run"
    return f"not run (checked {row.run_date})" if row.status == "waiting" else row.run_date


def render(rows: list[Row]) -> str:
    lines = [
        "# Accuracy: every published figure in one table",
        "",
        "<!-- Generated by scripts/gen_accuracy_page.py from the results files it names; edit those,",
        "     then run `make accuracy-page`. `make accuracy-page-check` fails on a stale page. -->",
        "",
        "Every accuracy figure AAK publishes about itself is a row of the table below, read from the",
        "committed results file of its benchmark when this page is generated. Each corpus links to its",
        "`RESULTS.md`, which says how the run was made and what it leaves out.",
        "",
        "- **n** is how many items the corpus holds. The rate's own denominator is in the value cell,",
        "  because a rate can be over fewer items than the corpus (the hand-judged findings, say).",
        "- **Interval** is the Wilson 95% interval of the value, recomputed here from its two counts.",
        "  It treats the items as independent; findings that cluster by repository or server make the",
        "  real uncertainty wider.",
        "- **Held out** means no rule was changed with the corpus in view before the run.",
        "- **Tuned** means rules were changed after their authors had seen the corpus, or match it by",
        "  construction (a version pin for a CVE the ground truth lists).",
        "- A row that waits, failed or gave no rate stays in the table with its reason. Waiting, failed",
        "  and null runs are on the record beside the measured ones.",
        "",
        "| Corpus | Run date | n | Metric | Value | 95% interval | Held out | Tuned |",
        "|---|---|---:|---|---|---|---|---|",
    ]
    for row in rows:
        value, interval = _value(row)
        n = "not known yet" if row.n is None else f"{row.n:,}{' ' + row.unit if row.unit else ''}"
        lines.append(
            f"| [{_cell(row.corpus)}]({row.link}) | {_run_date(row)} | {n} | {_cell(row.metric)} "
            f"| {value} | {interval} | {'yes' if row.held_out else 'no'} | {'yes' if row.tuned else 'no'} |"
        )
    lines += [
        "",
        "No other tool's figure is in this table. Where a neutral corpus's `RESULTS.md` quotes one, it is",
        "that tool's own published figure, with its link and date, as their run on their harness.",
        "",
        "What each benchmark measures, including the ones that publish no rate yet, is on",
        "[Precision: what has been measured](precision.md).",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if the page is stale or a row is malformed")
    args = ap.parse_args(argv)
    try:
        text = render(all_rows())
    except (ValueError, KeyError, OSError) as exc:
        print(f"accuracy page: {exc}")
        return 1
    if args.check:
        if not PAGE.is_file() or PAGE.read_text(encoding="utf-8") != text:
            print(f"{PAGE.relative_to(REPO_ROOT)} is stale: run `make accuracy-page`")
            return 1
        print(f"{PAGE.relative_to(REPO_ROOT)} matches the results files")
        return 0
    PAGE.write_text(text, encoding="utf-8")
    print(f"wrote {PAGE.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

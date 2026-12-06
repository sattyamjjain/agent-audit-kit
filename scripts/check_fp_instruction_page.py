#!/usr/bin/env python3
"""Guard: the instruction-file slice's RESULTS.md says only what its run supports.

`benchmarks/false_positive/instruction_files/RESULTS.md` is hand-written, like
the MCP slice's page, and is checked the same way (`check_fp_results_page.py`
supplies the patterns), with one more state, because this slice is published
before it is adjudicated:

- **Pending**, while any verdict in `adjudication.json` is null. The page must
  say "pending adjudication". It may state the measured counts: a count written
  "N HIGH/CRITICAL" must equal the run's. It must state no false-positive rate:
  no bracketed interval at all, and the only percentage allowed is the share of
  repositories with a HIGH/CRITICAL finding, which is a measurement, not a
  verdict.
- **Adjudicated**, once every verdict is set. The rate, its Wilson 95% interval
  and the counts must all match, and the page must stop saying "pending". The
  per-rule rates and precisions the status section prints are the run's own
  figures too, and the section itself must be exactly what
  `run.py --write-status` writes from the verdicts (`adjudicate.render_status`).

Either way `adjudication.json` must cover exactly the HIGH/CRITICAL findings in
`results.json`, matched by repository, path, line and rule. A re-run that moves
the findings then invalidates the adjudication instead of keeping verdicts for
findings that no longer exist, and every verdict must be one of
true_positive, false_positive or ambiguous.

The page must also carry its pre-registered gate decision rule, written before
any verdict. Once a verdict is set, `adjudication.json` must record the rule's
SHA-256 (`run.py --import-verdicts` does) and the rule must still hash to it, so
its words cannot move after the verdicts are in.

The "Scoped instruction files" section is judged on its own, against the
scoped files' artifacts, and left out of every check above. Its "Scoped run"
subsection must be exactly what `run.py --scoped --write` writes from
`manifest-scoped.json`, `results-scoped.json` and `sample-scoped.json`, and the
sample exactly what `scoped.draw_sample` draws from those results. While any
sampled finding lacks a verdict (or `adjudication-scoped.json` does not exist
yet) the section must say "pending adjudication" and state no percentage and no
interval; once every one is set, its status must be exactly what
`run.py --scoped --write-status` writes. Its pre-registered decision rule is
pinned by the hash the scoped import records, like the root one.

Callers: `make fp-instruction-check` (and so `make fp-check`), and
`tests/test_fp_instruction_slice.py`.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks import adjudication as shared  # noqa: E402
from benchmarks.false_positive.instruction_files import adjudicate, corpus, scoped  # noqa: E402
from benchmarks.false_positive.stats import pct, wilson_interval  # noqa: E402
from scripts.check_fp_results_page import (  # noqa: E402
    _COUNT_RE,
    _INTERVAL_RE,
    _PERCENT_RE,
    body_without_history,
)

SLICE_DIR = REPO_ROOT / "benchmarks" / "false_positive" / "instruction_files"
PAGE = SLICE_DIR / "RESULTS.md"
RESULTS = SLICE_DIR / "results.json"
ADJUDICATION = SLICE_DIR / "adjudication.json"
WORKSHEET = SLICE_DIR / "adjudication-worksheet.md"

VERDICTS = frozenset({"true_positive", "false_positive", "ambiguous"})
_KEY = ("repo", "path", "line", "rule_id")
_PENDING_RE = re.compile(r"pending adjudication", re.I)


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def expected(results: dict[str, Any], adjudication: dict[str, Any]) -> dict[str, Any]:
    """What the page may state, plus any disagreement between the two artifacts."""
    problems: list[str] = []
    verdicts = adjudication.get("verdicts") or []
    findings = {tuple(f[k] for k in _KEY) for f in results.get("high_critical") or []}
    judged = [tuple(v.get(k) for k in _KEY) for v in verdicts]
    if len(judged) != len(set(judged)):
        problems.append("adjudication.json lists a finding twice")
    if set(judged) != findings:
        missing = len(findings - set(judged))
        extra = len(set(judged) - findings)
        problems.append(
            f"adjudication.json does not match results.json ({missing} finding(s) without an entry, "
            f"{extra} entry(ies) for findings the run no longer has); re-run "
            "`run.py --init-adjudication` before any verdict is set, or re-adjudicate"
        )
    for v in verdicts:
        if v.get("verdict") is not None and v.get("verdict") not in VERDICTS:
            problems.append(f"verdict {v.get('verdict')!r} is not one of {sorted(VERDICTS)}")
    pending = not verdicts and bool(findings) or any(v.get("verdict") is None for v in verdicts)
    repo_rate = pct(float(results.get("high_critical_repo_rate") or 0.0))
    out: dict[str, Any] = {
        "problems": problems,
        "pending": pending,
        "high_critical": int(results.get("high_critical_findings") or 0),
        "percentages": {repo_rate},
        "interval": None,
        "intervals": set(),
    }
    if not pending:
        fps = sum(1 for v in verdicts if v.get("verdict") == "false_positive")
        low, high = wilson_interval(fps, len(verdicts))
        rate = pct(fps / len(verdicts)) if verdicts else pct(0.0)
        per_rule, per_rule_intervals = adjudicate.allowed_figures(verdicts)
        out["percentages"] = {repo_rate, rate, pct(low), pct(high)} | per_rule
        out["interval"] = (pct(low), pct(high))
        out["intervals"] = {out["interval"]} | per_rule_intervals
    return out


def without_scoped(text: str) -> str:
    """The page with the "Scoped instruction files" section blanked, line numbers preserved."""
    bounds = shared.section_bounds(text, scoped.SECTION_HEADING)
    if bounds is None:
        return text
    start, end = bounds
    return text[:start] + "\n" * text.count("\n", start, end) + text[end:]


def find_disagreements(text: str, numbers: dict[str, Any]) -> list[str]:
    """``RESULTS.md:LINE: ...`` for each statement the run does not support."""
    problems = list(numbers["problems"])
    body = body_without_history(without_scoped(text))
    says_pending = bool(_PENDING_RE.search(body))
    if numbers["pending"] and not says_pending:
        problems.append("RESULTS.md: the slice is pending adjudication but the page does not say so")
    if not numbers["pending"] and says_pending:
        problems.append("RESULTS.md: every verdict is set but the page still says 'pending adjudication'")

    for m in _COUNT_RE.finditer(body):
        claimed = int(m.group(1).replace(",", ""))
        if claimed != numbers["high_critical"]:
            problems.append(
                f"RESULTS.md:{_line(body, m.start())}: '{' '.join(m.group(0).split())}' "
                f"but the run has {numbers['high_critical']} HIGH/CRITICAL finding(s)"
            )

    spans: list[tuple[int, int]] = []
    for m in _INTERVAL_RE.finditer(body):
        spans.append(m.span())
        if numbers["interval"] is None:
            problems.append(
                f"RESULTS.md:{_line(body, m.start())}: interval [{m.group(1)}, {m.group(2)}] "
                "stated while the slice is pending adjudication; no rate exists yet"
            )
        elif (m.group(1), m.group(2)) not in (numbers.get("intervals") or {numbers["interval"]}):
            low, high = numbers["interval"]
            problems.append(
                f"RESULTS.md:{_line(body, m.start())}: interval [{m.group(1)}, {m.group(2)}] "
                f"but the adjudicated Wilson 95% interval is [{low}, {high}] (or a per-rule one "
                "the status section prints)"
            )

    for m in _PERCENT_RE.finditer(body):
        if any(start <= m.start() < end for start, end in spans):
            continue
        if m.group(1) not in numbers["percentages"]:
            what = (
                "the only percentage a pending slice may state is the share of repositories "
                f"with a HIGH/CRITICAL finding, {sorted(numbers['percentages'])}"
                if numbers["pending"]
                else f"not one of the run's own percentages {sorted(numbers['percentages'])}"
            )
            problems.append(f"RESULTS.md:{_line(body, m.start())}: '{m.group(1)}': {what}")
    return problems


def section_problems(
    text: str,
    adjudication: dict[str, Any],
    proposals: dict[Any, str] | None = None,
    held: frozenset[str] | None = None,
) -> list[str]:
    """The pre-registered decision rule is on the page and unchanged since the
    import, and an adjudicated status section is the writer's text exactly."""
    problems: list[str] = []
    verdicts = adjudication.get("verdicts") or []
    rule_sha = shared.section_sha256(text, adjudicate.DECISION_HEADING)
    recorded = adjudication.get("decision_rule_sha256")
    if rule_sha is None:
        problems.append("RESULTS.md: no '## Gate decision rule' section; the bar is pre-registered "
                        "there before any verdict exists")
    if any(v.get("verdict") is not None for v in verdicts):
        if not recorded:
            problems.append("adjudication.json holds verdicts but no decision_rule_sha256; import "
                            "verdicts with `run.py --import-verdicts`, which records it")
        elif rule_sha is not None and rule_sha != recorded:
            problems.append("RESULTS.md: the gate decision rule changed after the verdicts were "
                            "imported; a pre-registered rule cannot move once verdicts exist")
    if verdicts and all(v.get("verdict") is not None for v in verdicts):
        try:
            wanted = adjudicate.render_status(adjudication, proposals, held)
        except ValueError as exc:
            return problems + [f"adjudication.json: {exc}"]
        current = shared.section_text(text, adjudicate.STATUS_HEADING)
        if current is None or current.rstrip("\n") != wanted.rstrip("\n"):
            problems.append("RESULTS.md: the status section is not what `run.py --write-status` "
                            "writes from the verdicts; run it")
    return problems


def _scoped_figures(section: str, adjudication: dict[str, Any] | None, pending: bool) -> list[str]:
    """Percentages and intervals in the scoped section the scoped verdicts do not support."""
    percentages, intervals = scoped.allowed_figures(None if pending else adjudication)
    problems: list[str] = []
    spans: list[tuple[int, int]] = []
    for m in _INTERVAL_RE.finditer(section):
        spans.append(m.span())
        if (m.group(1), m.group(2)) not in intervals:
            problems.append(f"RESULTS.md scoped section: interval [{m.group(1)}, {m.group(2)}] "
                            + ("while the scoped sample is pending adjudication" if pending
                               else "is not one the scoped verdicts give"))
    for m in _PERCENT_RE.finditer(section):
        if not any(start <= m.start() < end for start, end in spans) and m.group(1) not in percentages:
            problems.append(f"RESULTS.md scoped section: '{m.group(1)}' "
                            + ("while the scoped sample is pending adjudication" if pending
                               else "is not one of the scoped verdicts' own figures"))
    return problems


def scoped_problems(text: str, results: dict[str, Any], sample: dict[str, Any],
                    adjudication: dict[str, Any] | None, summary: dict[str, Any]) -> list[str]:
    """What the scoped section states that its artifacts do not support."""
    problems: list[str] = []
    section = shared.section_text(text, scoped.SECTION_HEADING)
    if section is None:
        return ["RESULTS.md: no '## Scoped instruction files' section, though the scoped files are measured"]
    if json.dumps(sample, sort_keys=True) != json.dumps(scoped.draw_sample(results), sort_keys=True):
        problems.append("sample-scoped.json is not what scoped.draw_sample draws from results-scoped.json; "
                        "run `make fp-instruction`")
    run_block = shared.section_text(text, scoped.RUN_HEADING)
    if run_block is None or run_block.rstrip("\n") != scoped.render_run(results, sample, summary).rstrip("\n"):
        problems.append("RESULTS.md: the 'Scoped run' subsection is not what `run.py --scoped --write` writes")
    problems += scoped.coverage_problems(sample, adjudication)
    rule_sha = shared.section_sha256(text, scoped.DECISION_HEADING)
    if rule_sha is None:
        problems.append("RESULTS.md: no '### Scoped decision rule' subsection; it is pre-registered there "
                        "before any scoped verdict exists")
    verdicts = (adjudication or {}).get("verdicts") or []
    if any(v.get("verdict") is not None for v in verdicts) and (adjudication or {}).get(
            "decision_rule_sha256") != rule_sha:
        problems.append("RESULTS.md: the scoped decision rule changed after scoped verdicts were imported, "
                        "or they were not imported with `run.py --scoped --import-verdicts`")
    pending = not verdicts or any(v.get("verdict") is None for v in verdicts)
    says_pending = bool(_PENDING_RE.search(section))
    if pending and not says_pending:
        problems.append("RESULTS.md: the scoped sample is pending adjudication but its section does not say so")
    if not pending:
        status = shared.section_text(text, scoped.STATUS_HEADING)
        wanted = scoped.render_status(adjudication or {}, sample)
        if status is None or status.rstrip("\n") != wanted.rstrip("\n"):
            problems.append("RESULTS.md: the scoped status is not what `run.py --scoped --write-status` writes")
        if says_pending:
            problems.append("RESULTS.md: every scoped verdict is set but the section still says "
                            "'pending adjudication'")
    return problems + _scoped_figures(section, adjudication, pending)


def _scoped_check(text: str) -> list[str]:
    """`scoped_problems` from the committed scoped artifacts; nothing when none exist yet."""
    if not scoped.RESULTS_JSON.is_file():
        return []
    for f in (scoped.SAMPLE_JSON, corpus.SCOPED_MANIFEST):
        if not f.is_file():
            return [f"{f.relative_to(REPO_ROOT)} is missing beside results-scoped.json"]
    adjudication = (json.loads(scoped.ADJUDICATION_JSON.read_text(encoding="utf-8"))
                    if scoped.ADJUDICATION_JSON.is_file() else None)
    return scoped_problems(
        text,
        json.loads(scoped.RESULTS_JSON.read_text(encoding="utf-8")),
        json.loads(scoped.SAMPLE_JSON.read_text(encoding="utf-8")),
        adjudication,
        corpus.scoped_summary(),
    )


def main() -> int:
    for f in (PAGE, RESULTS, ADJUDICATION):
        if not f.is_file():
            sys.stderr.write(f"fp-instruction-page: {f.relative_to(REPO_ROOT)} is missing\n")
            return 1
    adjudication = json.loads(ADJUDICATION.read_text(encoding="utf-8"))
    numbers = expected(json.loads(RESULTS.read_text(encoding="utf-8")), adjudication)
    text = PAGE.read_text(encoding="utf-8")
    proposals = (adjudicate.parse_proposals(WORKSHEET.read_text(encoding="utf-8"))
                 if WORKSHEET.is_file() else None)
    problems = (find_disagreements(text, numbers) + section_problems(text, adjudication, proposals)
                + _scoped_check(text))
    if problems:
        sys.stderr.write("fp-instruction-page: RESULTS.md is not supported by its run:\n  "
                         + "\n  ".join(problems) + "\n")
        return 1
    state = "pending adjudication" if numbers["pending"] else "adjudicated"
    print(f"fp-instruction-page: RESULTS.md agrees with the run ({state}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

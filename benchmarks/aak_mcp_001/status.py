"""Step 3's status on RESULTS.md, from the committed sample and verdicts only.

Once every verdict in ``verdicts.json`` is set, ``sample.py --write-status``
replaces the page's ``## Status`` section with what the verdicts say and
nothing else: the count per code, the human-only share of hits that are
``truly-open`` with ``unknown`` read both ways, and the outcome of the
pre-registered "Step 3 decision rule" on the page. It also drops "(pending)"
from the Step 3 heading. It refuses while any verdict is null, and when the
decision rule's words differ from the SHA-256 the import recorded.

Everything here re-derives from committed files, so ``status_problems`` can
hold the page to it in the test suite. Step 2, the model labels and the
prediction-powered estimate, needs a labeler's output kept outside the
repository; ``ppi.py`` reports it and this status does not include it.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from collections import Counter
from pathlib import Path
from types import ModuleType
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
RESULTS_MD = HERE / "RESULTS.md"

STATUS_HEADING = re.compile(r"^## Status\b")
DECISION_HEADING = re.compile(r"^### Step 3 decision rule\b")
STEP3_PENDING = "## Step 3: blind human adjudication (pending)\n"
STEP3_DONE = "## Step 3: blind human adjudication\n"
#: The pre-registered threshold: the interval's upper end must fall below it.
DOWNGRADE_BELOW = 0.5


def _by_path(key: str, path: Path) -> ModuleType:
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[key] = mod
    spec.loader.exec_module(mod)
    return mod


def shared() -> ModuleType:
    """``benchmarks/adjudication.py`` (kappa, section helpers), by path."""
    return _by_path("aak_benchmarks_adjudication", REPO / "benchmarks" / "adjudication.py")


def _ppi() -> ModuleType:
    return _by_path("aak_mcp_001_ppi", HERE / "ppi.py")


def human_only(sample_doc: dict[str, Any], verdicts_doc: dict[str, Any]) -> dict[str, Any]:
    """The stratified human-only share of ``truly-open`` hits, ``unknown`` as 0 and as 1.

    Raises:
        ValueError: While any verdict is null, or on a code the codebook lacks.
    """
    ppi = _ppi()
    strata = {r["hit_id"]: r["stratum"] for r in sample_doc["sample"]}
    verdicts = {v["hit_id"]: v.get("verdict") for v in verdicts_doc["verdicts"]}
    if set(verdicts) != set(strata):
        raise ValueError("verdicts.json and sample.json disagree about which hits were sampled")
    pending = sum(1 for v in verdicts.values() if v is None)
    if pending:
        raise ValueError(f"{pending} of {len(verdicts)} verdicts are not set; no status is written until all are")
    sizes = {s["stratum"]: s["N"] for s in sample_doc["strata"]}
    out: dict[str, Any] = {}
    for bound, unknown_as in (("lower", 0.0), ("upper", 1.0)):
        units = [(strata[h], ppi._indicator(verdicts[h], ppi.POSITIVE, unknown_as)) for h in sorted(strata)]
        out[bound] = ppi.stratified_proportion(sizes, units)
    return out


def decision(sample_doc: dict[str, Any], verdicts_doc: dict[str, Any]) -> dict[str, Any]:
    """The pre-registered rule applied: the upper end with ``unknown`` read as
    ``truly-open`` decides, and only a value below ``DOWNGRADE_BELOW`` downgrades."""
    upper_end = human_only(sample_doc, verdicts_doc)["upper"]["ci"][1]
    return {"upper_end": upper_end, "downgrade": upper_end < DOWNGRADE_BELOW}


def _pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def render_status(sample_doc: dict[str, Any], verdicts_doc: dict[str, Any]) -> str:
    """The ``## Status`` section for a fully adjudicated sample.

    Raises:
        ValueError: While any verdict is null.
    """
    ppi = _ppi()
    est = human_only(sample_doc, verdicts_doc)
    dec = decision(sample_doc, verdicts_doc)
    verdicts = verdicts_doc["verdicts"]
    counts = Counter(v["verdict"] for v in verdicts)
    blind = bool(verdicts_doc.get("blind"))
    how = ("They came from the stratum-blind sheet `sample.py --sheet-dir` writes, which carries no "
           "model or heuristic label, through `sample.py --import-csv`." if blind else
           "They were entered in `verdicts.json` by hand, not through the blind sheet.")
    lines = [
        "## Status: Step 3 adjudicated",
        "",
        f"Every one of the {len(verdicts)} sampled hits has a verdict, given {'blind ' if blind else ''}by "
        f"{verdicts_doc.get('rater') or 'an unnamed rater'} on "
        f"{verdicts_doc.get('run_date') or 'an unrecorded date'}. {how}",
        "",
        "| Code | Hits |",
        "|---|---:|",
        *[f"| `{code}` | {counts.get(code, 0)} |" for code in ppi.LABELS],
        "",
        "The share of hits that are `truly-open`, the true positive this rule exists to find, "
        "estimated from the sample alone: stratified, with a Wilson 95% interval at the design's "
        "effective sample size (`ppi.py` `stratified_proportion`).",
        "",
        "| `unknown` counted as | Share `truly-open` | Wilson 95% interval | Effective n |",
        "|---|---:|---|---:|",
    ]
    for bound, label in (("lower", "not `truly-open`"), ("upper", "`truly-open`")):
        r = est[bound]
        lines.append(f"| {label} | {_pct(r['estimate'])} | [{_pct(r['ci'][0])}, {_pct(r['ci'][1])}] | "
                     f"{r['effective_n']:.1f} |")
    outcome = (
        f"is {_pct(dec['upper_end'])}, below {_pct(DOWNGRADE_BELOW)}, so the arm of `AAK-MCP-001` that "
        "fires on an `https://` URL with no credential header drops to MEDIUM, in its own pull request"
        if dec["downgrade"] else
        f"is {_pct(dec['upper_end'])}, not below {_pct(DOWNGRADE_BELOW)}, so `AAK-MCP-001` stays CRITICAL "
        "as shipped"
    )
    lines += ["", "Pre-registered decision (the Step 3 decision rule below): the upper end with `unknown` "
                  f"counted as `truly-open` {outcome}."]
    revised = sum(1 for v in verdicts if v.get("revised"))
    if revised:
        lines[-1] += (f" {revised} verdict{' was' if revised == 1 else 's were'} revised on a second look "
                      "(`--second-look`); the figures above use the final verdicts.")
    lines += ["", "Step 2, the model labels and the prediction-powered estimate, is not part of this "
                  "status: `ppi.py --model-labels` reports it."]
    return "\n".join(lines) + "\n"


def status_problems(text: str, sample_doc: dict[str, Any], verdicts_doc: dict[str, Any]) -> list[str]:
    """What the page says that the committed verdicts do not support."""
    sh = shared()
    problems: list[str] = []
    verdicts = verdicts_doc["verdicts"]
    rule_sha = sh.section_sha256(text, DECISION_HEADING)
    recorded = verdicts_doc.get("decision_rule_sha256")
    if rule_sha is None:
        problems.append("RESULTS.md: no '### Step 3 decision rule' section; it is pre-registered "
                        "before any verdict exists")
    if any(v.get("verdict") is not None for v in verdicts):
        if not recorded:
            problems.append("verdicts.json holds verdicts but no decision_rule_sha256; import them "
                            "with `sample.py --import-csv`, which records it")
        elif rule_sha is not None and rule_sha != recorded:
            problems.append("RESULTS.md: the Step 3 decision rule changed after the verdicts were imported")
    if verdicts and all(v.get("verdict") is not None for v in verdicts):
        current = sh.section_text(text, STATUS_HEADING)
        if current is None or current.rstrip("\n") != render_status(sample_doc, verdicts_doc).rstrip("\n"):
            problems.append("RESULTS.md: the status section is not what `sample.py --write-status` "
                            "writes from the verdicts; run it")
        if STEP3_PENDING in text:
            problems.append("RESULTS.md: every verdict is set but the Step 3 heading still says pending")
    return problems


def write_status(page: Path, sample_doc: dict[str, Any], verdicts_doc: dict[str, Any]) -> None:
    """Rewrite the status section (and the Step 3 heading) of ``page`` in place.

    Raises:
        ValueError: While any verdict is null, or when the decision rule's words
            differ from what the import recorded.
    """
    sh = shared()
    text = page.read_text(encoding="utf-8")
    recorded = verdicts_doc.get("decision_rule_sha256")
    if recorded and sh.section_sha256(text, DECISION_HEADING) != recorded:
        raise ValueError("the Step 3 decision rule on RESULTS.md changed after the verdicts were imported")
    text = sh.replace_section(text, STATUS_HEADING, render_status(sample_doc, verdicts_doc))
    page.write_text(text.replace(STEP3_PENDING, STEP3_DONE), encoding="utf-8")

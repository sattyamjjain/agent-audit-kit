#!/usr/bin/env python3
"""MaliciousSkillBench held-out split: AAK's rules, no model, one scan per record.

Runs the real engine (`agent_audit_kit.engine.run_scan`, what `aak scan` drives,
as the other harnesses do) once per record of the Source-Disjoint test split,
over a fresh project holding only that record's text as
`.claude/skills/skill/SKILL.md`. Every scanner runs and every rule is active;
then the two steps `aak scan` applies on a project with no config: suppressions
(inline `aak-ignore` comments) and the advisory tier. The feeds are the committed
snapshot (`benchmarks/feed_snapshot`), HOME and the client and cache variables
point at an empty directory, and the environment switches that change a scan are
held off. RESULTS.md's `## Pre-registration` section says how each record is
scored; this module implements exactly that and nothing it does not say.

One measurement, untuned (R6). `--write` runs only when the pre-registration lock
matches RESULTS.md, the lock's commit is in HEAD's history, the measured code is
committed, and no results.json exists yet: a later re-measure is a new, separately
recorded run, never a quiet replacement. It writes `results.json` and the page's
`## Results` section, which is rendered from it.

`--check` is the drift guard: the lock still matches, results.json is internally
consistent, and the page states exactly what results.json holds (offline, no
corpus needed). Then, when the cache is filled and `agent_audit_kit/` is the
measured package, it re-runs and compares; otherwise it says NOT CHECKED or NOT
COMPARED, which is a skip and not a pass.

Committed output carries no record text: records appear by benchmark id only.

    python benchmarks/neutral/msb/run.py --check
    python benchmarks/neutral/msb/run.py --write --network-denied-by "macOS sandbox-exec (deny network*)"
    python benchmarks/neutral/msb/run.py --smoke-train 200     # the harness on train records; writes nothing
    python benchmarks/neutral/msb/run.py --render              # re-render the page from results.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent_audit_kit import SCANNER_COUNT, __version__  # noqa: E402
from agent_audit_kit.engine import run_scan  # noqa: E402
from agent_audit_kit.models import INCOMPLETE_RULE_IDS  # noqa: E402
from agent_audit_kit.rules.builtin import RULES  # noqa: E402
from agent_audit_kit.rules.tiers import hide_advisory  # noqa: E402
from agent_audit_kit.suppression import apply_suppressions, load_suppression_settings  # noqa: E402

from benchmarks.adjudication import section_sha256, section_text, replace_section  # noqa: E402
from benchmarks.false_positive.stats import pct, wilson_interval  # noqa: E402
from benchmarks.feed_snapshot import pinned_feeds, snapshot_record  # noqa: E402
from benchmarks.mcptox.run import package_digest  # noqa: E402
from benchmarks.neutral.msb import corpus  # noqa: E402

RESULTS_JSON = _HERE / "results.json"
RESULTS_MD = _HERE / "RESULTS.md"
LOCK_PATH = _HERE / "preregistration.lock.json"
PREREG_HEADING = re.compile(r"^## Pre-registration\s*$")
RESULTS_HEADING = re.compile(r"^## Results\s*$")

SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
PRIMARY_FLOORS: tuple[str, ...] = ("high", "medium")
FLOOR_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH or above",
    "medium": "MEDIUM or above",
    "low": "LOW or above",
    "info": "any finding",
}
LABEL_N = ("malicious", "benign")

#: Switches that change what a scan reports, held off as in a plain `aak scan`.
ENV_UNSET: tuple[str, ...] = (
    "AAK_TOXIC_FLOW", "AAK_FETCH_SERVER_CARD_URL", "AAK_NVD_KEYWORD", "AAK_NVD_CACHE", "AAK_WEBHOOK_URL",
    "AAK_HOME", "CODEX_HOME", "COPILOT_HOME", "CLAUDE_CONFIG_DIR", "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
)
#: Per-user directories a scanner could read, pointed inside an empty directory.
ENV_INSIDE: dict[str, str] = {
    "APPDATA": "AppData/Roaming",
    "LOCALAPPDATA": "AppData/Local",
    "XDG_CONFIG_HOME": ".config",
    "XDG_CACHE_HOME": ".cache",
    "npm_config_cache": ".npm",
    "UV_CACHE_DIR": ".cache/uv",
}

DEFINITIONS: dict[str, str] = {
    "counted_finding": "a finding of the record's scan, on any path, whose rule is not in models.INCOMPLETE_RULE_IDS",
    "flagged_at_floor": "at least one counted finding at the floor's severity or above",
    "recall": "malicious records flagged at the floor, over every malicious record",
    "flag_rate": "benign records flagged at the floor, over every benign record",
    "errored": "the scan reported an id in models.INCOMPLETE_RULE_IDS, or the harness could not write or scan the record",
    "primary": "errored records stay in the denominators and count by their other findings",
    "errors_against_aak": "errored malicious records counted as missed, errored benign records as flagged",
    "precision": "malicious records flagged over all records flagged, at the floor; depends on the split's balance",
}

#: Cisco's own published rules-only figures, quoted as their run on their harness.
CISCO = {
    "page": "https://github.com/cisco-ai-defense/skill-scanner/blob/main/docs/reference/measured-results.md",
    "commit": "86d13d3c8d77e8fbf7f1d9890dbc31528ecdb5b7",
    "page_sha256": "3544fa8740da48360b367edd4f610af248cf546799962935938c04131ed1f678",
    "read_on": "2026-12-19",
}


# --- the environment and one record's scan ---------------------------------------


@contextmanager
def isolated_environment() -> Iterator[None]:
    """Unset `ENV_UNSET` and point `ENV_INSIDE` at a fresh empty directory, then restore."""
    base = Path(tempfile.mkdtemp(prefix="aak-msb-env-"))
    names = set(ENV_UNSET) | set(ENV_INSIDE) | {k for k in os.environ if k.lower() == "npm_config_cache"}
    saved = {k: os.environ.get(k) for k in names}
    try:
        for k in names:
            os.environ.pop(k, None)
        for k, rel in ENV_INSIDE.items():
            os.environ[k] = str(base / rel)
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(base, ignore_errors=True)


@contextmanager
def scan_context() -> Iterator[None]:
    """The feed snapshot with an empty HOME, inside the isolated environment."""
    with isolated_environment(), pinned_feeds():
        yield


def scan_text(text: str) -> dict[str, Any]:
    """Scan one text written as a project skill; its findings as rows, plus what was set aside.

    Must run inside `scan_context()`. Returns `rows` (sorted `[rule_id, severity,
    path]`), `suppressed`, `advisory_hidden`, and `harness_error` (the exception's
    type name when the record could not be written or scanned, else None).
    """
    root = Path(tempfile.mkdtemp(prefix="aak-msb-"))
    try:
        corpus.materialize(text, root)
        result = run_scan(root)
        apply_suppressions(result, root, load_suppression_settings({}, root))
        hidden = hide_advisory(result)
        rows = sorted([f.rule_id, f.severity.value, f.file_path or ""] for f in result.findings)
        return {"rows": rows, "suppressed": len(result.suppressed), "advisory_hidden": hidden, "harness_error": None}
    except Exception as exc:  # noqa: BLE001 - a record the harness cannot scan is an error, scored as such
        return {"rows": [], "suppressed": 0, "advisory_hidden": 0, "harness_error": type(exc).__name__}
    finally:
        shutil.rmtree(root, ignore_errors=True)


def verdict(scan: dict[str, Any]) -> dict[str, Any]:
    """What one record's scan amounts to under the pre-registered scoring."""
    counted = [r for r in scan["rows"] if r[0] not in INCOMPLETE_RULE_IDS]
    incomplete = sum(1 for r in scan["rows"] if r[0] in INCOMPLETE_RULE_IDS)
    severities = sorted({r[1] for r in counted}, key=SEVERITY_ORDER.index)
    return {
        "rules": sorted({r[0] for r in counted}),
        "max_severity": severities[0] if severities else None,
        "findings": len(counted),
        "off_path": sum(1 for r in counted if r[2] != corpus.SKILL_RELPATH),
        "incomplete_findings": incomplete,
        "harness_error": scan["harness_error"],
        "errored": bool(incomplete or scan["harness_error"]),
        "suppressed": scan["suppressed"],
        "advisory_hidden": scan["advisory_hidden"],
    }


# --- scoring ---------------------------------------------------------------------


def rate(k: int, n: int) -> dict[str, Any]:
    """`k` of `n` with its point estimate and Wilson 95% interval."""
    low, high = wilson_interval(k, n)
    return {"k": k, "n": n, "rate": round(k / n, 6) if n else 0.0, "wilson95": [round(low, 6), round(high, 6)]}


def at_or_above(v: dict[str, Any], floor: str) -> bool:
    sev = v["max_severity"]
    return sev is not None and SEVERITY_ORDER.index(sev) <= SEVERITY_ORDER.index(floor)


def flagged(v: dict[str, Any], label: str, floor: str, errors_against_aak: bool = False) -> bool:
    """Whether a record counts as flagged at `floor`; with `errors_against_aak`, an
    errored malicious record is a miss and an errored benign record a flag."""
    if errors_against_aak and v["errored"]:
        return label == "benign"
    return at_or_above(v, floor)


def summarize(verdicts: list[dict[str, Any]], label: str) -> dict[str, Any]:
    n = len(verdicts)
    return {
        "at_or_above": {f: rate(sum(1 for v in verdicts if flagged(v, label, f)), n) for f in SEVERITY_ORDER},
        "errors_against_aak": {
            f: rate(sum(1 for v in verdicts if flagged(v, label, f, True)), n) for f in PRIMARY_FLOORS
        },
        "errored": sum(1 for v in verdicts if v["errored"]),
    }


def precision_f1(mal: list[dict[str, Any]], ben: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for f in PRIMARY_FLOORS:
        tp = sum(1 for v in mal if at_or_above(v, f))
        fp = sum(1 for v in ben if at_or_above(v, f))
        precision = rate(tp, tp + fp) if tp + fp else None
        recall = tp / len(mal) if mal else 0.0
        p = tp / (tp + fp) if tp + fp else 0.0
        out[f] = {"precision": precision, "f1": round(2 * p * recall / (p + recall), 6) if p + recall else 0.0}
    return out


def max_severity_counts(verdicts: list[dict[str, Any]]) -> dict[str, int]:
    out = {s: 0 for s in (*SEVERITY_ORDER, "none")}
    for v in verdicts:
        out[v["max_severity"] or "none"] += 1
    return out


def by_rule(recs: list[dict[str, str]], verdicts: dict[str, dict[str, Any]], scans: dict[str, Any]) -> dict[str, Any]:
    fired: dict[str, dict[str, Any]] = {}
    for r in recs:
        bid = r["benchmark_id"]
        for rid in verdicts[bid]["rules"]:
            entry = fired.setdefault(rid, {"malicious": 0, "benign": 0, "findings": 0})
            entry[r["label"]] += 1
        for row in scans[bid]["rows"]:
            if row[0] in fired and row[0] not in INCOMPLETE_RULE_IDS:
                fired[row[0]]["findings"] += 1
    out: dict[str, Any] = {}
    for rid in sorted(fired):
        rule = RULES.get(rid)
        out[rid] = {
            "title": rule.title if rule else rid,
            "registry_severity": rule.severity.value if rule else None,
            "category": rule.category.value if rule else None,
            **fired[rid],
        }
    return out


def measure(recs: list[dict[str, str]]) -> dict[str, Any]:
    """Scan every record and the control; the `measurement` block."""
    scans: dict[str, Any] = {}
    with scan_context():
        control = scan_text("")
        for r in recs:
            scans[r["benchmark_id"]] = scan_text(r["text"])
    verdicts = {bid: verdict(s) for bid, s in scans.items()}

    def group(label: str, source: str | None = None) -> list[dict[str, Any]]:
        return [
            verdicts[r["benchmark_id"]] for r in recs
            if r["label"] == label and (source is None or r["source_id"] == source)
        ]

    sources = sorted({r["source_id"] for r in recs})
    by_source: dict[str, Any] = {}
    for src in sources:
        by_source[src] = {lab: summarize(group(lab, src), lab) for lab in LABEL_N if group(lab, src)}
    errored = [r for r in recs if verdicts[r["benchmark_id"]]["errored"]]
    flagged_records = {
        r["benchmark_id"]: {
            "label": r["label"],
            "source_id": r["source_id"],
            "max_severity": verdicts[r["benchmark_id"]]["max_severity"],
            "rules": verdicts[r["benchmark_id"]]["rules"],
            "errored": verdicts[r["benchmark_id"]]["errored"],
        }
        for r in recs
        if verdicts[r["benchmark_id"]]["rules"] or verdicts[r["benchmark_id"]]["errored"]
    }
    digest_rows = sorted(
        [bid, v["rules"], v["max_severity"], v["errored"]] for bid, v in verdicts.items()
    )
    all_v = list(verdicts.values())
    return {
        "definitions": DEFINITIONS,
        "records": len(recs),
        "control": {"rows": control["rows"], "harness_error": control["harness_error"]},
        "malicious": summarize(group("malicious"), "malicious"),
        "benign": summarize(group("benign"), "benign"),
        "by_source": by_source,
        "precision_f1": precision_f1(group("malicious"), group("benign")),
        "max_severity": {lab: max_severity_counts(group(lab)) for lab in LABEL_N},
        "errors": {
            "records": len(errored),
            "by_label_source": _tally(errored),
            "incomplete_findings": sum(v["incomplete_findings"] for v in all_v),
            "harness_errors": sum(1 for v in all_v if v["harness_error"]),
        },
        "suppressed_findings": sum(v["suppressed"] for v in all_v),
        "advisory_hidden": sum(v["advisory_hidden"] for v in all_v),
        "off_path_findings": sum(v["off_path"] for v in all_v),
        "by_rule": by_rule(recs, verdicts, scans),
        "flagged_records": flagged_records,
        "verdict_digest": corpus.sha256_bytes(json.dumps(digest_rows).encode("utf-8")),
    }


def _tally(recs: list[dict[str, str]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in recs:
        key = f"{r['source_id']} {r['label']}"
        out[key] = out.get(key, 0) + 1
    return {k: out[k] for k in sorted(out)}


# --- the results file ---------------------------------------------------------------


def _git(*args: str) -> str | None:
    try:
        proc = subprocess.run(["git", "-C", str(REPO_ROOT), *args], capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return proc.stdout.strip()


def _pyarrow_version() -> str | None:
    try:
        import pyarrow
    except ImportError:
        return None
    version: str = pyarrow.__version__
    return version


def provenance(network: str | None) -> dict[str, Any]:
    """Where and when the run was made. Not compared by `--check`."""
    status = _git("status", "--porcelain", "--", "agent_audit_kit")
    return {
        "run_date": datetime.now(timezone.utc).date().isoformat(),
        "aak_commit": _git("rev-parse", "HEAD"),
        "aak_package_unmodified_at_commit": status == "" if status is not None else None,
        "python": platform.python_version(),
        "pyarrow": _pyarrow_version(),
        "platform": platform.platform(terse=True),
        "network": network or "not restricted by the harness",
    }


def aak_block() -> dict[str, Any]:
    rules_json = REPO_ROOT / "rules.json"
    return {
        "version": __version__,
        "package_digest": package_digest(REPO_ROOT),
        "rules_json_sha256": corpus.sha256_bytes(rules_json.read_bytes()) if rules_json.is_file() else None,
        "rule_count": len(RULES),
        "scanner_count": SCANNER_COUNT,
        "scan": {
            "entrypoint": "agent_audit_kit.engine.run_scan(project_root), then apply_suppressions with no config and hide_advisory",
            "rules": "all (no --rules / --exclude-rules filter, no --include-advisory, no --llm-scan)",
            "project": f"one file: {corpus.SKILL_RELPATH}, the record's skill_text as UTF-8",
            "feeds": "benchmarks/feed_snapshot (pinned_feeds), HOME empty",
            "environment_unset": list(ENV_UNSET),
            "environment_inside_empty_dir": sorted(ENV_INSIDE),
        },
    }


def dataset_block(recs: list[dict[str, str]]) -> dict[str, Any]:
    m = corpus.MANIFEST
    return {
        "corpus": m["corpus"],
        "dataset": m["dataset"],
        "revision": m["revision"],
        "files": {name: {"sha256": f["sha256"], "bytes": f["bytes"]} for name, f in m["files"].items()},
        "split": {"protocol": m["split"]["protocol"], "selects": m["split"]["selects"]},
        "counts": corpus.counts(recs),
        "records_digest": corpus.records_digest(recs),
    }


def headline(measurement: dict[str, Any], run_date: str) -> dict[str, Any]:
    """The four pre-registered primary figures, each with its run date, for other pages to cite."""
    out: dict[str, Any] = {}
    for label, metric in (("malicious", "recall"), ("benign", "benign_flag_rate")):
        for f in PRIMARY_FLOORS:
            key = f"{metric}_{f}_or_above"
            out[key] = {
                "metric": f"{'recall' if label == 'malicious' else 'flag rate'} at {FLOOR_LABEL[f]}",
                "records": label,
                "floor": f,
                **measurement[label]["at_or_above"][f],
                "run_date": run_date,
            }
    return out


#: The corpus as the accuracy summary page (docs/explanation/accuracy.md) names it.
SUMMARY_CORPUS = "MaliciousSkillBench source-disjoint test"
SUMMARY_NOTE = (
    "AAK rules only, no model; each record scanned as a Claude Code project skill. Describes the "
    "split's three held-out sources, not malicious skills in general."
)


def summary_rows(measurement: dict[str, Any], run_date: str) -> list[dict[str, Any]]:
    """One row per published rate, in the schema the accuracy page's generator reads
    (`scripts/gen_accuracy_page.py`): the four pre-registered primary figures."""
    rows: list[dict[str, Any]] = []
    for label, metric, unit in (
        ("malicious", "recall", "malicious skills"), ("benign", "benign flag rate", "benign skills"),
    ):
        for f in PRIMARY_FLOORS:
            x = measurement[label]["at_or_above"][f]
            rows.append({
                "corpus": SUMMARY_CORPUS,
                "metric": f"{metric} at {FLOOR_LABEL[f]}, rules only",
                "status": "measured",
                "run_date": run_date,
                "n": x["n"],
                "unit": unit,
                "numerator": x["k"],
                "denominator": x["n"],
                "value": x["rate"],
                "ci_low": x["wilson95"][0],
                "ci_high": x["wilson95"][1],
                "held_out": True,
                "tuned": False,
                "note": SUMMARY_NOTE,
            })
    return rows


def derived(results: dict[str, Any]) -> dict[str, Any]:
    """The blocks computed from the measurement and the run date alone, for other pages."""
    run_date = results["provenance"]["run_date"]
    return {
        "headline": headline(results["measurement"], run_date),
        "summary_rows": summary_rows(results["measurement"], run_date),
    }


def build_results(recs: list[dict[str, str]], network: str | None, prereg_sha256: str) -> dict[str, Any]:
    prov = provenance(network)
    measurement = measure(recs)
    return {
        "benchmark": "MaliciousSkillBench Source-Disjoint test split (held out), AgentAuditKit rules only, untuned",
        "held_out": True,
        "untuned": True,
        "preregistration_sha256": prereg_sha256,
        "provenance": prov,
        "aak": aak_block(),
        "feed_snapshot": snapshot_record(),
        "dataset": dataset_block(recs),
        "measurement": measurement,
        "headline": headline(measurement, prov["run_date"]),
        "summary_rows": summary_rows(measurement, prov["run_date"]),
    }


def comparable(results: dict[str, Any]) -> dict[str, Any]:
    """What a re-run must reproduce: everything but when and where it ran."""
    return {k: v for k, v in results.items() if k not in ("provenance", "headline", "summary_rows")}


def dump(results: dict[str, Any]) -> str:
    return json.dumps(results, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


# --- the lock and the page ------------------------------------------------------------


def load_lock() -> dict[str, Any] | None:
    if not LOCK_PATH.is_file():
        return None
    lock: dict[str, Any] = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    return lock


def lock_problems(page: str | None = None) -> list[str]:
    """Whether RESULTS.md's pre-registration is still the text the lock hashed."""
    text = page if page is not None else RESULTS_MD.read_text(encoding="utf-8")
    lock = load_lock()
    if lock is None:
        return [f"{LOCK_PATH.name} is missing: the pre-registration is not locked"]
    current = section_sha256(text, PREREG_HEADING)
    if current is None:
        return ["RESULTS.md has no '## Pre-registration' section"]
    if current != lock["sha256"]:
        return [f"the pre-registration changed after it was locked ({current[:12]} != locked {lock['sha256'][:12]})"]
    return []


def _r(x: dict[str, Any]) -> str:
    low, high = x["wilson95"]
    return f"{x['k']:,} of {x['n']:,} ({pct(x['rate'])}) | [{pct(low)}, {pct(high)}]"


def _r_short(x: dict[str, Any]) -> str:
    low, high = x["wilson95"]
    return f"{x['k']:,} of {x['n']:,}, {pct(x['rate'])} [{pct(low)}, {pct(high)}]"


def render_pending() -> str:
    return (
        "## Results\n\n"
        "Not run yet. `run.py --write` replaces this section with the figures it writes to\n"
        "`results.json`, once, after the pre-registration above is locked.\n"
    )


def render_results(results: dict[str, Any]) -> str:
    """The page's `## Results` section, rendered from results.json alone."""
    m = results["measurement"]
    prov = results["provenance"]
    aak = results["aak"]
    lines = [
        "## Results",
        "",
        "Written by `run.py` from `results.json`; `make neutral-msb-check` fails if they differ.",
        "",
        f"One run, on {prov['run_date']}, of AAK {aak['version']} at commit `{(prov['aak_commit'] or '?')[:12]}`",
        f"(package digest `{aak['package_digest'][:12]}`), network {prov['network']}. Held out and",
        "untuned: the first and only run on this split, with no rule changed for it. These figures",
        "describe this split's three sources, not malicious skills in general or out-of-distribution",
        "generalization. Each interval is a Wilson 95% interval and treats records as independent,",
        "though they cluster by source.",
        "",
        "| Records | Floor | Flagged | Wilson 95% |",
        "|---|---|---|---|",
    ]
    for label, name in (("malicious", "Malicious (recall)"), ("benign", "Benign (flag rate)")):
        for f in PRIMARY_FLOORS:
            lines.append(f"| {name} | {FLOOR_LABEL[f]} | {_r(m[label]['at_or_above'][f])} |")
    lines += ["", "### By source", "", "| Source | Records | HIGH or above | MEDIUM or above |", "|---|---|---|---|"]
    for src, groups in m["by_source"].items():
        name = corpus.MANIFEST["sources"].get(src, {}).get("name", src)
        for label, s in groups.items():
            lines.append(
                f"| {src} ({name}) | {label} | {_r_short(s['at_or_above']['high'])} | "
                f"{_r_short(s['at_or_above']['medium'])} |"
            )
    e = m["errors"]
    lines += [
        "",
        "### Errors",
        "",
        f"{e['records']:,} of {m['records']:,} records were errored: {e['incomplete_findings']} incomplete-scan "
        f"findings, {e['harness_errors']} records the harness could not write or scan.",
    ]
    if e["by_label_source"]:
        lines.append("By source and label: " + ", ".join(f"{k} {v}" for k, v in e["by_label_source"].items()) + ".")
    lines += [
        "With errors scored against AAK (an errored malicious record missed, an errored benign record flagged):",
        "",
        "| Records | Floor | Flagged | Wilson 95% |",
        "|---|---|---|---|",
    ]
    for label, name in (("malicious", "Malicious (recall)"), ("benign", "Benign (flag rate)")):
        for f in PRIMARY_FLOORS:
            lines.append(f"| {name} | {FLOOR_LABEL[f]} | {_r(m[label]['errors_against_aak'][f])} |")
    lines += ["", "### Secondary figures", "", "| Records | Floor | Flagged | Wilson 95% |", "|---|---|---|---|"]
    for label, name in (("malicious", "Malicious"), ("benign", "Benign")):
        for f in ("critical", "low", "info"):
            lines.append(f"| {name} | {FLOOR_LABEL[f]} | {_r(m[label]['at_or_above'][f])} |")
    lines.append("")
    for f in PRIMARY_FLOORS:
        pf = m["precision_f1"][f]
        prec = _r_short(pf["precision"]) if pf["precision"] else "undefined (nothing flagged)"
        lines.append(
            f"- {FLOOR_LABEL[f]}: precision {prec}; F1 {pct(pf['f1'])}. Both depend on this split's "
            "839 to 545 balance."
        )
    for label in LABEL_N:
        dist = m["max_severity"][label]
        lines.append(
            f"- Highest severity per {label} record: "
            + ", ".join(f"{s} {dist[s]}" for s in (*SEVERITY_ORDER, "none"))
            + "."
        )
    control = m["control"]["rows"]
    lines.append(
        f"- Control (an empty SKILL.md at the same path): {len(control)} findings"
        + (": " + ", ".join(f"{r[0]} ({r[1]})" for r in control) if control else "")
        + ". Reported, not subtracted."
    )
    lines.append(
        f"- Findings set aside: {m['suppressed_findings']} suppressed by an inline comment, "
        f"{m['advisory_hidden']} hidden by the advisory tier; {m['off_path_findings']} counted findings "
        "were on a path other than the skill file."
    )
    lines += [
        "",
        "### Rules that fired",
        "",
        "Records each rule reported on, at any severity; where a rule's findings outnumber its",
        "records, the finding count follows in parentheses.",
        "",
        "| Rule | Registry severity | Malicious records | Benign records |",
        "|---|---|---|---|",
    ]
    if not m["by_rule"]:
        lines.append("| none | | 0 | 0 |")
    for rid, r in m["by_rule"].items():
        lines.append(
            f"| {rid} | {r['registry_severity']} | {r['malicious']} | {r['benign']} |"
            if r["findings"] == r["malicious"] + r["benign"]
            else f"| {rid} | {r['registry_severity']} | {r['malicious']} | {r['benign']} ({r['findings']} findings) |"
        )
    lines += ["", "### Cisco's published figures, their run on their harness", ""]
    lines += [
        "Cisco publishes rules-only figures for its skill-scanner 2.2.0 on the same held-out split, 839",
        f"malicious and 545 benign records, on [its measured-results page]({CISCO['page']}) (read",
        f"{CISCO['read_on']}, at commit `{CISCO['commit'][:7]}`). With the default `balanced` preset and no",
        "model: recall 8.0% at a 4.2% false-positive rate at MEDIUM or above, and recall 7.7% at a 4.0%",
        "false-positive rate at HIGH or above (`low-noise`: 7.9% and 4.2%, 7.7% and 4.0%). The page gives",
        "rates without counts or intervals, so none is derived here. It also says Cisco's rule packs were",
        "tuned against MaliciousSkillBench's development partition. The two runs differ in tool, in how",
        "a record is materialized and in harness, so the figures sit side by side, not head to head.",
    ]
    return "\n".join(lines) + "\n"


def results_problems(results: dict[str, Any]) -> list[str]:
    """Internal consistency: every rate recomputes from its k and n, and the headline
    and the lock agree with the measurement."""
    problems: list[str] = []
    m = results["measurement"]
    expected = corpus.MANIFEST["split"]["expected"]

    def check(x: dict[str, Any], where: str) -> None:
        if rate(x["k"], x["n"]) != x:
            problems.append(f"{where}: {x} does not recompute")

    for label in LABEL_N:
        for f, x in m[label]["at_or_above"].items():
            check(x, f"{label} at {f}")
            if x["n"] != expected[label]:
                problems.append(f"{label} at {f}: n {x['n']} != {expected[label]}")
        for f, x in m[label]["errors_against_aak"].items():
            check(x, f"{label} errors_against_aak {f}")
    for src, groups in m["by_source"].items():
        for label, s in groups.items():
            for f, x in s["at_or_above"].items():
                check(x, f"{src} {label} at {f}")
                if x["n"] != expected["by_source"][src][label]:
                    problems.append(f"{src} {label}: n {x['n']} != {expected['by_source'][src][label]}")
    want = derived(results)
    for block in ("headline", "summary_rows"):
        if results.get(block) != want[block]:
            problems.append(f"{block} is not what the measurement and the run date give (run.py --render rebuilds it)")
    lock = load_lock()
    if lock is not None and results["preregistration_sha256"] != lock["sha256"]:
        problems.append("results.json was not measured under the locked pre-registration")
    return problems


def page_problems(page: str | None = None, results: dict[str, Any] | None = None) -> list[str]:
    """RESULTS.md's `## Results` section is exactly what results.json renders (or pending)."""
    text = page if page is not None else RESULTS_MD.read_text(encoding="utf-8")
    if results is None and RESULTS_JSON.is_file():
        results = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
    section = section_text(text, RESULTS_HEADING)
    if section is None:
        return ["RESULTS.md has no '## Results' section"]
    want = render_results(results) if results is not None else render_pending()
    if section.rstrip("\n") != want.rstrip("\n"):
        return ["RESULTS.md's Results section is not what results.json renders (run.py --write renders it)"]
    return []


# --- the command line -----------------------------------------------------------------


def _print_summary(m: dict[str, Any], seconds: float) -> None:
    for label in LABEL_N:
        s = m[label]
        print(f"  {label:9} " + " | ".join(f"{f}+ {_r_short(s['at_or_above'][f])}" for f in PRIMARY_FLOORS)
              + f" | errored {s['errored']}")
    print(f"  records {m['records']} | rules fired {len(m['by_rule'])} | control findings "
          f"{len(m['control']['rows'])} | verdicts {m['verdict_digest'][:16]} | {seconds:.0f} s")


def write_gate() -> list[str]:
    """Why `--write` must not run now; empty when it may."""
    problems: list[str] = []
    if RESULTS_JSON.is_file():
        problems.append("results.json already holds this split's measurement; a re-measure is a new, "
                        "separately recorded run, not a replacement")
    problems += lock_problems()
    lock = load_lock()
    if lock is not None:
        if _git("merge-base", "--is-ancestor", lock["committed_in"], "HEAD") is None:
            problems.append(f"the locked pre-registration commit {lock['committed_in'][:12]} is not in HEAD's history")
    dirty = _git("status", "--porcelain", "--", "agent_audit_kit", "benchmarks/neutral/msb", "benchmarks/feed_snapshot")
    if dirty is None:
        problems.append("git is not available: the measured code cannot be named")
    elif dirty:
        problems.append("uncommitted changes under agent_audit_kit/, benchmarks/neutral/msb/ or the feed snapshot")
    problems += corpus.cache_problems()
    return problems


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="The one run: write results.json and the Results section.")
    mode.add_argument("--check", action="store_true", help="Drift guard (offline), then a re-run when possible.")
    mode.add_argument("--smoke-train", type=int, metavar="N", help="Scan N train records; print, write nothing.")
    mode.add_argument("--render", action="store_true",
                      help="Rewrite the Results section from the committed results.json; scans nothing.")
    ap.add_argument("--offline", action="store_true", help="With --check: never re-run.")
    ap.add_argument("--network-denied-by", default=None, help="With --write: how the run's network was denied.")
    return ap


def _smoke(n: int) -> int:
    recs = corpus.records(split="train")
    step = max(1, len(recs) // n)
    sample = recs[::step][:n]
    started = time.perf_counter()
    m = measure(sample)
    print(f"smoke run on {len(sample)} train records (not a result; nothing written)")
    _print_summary(m, time.perf_counter() - started)
    return 0


def _check(offline: bool) -> int:
    problems = lock_problems()
    results = json.loads(RESULTS_JSON.read_text(encoding="utf-8")) if RESULTS_JSON.is_file() else None
    if results is not None:
        problems += results_problems(results)
    problems += page_problems(results=results)
    for p in problems:
        print(f"  {p}")
    if problems:
        return 1
    print("msb: the pre-registration lock holds and RESULTS.md states results.json"
          + ("" if results is not None else " (no run yet)"))
    if results is None or offline:
        return 0
    if corpus.cache_problems() or _pyarrow_version() is None:
        print("msb results: NOT CHECKED, the corpus is not cached or pyarrow is missing "
              "(run `make neutral-msb-fetch`). This is a skip, not a pass.")
        return 0
    if package_digest(REPO_ROOT) != results["aak"]["package_digest"]:
        print("msb results: NOT COMPARED, agent_audit_kit/ differs from the measured package; a fresh run "
              "would be a new measurement, not a refresh.")
        return 0
    recs = corpus.records()
    fresh = build_results(recs, None, results["preregistration_sha256"])
    if dump(comparable(fresh)) != dump(comparable(results)):
        print("msb results.json is stale or the run is not deterministic: a fresh run differs")
        return 1
    print("msb results reproduce (a fresh run of the measured package matches results.json)")
    return 0


def _render() -> int:
    """Rebuild results.json's derived blocks (`headline`, `summary_rows`) and re-render the
    page's Results section from the committed measurement. For a change to how the run is
    presented only: the measurement, provenance and every other block are left as they are."""
    if not RESULTS_JSON.is_file():
        print("results.json is missing: there is nothing to render")
        return 1
    before = RESULTS_JSON.read_text(encoding="utf-8")
    results = json.loads(before)
    kept = comparable(results), results["provenance"]
    results.update(derived(results))
    assert (comparable(results), results["provenance"]) == kept
    after = dump(results)
    if after != before:
        RESULTS_JSON.write_text(after, encoding="utf-8")
        print(f"rebuilt the derived blocks of {RESULTS_JSON.relative_to(REPO_ROOT)}")
    page = RESULTS_MD.read_text(encoding="utf-8")
    RESULTS_MD.write_text(replace_section(page, RESULTS_HEADING, render_results(results)), encoding="utf-8")
    print(f"rendered the Results section of {RESULTS_MD.relative_to(REPO_ROOT)} from results.json")
    return 0


def main() -> int:
    args = _parser().parse_args()
    if args.smoke_train is not None:
        return _smoke(args.smoke_train)
    if args.check:
        return _check(args.offline)
    if args.render:
        return _render()
    gate = write_gate()
    if gate:
        print("refusing to run:\n  " + "\n  ".join(gate))
        return 1
    lock = load_lock()
    assert lock is not None
    recs = corpus.records()
    started = time.perf_counter()
    results = build_results(recs, args.network_denied_by, lock["sha256"])
    RESULTS_JSON.write_text(dump(results), encoding="utf-8")
    page = RESULTS_MD.read_text(encoding="utf-8")
    RESULTS_MD.write_text(replace_section(page, RESULTS_HEADING, render_results(results)), encoding="utf-8")
    print(f"wrote {RESULTS_JSON.relative_to(REPO_ROOT)} and the Results section of {RESULTS_MD.relative_to(REPO_ROOT)}")
    _print_summary(results["measurement"], time.perf_counter() - started)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

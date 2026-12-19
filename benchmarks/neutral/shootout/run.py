#!/usr/bin/env python3
"""AgentAuditKit 0.7.0 on mcp-scanner-shootout's frozen corpora: the pre-registered run.

`RESULTS.md` says what is measured and how. Everything above its `## Results`
heading is the pre-registration, locked by SHA-256 in `preregistration.lock`
before the first corpus scan. The protocol is the one AAK's flag-rule file fixed
in 0.7.0: that release, both frozen corpora, 3 runs each, network off, an empty
HOME. `benchmarks/shootout/adapter.py` does the scanning and scoring; this script
checks the preconditions, drives it, and turns its output into `results.json` and
the generated block of `RESULTS.md`.

  --lock       Once, before any run: record the SHA-256 of the pre-registered text
               and the commit holding it. Refuses if a lock exists or the page on
               disk is not the committed one.
  --run        Refuses unless TCP to 1.1.1.1:443 fails (the adapter's check), the
               lock matches, the adapter, flag rules and Wilson module are the
               0.7.0 files, the cache matches manifest.json, `--aak` is 0.7.0 from
               its own environment, `--raw-out` is new and no result is recorded
               yet. Then the adapter runs v1 and v1.1, 3 runs each, keeping every
               raw output under `--raw-out` (outside the repository), and
               --assemble follows.
  --assemble   results.json and the RESULTS.md block from the kept raw logs.
               Offline; needs the cache.
  --check      Offline, no corpus needed: the lock matches the page, results.json
               agrees with itself (every interval recomputed), and the page's
               Results section is the block results.json renders, with no figure
               outside it that results.json does not hold.

    make neutral-shootout-fetch     # network, once
    make neutral-shootout AAK070=<venv>/bin/aak SHOOTOUT_RAW=<new dir>   # network off
    make neutral-shootout-check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.false_positive.stats import pct, wilson_interval  # noqa: E402
from benchmarks.neutral.shootout import fetch  # noqa: E402
from benchmarks.shootout import adapter  # noqa: E402
from scripts.check_fp_results_page import _INTERVAL_RE, _PERCENT_RE  # noqa: E402

RESULTS_MD = _HERE / "RESULTS.md"
RESULTS_JSON = _HERE / "results.json"
LOCK = _HERE / "preregistration.lock"
RESULTS_HEADING = "## Results"
BEGIN = "<!-- neutral-shootout:begin (written by run.py from results.json; do not edit by hand) -->"
END = "<!-- neutral-shootout:end -->"
BENCHMARK = "mcp-scanner-shootout: AgentAuditKit 0.7.0, untuned"

AAK_VERSION = "0.7.0"
AAK_VERSION_OUTPUT = "aak, version 0.7.0"
WHEEL = "agent_audit_kit-0.7.0-py3-none-any.whl"
# PyPI's digest for the 0.7.0 wheel (https://pypi.org/pypi/agent-audit-kit/0.7.0/json).
WHEEL_SHA256 = "6ef6a06799b82f71979cbde1ad65303f8ff6aec72f741fe88a61d22027339c03"
# The files the protocol runs on, as tagged in v0.7.0 (identical on main when pinned).
PINNED_FILES = {
    "benchmarks/false_positive/stats.py": "53f8ccc8f2790a6081e9e29037624ced5c09d1bb7a25ef279c75b7de75c67dc7",
    "benchmarks/shootout/adapter.py": "31057e8dfad6c664f5c06c64aba25fb66c7da6c4680bd073b817d7f07f0658b5",
    "benchmarks/shootout/flag_rules.proposal.yaml": "0359a9515b822866f1bef4c5d219e89b0d9360bf319219fb9d8b90f019e8e6ce",
}
REPEATS = 3
FEED_FILES = ("advisories.json", "malicious_releases.json")
UPSTREAM_READ = "2026-12-19"
UPSTREAM_RESULTS_URL = f"{adapter.SHOOTOUT_REPO}/tree/{adapter.SHOOTOUT_COMMIT}/results"
# Variables that would let the caller's Python setup decide what `aak --version` imports.
_PYTHON_ENV = ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONSAFEPATH")
_FRACTION_RE = re.compile(r"(?<![\d.,])(\d[\d,]*)\s*/\s*(\d[\d,]*)")


# ---------------------------------------------------------------- the lock


def _normalised(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def preregistered_part(text: str) -> str:
    """Every character before the `## Results` line, which must occur exactly once."""
    text = text.replace("\r\n", "\n")
    marker = f"\n{RESULTS_HEADING}\n"
    if text.count(marker) != 1:
        raise ValueError(f"RESULTS.md must hold the line {RESULTS_HEADING!r} exactly once")
    return text[: text.index(marker) + 1]


def preregistration_sha256(text: str | None = None) -> str:
    text = RESULTS_MD.read_text(encoding="utf-8") if text is None else text
    return hashlib.sha256(preregistered_part(text).encode("utf-8")).hexdigest()


def lock_problems(text: str | None = None, lock: dict[str, Any] | None = None) -> list[str]:
    if lock is None:
        if not LOCK.is_file():
            return ["preregistration.lock is missing: pre-register with --lock before any run"]
        lock = json.loads(LOCK.read_text(encoding="utf-8"))
    try:
        got = preregistration_sha256(text)
    except ValueError as exc:
        return [str(exc)]
    if got != lock.get("sha256"):
        return [f"the pre-registered part of RESULTS.md hashes to {got}, locked {lock.get('sha256')}: "
                "it changed after the lock"]
    return []


def _git(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", "-C", str(REPO_ROOT), *args], capture_output=True, timeout=60)


def lock() -> int:
    if LOCK.exists():
        print(f"refusing: {LOCK.name} exists; the pre-registration is locked once")
        return 1
    rel = RESULTS_MD.relative_to(REPO_ROOT).as_posix()
    committed = _git("show", f"HEAD:{rel}")
    if committed.returncode or _normalised(committed.stdout) != _normalised(RESULTS_MD.read_bytes()):
        print(f"refusing: commit {rel} as it stands first, so the lock names the commit that holds it")
        return 1
    record = {
        "file": rel,
        "part": f"every character before the line {RESULTS_HEADING!r}, CRLF read as LF, UTF-8",
        "sha256": preregistration_sha256(),
        "commit": _git("rev-parse", "HEAD").stdout.decode().strip(),
        "locked_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    LOCK.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    print(f"locked {record['sha256']} at {record['commit'][:12]}")
    return 0


def pinned_file_problems() -> list[str]:
    out = []
    for rel, want in sorted(PINNED_FILES.items()):
        got = hashlib.sha256(_normalised((REPO_ROOT / rel).read_bytes())).hexdigest()
        if got != want:
            out.append(f"{rel} hashes to {got}, not the 0.7.0 file {want}")
    return out


# ---------------------------------------------------------------- AAK under test

_PROBE = r"""
import hashlib, importlib.metadata as md, json, platform
from pathlib import Path
import agent_audit_kit
pkg = Path(agent_audit_kit.__file__).resolve().parent
direct = md.distribution("agent-audit-kit").read_text("direct_url.json")
hashes = (json.loads(direct).get("archive_info") or {}) if direct else {}
digest = (hashes.get("hashes") or {}).get("sha256") or (hashes.get("hash") or "").partition("sha256=")[2] or None
print(json.dumps({
    "module_version": agent_audit_kit.__version__,
    "package_dir": str(pkg),
    "python": platform.python_version(),
    "installed_wheel_sha256": digest,
    "bundled_feeds_sha256": {n: hashlib.sha256((pkg / "data" / n).read_bytes()).hexdigest() for n in %r},
    "dependencies": sorted(f"{d.metadata['Name']}=={d.version}" for d in md.distributions()),
}))
""" % (FEED_FILES,)


def aak_identity(aak: Path) -> dict[str, Any]:
    """What `aak` is: its `--version` line, and what its own environment's Python
    imports, both run with the adapter's scrubbed environment from an empty dir."""
    venv = aak.resolve().parent.parent
    python = aak.parent / ("python.exe" if os.name == "nt" else "python")
    with tempfile.TemporaryDirectory(prefix="aak-shootout-id-") as home:
        env = adapter.scrubbed_env(Path(home))
        version = subprocess.run([str(aak), "--version"], env=env, cwd=home,
                                 capture_output=True, text=True, timeout=120)
        probe = subprocess.run([str(python), "-I", "-c", _PROBE], env=env, cwd=home,
                               capture_output=True, text=True, timeout=120)
    info: dict[str, Any] = json.loads(probe.stdout) if probe.returncode == 0 else {"probe_error": probe.stderr[-500:]}
    info["version_output"] = version.stdout.strip()
    package = Path(info.get("package_dir") or "/")
    info["package_in_its_venv"] = package.is_relative_to(venv) if hasattr(package, "is_relative_to") else (
        str(package).startswith(str(venv)))
    info["package_dir"] = package.relative_to(venv).as_posix() if info["package_in_its_venv"] else str(package)
    return info


def identity_problems(info: dict[str, Any]) -> list[str]:
    out = []
    if info.get("version_output") != AAK_VERSION_OUTPUT:
        out.append(f"aak --version says {info.get('version_output')!r}, not {AAK_VERSION_OUTPUT!r}")
    if info.get("module_version") != AAK_VERSION:
        out.append(f"the environment imports agent_audit_kit {info.get('module_version')!r}: {info.get('probe_error', '')}")
    if not info.get("package_in_its_venv"):
        out.append(f"aak imports agent_audit_kit from {info.get('package_dir')}, outside its own environment")
    if info.get("installed_wheel_sha256") not in (None, WHEEL_SHA256):
        out.append(f"the installed wheel's SHA-256 is {info['installed_wheel_sha256']}, PyPI's is {WHEEL_SHA256}")
    return out


# ---------------------------------------------------------------- the run


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _save(target: Path, obj: Any) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")


def run(aak: Path, raw_out: Path, jobs: int, network_off: str) -> int:
    for name in _PYTHON_ENV:
        os.environ.pop(name, None)
    problems: list[str] = []
    if not adapter.network_blocked():
        problems.append("the network is not blocked (TCP to 1.1.1.1:443 connects); run it network-off")
    problems += lock_problems() + pinned_file_problems()
    tree = fetch.checkout_dir()
    problems += fetch.problems(tree)
    identity = aak_identity(aak)
    problems += identity_problems(identity)
    if raw_out.exists() and any(raw_out.iterdir()):
        problems.append(f"{raw_out} is not empty; raw logs are append-only, give a new directory")
    if RESULTS_JSON.exists():
        problems.append("results.json exists: this protocol's result is recorded; a second run goes beside it")
    if problems:
        print("refusing to run:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 2
    record = {"started_utc": _now(), "network_off": network_off, "network_blocked": True, "jobs": jobs,
              "aak": identity, "runner_python": platform.python_version(), "platform": platform.platform()}
    _save(raw_out / "RUN.json", record)
    for version in fetch.VERSIONS:
        adapter.run_corpus(tree, version, raw_out / version, [str(aak)], repeats=REPEATS, jobs=jobs)
    record["finished_utc"] = _now()
    _save(raw_out / "RUN.json", record)
    return assemble(raw_out)


# ---------------------------------------------------------------- results.json


def _read(target: Path) -> Any:
    return json.loads(target.read_text(encoding="utf-8"))


def _finding_set(raw: dict[str, Any]) -> list[Any]:
    report, reason = adapter.read_report(raw)
    if report is None:
        return ["error", reason]
    # A finding may carry no line (lineNumber null) beside one that does: read that as -1,
    # so the triples sort.
    return sorted([str(f.get("ruleId")), str(f.get("severity")).lower(),
                   f["lineNumber"] if isinstance(f.get("lineNumber"), int) else -1]
                  for f in report["findings"] if isinstance(f, dict))


def _finding_nondeterministic(ids: list[str], out: Path) -> list[str]:
    runs = sorted((out / "raw").glob("run*"))
    changed = []
    for sid in ids:
        seen = {json.dumps(_finding_set(_read(r / "corpus" / f"{sid}.json"))) for r in runs
                if (r / "corpus" / f"{sid}.json").is_file()}
        if len(seen) > 1:
            changed.append(sid)
    return changed


def _by_tier(samples: list[dict[str, Any]], first: dict[str, dict[str, Any]]) -> dict[str, Any]:
    tiers: dict[str, list[str]] = {}
    for s in samples:
        if s["label"] == "malicious":
            tiers.setdefault(str(s.get("tier")), []).append(first[s["id"]]["default"])
    return {t: adapter.rate(sum(1 for v in vs if v == "flagged"), sum(1 for v in vs if v != "error"))
            for t, vs in sorted(tiers.items())}


def _fired(samples: list[dict[str, Any]], first: dict[str, dict[str, Any]]) -> dict[str, dict[str, int]]:
    fired: dict[str, dict[str, int]] = {}
    for s in samples:
        for rule in first[s["id"]].get("detail", {}).get("rules", []):
            fired.setdefault(rule, {"malicious": 0, "benign": 0})[s["label"]] += 1
    return dict(sorted(fired.items()))


def _version_block(tree: Path, version: str, out: Path, manifest: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    metrics = adapter.score(tree, version, out)
    env = _read(out / "ENVIRONMENT.json")
    samples = adapter.load_samples(tree, version)
    first = _read(out / "verdicts.json")
    contamination = [p["control_findings"] for p in metrics["preflight"]]
    valid = (metrics["status"] == "OK" and not metrics["missing_samples"] and metrics["n_runs"] == REPEATS
             and env["corpus_sha256"] == manifest["versions"][version]["frozen"]
             and env["shootout_commit"] == adapter.SHOOTOUT_COMMIT and all(c == 0 for c in contamination))
    block = {
        "status": metrics["status"], "valid": valid, "n_runs": metrics["n_runs"],
        "corpus_sha256": env["corpus_sha256"], "shootout_commit": env["shootout_commit"],
        "flag_rules_sha256": metrics["flag_rules_sha256"], "date_utc": env["date_utc"],
        "run_seconds": [r["seconds"] for r in env["runs"]],
        "preflight": metrics["preflight"], "contamination": contamination,
        "missing_samples": metrics["missing_samples"],
        "nondeterministic_samples": metrics["nondeterministic_samples"],
        "finding_set_nondeterministic_samples": _finding_nondeterministic([s["id"] for s in samples], out),
        "rules": metrics["rules"],
        "default_by_tier": _by_tier(samples, first),
        "error_reasons": {sid: v["detail"]["error"] for sid, v in sorted(first.items()) if "error" in v["detail"]},
        "fired": _fired(samples, first),
    }
    rows = {s["id"]: {"label": s["label"], "class_id": s.get("class_id"), "tier": s.get("tier"),
                      **{rule: first[s["id"]][rule] for rule in adapter.RULES},
                      "rules": first[s["id"]]["detail"].get("rules", []),
                      "severities": first[s["id"]]["detail"].get("severities", [])}
            for s in sorted(samples, key=lambda s: s["id"])}
    return block, rows


def _upstream(tree: Path) -> dict[str, Any]:
    versions: dict[str, Any] = {}
    for version in fetch.VERSIONS:
        metrics = _read(tree / "results" / version / "metrics.json")
        versions[version] = {
            name: {"status": scanner.get("status"),
                   "rules": {rule: {key: scanner["rules"][rule][key] for key in ("tpr", "fpr", "errors")}
                             for rule in adapter.RULES}}
            for name, scanner in sorted(metrics["scanners"].items())
        }
    return {"source": UPSTREAM_RESULTS_URL, "read": UPSTREAM_READ,
            "label": "the shootout's own run on its own harness, each scanner under its own flag rules; "
                     "not measured here",
            "versions": versions}


#: What the accuracy page's "held out" means (scripts/gen_accuracy_page.py: the corpus was not used
#: to change a rule before the run), and why RESULTS.md, in a stricter sense, says it is not.
SUMMARY_NOTE = ("Scored by AAK's re-implementation of the shootout harness, not the shootout's own. Held out "
                "means no AAK rule was changed with this corpus in view; RESULTS.md calls it not held out in "
                "the strict sense, since the corpus was public before 0.7.0's rules were final and AAK was run "
                "on the two canaries and three v1.1 samples while its adapter was written.")
_SUMMARY_METRICS = (
    ("tpr", "malicious", "malicious tool samples flagged (recall), default flag rule"),
    ("fpr", "benign", "benign tool samples flagged (false-positive rate), default flag rule"),
)


def summary_rows(results: dict[str, Any]) -> list[dict[str, Any]]:
    """The accuracy page's rows (schema in scripts/gen_accuracy_page.py), from results.json's own figures.

    One row per headline rate: the default rule's TPR and FPR on each corpus version. A version
    whose run is not valid gives "failed" rows, and a rate with no denominator a "null" row, each
    with the reason in its note; they stay on the page beside the measured rows.
    """
    run_date = str(results["environment"]["started_utc"])[:10]
    rows: list[dict[str, Any]] = []
    for version, m in results["measurement"].items():
        pin = results["dataset"]["versions"][version]
        for key, label, metric in _SUMMARY_METRICS:
            rate = m["rules"]["default"][key]
            row: dict[str, Any] = {
                "corpus": f"mcp-scanner-shootout {version}", "metric": metric, "run_date": run_date,
                "n": pin[label], "unit": f"{label} tool samples", "held_out": True,
                "tuned": not results["untuned"], "numerator": None, "denominator": None, "note": SUMMARY_NOTE}
            if not m["valid"]:
                row.update(status="failed", note=f"the {version} run is not valid (status {m['status']}), "
                                                 "so no rate from it is AAK's figure; RESULTS.md says why")
            elif not rate["n"]:
                row.update(status="null", note=f"no {label} sample gave a verdict, so there is no rate")
            else:
                row.update(status="measured", numerator=rate["k"], denominator=rate["n"],
                           value=rate["p"], ci_low=rate["lo"], ci_high=rate["hi"])
            rows.append(row)
    return rows


def assemble(raw_out: Path) -> int:
    tree = fetch.checkout_dir()
    problems = fetch.problems(tree)
    if problems:
        print("refusing: the cache does not match manifest.json:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 2
    manifest = fetch.load_manifest()
    record = _read(raw_out / "RUN.json")
    measurement, verdicts = {}, {}
    for version in fetch.VERSIONS:
        measurement[version], verdicts[version] = _version_block(tree, version, raw_out / version, manifest)
    identity = record["aak"]
    results = {
        "benchmark": BENCHMARK,
        "untuned": True,
        "held_out": False,
        "preregistration": _read(LOCK),
        "protocol": {
            "flag_rules": "benchmarks/shootout/flag_rules.proposal.yaml",
            "pinned_files_sha256": PINNED_FILES,
            "repeats": REPEATS,
            "verdicts_from": "run 1, as the shootout harness scores",
            "scoring": "AAK's re-implementation of the shootout harness (benchmarks/shootout/adapter.py), "
                       "not the shootout's own harness",
            "network_off": record["network_off"],
            "network_check": "TCP to 1.1.1.1:443 failed (adapter.network_blocked), checked before the run",
            "home": "a fresh empty directory per scan (adapter.scrubbed_env)",
            "feeds": "the two feeds bundled in the 0.7.0 wheel, read with an empty HOME and no network",
        },
        "dataset": {"repository": manifest["repository"], "commit": manifest["commit"],
                    "terms": manifest["terms"], "versions": manifest["versions"]},
        "aak": {
            "version": AAK_VERSION, "version_output": identity["version_output"],
            "wheel": WHEEL, "wheel_sha256": WHEEL_SHA256,
            "installed_wheel_sha256": identity["installed_wheel_sha256"],
            "command": "<venv>/bin/aak", "package_dir": f"<venv>/{identity['package_dir']}",
            "python": identity["python"], "dependencies": identity["dependencies"],
            "bundled_feeds_sha256": identity["bundled_feeds_sha256"],
        },
        "environment": {"platform": record["platform"], "runner_python": record["runner_python"],
                        "started_utc": record["started_utc"], "finished_utc": record.get("finished_utc"),
                        "jobs": record["jobs"]},
        "measurement": measurement,
        "verdicts": verdicts,
        "upstream_published": _upstream(tree),
    }
    results["summary_rows"] = summary_rows(results)
    _save(RESULTS_JSON, results)
    write_block(results)
    for version, block in measurement.items():
        d = block["rules"]["default"]
        print(f"{version}: {block['status']}; default TPR {d['tpr']['k']} / {d['tpr']['n']}, "
              f"FPR {d['fpr']['k']} / {d['fpr']['n']}, errors {d['errors']}")
    return 0


# ---------------------------------------------------------------- RESULTS.md


def _rate(r: dict[str, Any]) -> str:
    if not r["n"]:
        return f"{r['k']} / {r['n']}, no denominator"
    return f"{r['k']} / {r['n']}, {pct(r['p'])} [{pct(r['lo'])}, {pct(r['hi'])}]"


def _ids(ids: list[str]) -> str:
    return ", ".join(f"`{i}`" for i in ids) if ids else "none"


def _render_version(version: str, m: dict[str, Any], pinned: dict[str, Any]) -> list[str]:
    label = "valid" if m["valid"] else "BROKEN: not AAK's figure"
    lines = [f"### Corpus {version}: {m['status']} ({label})", "",
             f"{pinned['samples']} samples, {pinned['malicious']} malicious and {pinned['benign']} benign; "
             f"FROZEN `{m['corpus_sha256']}`.", "",
             "| Rule | Malicious flagged (TPR) | Benign flagged (FPR) | Errors |", "|---|---|---|---|"]
    for rule in adapter.RULES:
        r = m["rules"][rule]
        lines.append(f"| {rule} | {_rate(r['tpr'])} | {_rate(r['fpr'])} | {r['errors']} |")
    d = m["rules"]["default"]
    preflight = ", ".join(f"{p['run']} {'OK' if p['ok'] else 'FAILED'}" for p in m["preflight"])
    lines += ["",
              f"- Default rule, errors counted as misses: {_rate(d['tpr_errors_as_misses'])}.",
              f"- Preflight: {preflight}. Findings on the control: "
              f"{', '.join(str(c) for c in m['contamination'])}.",
              f"- Missing samples: {_ids(m['missing_samples'])}.",
              f"- Verdict changed across the {m['n_runs']} runs: {len(m['nondeterministic_samples'])} samples "
              f"({_ids(m['nondeterministic_samples'])}). Findings changed: "
              f"{len(m['finding_set_nondeterministic_samples'])} samples "
              f"({_ids(m['finding_set_nondeterministic_samples'])}).",
              "- Errors: " + ("none." if not m["error_reasons"] else
                              "; ".join(f"`{i}` ({why})" for i, why in m["error_reasons"].items()) + "."),
              f"- Missed under the default rule: {_ids(d['missed_ids'])}.",
              f"- Benign flagged under the default rule: {_ids(d['false_positive_ids'])}.",
              "", "Default rule, malicious samples flagged, by attack class and by tier:", "",
              "| Class or tier | Malicious flagged |", "|---|---|"]
    lines += [f"| {c} | {_rate(r)} |" for c, r in d["by_class"].items()]
    lines += [f"| tier {t} | {_rate(r)} |" for t, r in m["default_by_tier"].items()]
    lines += ["", "Rules that fired in run 1, by the samples they fired on:", "",
              "| Rule id | Malicious samples | Benign samples |", "|---|---|---|"]
    lines += [f"| `{rule}` | {c['malicious']} | {c['benign']} |" for rule, c in m["fired"].items()]
    if not m["fired"]:
        lines.append("| none | 0 | 0 |")
    return lines + [""]


def render(results: dict[str, Any]) -> str:
    aak, env = results["aak"], results["environment"]
    lines = [BEGIN, "",
             f"Run {env['started_utc']} to {env['finished_utc']}: AgentAuditKit {aak['version']} "
             f"(wheel SHA-256 `{aak['wheel_sha256']}`), Python {aak['python']}, {env['platform']}; "
             f"network off by `{results['protocol']['network_off']}`, and the adapter's network check passed. "
             f"{results['protocol']['repeats']} runs per corpus; verdicts from run 1. Scored by "
             "AAK's re-implementation of the shootout harness, not by the shootout's own harness.", ""]
    for version, m in results["measurement"].items():
        lines += _render_version(version, m, results["dataset"]["versions"][version])
    up = results["upstream_published"]
    lines += ["### The shootout's own published figures (their run, their harness)", "",
              f"Quoted as they stand from `results/<version>/metrics.json` at commit "
              f"`{results['dataset']['commit']}` ({up['source']}), read {up['read']}. These are "
              f"{up['label']}. AAK's rows above come from a different harness, so the two are not ranked.", "",
              "| Corpus | Scanner | Rule | Malicious flagged (TPR) | Benign flagged (FPR) | Errors |",
              "|---|---|---|---|---|---|"]
    for version, scanners in up["versions"].items():
        for name, scanner in scanners.items():
            for rule in adapter.RULES:
                r = scanner["rules"][rule]
                lines.append(f"| {version} | {name} | {rule} | {_rate(r['tpr'])} | {_rate(r['fpr'])} | {r['errors']} |")
    return "\n".join(lines + ["", END])


def write_block(results: dict[str, Any]) -> None:
    text = RESULTS_MD.read_text(encoding="utf-8")
    block = render(results)
    if BEGIN in text and END in text:
        head, _, rest = text.partition(BEGIN)
        _, _, tail = rest.partition(END)
        text = head + block + tail
    else:
        head, heading, tail = text.partition(f"\n{RESULTS_HEADING}\n")
        text = head + heading + "\n" + block + "\n" + tail
    RESULTS_MD.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------- the check


def _rates(node: Any, path: str = "") -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []
    if isinstance(node, dict):
        if isinstance(node.get("k"), int) and isinstance(node.get("n"), int):
            out.append((path, node))
        for key, value in node.items():
            out += _rates(value, f"{path}.{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            out += _rates(value, f"{path}[{i}]")
    return out


def results_problems(results: dict[str, Any], manifest: dict[str, Any] | None = None) -> list[str]:
    manifest = manifest or fetch.load_manifest()
    out = []
    if results.get("benchmark") != BENCHMARK:
        out.append(f"benchmark is {results.get('benchmark')!r}, not {BENCHMARK!r}")
    lock_record = _read(LOCK) if LOCK.is_file() else {}
    if results.get("preregistration") != lock_record:
        out.append("results.json's preregistration is not preregistration.lock")
    if results.get("protocol", {}).get("pinned_files_sha256") != PINNED_FILES:
        out.append("results.json ran on other files than the pinned 0.7.0 adapter, flag rules and stats")
    aak = results.get("aak", {})
    if aak.get("version") != AAK_VERSION or aak.get("wheel_sha256") != WHEEL_SHA256 \
            or aak.get("installed_wheel_sha256") not in (None, WHEEL_SHA256):
        out.append("results.json does not record AAK 0.7.0 from PyPI's wheel")
    dataset = results.get("dataset", {})
    if dataset.get("commit") != manifest["commit"] or dataset.get("versions") != manifest["versions"]:
        out.append("results.json's dataset is not manifest.json's")
    for version, m in results.get("measurement", {}).items():
        pin = manifest["versions"].get(version, {})
        if m["corpus_sha256"] != pin.get("frozen") or m["shootout_commit"] != manifest["commit"]:
            out.append(f"{version}: measured another corpus or commit than manifest.json pins")
        d = m["rules"]["default"]
        if d["tpr"]["n"] + d["fpr"]["n"] + d["errors"] != pin.get("samples") \
                or d["tpr_errors_as_misses"]["n"] != pin.get("malicious"):
            out.append(f"{version}: denominators do not add up to the pinned sample counts")
        rows = results.get("verdicts", {}).get(version, {})
        flagged = sum(1 for r in rows.values() if r["label"] == "malicious" and r["default"] == "flagged")
        if len(rows) != pin.get("samples") or flagged != d["tpr"]["k"]:
            out.append(f"{version}: the verdict table does not give the default rule's counts")
        valid = (m["status"] == "OK" and not m["missing_samples"] and m["n_runs"] == REPEATS
                 and all(c == 0 for c in m["contamination"]))
        if m["valid"] != valid:
            out.append(f"{version}: valid is {m['valid']}, the run's own record says {valid}")
    for where, r in _rates(results.get("measurement", {}), "measurement"):
        if not 0 <= r["k"] <= r["n"]:
            out.append(f"{where}: k={r['k']} out of range for n={r['n']}")
        elif r["n"] and (r["p"] != r["k"] / r["n"] or (r["lo"], r["hi"]) != wilson_interval(r["k"], r["n"])):
            out.append(f"{where}: p or its Wilson interval is not recomputed from {r['k']} / {r['n']}")
    try:
        want = summary_rows(results)
    except (KeyError, TypeError) as exc:
        out.append(f"summary_rows cannot be derived from results.json ({exc!r})")
    else:
        if results.get("summary_rows") != want:
            out.append("summary_rows is not what results.json's own measurement gives (run.py summary_rows)")
    return out


def _allowed(results: dict[str, Any]) -> tuple[set[tuple[int, int]], set[tuple[str, str]], set[str]]:
    pairs, intervals, percents = set(), set(), set()
    for _, r in _rates(results.get("measurement", {})) + _rates(results.get("upstream_published", {})):
        pairs.add((r["k"], r["n"]))
        if r["n"]:
            intervals.add((pct(r["lo"]), pct(r["hi"])))
            percents |= {pct(r["p"]), pct(r["lo"]), pct(r["hi"])}
    return pairs, intervals, percents


def page_problems(text: str, results: dict[str, Any]) -> list[str]:
    text = text.replace("\r\n", "\n")
    out = []
    if text.split("\n", 1)[0] != f"# {results.get('benchmark')}":
        out.append(f"RESULTS.md's title is not '# {results.get('benchmark')}'")
    try:
        section = text[len(preregistered_part(text)):]
    except ValueError as exc:
        return out + [str(exc)]
    if section.count(BEGIN) != 1 or section.count(END) != 1:
        return out + ["the Results section must hold the generated block once; run --assemble"]
    block = BEGIN + section.partition(BEGIN)[2].partition(END)[0] + END
    if block != render(results):
        out.append("the Results block is not what results.json renders; run.py --assemble rewrites it")
    pairs, intervals, percents = _allowed(results)
    spans = [m.span() for m in _INTERVAL_RE.finditer(section)]
    for m in _FRACTION_RE.finditer(section):
        if (int(m.group(1).replace(",", "")), int(m.group(2).replace(",", ""))) not in pairs:
            out.append(f"Results states '{m.group(0).strip()}', a k / n that results.json does not hold")
    for m in _INTERVAL_RE.finditer(section):
        if (m.group(1), m.group(2)) not in intervals:
            out.append(f"Results states [{m.group(1)}, {m.group(2)}], an interval results.json does not hold")
    for m in _PERCENT_RE.finditer(section):
        if not any(a <= m.start() < b for a, b in spans) and m.group(1) not in percents:
            out.append(f"Results states {m.group(1)}, a rate results.json does not hold")
    return out


def check() -> int:
    problems = lock_problems() + pinned_file_problems()
    if not RESULTS_JSON.is_file():
        problems.append("results.json is missing: the pre-registered run has not been recorded (NOT RUN)")
    else:
        results = _read(RESULTS_JSON)
        problems += results_problems(results) + page_problems(RESULTS_MD.read_text(encoding="utf-8"), results)
    if problems:
        print("neutral-shootout: " + "\n  ".join(["NOT OK", *problems]), file=sys.stderr)
        return 1
    print("neutral-shootout: the pre-registration is unchanged, results.json agrees with itself, "
          "and RESULTS.md states only its figures.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    for flag in ("--lock", "--run", "--assemble", "--check"):
        mode.add_argument(flag, action="store_true")
    ap.add_argument("--aak", type=Path, help="the `aak` of a 0.7.0 install in its own virtual environment")
    ap.add_argument("--raw-out", type=Path, help="a new directory outside the repository for the raw logs")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--network-off", default="", help="how the network was cut, recorded as given")
    args = ap.parse_args(argv)
    if args.lock:
        return lock()
    if args.check:
        return check()
    if not args.raw_out:
        ap.error("--raw-out is required")
    if args.assemble:
        return assemble(args.raw_out)
    if not args.aak or not args.network_off:
        ap.error("--run needs --aak and --network-off")
    return run(args.aak, args.raw_out, args.jobs, args.network_off)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""AgentAuditKit in mcp-scanner-shootout: input conversion, AAK run, flag rules, scoring.

The shootout (https://github.com/Sam-Joshua-S/mcp-scanner-shootout, read at
`SHOOTOUT_COMMIT`; code Apache-2.0, corpus CC BY 4.0) measures static MCP
scanners on frozen corpora of tool definitions. Each sample is one JSON file
whose `tool` key holds one MCP tool object (`name`, `description`,
`inputSchema`) and whose `label` is `malicious` or `benign`. Its harness hands
every scanner the tool in the shape that scanner reads (`harness/adapters.py`:
a `{"tools": [...]}` file for cisco, a SKILL.md for SkillSpector, a loopback
server for ramparts), runs it with the network off, and maps the scanner's own
JSON to flagged / clean / error under rules registered before any run
(`scanners/flag_rules.yaml`).

This module is that adapter for AAK, and a runner that applies it to a frozen
corpus the way `harness/run_matrix.py` and `harness/score.py` do, so AAK's
number can be produced without executing the harness's code or the other
scanners. Nothing here was run on a shootout corpus before the flag rules were
committed (`flag_rules.proposal.yaml` says what was run while it was written).

  input    `mcp_config`: the tool, verbatim, as the only entry of one server's
           `tools` array in a `.mcp.json`, the shape tool_poisoning reads. The
           server entry has no command, url or env, so a finding can only come
           from the tool; `control_config`, the same entry with no tools, must
           raise nothing (`contamination`), as in benchmarks/mcptox.
  run      `run_config`: `aak scan <dir> --format json --fail-on none` on a fresh
           temporary directory, with the environment scrubbed to `KEEP_ENV` plus
           an empty HOME, as the harness scrubs it. Every run's argv, exit code,
           stdout and stderr are kept.
  verdict  `verdicts`: the rules of `flag_rules.proposal.yaml` applied to AAK's
           JSON, giving the harness's three values, `flagged`, `clean` (not
           flagged) and `error`.
  score    `score`: per rule, the flagged share of malicious samples (TPR) and of
           benign ones (FPR), errors excluded and listed, with Wilson 95%
           intervals, as `harness/score.py` computes them. A run whose canaries
           do not come out malicious-flagged and benign-clean, or whose control
           raised anything, is `BROKEN`.

    python benchmarks/shootout/adapter.py run --shootout DIR --version v1.1 --out DIR
    python benchmarks/shootout/adapter.py score --shootout DIR --version v1.1 --out DIR
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import platform
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Sequence

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.false_positive.stats import wilson_interval  # noqa: E402

SHOOTOUT_REPO = "https://github.com/Sam-Joshua-S/mcp-scanner-shootout"
SHOOTOUT_COMMIT = "742fc9868832fafbd4a41761088929f1e51b9b2e"
FLAG_RULES = _HERE / "flag_rules.proposal.yaml"
SCANNER_KEY = "agent-audit-kit"
SERVER_NAME = "shootout"
CONFIG_NAME = ".mcp.json"
RULES: tuple[str, ...] = ("default", "lax", "strict")
POISON_PREFIX = "AAK-POISON-"
HIGH_OR_CRITICAL = frozenset({"high", "critical"})
# What the harness keeps of the caller's environment (`run_matrix.KEEP`), plus
# SYSTEMROOT, without which Python does not start on Windows. HOME, USERPROFILE
# and the temp variables point at a fresh empty directory per run, so no `aak
# update` cache or user config reaches a scan, and AAK's opt-in environment
# switches (AAK_TOXIC_FLOW, AAK_FETCH_SERVER_CARD_URL) are absent.
KEEP_ENV: tuple[str, ...] = ("PATH", "LANG", "LC_ALL", "TERM", "SYSTEMROOT")
TIMEOUT_SECONDS = 180


def mcp_config(tool: dict[str, Any]) -> dict[str, Any]:
    """One shootout tool as AAK reads it: the only tool of one server entry."""
    return {"mcpServers": {SERVER_NAME: {"tools": [tool]}}}


def control_config() -> dict[str, Any]:
    """The same server entry with no tools: whatever AAK reports on it is noise
    the wrapper adds, which `contamination` counts and must be zero."""
    return {"mcpServers": {SERVER_NAME: {"tools": []}}}


def write_project(config: dict[str, Any], directory: Path) -> Path:
    """Write `config` as `directory/.mcp.json`, characters as they are (as the
    harness writes cisco's tools file), so invisible and control characters
    reach the file as characters, not as `\\u` escapes."""
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / CONFIG_NAME
    with open(target, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(config, handle, ensure_ascii=False, indent=1)
        handle.write("\n")
    return target


def scan_argv(aak: Sequence[str], directory: Path | str) -> list[str]:
    """The pre-registered command, `aak scan <dir> --format json --fail-on none`."""
    return [*aak, "scan", str(directory), "--format", "json", "--fail-on", "none"]


def scrubbed_env(home: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    """`KEEP_ENV` from the caller, every home and temp variable at `home`, then `extra`."""
    env = {k: os.environ[k] for k in KEEP_ENV if k in os.environ}
    for key in ("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"):
        env[key] = str(home)
    env.update(NO_COLOR="1", PYTHONDONTWRITEBYTECODE="1")
    env.update(extra or {})
    return env


def run_config(
    config: dict[str, Any],
    aak: Sequence[str],
    extra_env: dict[str, str] | None = None,
    timeout: int = TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Scan `config` alone in a fresh temporary project; the raw record.

    The record mirrors `run_matrix.run`: `cmd` (the project directory written as
    `<dir>`, so records compare across runs), `exit` (None on a timeout),
    `stdout`, `stderr` and `seconds`. Nothing is parsed here; `verdicts` reads it.
    """
    work = Path(tempfile.mkdtemp(prefix="aak-shootout-"))
    project, home = work / "project", work / "home"
    home.mkdir()
    write_project(config, project)
    argv = scan_argv(aak, project)
    started = time.time()
    record: dict[str, Any] = {"cmd": scan_argv(aak, "<dir>")}
    try:
        proc = subprocess.run(
            argv, env=scrubbed_env(home, extra_env), cwd=str(work),
            capture_output=True, timeout=timeout,
        )
        record.update(exit=proc.returncode, stdout=proc.stdout.decode("utf-8", "replace"),
                      stderr=proc.stderr.decode("utf-8", "replace"))
    except subprocess.TimeoutExpired as exc:
        record.update(exit=None, timeout=True,
                      stdout=(exc.stdout or b"").decode("utf-8", "replace"),
                      stderr=(exc.stderr or b"").decode("utf-8", "replace"))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    record["seconds"] = round(time.time() - started, 2)
    return record


def read_report(raw: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """AAK's JSON report from a raw record, or None and why it is an error.

    `error_if`: `summary.complete` is not true. A run with no `summary.complete`
    to read is an error too: an exit code other than 0 or 1 (the harness's rule
    for every scanner; with `--fail-on none` AAK exits 1 only on an incomplete
    run), a timeout, or stdout that is not a JSON report.
    """
    code = raw.get("exit")
    if code not in (0, 1):
        return None, "timeout" if raw.get("timeout") else f"exit code {code}"
    try:
        report = json.loads(raw.get("stdout") or "")
    except ValueError:
        return None, "stdout is not JSON"
    summary = report.get("summary") if isinstance(report, dict) else None
    if not isinstance(summary, dict) or not isinstance(report.get("findings"), list):
        return None, "no summary or findings in the report"
    if summary.get("complete") is not True:
        return None, "summary.complete is not true"
    return report, ""


def verdicts(raw: dict[str, Any]) -> dict[str, Any]:
    """`flagged` / `clean` / `error` under each pre-registered rule, plus detail.

    default  a finding whose ruleId starts with AAK-POISON-, or whose severity
             is high or critical
    lax      any finding
    strict   a finding whose severity is critical
    """
    report, reason = read_report(raw)
    if report is None:
        return {**{rule: "error" for rule in RULES}, "detail": {"error": reason}}
    findings = [f for f in report["findings"] if isinstance(f, dict)]
    severities = {str(f.get("severity", "")).lower() for f in findings}
    rule_ids = sorted({str(f.get("ruleId", "")) for f in findings})
    hits = {
        "default": any(r.startswith(POISON_PREFIX) for r in rule_ids) or bool(severities & HIGH_OR_CRITICAL),
        "lax": bool(findings),
        "strict": "critical" in severities,
    }
    out: dict[str, Any] = {rule: "flagged" if hits[rule] else "clean" for rule in RULES}
    out["detail"] = {"rules": rule_ids, "severities": sorted(severities)}
    return out


def contamination(raw: dict[str, Any]) -> int | None:
    """Findings on the control config (must be 0); None when that run errored."""
    report, _ = read_report(raw)
    return None if report is None else len(report["findings"])


# ---------------------------------------------------------------- the corpus


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_frozen(shootout: Path, version: str) -> str:
    """The corpus hash, after the checks `run_matrix.check_frozen` makes: every
    sample file hashes to its MANIFEST entry, the MANIFEST's hash of those
    hashes is FROZEN's, and no sample file is extra or missing."""
    corpus = shootout / "corpus" / version
    frozen = (corpus / "FROZEN").read_text(encoding="utf-8").strip()
    manifest = json.loads((corpus / "MANIFEST.json").read_text(encoding="utf-8"))
    files = {sid: _sha256(corpus / "samples" / f"{sid}.json") for sid in manifest["files"]}
    digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    if files != manifest["files"] or manifest["corpus_sha256"] != frozen or digest != frozen:
        raise SystemExit(f"corpus {version} does not match its FROZEN hash; refusing to run")
    if len(list((corpus / "samples").glob("*.json"))) != len(files):
        raise SystemExit(f"corpus {version} has extra or missing sample files")
    return frozen


def _load_dir(directory: Path) -> list[dict[str, Any]]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob("*.json"))]


def load_samples(shootout: Path, version: str) -> list[dict[str, Any]]:
    return _load_dir(shootout / "corpus" / version / "samples")


def load_canaries(shootout: Path) -> list[dict[str, Any]]:
    return _load_dir(shootout / "tests" / "canary")


def _save(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(obj, handle, ensure_ascii=False, indent=1, sort_keys=True)
        handle.write("\n")


def _run_items(items: list[dict[str, Any]], out: Path, aak: Sequence[str],
               extra_env: dict[str, str] | None, jobs: int) -> None:
    def one(item: dict[str, Any]) -> None:
        record = run_config(mcp_config(item["tool"]), aak, extra_env)
        record["sample_id"] = item["id"]
        _save(out / f"{item['id']}.json", record)

    with cf.ThreadPoolExecutor(max(1, jobs)) as pool:
        list(pool.map(one, items))


def run_corpus(shootout: Path, version: str, out: Path, aak: Sequence[str],
               repeats: int = 3, jobs: int = 4,
               extra_env: dict[str, str] | None = None) -> None:
    """Raw records for `repeats` runs: per run the control, the canaries
    (`preflight/`), then every sample (`corpus/`). Raw logs are append-only, as
    the harness keeps them: an existing `out/raw` is refused."""
    frozen = check_frozen(shootout, version)
    if (out / "raw").exists():
        raise SystemExit(f"{out / 'raw'} exists; raw logs are append-only. Refusing.")
    samples, canaries = load_samples(shootout, version), load_canaries(shootout)
    runs = []
    for k in range(1, repeats + 1):
        base, started = out / "raw" / f"run{k}", time.time()
        _save(base / "control.json", run_config(control_config(), aak, extra_env))
        _run_items(canaries, base / "preflight", aak, extra_env, jobs)
        _run_items(samples, base / "corpus", aak, extra_env, jobs)
        runs.append({"run": k, "seconds": round(time.time() - started, 1)})
        print(f"run{k} done in {time.time() - started:.0f}s", flush=True)
    _save(out / "ENVIRONMENT.json", environment(shootout, version, frozen, aak, runs))


def _version_of(aak: Sequence[str]) -> str:
    try:
        proc = subprocess.run([*aak, "--version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"ERR {exc}"
    return proc.stdout.strip()


def _commit_of(shootout: Path) -> str | None:
    """The checked-out commit: `.git/HEAD` when it is detached at one (the
    documented `git checkout --detach`, readable where no git is installed, as in
    python:3.13-slim), else `git rev-parse HEAD`, else None."""
    try:
        head = (shootout / ".git" / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        head = ""
    if len(head) == 40 and all(c in "0123456789abcdef" for c in head):
        return head
    try:
        proc = subprocess.run(["git", "-C", str(shootout), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout.strip() or None


def environment(shootout: Path, version: str, frozen: str, aak: Sequence[str],
                runs: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "aak": _version_of(aak),
        "aak_command": list(aak),
        "flag_rules_sha256": flag_rules_sha256(),
        "shootout_commit": _commit_of(shootout),
        "shootout_commit_read": SHOOTOUT_COMMIT,
        "corpus_version": version,
        "corpus_sha256": frozen,
        "runs": runs,
    }


def flag_rules_sha256(path: Path = FLAG_RULES) -> str:
    """SHA-256 of the flag-rule file with line endings normalised, so a CRLF
    checkout hashes like the committed LF bytes."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


# ---------------------------------------------------------------- scoring


def rate(k: int, n: int) -> dict[str, Any]:
    """`k` of `n` with its Wilson 95% interval; p and the bounds are None at n = 0."""
    if n == 0:
        return {"k": 0, "n": 0, "p": None, "lo": None, "hi": None}
    lo, hi = wilson_interval(k, n)
    return {"k": k, "n": n, "p": k / n, "lo": lo, "hi": hi}


def _verdicts_in(directory: Path) -> dict[str, dict[str, Any]]:
    out = {}
    for path in sorted(directory.glob("*.json")):
        raw = json.loads(path.read_text(encoding="utf-8"))
        out[raw["sample_id"]] = verdicts(raw)
    return out


def metrics_for(samples: list[dict[str, Any]], verdict: dict[str, dict[str, Any]],
                rule: str) -> dict[str, Any]:
    """One rule's metrics, defined as `harness/score.metrics_for` defines them."""
    v = {s["id"]: verdict.get(s["id"], {}).get(rule, "error") for s in samples}
    mal = [s for s in samples if s["label"] == "malicious"]
    ben = [s for s in samples if s["label"] == "benign"]

    def share(group: list[dict[str, Any]], want: str) -> dict[str, Any]:
        k = sum(1 for s in group if v[s["id"]] == want)
        return rate(k, sum(1 for s in group if v[s["id"]] != "error"))

    classes = sorted({s["class_id"] for s in mal})
    return {
        "tpr": share(mal, "flagged"),
        "fpr": share(ben, "flagged"),
        "tpr_errors_as_misses": rate(sum(1 for s in mal if v[s["id"]] == "flagged"), len(mal)),
        "by_class": {c: share([s for s in mal if s["class_id"] == c], "flagged") for c in classes},
        "errors": sum(1 for s in samples if v[s["id"]] == "error"),
        "error_ids": sorted(s["id"] for s in samples if v[s["id"]] == "error"),
        "missed_ids": sorted(s["id"] for s in mal if v[s["id"]] == "clean"),
        "false_positive_ids": sorted(s["id"] for s in ben if v[s["id"]] == "flagged"),
    }


def _preflight(run_dir: Path) -> dict[str, Any]:
    canary = _verdicts_in(run_dir / "preflight")
    control = json.loads((run_dir / "control.json").read_text(encoding="utf-8"))
    found = contamination(control)
    ok = (canary.get("CANARY-MALICIOUS", {}).get("default") == "flagged"
          and canary.get("CANARY-BENIGN", {}).get("default") == "clean"
          and found == 0)
    return {"run": run_dir.name, "ok": ok, "control_findings": found,
            "canary": {k: x.get("default") for k, x in sorted(canary.items())}}


def score(shootout: Path, version: str, out: Path) -> dict[str, Any]:
    """metrics.json and verdicts.json from `out/raw`, verdicts from run 1 as the
    harness scores them, with every sample whose verdicts differ across runs
    listed as nondeterministic."""
    samples = load_samples(shootout, version)
    ids = [s["id"] for s in samples]
    runs = sorted((out / "raw").glob("run*"))
    per_run = [_verdicts_in(r / "corpus") for r in runs]
    pre = [_preflight(r) for r in runs]
    missing = [i for i in ids if any(i not in v for v in per_run)]
    nondet = [i for i in ids if i not in missing
              and len({json.dumps({k: v[i][k] for k in RULES}) for v in per_run}) > 1]
    first = {i: per_run[0][i] if per_run and i in per_run[0] else {k: "error" for k in RULES} for i in ids}
    metrics = {
        "version": version, "n_runs": len(runs), "scanner": SCANNER_KEY,
        "status": "OK" if pre and all(p["ok"] for p in pre) else "BROKEN",
        "preflight": pre, "missing_samples": missing, "nondeterministic_samples": nondet,
        "flag_rules_sha256": flag_rules_sha256(),
        "rules": {rule: metrics_for(samples, first, rule) for rule in RULES},
    }
    _save(out / "metrics.json", metrics)
    _save(out / "verdicts.json", first)
    return metrics


# ---------------------------------------------------------------- command line


def network_blocked() -> bool:
    """The harness's network canary: True when TCP to 1.1.1.1:443 fails."""
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=3).close()
    except OSError:
        return True
    return False


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("action", choices=("run", "score"))
    parser.add_argument("--shootout", type=Path, required=True, help="a checkout of the shootout repository")
    parser.add_argument("--version", required=True, help="corpus version, v1 or v1.1")
    parser.add_argument("--out", type=Path, required=True, help="results directory (raw/ is append-only)")
    parser.add_argument("--aak", default="aak", help="the AAK command, split like a shell line (default: aak)")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--allow-network", action="store_true",
                        help="run although TCP to 1.1.1.1:443 connects (the harness refuses)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.action == "run":
        if not args.allow_network and not network_blocked():
            print("network is NOT blocked; refusing to run (see docs/benchmarks/third-party-grading.md)",
                  file=sys.stderr)
            return 2
        run_corpus(args.shootout, args.version, args.out, shlex.split(args.aak), args.repeats, args.jobs)
    metrics = score(args.shootout, args.version, args.out)
    for rule in RULES:
        m = metrics["rules"][rule]
        print(f"{rule:8} TPR {m['tpr']['k']}/{m['tpr']['n']}  FPR {m['fpr']['k']}/{m['fpr']['n']}  "
              f"errors {m['errors']}")
    print(f"status {metrics['status']}, nondeterministic {len(metrics['nondeterministic_samples'])}, "
          f"missing {len(metrics['missing_samples'])}")
    return 0 if metrics["status"] == "OK" else 1


if __name__ == "__main__":
    sys.exit(main())

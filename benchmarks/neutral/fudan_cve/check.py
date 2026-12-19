#!/usr/bin/env python3
"""Hold the Fudan CVE page and its results.json to each other (`make neutral-fudan-cve-check`).

This corpus has no run yet (RESULTS.md says why), so there is no `run.py` to
re-run and compare. What can drift is the record itself: a status or date
changed on one file and not the other, a CVE row edited on the page, or the
pre-registered analysis plan reworded after the fact. The check fails on each:

* the page's "**Status: <status>** (checked <date>)" line must be results.json's
  `status` and `checked_date`, and the History table must have a row for that
  date with that status;
* the CVE table must list results.json's `cves`, in order, field for field, and
  the sum the page states must be their sum, and the paper's server count the
  page states must be `source.affected_servers`;
* the plan section must hash (`benchmarks/adjudication.py` `section_sha256`) to
  `plan_sha256`;
* `summary_rows` must meet the schema in `scripts/gen_accuracy_page.py`, each
  row with the file's status;
* while the status is "waiting", the page states no rate (no percentage other
  than an interval's "95%") and the folder holds no `run.py`.

Callers: `make neutral-fudan-cve-check` and `tests/test_neutral_fudan_cve.py`,
which feeds it doctored copies.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks import adjudication as shared  # noqa: E402
from scripts.gen_accuracy_page import summary_rows  # noqa: E402

PAGE = HERE / "RESULTS.md"
RESULTS = HERE / "results.json"

_STATUS_RE = re.compile(r"^\*\*Status: (\w+)\*\* \(checked (\d{4}-\d{2}-\d{2})\)", re.MULTILINE)
_CVE_ROW_RE = re.compile(
    r"^\| (CVE-\d{4}-\d{4,}) \| (\d+) \| ([A-Za-z ]+?) \| ([A-Z]+) \| (\d+(?:\.\d+)?) \|$", re.MULTILINE)
_SUM_RE = re.compile(r"The per-CVE counts sum to (\d+)")
_SERVERS_RE = re.compile(r"the paper states (\d+) affected servers")
_HISTORY_ROW_RE = re.compile(r"^\| (\d{4}-\d{2}-\d{2}) \| (\w+) \|", re.MULTILINE)
#: A percentage on the page is a rate, except the confidence level of an interval.
_RATE_RE = re.compile(r"\d%")
_CONFIDENCE_RE = re.compile(r"\b95% (?:interval|CI|confidence)")


def plan_heading(results: dict[str, Any]) -> re.Pattern[str]:
    return re.compile(r"^## " + re.escape(str(results.get("plan_heading", ""))) + r"\s*$")


def problems(page: str, results: dict[str, Any], folder: Path = HERE) -> list[str]:
    """Every way the page and the results file disagree (empty when they agree)."""
    out: list[str] = []
    status, checked = results.get("status"), results.get("checked_date")
    m = _STATUS_RE.search(page)
    if m is None:
        out.append("RESULTS.md has no '**Status: <status>** (checked YYYY-MM-DD)' line")
    elif (m.group(1), m.group(2)) != (status, checked):
        out.append(f"RESULTS.md says {m.group(1)} (checked {m.group(2)}); results.json says {status} "
                   f"(checked {checked})")
    if (checked, status) not in set(_HISTORY_ROW_RE.findall(page)):
        out.append(f"the History table has no row for {checked} with status {status}")

    listed = [(c, int(n), r, s, float(v)) for c, n, r, s, v in _CVE_ROW_RE.findall(page)]
    recorded = [(c["cve"], c["affected_servers"], c["risk_type"], c["severity"], float(c["cvss"]))
                for c in results.get("cves") or []]
    if listed != recorded:
        out.append(f"the CVE table on RESULTS.md ({len(listed)} rows) is not results.json's cves "
                   f"({len(recorded)} rows), row for row")
    total = sum(r[1] for r in recorded)
    stated = _SUM_RE.search(page)
    if stated is None or int(stated.group(1)) != total:
        out.append(f"RESULTS.md must say 'The per-CVE counts sum to {total}'")
    servers = _SERVERS_RE.search(page)
    if servers is None or int(servers.group(1)) != (results.get("source") or {}).get("affected_servers"):
        out.append("RESULTS.md must state the paper's server count as results.json source.affected_servers")

    digest = shared.section_sha256(page, plan_heading(results))
    if digest is None:
        out.append(f"RESULTS.md has no '## {results.get('plan_heading')}' section")
    elif digest != results.get("plan_sha256"):
        out.append("the pre-registered analysis plan changed after its hash was recorded "
                   f"(now {digest[:12]}, recorded {str(results.get('plan_sha256'))[:12]})")

    try:
        rows = summary_rows(results, "results.json")
    except ValueError as exc:
        out.append(str(exc))
    else:
        out += [f"summary row {i} is {r['status']}, the file is {status}"
                for i, r in enumerate(rows) if r["status"] != status]
    if status == "waiting":
        if _RATE_RE.search(_CONFIDENCE_RE.sub("", page)):
            out.append("RESULTS.md shows a percentage while no run has been made")
        if (folder / "run.py").exists():
            out.append("run.py exists while the status is waiting: record the run")
    return out


def main() -> int:
    found = problems(PAGE.read_text(encoding="utf-8"), json.loads(RESULTS.read_text(encoding="utf-8")))
    if found:
        print("fudan_cve: RESULTS.md and results.json disagree:\n  " + "\n  ".join(found))
        return 1
    print("fudan_cve: RESULTS.md and results.json agree (status, date, CVE table, plan hash)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""The GitLab SAST report (`aak scan --format gitlab-sast`), schema 15.2.4.

GitLab reads SARIF only on Ultimate (`artifacts:reports:sarif`, from 19.2), but
reads a `gl-sast-report.json` filed as `artifacts:reports:sast` on every tier:
Free and Premium show its findings in the merge-request widget and the pipeline's
Security tab, Ultimate also in the vulnerability report.

GitLab validates a report against the schema version it names and accepts the
versions its own Gemfile pins, `gitlab-security_report_schemas 0.2.1.min15.0.0.max15.2.4`,
so this writes 15.2.4, the newest one it accepts as is.
tests/test_output_gitlab_sast.py validates the output against that schema,
vendored under `tests/fixtures/gitlab_sast/`, and fails on any key the schema
does not list, which keeps out the fields 15.0 removed (`category`, `message`,
`cve`, a vulnerability's own `scanner`). Bumping the version is `SCHEMA_VERSION`
and a re-vendored schema.

Each vulnerability's `id` is a UUID derived from the finding's path and its
SARIF `primaryLocationLineHash`, so it stays the same across runs while the
flagged line does, even when code above it moves; the path keeps two files
holding the same line apart, and a second finding of one rule on one line gets
its position in the report added. The first identifier, the one GitLab treats as
primary, is the AAK rule. Suppressed findings are left out: GitLab has its own dismissal, and a
waived finding must not reappear as new. A record of a run that did not finish
(a refused file, a scanner that stopped) is not a vulnerability either; it sets
`scan.status` to `failure` and is listed in `scan.messages`.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent_audit_kit import __version__
from agent_audit_kit.models import Finding, ScanResult, Severity
from agent_audit_kit.output._common import (
    advisory_hidden,
    help_uri,
    is_incomplete_record,
    location,
    partial_fingerprint,
    reported,
    rule_title,
)
from agent_audit_kit.sarif.fingerprints import LineCache

__all__ = ["SCHEMA_URL", "SCHEMA_VERSION", "SEVERITY_NAMES", "format_results", "vulnerability_id"]

#: The security-report schema version the report names.
SCHEMA_VERSION = "15.2.4"

#: Where that schema is published (the report's optional `schema` key).
SCHEMA_URL = (
    "https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/"
    f"v{SCHEMA_VERSION}/dist/sast-report-format.json"
)

#: AAK severity to the schema's `severity` values.
SEVERITY_NAMES: dict[Severity, str] = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFO: "Info",
}

_TOOL = {
    "id": "agent-audit-kit",
    "name": "AgentAuditKit",
    "version": __version__,
    "vendor": {"name": "AgentAuditKit"},
    "url": "https://github.com/sattyamjjain/agent-audit-kit",
}

# The schema's limits on the two capped strings.
_NAME_MAX = 255
_SOLUTION_MAX = 7000
_DESCRIPTION_MAX = 1_048_576


def vulnerability_id(file_path: str, fingerprint: str, repeat: int = 0) -> str:
    """The stable `id` of the finding at `file_path` whose SARIF line hash is
    `fingerprint`; `repeat` counts the earlier findings with the same two."""
    name = f"aak:{file_path}:{fingerprint}" + (f":{repeat}" if repeat else "")
    return str(uuid.uuid5(uuid.NAMESPACE_URL, name))


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _time(value: datetime | None) -> str:
    return (value or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _vulnerability(finding: Finding, vuln_id: str) -> dict[str, Any]:
    page = help_uri(finding.rule_id)
    primary: dict[str, Any] = {"type": "agent_audit_kit_rule", "name": finding.rule_id, "value": finding.rule_id}
    if page:
        primary["url"] = page
    identifiers = [primary] + [
        {"type": "cve", "name": cve, "value": cve, "url": f"https://nvd.nist.gov/vuln/detail/{cve}"}
        for cve in finding.cve_references
        if cve.upper().startswith("CVE-")
    ]
    description = finding.description
    if finding.evidence:
        description += f"\n\nEvidence: {finding.evidence}"
    vuln: dict[str, Any] = {
        "id": vuln_id,
        "name": _cut(rule_title(finding), _NAME_MAX),
        "description": _cut(description, _DESCRIPTION_MAX),
        "severity": SEVERITY_NAMES[finding.severity],
        "identifiers": identifiers,
        "location": {"file": finding.file_path},
    }
    if finding.remediation:
        vuln["solution"] = _cut(finding.remediation, _SOLUTION_MAX)
    if finding.line_number:
        vuln["location"]["start_line"] = finding.line_number
    if page:
        vuln["links"] = [{"url": page}]
    return vuln


def _messages(result: ScanResult, records: list[Finding]) -> list[dict[str, str]]:
    from agent_audit_kit.malicious_feed import stale_feed_warnings
    from agent_audit_kit.output.notices import advisory_hidden_line, policy_line

    messages = [
        {"level": "warn", "value": f"{f.rule_id} {location(f)}: {f.evidence or 'did not finish'}"}
        for f in records
    ]
    messages += [{"level": "warn", "value": line} for line in stale_feed_warnings(result.data_feeds)]
    hidden = advisory_hidden(result)
    if hidden:
        messages.append({"level": "info", "value": advisory_hidden_line(hidden)})
    if result.policy:
        messages.append({"level": "info", "value": policy_line(result.policy)})
    if result.suppressed:
        count = len(result.suppressed)
        messages.append({
            "level": "info",
            "value": f"{count} {'finding' if count == 1 else 'findings'} suppressed by a waiver, a comment or the "
                     "baseline, not in this report",
        })
    return messages


def sast_report(
    result: ScanResult,
    min_severity: Severity = Severity.LOW,
    *,
    project_root: Path | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    line_cache: LineCache | None = None,
) -> dict[str, Any]:
    """The report for `result`, ready for `json.dumps`.

    Args:
        result: The scan.
        min_severity: Findings below it are left out.
        project_root: Where each finding's line is read for its fingerprint.
        start: When the scan started; now when None.
        end: When it finished; now when None.
        line_cache: The run's `LineCache`; one is made from `project_root`
            when None.
    """
    cache = line_cache if line_cache is not None else LineCache(project_root)
    listed = reported(result, min_severity)
    records = [f for f in listed if is_incomplete_record(f)]
    scan: dict[str, Any] = {
        "analyzer": dict(_TOOL),
        "scanner": dict(_TOOL),
        "type": "sast",
        "start_time": _time(start),
        "end_time": _time(end),
        "status": "failure" if result.incomplete else "success",
    }
    messages = _messages(result, records)
    if messages:
        scan["messages"] = messages
    vulnerabilities: list[dict[str, Any]] = []
    seen: dict[tuple[str, str], int] = {}
    for finding in listed:
        if is_incomplete_record(finding):
            continue
        key = (finding.file_path, partial_fingerprint(finding, cache))
        repeat = seen.get(key, 0)
        seen[key] = repeat + 1
        vulnerabilities.append(_vulnerability(finding, vulnerability_id(*key, repeat)))
    return {
        "version": SCHEMA_VERSION,
        "schema": SCHEMA_URL,
        "scan": scan,
        "vulnerabilities": vulnerabilities,
    }


def format_results(
    result: ScanResult,
    min_severity: Severity = Severity.LOW,
    *,
    project_root: Path | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    line_cache: LineCache | None = None,
) -> str:
    """`sast_report` as JSON text."""
    return json.dumps(
        sast_report(result, min_severity, project_root=project_root, start=start, end=end, line_cache=line_cache),
        indent=2,
    )

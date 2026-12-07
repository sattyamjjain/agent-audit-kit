"""The JUnit XML report (`aak scan --format junit`), for a CI system's test tab.

Jenkins' `junit` step, GitLab's merge-request test summary (`artifacts:reports:junit`),
Azure Pipelines' Tests tab and CircleCI's `store_test_results` read JUnit XML, and
none of them reads SARIF. The document is one `<testsuites>` holding one
`<testsuite name="agent-audit-kit">`:

- a `scan completed` test case, always, because Jenkins fails a build on a report
  with no test cases, so a clean run must still have one. When the scan did not
  finish (a scanner stopped, a file was refused, `--llm-scan` or `--live` left
  something out) it carries `<error type="incomplete">` naming what;
- with `--fail-on-stale-feed`, a `data feeds current` case, with
  `<error type="stale-feed">` when a feed is stale;
- one case per reported finding, `classname` its rule id and `name` its
  `path:line`. It fails (`<failure type="SEVERITY">`) exactly when `aak scan`'s
  gate would fail on it: at or above `--fail-on` and from a rule that gates.
  Otherwise it passes, with the same text in `<system-out>`, which says "reported,
  not gating" for a rule `rules/gating.py` holds. `--fail-on none` fails none;
- one `<skipped>` case per suppressed finding at or above the floor, saying what
  accepted it.

The structure follows the Jenkins xUnit plugin's `junit-10.xsd`, which
tests/test_output_junit.py validates against, plus the `file` and `line`
attributes on a test case that GitLab and CircleCI read and Jenkins ignores.
Every text goes through `xml.sax.saxutils` after `_common.strip_xml_illegal`, so
evidence from the scanned repository cannot break the file.
"""

from __future__ import annotations

from datetime import datetime, timezone
from xml.sax.saxutils import escape, quoteattr

from agent_audit_kit import __version__
from agent_audit_kit.malicious_feed import stale_feed_notices
from agent_audit_kit.models import Finding, ScanResult, Severity
from agent_audit_kit.output._common import (
    advisory_hidden,
    fails_gate,
    help_uri,
    is_incomplete_record,
    location,
    reported,
    rule_title,
    strip_xml_illegal,
    suppressed_shown,
    suppression_reason,
)

__all__ = ["SUITE_NAME", "format_results"]

#: The `name` of the `<testsuites>` and `<testsuite>` elements and the
#: `classname` of the run's own test cases.
SUITE_NAME = "agent-audit-kit"


def _attr(value: object) -> str:
    return quoteattr(strip_xml_illegal(str(value)))


def _text(value: str) -> str:
    return escape(strip_xml_illegal(value))


def _body(finding: Finding) -> str:
    """Evidence, fix and rule page: the text a failure or a passing case carries."""
    lines = [
        f"{finding.rule_id} [{finding.severity.value.upper()}] {rule_title(finding)}",
        f"Location: {location(finding)}",
    ]
    if finding.evidence:
        lines.append(f"Evidence: {finding.evidence}")
    if finding.remediation:
        lines.append(f"Fix: {finding.remediation}")
    page = help_uri(finding.rule_id)
    if page:
        lines.append(f"Rule page: {page}")
    return "\n".join(lines)


def _finding_case(finding: Finding, fail_on: str) -> tuple[str, bool]:
    """One finding's `<testcase>`, and whether it fails."""
    head = (
        f'    <testcase classname={_attr(finding.rule_id)} name={_attr(location(finding))} '
        f'file={_attr(finding.file_path)}'
        + (f" line={_attr(finding.line_number)}" if finding.line_number else "")
        + ' time="0">'
    )
    if fails_gate(finding, fail_on):
        child = (
            f"      <failure type={_attr(finding.severity.value)} message={_attr(rule_title(finding))}>"
            f"{_text(_body(finding))}</failure>"
        )
        return f"{head}\n{child}\n    </testcase>", True
    note = _pass_note(finding, fail_on)
    child = f"      <system-out>{_text(_body(finding) + note)}</system-out>"
    return f"{head}\n{child}\n    </testcase>", False


def _pass_note(finding: Finding, fail_on: str) -> str:
    from agent_audit_kit.rules.gating import gates_build, reason

    if not gates_build(finding.rule_id):
        return f"\nReported, not gating: {reason(finding.rule_id)}."
    if fail_on == "none":
        return "\nPasses: --fail-on none fails no finding."
    return f"\nPasses: below --fail-on {fail_on}."


def _suppressed_case(finding: Finding) -> str:
    why = suppression_reason(finding.suppression) if finding.suppression is not None else "suppressed"
    return (
        f"    <testcase classname={_attr(finding.rule_id)} name={_attr(location(finding))} "
        f"file={_attr(finding.file_path)}"
        + (f" line={_attr(finding.line_number)}" if finding.line_number else "")
        + ' time="0">\n'
        f"      <skipped message={_attr(why)}/>\n"
        "    </testcase>"
    )


def _summary_case(result: ScanResult, seconds: str) -> tuple[str, bool]:
    head = f'    <testcase classname="{SUITE_NAME}" name="scan completed" time="{seconds}"'
    if not result.incomplete:
        return head + "/>", False
    records = [f for f in result.findings if is_incomplete_record(f)]
    scanners = result.failed_scanners
    message = (
        f"{len(records)} part(s) of the scan did not finish"
        + (f" (scanners: {', '.join(scanners)})" if scanners else "")
        + "; the rules they own may be missing findings, so this is not a clean result"
    )
    body = "\n".join(f"{f.rule_id} {location(f)}: {f.evidence}" for f in records)
    return (
        f'{head}>\n      <error type="incomplete" message={_attr(message)}>{_text(body)}</error>\n    </testcase>',
        True,
    )


def _feed_case(result: ScanResult) -> tuple[str, bool]:
    head = f'    <testcase classname="{SUITE_NAME}" name="data feeds current" time="0"'
    stale = stale_feed_notices(result.data_feeds)
    if not stale:
        return head + "/>", False
    message = f"{len(stale)} feed(s) stale; --fail-on-stale-feed exits 2. Run `agent-audit-kit update`."
    body = "\n".join(text for _, text in stale)
    return (
        f'{head}>\n      <error type="stale-feed" message={_attr(message)}>{_text(body)}</error>\n    </testcase>',
        True,
    )


def _properties(result: ScanResult, min_severity: Severity, fail_on: str) -> list[str]:
    props = [("aak.version", __version__), ("aak.fail_on", fail_on), ("aak.min_severity", min_severity.value)]
    for key, _text_line in stale_feed_notices(result.data_feeds):
        props.append((f"aak.feed.{key}.ageDays", result.data_feeds[key].get("ageDays", "unknown")))
    hidden = advisory_hidden(result)
    if hidden:
        props.append(("aak.advisory_hidden", str(hidden)))
    # The org policy in force (`ScanResult.policy`): its name, source, SHA-256, and
    # how many settings its floor changed and findings an override changed.
    for key, value in (result.policy or {}).items():
        props.append((f"aak.policy.{key}", value))
    return [f"      <property name={_attr(name)} value={_attr(value)}/>" for name, value in props]


def format_results(
    result: ScanResult,
    min_severity: Severity = Severity.LOW,
    *,
    fail_on: str = "none",
    started: datetime | None = None,
    fail_on_stale_feed: bool = False,
) -> str:
    """`result` as a JUnit XML document.

    Args:
        result: The scan.
        min_severity: Findings below it get no test case.
        fail_on: The `--fail-on` threshold; a finding fails only when the gate
            would fail on it.
        started: The scan's start, for `timestamp`; now when None.
        fail_on_stale_feed: Add the `data feeds current` case.
    """
    when = (started or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    seconds = f"{max(result.scan_duration_ms, 0.0) / 1000:.3f}"
    cases: list[str] = []
    failures = errors = skipped = 0

    case, errored = _summary_case(result, seconds)
    cases.append(case)
    errors += errored
    if fail_on_stale_feed:
        case, errored = _feed_case(result)
        cases.append(case)
        errors += errored
    for finding in reported(result, min_severity):
        if is_incomplete_record(finding):
            continue  # listed in the `scan completed` case's error
        case, failed = _finding_case(finding, fail_on)
        cases.append(case)
        failures += failed
    for finding in suppressed_shown(result, min_severity):
        cases.append(_suppressed_case(finding))
        skipped += 1

    counts = f'tests="{len(cases)}" failures="{failures}" errors="{errors}"'
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuites name="{SUITE_NAME}" {counts} time="{seconds}">',
        f'  <testsuite name="{SUITE_NAME}" {counts} skipped="{skipped}" time="{seconds}" timestamp="{when}">',
        "    <properties>",
        *_properties(result, min_severity, fail_on),
        "    </properties>",
        *cases,
        "  </testsuite>",
        "</testsuites>",
    ]
    return "\n".join(lines) + "\n"

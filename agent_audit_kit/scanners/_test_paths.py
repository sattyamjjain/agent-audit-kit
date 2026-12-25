"""Secret and personal-data findings in a test or fixture file, one level lower.

A test file holds credentials and personal numbers on purpose: a redaction test
needs a token to redact, a validator test an Aadhaar number to validate. Reported
at the rule's own severity, each one is a CRITICAL or HIGH that fails the build of
a project whose shipped code holds none. On 16 vendor MCP server repositories, 48 of
the 51 CRITICAL AAK-SECRET-* and AAK-INDIA-PII-* findings 0.7.16 reported, and 67 of
the 110 HIGH ones, sat in test or fixture files (25 Dec 2026). A value in a test file
can still be a real key someone pasted, so these findings are not dropped: they are
reported one level lower (CRITICAL as HIGH, HIGH as MEDIUM, MEDIUM as LOW, LOW as
INFO), and the evidence says why. AAK-SECRET-006 and -011 read only files at the
project's root, so they are not in `TEST_PATH_RULES`.

The engine calls `lower_in_tests` once, on the assembled findings, after the
stand-down passes: they compare severities and match evidence text, so each one
decides on the finding as its rule reports it, wherever the file sits.
`verification.verify_findings` (`--verify-secrets`) runs later still: a key the
provider confirms live is reported CRITICAL, and it takes the note out again.

A test or fixture file is what AAK already calls one: a path
`_http_routes.TEST_FILE_RE` matches (test folders, Go `_test.go`, Python
`test_*.py`, `*_test.py` and `conftest.py`, mocks and fakes), a JavaScript or
TypeScript file named `*.test.*` or `*.spec.*` (as `mcp_schema_ref_fetch` and
`mcp_server_results` read them), or a file under a `fixture` or `fixtures` folder
(as `pq_certs._not_deployed` reads it). Only a path relative to the project is read:
a user's or a machine-wide file, which a scan names by its whole path, keeps its
severity.
"""

from __future__ import annotations

import dataclasses
import re

from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import TEST_PATH_RULES
from agent_audit_kit.scanners._http_routes import TEST_FILE_RE

# `.test.ts`, `.spec.mjs`, `.test.jsx`: the JavaScript test runners' file names.
_JS_TEST_NAME_RE = re.compile(r"\.(?:test|spec)\.[cm]?[jt]sx?$", re.IGNORECASE)
_FIXTURE_DIR_RE = re.compile(r"(?:^|/)(?:__)?fixtures?(?:__)?/", re.IGNORECASE)
# A whole path: POSIX or `~`-rooted, a Windows drive, or a `<scanner>` placeholder.
_NOT_RELATIVE_RE = re.compile(r"[/~<]|[A-Za-z]:/")

_ONE_LOWER = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.INFO,
    Severity.INFO: Severity.INFO,
}

#: What a lowered finding's evidence ends with. No colon in it: the redactor masks
#: `name: value` shapes, and `--verify-secrets` reads the first `: <prefix>...`.
TEST_PATH_NOTE = " [test or fixture file, reported one level below the rule's severity]"


def is_test_path(path: str) -> bool:
    """Whether a POSIX path relative to the project is a test or fixture file."""
    if not path or _NOT_RELATIVE_RE.match(path):
        return False
    name = path.rsplit("/", 1)[-1]
    return bool(TEST_FILE_RE.search(path) or _JS_TEST_NAME_RE.search(name) or _FIXTURE_DIR_RE.search(path))


def lower_in_tests(findings: list[Finding]) -> list[Finding]:
    """Each finding of a `TEST_PATH_RULES` rule on a test or fixture path one level
    lower, its evidence ending with `TEST_PATH_NOTE`; every other finding as it was,
    in the same order."""
    out: list[Finding] = []
    for finding in findings:
        if finding.rule_id in TEST_PATH_RULES and is_test_path(finding.file_path or ""):
            finding = dataclasses.replace(
                finding,
                severity=_ONE_LOWER[finding.severity],
                evidence=finding.evidence + TEST_PATH_NOTE,
            )
        out.append(finding)
    return out

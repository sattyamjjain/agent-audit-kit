"""The ``bitbucket-insights`` command: post a SARIF report to Bitbucket Code Insights.

Bitbucket shows a commit's security findings in a pull request through Code
Insights, a report with up to 1,000 annotations. Atlassian ships no SARIF
uploader for it, and a third-party pipe is a dependency a security tool should
not ask for, so this command reads the SARIF file `aak scan` wrote and posts it.
It reads that file rather than scanning again, so the report holds exactly what
the scan's gate judged.

What it sends, and where (docs/bitbucket-pipelines.md, and the row in
scripts/network_surfaces.py that docs/trust/data-handling.md prints):

- only to `api.bitbucket.org`, over HTTPS on port 443, with the certificate and
  host name checked, connecting directly (no proxy) and following no redirect;
- the token in `AAK_BITBUCKET_TOKEN`, as a bearer token, in that request alone,
  never printed: an error prints the status and the first bytes of the answer
  with the token and anything credential-shaped masked;
- `DELETE` the report (clearing the previous run's annotations), `PUT` it, then
  `POST` the annotations, 100 per request, at most 1,000 in severity order. At
  most 12 requests, each with a 10-second timeout.

The workspace, repository and commit come from the variables Bitbucket Pipelines
sets (`BITBUCKET_WORKSPACE`, `BITBUCKET_REPO_SLUG`, `BITBUCKET_COMMIT`);
outside Pipelines a missing one exits 2 naming it. `--dry-run` prints the
requests and opens no connection, and needs no token.

Exit codes: 0 when every request succeeded (or `--dry-run`), 2 on a usage error,
an unreadable SARIF file or any failed request. It never exits 1: the scan's exit
code is the gate, and `--fail-on` only sets the report's PASSED or FAILED.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import ssl
import sys
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import quote, unquote

import click

from agent_audit_kit import __version__
from agent_audit_kit.commands._common import DEFAULT_FAIL_ON, EXIT_ERROR, FAIL_ON_CHOICES

__all__ = ["API_HOST", "bitbucket_insights_cmd", "build_requests"]

API_HOST = "api.bitbucket.org"
API_PORT = 443
#: Seconds each request may take, connect included.
TIMEOUT_SECONDS = 10.0
#: The largest SARIF file read; a larger one exits 2 unread.
MAX_SARIF_BYTES = 32 * 1024 * 1024
#: How much of an answer is read, to print on an error.
MAX_RESPONSE_BYTES = 64 * 1024
#: Bitbucket keeps at most 1,000 annotations per report and takes 100 per request.
MAX_ANNOTATIONS = 1000
BATCH_SIZE = 100
#: Bitbucket documents no length limits; these keep each request bounded.
SUMMARY_CHARS = 450
DETAILS_CHARS = 2000
TOKEN_ENV = "AAK_BITBUCKET_TOKEN"
#: The variables Bitbucket Pipelines sets, in the order the request path uses them.
CONTEXT_ENV = ("BITBUCKET_WORKSPACE", "BITBUCKET_REPO_SLUG", "BITBUCKET_COMMIT")
DOCS_PAGE = "https://sattyamjjain.github.io/agent-audit-kit/docs/bitbucket-pipelines/"

_SLUG_RE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9._-]{0,127}|\{[0-9A-Fa-f-]{36}\})$")
_COMMIT_RE = re.compile(r"^[0-9A-Fa-f]{7,64}$")
_REPORT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z.+-]{0,31}$")
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_LEVEL_SEVERITY = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "INFO"}


class InsightsError(Exception):
    """A reason to stop with exit 2, already worded for the user."""


class Request(NamedTuple):
    """One request to the Code Insights API."""

    method: str
    path: str
    body: Any


def _score_severity() -> dict[str, str]:
    from agent_audit_kit.output.sarif import SEVERITY_TO_SCORE

    return {score: severity.value.upper() for severity, score in SEVERITY_TO_SCORE.items()}


def read_sarif(sarif_path: Path) -> dict[str, Any]:
    """The SARIF document at `sarif_path`, read with a size cap.

    Raises:
        InsightsError: missing, larger than `MAX_SARIF_BYTES`, or not a SARIF log.
    """
    try:
        with sarif_path.open("rb") as fh:
            raw = fh.read(MAX_SARIF_BYTES + 1)
    except OSError as exc:
        raise InsightsError(f"cannot read {sarif_path}: {exc.strerror or exc}") from None
    if len(raw) > MAX_SARIF_BYTES:
        raise InsightsError(f"{sarif_path} is larger than {MAX_SARIF_BYTES // (1024 * 1024)} MiB")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise InsightsError(f"{sarif_path} is not JSON") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise InsightsError(f"{sarif_path} is not a SARIF log (no `runs` list)")
    return doc


def _mapping(node: dict[str, Any], key: str) -> dict[str, Any]:
    """`node[key]` when it is a mapping, else an empty one (the SARIF file may be anything)."""
    value = node.get(key)
    return value if isinstance(value, dict) else {}


def _severity(result: dict[str, Any], scores: dict[str, str]) -> str:
    by_score = scores.get(str(_mapping(result, "properties").get("security-severity", "")))
    return by_score or _LEVEL_SEVERITY.get(str(result.get("level", "warning")), "MEDIUM")


def _suppressed(result: dict[str, Any]) -> bool:
    """An accepted suppression keeps a result out; a rejected one (an expired waiver) does not."""
    entries = result.get("suppressions")
    if not isinstance(entries, list):
        return False
    return any(isinstance(s, dict) and s.get("status", "accepted") == "accepted" for s in entries)


def _location(result: dict[str, Any]) -> tuple[str, int]:
    """The repository-relative path and line of a result; ("", 0) when it has none."""
    locations = result.get("locations")
    first = locations[0] if isinstance(locations, list) and locations else None
    physical = first.get("physicalLocation") if isinstance(first, dict) else None
    if not isinstance(physical, dict):
        return "", 0
    artifact = physical.get("artifactLocation")
    uri = str(artifact.get("uri", "")) if isinstance(artifact, dict) else ""
    if not uri or ":" in uri.split("/", 1)[0] or uri.startswith("/"):
        return "", 0  # a file: URI (a user's own config) is no path in the repository
    region = physical.get("region")
    line = region.get("startLine") if isinstance(region, dict) else None
    return unquote(uri).removeprefix("./"), line if isinstance(line, int) and line >= 1 else 0


def _text(value: Any) -> str:
    return value.get("text", "") if isinstance(value, dict) and isinstance(value.get("text"), str) else ""


def _driver(run: dict[str, Any]) -> dict[str, Any]:
    return _mapping(_mapping(run, "tool"), "driver")


def _rules(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rules = _driver(run).get("rules")
    return {str(r.get("id")): r for r in rules or [] if isinstance(r, dict) and r.get("id")}


class OpenResult(NamedTuple):
    """One open SARIF result, as an annotation needs it."""

    severity: str
    rule_id: str
    path: str
    line: int
    title: str
    details: str
    link: str
    #: Stable across runs for the same rule on the same line content; the
    #: annotation's external_id is built from it.
    identity: str


def _identity(rule_id: str, anchor: str) -> str:
    """32 hex characters naming one result: its rule and its SARIF line hash (or location)."""
    return hashlib.sha256(f"{rule_id}\0{anchor}".encode()).hexdigest()[:32]


def _finding(result: dict[str, Any], rules: dict[str, dict[str, Any]], scores: dict[str, str]) -> OpenResult:
    from agent_audit_kit.redaction import redact_evidence

    rule_id = str(result.get("ruleId") or "unknown")
    rule = rules.get(rule_id, {})
    path, line = _location(result)
    remediation = _mapping(result, "properties").get("remediation")
    details = _text(result.get("message"))
    if isinstance(remediation, str) and remediation:
        details += f"\n\nFix: {remediation}"
    link = str(rule.get("helpUri") or "")
    anchor = str(_mapping(result, "partialFingerprints").get("primaryLocationLineHash") or f"{path}:{line}:{details}")
    return OpenResult(
        severity=_severity(result, scores), rule_id=rule_id, path=path, line=line,
        title=_text(rule.get("shortDescription")) or rule_id,
        details=redact_evidence(details), link=link if link.startswith("https://") else "",
        identity=_identity(rule_id, anchor),
    )


def collect(doc: dict[str, Any]) -> tuple[list[OpenResult], int, bool, str]:
    """(open findings in severity order, suppressed count, scan complete, scanner version)."""
    scores = _score_severity()
    found: list[OpenResult] = []
    suppressed = 0
    complete = True
    version = __version__
    for run in doc["runs"]:
        if not isinstance(run, dict):
            continue
        rules = _rules(run)
        driver_version = str(_driver(run).get("version", ""))
        if _VERSION_RE.match(driver_version):
            version = driver_version
        for invocation in run.get("invocations") or []:
            if isinstance(invocation, dict) and invocation.get("executionSuccessful") is False:
                complete = False
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            if _suppressed(result):
                suppressed += 1
            else:
                found.append(_finding(result, rules, scores))
    found.sort(key=lambda f: (_SEVERITIES.index(f.severity), f.path, f.line, f.rule_id, f.identity))
    return found, suppressed, complete, version


def _fails(finding: OpenResult, fail_on: str) -> bool:
    from agent_audit_kit.rules.gating import gates_build

    if fail_on == "none":
        return False
    return _SEVERITIES.index(finding.severity) <= _SEVERITIES.index(fail_on.upper()) and gates_build(finding.rule_id)


def _report_body(found: list[OpenResult], suppressed: int, complete: bool, version: str, fail_on: str) -> dict[str, Any]:
    counts = {s: sum(1 for f in found if f.severity == s) for s in _SEVERITIES}
    shown = ", ".join(f"{counts[s]} {s.lower()}" for s in _SEVERITIES)
    details = f"{len(found)} open findings ({shown}); {suppressed} suppressed."
    if len(found) > MAX_ANNOTATIONS:
        details += f" Annotations show the first {MAX_ANNOTATIONS:,} by severity; the SARIF file holds all of them."
    if not complete:
        details += " The scan did not complete, so some files or rules were not judged."
    data: list[dict[str, Any]] = [{"title": s.title(), "type": "NUMBER", "value": counts[s]} for s in _SEVERITIES]
    data += [
        {"title": "Suppressed", "type": "NUMBER", "value": suppressed},
        {"title": "Scan complete", "type": "BOOLEAN", "value": complete},
        {"title": "Fails on", "type": "TEXT", "value": fail_on},
    ]
    return {
        "title": "AgentAuditKit",
        "details": details,
        "report_type": "SECURITY",
        "reporter": f"agent-audit-kit {version}",
        "result": "FAILED" if any(_fails(f, fail_on) for f in found) else "PASSED",
        "link": DOCS_PAGE,
        "data": data,
    }


def _annotations(found: list[OpenResult]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: dict[str, int] = {}
    for finding in found[:MAX_ANNOTATIONS]:
        seen[finding.identity] = seen.get(finding.identity, 0) + 1
        suffix = f"-{seen[finding.identity]}" if seen[finding.identity] > 1 else ""
        item: dict[str, Any] = {
            "external_id": f"aak-{finding.identity}{suffix}",
            "annotation_type": "VULNERABILITY",
            "summary": f"{finding.rule_id} {finding.title}"[:SUMMARY_CHARS],
            "details": finding.details[:DETAILS_CHARS],
            "severity": "LOW" if finding.severity == "INFO" else finding.severity,
            "result": "FAILED",
        }
        if finding.path:
            item["path"] = finding.path
        if finding.line:
            item["line"] = finding.line
        if finding.link:
            item["link"] = finding.link
        out.append(item)
    return out


def context_from_env() -> tuple[str, str, str]:
    """(workspace, repository slug, commit) from the Pipelines variables.

    Raises:
        InsightsError: one is unset, or is not the shape Bitbucket gives it.
    """
    values = [os.environ.get(name, "").strip() for name in CONTEXT_ENV]
    missing = [name for name, value in zip(CONTEXT_ENV, values) if not value]
    if missing:
        raise InsightsError(
            f"{', '.join(missing)} not set; Bitbucket Pipelines sets them, so run this in a pipeline step"
        )
    workspace, slug, commit = values
    for name, value, pattern in zip(CONTEXT_ENV, values, (_SLUG_RE, _SLUG_RE, _COMMIT_RE)):
        if not pattern.match(value):
            raise InsightsError(f"{name} is not a Bitbucket {name.split('_')[-1].lower()}: {value[:80]!r}")
    return workspace, slug, commit


def build_requests(
    doc: dict[str, Any], workspace: str, slug: str, commit: str, report_id: str, fail_on: str,
) -> list[Request]:
    """The DELETE, PUT and POST requests that replace the commit's report with this SARIF's findings."""
    found, suppressed, complete, version = collect(doc)
    report = (
        f"/2.0/repositories/{quote(workspace, safe='{}')}/{quote(slug, safe='{}')}"
        f"/commit/{commit}/reports/{quote(report_id, safe='')}"
    )
    requests = [
        Request("DELETE", report, None),
        Request("PUT", report, _report_body(found, suppressed, complete, version, fail_on)),
    ]
    annotations = _annotations(found)
    for start in range(0, len(annotations), BATCH_SIZE):
        requests.append(Request("POST", f"{report}/annotations", annotations[start:start + BATCH_SIZE]))
    return requests


def _connection() -> http.client.HTTPSConnection:
    """A connection to the one host this command talks to: HTTPS, verified, direct."""
    context = ssl.create_default_context()
    return http.client.HTTPSConnection(API_HOST, API_PORT, timeout=TIMEOUT_SECONDS, context=context)


def _masked(text: str, token: str) -> str:
    from agent_audit_kit.redaction import redact_evidence

    if token:
        text = text.replace(token, "***")
    return redact_evidence(text)


def send(request: Request, token: str) -> tuple[int, str]:
    """Send one request; (status, the start of the answer with any credential masked).

    Raises:
        InsightsError: the connection failed or timed out.
    """
    headers = {
        "Accept": "application/json",
        "User-Agent": f"agent-audit-kit/{__version__}",
        "Authorization": "Bearer " + token,
    }
    body = None
    if request.body is not None:
        body = json.dumps(request.body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    conn = _connection()
    try:
        conn.request(request.method, request.path, body=body, headers=headers)
        response = conn.getresponse()
        answer = response.read(MAX_RESPONSE_BYTES).decode("utf-8", "replace")
        return response.status, _masked(answer, token)[:300]
    except (OSError, http.client.HTTPException) as exc:
        reason = _masked(f"{type(exc).__name__}: {exc}", token)
        raise InsightsError(f"could not reach {API_HOST}: {reason}") from None
    finally:
        conn.close()


def _ok(request: Request, status: int) -> bool:
    if request.method == "DELETE":
        return status in (200, 204, 404)  # 404: no report from an earlier run
    return 200 <= status < 300


def _post_all(requests: list[Request], token: str) -> None:
    for request in requests:
        status, answer = send(request, token)
        if not _ok(request, status):
            what = "annotations" if request.path.endswith("/annotations") else "report"
            raise InsightsError(
                f"Bitbucket answered {status} to {request.method} {what}" + (f": {answer}" if answer else "")
            )


@click.command("bitbucket-insights")
@click.argument("sarif", type=click.Path(dir_okay=False))
@click.option("--report-id", default="agent-audit-kit", show_default=True,
              help="The Code Insights report id; a second id keeps a second report on the same commit.")
@click.option("--fail-on", type=click.Choice(FAIL_ON_CHOICES), default=DEFAULT_FAIL_ON, show_default=True,
              help="The report reads FAILED when an open finding is at or above this severity. Gates nothing.")
@click.option("--dry-run", is_flag=True, default=False,
              help="Print the requests as JSON and connect to nothing; no token needed.")
def bitbucket_insights_cmd(sarif: str, report_id: str, fail_on: str, dry_run: bool) -> None:
    """Post a SARIF report to Bitbucket Code Insights (needs AAK_BITBUCKET_TOKEN).

    Run it in a Bitbucket Pipelines step after `aak scan --format sarif`: it reads
    the workspace, repository and commit from the variables Pipelines sets, and
    sends the report and up to 1,000 annotations to api.bitbucket.org over HTTPS.
    The scan's exit code is the gate; this exits 0, or 2 on any error.
    """
    try:
        if not _REPORT_ID_RE.match(report_id):
            raise InsightsError("--report-id takes letters, digits, '.', '_' and '-', at most 64")
        doc = read_sarif(Path(sarif))
        workspace, slug, commit = context_from_env()
        requests = build_requests(doc, workspace, slug, commit, report_id, fail_on)
        if dry_run:
            click.echo(json.dumps({"host": API_HOST, "requests": [r._asdict() for r in requests]}, indent=2))
            return
        token = os.environ.get(TOKEN_ENV, "").strip()
        if not token:
            raise InsightsError(f"{TOKEN_ENV} is not set; store a repository access token as a secured variable")
        _post_all(requests, token)
    except InsightsError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    posted = sum(len(r.body) for r in requests if r.method == "POST")
    click.echo(f"Posted Code Insights report {report_id} with {posted} annotations to {workspace}/{slug}@{commit[:12]}.")

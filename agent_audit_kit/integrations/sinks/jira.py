"""Jira Cloud sink: one issue per finding, and never a second open one for it.

The API as Atlassian documents it (checked 2026-12-06):

- Create issue, `POST /rest/api/3/issue`, answers 201 with `id`, `key` and
  `self`; in v3 `description` takes Atlassian Document Format (ADF):
  https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-post
- Search, `GET /rest/api/3/search/jql` with `jql`, `maxResults` and `fields`,
  answering `issues` and `isLast`. The older `/rest/api/3/search` "has been
  fully removed from Jira Cloud":
  https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/#api-rest-api-3-search-jql-get
  and https://confluence.atlassian.com/jirakb/run-jql-search-query-using-jira-cloud-rest-api-1289424308.html
- An ADF text node "must not be empty":
  https://developer.atlassian.com/cloud/jira/platform/apis/document/nodes/text/
- Basic auth with the account's email address and an API token:
  https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/

Dedup. Each issue carries the label `aak-<16 hex>`, a hash of the finding's
file path and its SARIF partial fingerprint (`sarif/fingerprints.py`), which is
what GitHub code scanning matches an alert on within a file: it follows the
line when code above it moves. The path is in the hash because the fingerprint
alone is the line's text and the rule id, so the same flagged line in two files
would otherwise be one issue. Before creating an issue the sink searches the
project for one with that label whose status category is not Done, and files
nothing when it finds one. A finding whose issue was closed while it still
fires is filed again on the next run, as a PagerDuty incident re-opens; a
waiver in `.agent-audit-kit.yml` is how to stop that. Jira's search is
eventually consistent ("Recent updates might not be immediately visible"), so
two runs seconds apart can both file the same finding; within one run a label
is filed once.

Jira Cloud only. Data Center's REST API is v2, takes a plain-text description
and authenticates with a personal access token.
"""

from __future__ import annotations

import base64
import hashlib
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from agent_audit_kit import __version__
from agent_audit_kit.integrations.notify import (
    NotifySink,
    _gated,
    _location,
    _post_json,
    _request,
    env_value,
    http_url,
)
from agent_audit_kit.models import Finding, ScanResult, Severity
from agent_audit_kit.sarif.fingerprints import LineCache, partial_fingerprint

#: Jira caps a summary at 255 characters.
_SUMMARY_CHARS = 255
#: Evidence quoted in an issue's code block, so one long line cannot fill it.
_EVIDENCE_CHARS = 2000
#: The shape of a Jira project's identifier, as its default and configurable formats allow.
_PROJECT_ID_SHAPE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,254}")
#: A label: Jira refuses one with whitespace, and caps it at 255 characters.
_LABEL_RE = re.compile(r"\S{1,255}")


def dedup_label(finding: Finding, cache: LineCache) -> str:
    """`aak-` and 16 hex of SHA-256 over the file path and the partial fingerprint."""
    data = f"{finding.file_path}\0{partial_fingerprint(finding, cache)}"
    return "aak-" + hashlib.sha256(data.encode("utf-8")).hexdigest()[:16]


def _jql_string(value: str) -> str:
    """`value` as a double-quoted JQL string."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _text(value: str, *marks: dict[str, Any]) -> list[dict[str, Any]]:
    """One ADF text node, or none for an empty string (Jira refuses an empty one)."""
    if not value:
        return []
    node: dict[str, Any] = {"type": "text", "text": value}
    if marks:
        node["marks"] = list(marks)
    return [node]


_STRONG = {"type": "strong"}
_CODE = {"type": "code"}


def _paragraph(*parts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """An ADF paragraph of the given text nodes, or nothing when all are empty."""
    content = [node for part in parts for node in part]
    return [{"type": "paragraph", "content": content}] if content else []


def description(finding: Finding, label: str) -> dict[str, Any]:
    """The issue's description, as an ADF document."""
    from agent_audit_kit.rules.builtin import RULES
    from agent_audit_kit.rules.links import help_uri

    blocks: list[dict[str, Any]] = []
    blocks += _paragraph(_text("Rule: ", _STRONG), _text(finding.rule_id, _CODE), _text(f" {finding.title}"))
    blocks += _paragraph(_text("Severity: ", _STRONG), _text(finding.severity.name))
    blocks += _paragraph(_text("Location: ", _STRONG), _text(_location(finding), _CODE))
    if finding.evidence:
        blocks += _paragraph(_text("Evidence:", _STRONG))
        blocks.append({"type": "codeBlock", "content": _text(finding.evidence[:_EVIDENCE_CHARS])})
    blocks += _paragraph(_text("Fix: ", _STRONG), _text(finding.remediation))
    if finding.cve_references:
        blocks += _paragraph(_text("CVEs: ", _STRONG), _text(", ".join(finding.cve_references)))
    if finding.rule_id in RULES:
        url = help_uri(finding.rule_id)
        blocks += _paragraph(
            _text("Rule page: ", _STRONG), _text(url, {"type": "link", "attrs": {"href": url}})
        )
    blocks += _paragraph(_text(
        f"Filed by AgentAuditKit {__version__}. The label {label} keeps this finding "
        "from being filed again while this issue is open."
    ))
    return {"type": "doc", "version": 1, "content": blocks}


@dataclass
class JiraSink(NotifySink):
    """Create one Jira Cloud issue per finding at or above `min_severity`."""

    base_url: str = ""
    project_key: str = ""
    email: str = ""
    api_token: str = ""
    issue_type: str = "Bug"
    labels: list[str] = field(default_factory=list)
    kind: str = "jira"

    def send(self, findings: list[Finding], result: ScanResult) -> int:
        """File the findings that clear `min_severity` and have no open issue.

        Returns how many issues were created; a finding whose issue is already
        open is not counted.
        """
        gated = _gated(findings, self.min_severity)
        if not gated:
            return 0
        if not (self.base_url and self.project_key and self.email and self.api_token):
            raise RuntimeError("Jira sink needs base_url, project_key, email and api_token.")
        basic = base64.b64encode(f"{self.email}:{self.api_token}".encode("utf-8")).decode("ascii")
        headers = {
            "Authorization": f"Basic {basic}",
            "Accept": "application/json",
            "User-Agent": f"agent-audit-kit/{__version__}",
        }
        redact = (self.api_token, basic)
        cache = LineCache(self.project_root)
        filed: set[str] = set()
        created = 0
        for finding in gated:
            label = dedup_label(finding, cache)
            if label in filed or self._open_issue_exists(label, headers, redact):
                continue
            self._create(finding, label, headers, redact)
            filed.add(label)
            created += 1
        return created

    def _api(self, path: str) -> str:
        return f"{self.base_url.rstrip('/')}/rest/api/3/{path}"

    def _open_issue_exists(self, label: str, headers: dict[str, str], redact: tuple[str, ...]) -> bool:
        jql = (
            f"project = {_jql_string(self.project_key)} AND labels = {_jql_string(label)} "
            "AND statusCategory != Done"
        )
        query = urllib.parse.urlencode({"jql": jql, "maxResults": "1", "fields": "key"})
        answer = _request(
            f"{self._api('search/jql')}?{query}", "Jira search", headers=headers, method="GET", redact=redact
        )
        return isinstance(answer, dict) and bool(answer.get("issues"))

    def _create(self, finding: Finding, label: str, headers: dict[str, str], redact: tuple[str, ...]) -> None:
        summary = " ".join(f"{finding.rule_id}: {finding.title}".split())[:_SUMMARY_CHARS]
        payload = {
            "fields": {
                "project": {"key": self.project_key},
                "summary": summary,
                "issuetype": {"name": self.issue_type},
                "labels": [label, *self.labels],
                "description": description(finding, label),
            }
        }
        _post_json(
            self._api("issue"), payload, {**headers, "Content-Type": "application/json"},
            "Jira create issue", redact=redact,
        )


def jira_from_config(entry: dict, min_severity: Severity) -> JiraSink:
    """A JiraSink from one `kind: jira` entry of the operator's notify config.

    The site and project are written in the config; the email address and the
    API token come from the environment variables `email_env` and
    `api_token_env` name (default `JIRA_EMAIL`, `JIRA_API_TOKEN`). The site
    must be https: the token goes in every request's Basic auth header.
    """
    base_url = http_url("jira", entry.get("base_url"), "base_url", https_only=True)
    project_key = entry.get("project_key")
    if not isinstance(project_key, str) or not _PROJECT_ID_SHAPE.fullmatch(project_key):
        raise ValueError("jira sink: project_key must be a Jira project key, such as SEC.")
    issue_type = entry.get("issue_type", "Bug")
    if not isinstance(issue_type, str) or not issue_type.strip():
        raise ValueError("jira sink: issue_type must name an issue type, such as Bug.")
    labels = entry.get("labels") or []
    if not isinstance(labels, list) or not all(isinstance(x, str) and _LABEL_RE.fullmatch(x) for x in labels):
        raise ValueError("jira sink: labels must be a list of labels without spaces.")
    return JiraSink(
        base_url=base_url,
        project_key=project_key,
        email=env_value("jira", entry, "email_env", "JIRA_EMAIL"),
        api_token=env_value("jira", entry, "api_token_env", "JIRA_API_TOKEN"),
        issue_type=issue_type.strip(),
        labels=list(labels),
        min_severity=min_severity,
    )

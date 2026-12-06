"""Tests for the Jira, Teams and signed-webhook notify sinks (`integrations/sinks/`).

No test opens a connection: `urllib.request.urlopen` is replaced by a fake that
records each request and answers from a table. Whose config the sinks come
from (the operator's, never the scanned repository's) is tested in
tests/test_integrations_notify.py, whose hostile repository file names these
sinks too.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import re
import runpy
import time
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit.integrations import (
    JiraSink,
    NotifyConfig,
    TeamsSink,
    WebhookSink,
    load_notify_config,
    run_notify,
)
from agent_audit_kit.integrations.sinks.jira import dedup_label, description
from agent_audit_kit.integrations.sinks.teams import CARD_BUDGET_BYTES, card_payload
from agent_audit_kit.integrations.sinks.webhook import signature, verify_signature
from agent_audit_kit.models import Category, Finding, ScanResult, Severity
from agent_audit_kit.sarif.fingerprints import LineCache

REPO = Path(__file__).resolve().parent.parent

#: A credential value no output may print.
_TOKEN = "jira-token-value-for-tests"
_HOOK = "https://example.test/workflows/abc?sig=teams-signature-for-tests"
_WEBHOOK_KEY = "webhook-key-for-tests"


def _finding(severity: Severity = Severity.HIGH, rule_id: str = "AAK-TEST-001", **kw: Any) -> Finding:
    fields: dict[str, Any] = {
        "rule_id": rule_id,
        "title": f"Test finding ({severity.name})",
        "description": "Test finding description",
        "severity": severity,
        "category": Category.AGENT_CONFIG,
        "file_path": "src/test.py",
        "line_number": 42,
        "evidence": "some evidence",
        "remediation": "fix it",
    }
    fields.update(kw)
    return Finding(**fields)


def _result(findings: list[Finding]) -> ScanResult:
    return ScanResult(findings=findings, scan_duration_ms=1.0, files_scanned=1, rules_evaluated=1)


class _Resp:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> _Resp:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body


class _Transport:
    """Stands in for `urllib.request.urlopen`: records requests, answers by URL part."""

    def __init__(self, answers: dict[str, bytes] | None = None, error: Exception | None = None) -> None:
        self.requests: list[Any] = []
        self.answers = answers or {}
        self.error = error

    def __call__(self, req: Any, timeout: float = 10) -> _Resp:
        self.requests.append(req)
        if self.error is not None:
            raise self.error
        for part, body in self.answers.items():
            if part in req.full_url:
                return _Resp(body)
        return _Resp(b"")


@pytest.fixture
def transport(monkeypatch: pytest.MonkeyPatch):
    def install(answers: dict[str, bytes] | None = None, error: Exception | None = None) -> _Transport:
        fake = _Transport(answers, error)
        monkeypatch.setattr("urllib.request.urlopen", fake)
        return fake
    return install


def _http_error(url: str, code: int, body: bytes) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, "error", {}, io.BytesIO(body))  # type: ignore[arg-type]


# --------------------------------------------------------------------------- Jira


def _jira(**kw: Any) -> JiraSink:
    fields: dict[str, Any] = {
        "base_url": "https://acme.atlassian.net/",
        "project_key": "SEC",
        "email": "bot@acme.test",
        "api_token": _TOKEN,
        "labels": ["agent-audit-kit"],
        "min_severity": Severity.HIGH,
    }
    fields.update(kw)
    return JiraSink(**fields)


def _query(req: Any) -> dict[str, str]:
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(req.full_url).query))


def test_jira_searches_for_an_open_issue_then_creates_one_per_finding(transport) -> None:
    fake = transport({"/search/jql": b'{"issues": [], "isLast": true}', "/issue": b'{"key": "SEC-1"}'})
    findings = [_finding(Severity.LOW), _finding(Severity.HIGH, line_number=1), _finding(Severity.CRITICAL, line_number=2)]

    created = _jira().send(findings, _result(findings))

    assert created == 2
    methods = [(r.get_method(), urllib.parse.urlsplit(r.full_url).path) for r in fake.requests]
    assert methods == [("GET", "/rest/api/3/search/jql"), ("POST", "/rest/api/3/issue")] * 2
    query = _query(fake.requests[0])
    label = json.loads(fake.requests[1].data)["fields"]["labels"][0]
    assert query["jql"] == f'project = "SEC" AND labels = "{label}" AND statusCategory != Done'
    assert query["maxResults"] == "1" and query["fields"] == "key"
    fields = json.loads(fake.requests[1].data)["fields"]
    assert fields["project"] == {"key": "SEC"}
    assert fields["issuetype"] == {"name": "Bug"}
    assert fields["summary"] == "AAK-TEST-001: Test finding (HIGH)"
    assert re.fullmatch(r"aak-[0-9a-f]{16}", label) and fields["labels"] == [label, "agent-audit-kit"]
    assert fields["description"]["type"] == "doc" and fields["description"]["version"] == 1
    basic = base64.b64encode(f"bot@acme.test:{_TOKEN}".encode()).decode()
    assert all(r.get_header("Authorization") == f"Basic {basic}" for r in fake.requests)
    assert fake.requests[1].get_header("Content-type") == "application/json"


def test_jira_files_nothing_when_an_open_issue_carries_the_label(transport) -> None:
    fake = transport({"/search/jql": b'{"issues": [{"key": "SEC-9"}], "isLast": true}'})

    assert _jira().send([_finding()], _result([])) == 0
    assert [r.get_method() for r in fake.requests] == ["GET"]


def test_jira_files_a_label_once_per_run(transport) -> None:
    """Search is eventually consistent, so the second copy must not rely on it."""
    fake = transport({"/search/jql": b'{"issues": []}'})
    same = [_finding(), _finding()]

    assert _jira().send(same, _result(same)) == 1
    assert [r.get_method() for r in fake.requests] == ["GET", "POST"]


def test_jira_does_not_post_below_the_floor(transport) -> None:
    fake = transport()
    assert _jira().send([_finding(Severity.MEDIUM)], _result([])) == 0
    assert fake.requests == []


def test_the_dedup_label_follows_a_moved_line_and_tells_files_apart(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text('{\n "x": 1,\n "command": "npx thing"\n}\n', encoding="utf-8")
    (tmp_path / "b.json").write_text('{\n\n\n "x": 1,\n "command": "npx thing"\n}\n', encoding="utf-8")
    (tmp_path / "c.json").write_text('{\n "x": 1,\n "command": "npx other"\n}\n', encoding="utf-8")
    cache = LineCache(tmp_path)

    here = dedup_label(_finding(file_path="a.json", line_number=3), cache)
    (tmp_path / "a.json").write_text('{\n\n\n "x": 1,\n "command": "npx thing"\n}\n', encoding="utf-8")
    after_move = dedup_label(_finding(file_path="a.json", line_number=5), LineCache(tmp_path))

    assert after_move == here, "the label changed when code above the line moved"
    assert dedup_label(_finding(file_path="b.json", line_number=5), cache) != here, "two files, one issue"
    assert dedup_label(_finding(file_path="c.json", line_number=3), cache) != here
    assert dedup_label(_finding(file_path="a.json", line_number=3, rule_id="AAK-TEST-002"), cache) != here


def _text_nodes(node: Any) -> list[dict]:
    if isinstance(node, dict):
        found = [node] if node.get("type") == "text" else []
        return found + _text_nodes(node.get("content", []))
    if isinstance(node, list):
        return [n for child in node for n in _text_nodes(child)]
    return []


def test_the_description_is_adf_with_no_empty_text_node() -> None:
    bare = description(_finding(evidence="", remediation=""), "aak-0123456789abcdef")
    full = description(_finding(cve_references=["CVE-2026-0001"], evidence="x" * 5000), "aak-0123456789abcdef")

    for doc in (bare, full):
        assert doc["type"] == "doc" and doc["version"] == 1
        assert all(node["text"] for node in _text_nodes(doc))
    assert not any(block["type"] == "codeBlock" for block in bare["content"])
    code = [block for block in full["content"] if block["type"] == "codeBlock"]
    assert len(code[0]["content"][0]["text"]) == 2000
    assert any(node["text"] == "CVE-2026-0001" for node in _text_nodes(full))


def test_jira_errors_never_quote_the_token(transport) -> None:
    basic = base64.b64encode(f"bot@acme.test:{_TOKEN}".encode()).decode()
    transport(error=_http_error("https://acme.atlassian.net", 401, f"bad credentials {_TOKEN} {basic}".encode()))

    with pytest.raises(RuntimeError, match="Jira search returned 401") as excinfo:
        _jira().send([_finding()], _result([]))
    assert _TOKEN not in str(excinfo.value) and basic not in str(excinfo.value)
    assert "[redacted]" in str(excinfo.value)


def _config(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "notify.yaml"
    path.write_text(text, encoding="utf-8")
    return path


_JIRA_ENTRY = (
    "sinks:\n"
    "  - kind: jira\n"
    "    base_url: {url}\n"
    "    project_key: SEC\n"
    "    email_env: AAK_TEST_JIRA_EMAIL\n"
    "    api_token_env: AAK_TEST_JIRA_TOKEN\n"
    "    labels: [agent-audit-kit, security]\n"
    "    min_severity: critical\n"
)


def test_jira_config_reads_its_credentials_from_the_variables_it_names(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AAK_TEST_JIRA_EMAIL", "bot@acme.test")
    monkeypatch.setenv("AAK_TEST_JIRA_TOKEN", _TOKEN)

    (sink,) = load_notify_config(_config(tmp_path, _JIRA_ENTRY.format(url="https://acme.atlassian.net"))).sinks

    assert isinstance(sink, JiraSink)
    assert (sink.base_url, sink.project_key, sink.email, sink.api_token) == (
        "https://acme.atlassian.net", "SEC", "bot@acme.test", _TOKEN,
    )
    assert sink.labels == ["agent-audit-kit", "security"] and sink.min_severity == Severity.CRITICAL


def test_jira_config_refuses_a_site_that_is_not_https(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AAK_TEST_JIRA_EMAIL", "bot@acme.test")
    monkeypatch.setenv("AAK_TEST_JIRA_TOKEN", _TOKEN)
    with pytest.raises(ValueError, match="base_url does not hold an https URL"):
        load_notify_config(_config(tmp_path, _JIRA_ENTRY.format(url="http://acme.atlassian.net")))


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ("    project_key: 'SEC\" OR project = \"X'\n", "project_key"),
        ("    labels: ['has space']\n", "labels"),
        ("    issue_type: ''\n", "issue_type"),
    ],
    ids=["project-key", "label", "issue-type"],
)
def test_jira_config_refuses_malformed_values(tmp_path: Path, monkeypatch, line: str, message: str) -> None:
    monkeypatch.setenv("AAK_TEST_JIRA_EMAIL", "bot@acme.test")
    monkeypatch.setenv("AAK_TEST_JIRA_TOKEN", _TOKEN)
    text = _JIRA_ENTRY.format(url="https://acme.atlassian.net")
    key = line.split(":")[0]
    text = "\n".join(x for x in text.splitlines() if not x.startswith(key + ":")) + "\n" + line
    with pytest.raises(ValueError, match=message):
        load_notify_config(_config(tmp_path, text))


def test_jira_config_names_an_unset_variable_and_never_a_value(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AAK_TEST_JIRA_EMAIL", "bot@acme.test")
    monkeypatch.delenv("AAK_TEST_JIRA_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="env var 'AAK_TEST_JIRA_TOKEN' is unset"):
        load_notify_config(_config(tmp_path, _JIRA_ENTRY.format(url="https://acme.atlassian.net")))


# --------------------------------------------------------------------------- Teams


def test_teams_posts_one_adaptive_card_as_the_workflows_trigger_expects(transport) -> None:
    fake = transport()
    findings = [_finding(Severity.CRITICAL), _finding(Severity.HIGH), _finding(Severity.LOW)]

    assert TeamsSink(webhook_url=_HOOK, min_severity=Severity.HIGH).send(findings, _result(findings)) == 2

    (req,) = fake.requests
    assert req.full_url == _HOOK and req.get_method() == "POST"
    payload = json.loads(req.data)
    assert payload["type"] == "message"
    (attachment,) = payload["attachments"]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert attachment["contentUrl"] is None
    card = attachment["content"]
    assert card["type"] == "AdaptiveCard" and card["version"] == "1.2"
    assert card["$schema"] == "http://adaptivecards.io/schemas/adaptive-card.json"
    assert card["body"][0]["text"] == "AgentAuditKit found 2 finding(s) at or above HIGH."
    containers = [b for b in card["body"] if b["type"] == "Container"]
    assert [c["items"][0]["color"] for c in containers] == ["Attention", "Attention"]


def test_the_card_stays_under_teams_message_limit() -> None:
    many = [_finding(evidence="e" * 5000, remediation="r" * 5000, line_number=n) for n in range(1, 501)]

    payload = card_payload(many, Severity.HIGH)

    size = len(json.dumps(payload).encode("utf-8"))
    assert size <= CARD_BUDGET_BYTES < 28 * 1024
    body = payload["attachments"][0]["content"]["body"]
    shown = sum(1 for b in body if b["type"] == "Container")
    assert 0 < shown < 500
    assert body[0]["text"].startswith("AgentAuditKit found 500 finding(s)")
    assert body[-1]["text"].startswith(f"{500 - shown} more not shown")


def test_teams_errors_never_quote_the_webhook_url(transport) -> None:
    import http.client

    transport(error=http.client.InvalidURL(f"URL can't contain control characters. {_HOOK!r}"))
    with pytest.raises(RuntimeError) as excinfo:
        TeamsSink(webhook_url=_HOOK).send([_finding()], _result([]))
    assert "sig=" not in str(excinfo.value) and "Teams workflow webhook request failed" in str(excinfo.value)

    transport(error=_http_error(_HOOK, 400, f"bad payload for {_HOOK}".encode()))
    with pytest.raises(RuntimeError, match="Teams workflow webhook returned 400") as excinfo:
        TeamsSink(webhook_url=_HOOK).send([_finding()], _result([]))
    assert "sig=" not in str(excinfo.value)


def test_a_teams_variable_without_a_url_is_named_not_printed(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AAK_TEST_TEAMS", _TOKEN)
    path = _config(tmp_path, "sinks:\n  - kind: teams\n    webhook_url_env: AAK_TEST_TEAMS\n")
    with pytest.raises(ValueError, match="'AAK_TEST_TEAMS' does not hold an http") as excinfo:
        load_notify_config(path)
    assert _TOKEN not in str(excinfo.value)


# --------------------------------------------------------------------------- webhook


def test_the_webhook_signs_the_exact_bytes_it_sends(transport, tmp_path: Path) -> None:
    fake = transport()
    findings = [_finding(Severity.CRITICAL), _finding(Severity.MEDIUM), _finding(Severity.LOW)]
    sink = WebhookSink(url="https://receiver.test/aak", secret=_WEBHOOK_KEY, min_severity=Severity.MEDIUM)

    assert sink.send(findings, _result(findings)) == 2

    (req,) = fake.requests
    body: bytes = req.data
    timestamp = req.get_header("X-aak-timestamp")
    received = req.get_header("X-aak-signature")
    assert timestamp.isdigit() and abs(int(timestamp) - time.time()) < 60
    mac = hmac.new(_WEBHOOK_KEY.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    assert received == f"sha256={mac}"
    assert verify_signature(_WEBHOOK_KEY.encode(), timestamp, body, received)
    report = json.loads(body)
    assert report["schemaVersion"] == "json-v1"
    assert report["summary"]["minSeverity"] == "medium" and report["summary"]["reported"] == 2
    assert [f["severity"] for f in report["findings"]] == ["critical", "medium"]
    assert _WEBHOOK_KEY.encode() not in body and _WEBHOOK_KEY not in json.dumps(req.header_items())


def test_a_changed_byte_a_wrong_key_or_an_old_timestamp_fails_verification() -> None:
    body, ts = b'{"schemaVersion": "json-v1"}', str(int(time.time()))
    good = signature(b"k", ts, body)

    assert verify_signature(b"k", ts, body, good)
    assert not verify_signature(b"k", ts, body.replace(b"v1", b"v2"), good)
    assert not verify_signature(b"other", ts, body, good)
    assert not verify_signature(b"k", str(int(ts) - 600), body, signature(b"k", str(int(ts) - 600), body))
    assert not verify_signature(b"k", "not-a-time", body, good)


def test_the_signature_header_name_comes_from_the_config(transport, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AAK_TEST_WEBHOOK_KEY", _WEBHOOK_KEY)
    path = _config(tmp_path, (
        "sinks:\n  - kind: webhook\n    url: https://receiver.test/aak\n"
        "    secret_env: AAK_TEST_WEBHOOK_KEY\n    header: X-Hub-Signature-256\n"
    ))
    fake = transport()

    run_notify(_result([_finding()]), load_notify_config(path))

    assert fake.requests[0].get_header("X-hub-signature-256", "").startswith("sha256=")


@pytest.mark.parametrize(
    ("entry", "error", "message"),
    [
        ("    url: https://receiver.test/aak\n    secret: inline\n", ValueError, "secret_env"),
        ("    url: https://receiver.test/aak\n    secret_env: AAK_TEST_WEBHOOK_KEY\n    header: Content-Type\n",
         ValueError, "header"),
        ("    url: https://receiver.test/aak\n    secret_env: AAK_TEST_WEBHOOK_KEY\n    header: 'X-A: b'\n",
         ValueError, "header"),
        ("    secret_env: AAK_TEST_WEBHOOK_KEY\n", ValueError, "exactly one of url and url_env"),
        ("    url: ftp://receiver.test/aak\n    secret_env: AAK_TEST_WEBHOOK_KEY\n", ValueError, "url does not hold"),
        ("    url: https://receiver.test/aak\n    secret_env: AAK_TEST_UNSET_KEY\n", RuntimeError,
         "'AAK_TEST_UNSET_KEY' is unset"),
    ],
    ids=["inline-secret", "reserved-header", "header-injection", "no-url", "not-http", "unset-secret"],
)
def test_webhook_config_refusals(tmp_path: Path, monkeypatch, entry: str, error: type, message: str) -> None:
    monkeypatch.setenv("AAK_TEST_WEBHOOK_KEY", _WEBHOOK_KEY)
    monkeypatch.delenv("AAK_TEST_UNSET_KEY", raising=False)
    with pytest.raises(error, match=message) as excinfo:
        load_notify_config(_config(tmp_path, "sinks:\n  - kind: webhook\n" + entry))
    assert _WEBHOOK_KEY not in str(excinfo.value)


def test_the_webhook_url_may_come_from_a_variable(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AAK_TEST_WEBHOOK_KEY", _WEBHOOK_KEY)
    monkeypatch.setenv("AAK_TEST_WEBHOOK_URL", "https://receiver.test/aak?token=t")
    path = _config(tmp_path, (
        "sinks:\n  - kind: webhook\n    url_env: AAK_TEST_WEBHOOK_URL\n    secret_env: AAK_TEST_WEBHOOK_KEY\n"
    ))
    (sink,) = load_notify_config(path).sinks
    assert isinstance(sink, WebhookSink) and sink.url == "https://receiver.test/aak?token=t"


def _doc_snippet() -> str:
    text = (REPO / "docs" / "integrations" / "notify.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```python\n(.*?)```", text, re.S)
    (snippet,) = [b for b in blocks if "def verify_aak_signature" in b]
    return snippet


def test_the_receiver_snippet_in_the_docs_verifies_what_the_sink_sends(transport, tmp_path: Path) -> None:
    script = tmp_path / "receiver.py"
    script.write_text(_doc_snippet(), encoding="utf-8")
    verify = runpy.run_path(str(script))["verify_aak_signature"]
    fake = transport()
    WebhookSink(url="https://receiver.test/aak", secret=_WEBHOOK_KEY).send([_finding()], _result([]))
    (req,) = fake.requests
    headers = {"X-AAK-Timestamp": req.get_header("X-aak-timestamp"), "X-AAK-Signature": req.get_header("X-aak-signature")}

    assert verify(_WEBHOOK_KEY.encode(), headers, req.data)
    assert not verify(_WEBHOOK_KEY.encode(), headers, req.data + b" ")
    assert not verify(b"wrong", headers, req.data)


# --------------------------------------------------------------------------- config, dispatch and the CLI


def test_an_unknown_kind_lists_every_sink(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="slack, pagerduty, linear, jira, teams, webhook"):
        load_notify_config(_config(tmp_path, "sinks:\n  - kind: rocketchat\n"))


def test_run_notify_fingerprints_lines_in_the_scanned_directory(transport, tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "test.py").write_text("\n" * 41 + "flagged = True\n", encoding="utf-8")
    fake = transport({"/search/jql": b'{"issues": []}'})
    finding = _finding()

    run_notify(_result([finding]), NotifyConfig(sinks=[_jira()]), project_root=tmp_path)

    label = json.loads(fake.requests[1].data)["fields"]["labels"][0]
    assert label == dedup_label(finding, LineCache(tmp_path))
    assert label != dedup_label(finding, LineCache(None))


def test_every_sink_masks_its_credential_in_a_connection_error(transport) -> None:
    """Slack posted on its own and let a URLError through as a traceback; every
    sink now goes through `_request`, which masks what `redact` names."""
    from agent_audit_kit.integrations import LinearTicketSink, PagerDutySink, SlackSink

    slack_url = "https://hooks.slack.test/services/T0/B0/slack-path-for-tests"
    sinks = [
        (SlackSink(webhook_url=slack_url), slack_url),
        (PagerDutySink(routing_key=_TOKEN), _TOKEN),
        (LinearTicketSink(api_key=_TOKEN, team_id="ENG"), _TOKEN),
        (TeamsSink(webhook_url=_HOOK), _HOOK),
        (WebhookSink(url="https://receiver.test/aak", secret=_WEBHOOK_KEY), _WEBHOOK_KEY),
    ]
    for sink, credential in sinks:
        transport(error=urllib.error.URLError(f"cannot reach {credential}"))
        with pytest.raises(RuntimeError, match="unreachable") as excinfo:
            sink.send([_finding()], _result([]))
        assert credential not in str(excinfo.value), sink.kind


def test_a_failing_sink_is_named_in_the_error(transport) -> None:
    transport(error=_http_error(_HOOK, 500, b"down"))
    with pytest.raises(RuntimeError, match="^teams sink: Teams workflow webhook returned 500"):
        run_notify(_result([_finding()]), NotifyConfig(sinks=[TeamsSink(webhook_url=_HOOK)]))


_ALL_THREE = (
    "sinks:\n"
    "  - kind: jira\n    base_url: https://acme.atlassian.net\n    project_key: SEC\n"
    "    email_env: AAK_TEST_JIRA_EMAIL\n    api_token_env: AAK_TEST_JIRA_TOKEN\n    min_severity: high\n"
    "  - kind: teams\n    webhook_url_env: AAK_TEST_TEAMS_URL\n    min_severity: critical\n"
    "  - kind: webhook\n    url: https://receiver.test/aak\n    secret_env: AAK_TEST_WEBHOOK_KEY\n"
    "    min_severity: medium\n"
)


@pytest.fixture
def cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    from agent_audit_kit import cli as cli_module

    monkeypatch.setenv("AAK_TEST_JIRA_EMAIL", "bot@acme.test")
    monkeypatch.setenv("AAK_TEST_JIRA_TOKEN", _TOKEN)
    monkeypatch.setenv("AAK_TEST_TEAMS_URL", _HOOK)
    monkeypatch.setenv("AAK_TEST_WEBHOOK_KEY", _WEBHOOK_KEY)
    project = tmp_path / "project"
    project.mkdir()
    findings = [_finding(s, line_number=n) for n, s in enumerate(
        [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO], start=1)]
    monkeypatch.setattr(cli_module, "run_scan", lambda **_: _result(findings))
    return {"cli": cli_module.cli, "project": project, "config": _config(tmp_path, _ALL_THREE)}


def _invoke(env: dict, *args: str):
    return CliRunner().invoke(env["cli"], ["notify", str(env["project"]), "--config", str(env["config"]), *args])


def test_the_dry_run_counts_each_new_sink_by_severity_and_sends_nothing(cli_env: dict, transport) -> None:
    fake = transport()
    result = _invoke(cli_env, "--dry-run")

    assert result.exit_code == 0, result.output
    assert "[dry-run] jira: would post 2 finding(s) at or above HIGH" in result.output
    assert "[dry-run] teams: would post 1 finding(s) at or above CRITICAL" in result.output
    assert "[dry-run] webhook: would post 3 finding(s) at or above MEDIUM" in result.output
    assert fake.requests == []


def test_the_cli_sends_to_all_three(cli_env: dict, transport) -> None:
    fake = transport({"/search/jql": b'{"issues": []}', "/rest/api/3/issue": b'{"key": "SEC-1"}'})
    result = _invoke(cli_env)

    assert result.exit_code == 0, result.output
    assert "jira: posted 2 finding(s)" in result.output
    assert "teams: posted 1 finding(s)" in result.output
    assert "webhook: posted 3 finding(s)" in result.output
    hosts = {urllib.parse.urlsplit(r.full_url).hostname for r in fake.requests}
    assert hosts == {"acme.atlassian.net", "example.test", "receiver.test"}


def test_the_cli_exits_2_naming_an_unset_variable(cli_env: dict, monkeypatch, transport) -> None:
    fake = transport()
    monkeypatch.delenv("AAK_TEST_JIRA_TOKEN")
    result = _invoke(cli_env)

    assert result.exit_code == 2, result.output
    assert "notify: jira sink: env var 'AAK_TEST_JIRA_TOKEN' is unset" in result.output
    assert "Traceback" not in result.output and fake.requests == []


def test_a_send_failure_exits_2_without_printing_a_credential(cli_env: dict, transport) -> None:
    basic = base64.b64encode(f"bot@acme.test:{_TOKEN}".encode()).decode()
    transport(error=_http_error("https://acme.atlassian.net", 401, f"{_TOKEN} {basic}".encode()))
    result = _invoke(cli_env)

    assert result.exit_code == 2, result.output
    assert "notify: jira sink: Jira search returned 401" in result.output
    for value in (_TOKEN, basic, _HOOK, _WEBHOOK_KEY):
        assert value not in result.output

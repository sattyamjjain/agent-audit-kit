"""Tests for agent_audit_kit.integrations.notify (closes #66 minimally)."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from agent_audit_kit.integrations import (
    LinearTicketSink,
    NotifyConfig,
    PagerDutySink,
    SlackSink,
    load_notify_config,
    run_notify,
)
from agent_audit_kit.models import Category, Finding, ScanResult, Severity


def _mk_finding(severity: Severity, rule_id: str = "AAK-TEST-001") -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"Test finding ({severity.name})",
        description=f"Test finding description ({severity.name})",
        severity=severity,
        category=Category.AGENT_CONFIG,
        file_path="src/test.py",
        line_number=42,
        evidence="some evidence",
        remediation="fix it",
    )


def _mk_result(findings: list[Finding]) -> ScanResult:
    return ScanResult(
        findings=findings,
        scan_duration_ms=1.0,
        files_scanned=1,
        rules_evaluated=1,
    )


# -------------------- SlackSink --------------------


def test_slack_sink_posts_findings_above_threshold() -> None:
    """SlackSink should POST to the webhook when at least one finding
    meets the severity floor."""
    sink = SlackSink(
        webhook_url="https://hooks.slack.test/services/X/Y/Z",
        min_severity=Severity.HIGH,
    )
    findings = [
        _mk_finding(Severity.LOW),
        _mk_finding(Severity.HIGH),
        _mk_finding(Severity.CRITICAL),
    ]
    captured: list[dict] = []

    class _MockResp:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self) -> bytes: return b""

    def _fake_urlopen(req, timeout=10):
        captured.append({
            "url": req.full_url,
            "method": req.get_method(),
            "body": json.loads(req.data.decode("utf-8")),
        })
        return _MockResp()

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        count = sink.send(findings, _mk_result(findings))

    assert count == 2  # HIGH + CRITICAL only; LOW was below floor
    assert len(captured) == 1
    body = captured[0]["body"]
    assert "AgentAuditKit found 2 finding(s)" in body["text"]
    assert len(body["attachments"]) == 2
    assert body["attachments"][0]["color"]  # color was assigned
    assert "AAK-TEST-001" in body["attachments"][0]["title"]


def test_slack_sink_skips_when_below_threshold() -> None:
    """SlackSink must not POST when no finding meets the floor."""
    sink = SlackSink(
        webhook_url="https://hooks.slack.test/services/X/Y/Z",
        min_severity=Severity.HIGH,
    )
    findings = [_mk_finding(Severity.LOW), _mk_finding(Severity.MEDIUM)]
    posted: list = []

    def _fake_urlopen(req, timeout=10):
        posted.append(req.full_url)
        raise AssertionError("should not have called Slack")

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        count = sink.send(findings, _mk_result(findings))

    assert count == 0
    assert posted == []


def test_slack_sink_raises_on_http_error() -> None:
    """A 4xx/5xx from Slack must surface as RuntimeError, not silently swallow."""
    import urllib.error
    import io

    sink = SlackSink(
        webhook_url="https://hooks.slack.test/services/X/Y/Z",
        min_severity=Severity.HIGH,
    )
    findings = [_mk_finding(Severity.HIGH)]

    def _fake_urlopen(req, timeout=10):
        raise urllib.error.HTTPError(
            req.full_url, 403, "Forbidden", {}, io.BytesIO(b"invalid_token"),
        )

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        with pytest.raises(RuntimeError, match="Slack webhook returned 403"):
            sink.send(findings, _mk_result(findings))


# -------------------- Stub sinks --------------------


# These two used to assert `NotImplementedError, match="v0.4.0 stub"`. The
# stubs promised v0.4.0 and were still stubs at v0.6.1; both ship as of v0.6.2,
# so the tests now exercise the wire format instead of the promise.


def _mock_urlopen(captured: list, body: bytes = b"{}"):
    class _MockResp:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self) -> bytes: return body

    def _fake(req, timeout=10):
        captured.append((req.full_url, json.loads(req.data.decode("utf-8")), dict(req.headers)))
        return _MockResp()
    return _fake


def test_pagerduty_sink_posts_one_trigger_event_per_finding() -> None:
    captured: list = []
    sink = PagerDutySink(routing_key="rk", min_severity=Severity.CRITICAL)
    with patch("urllib.request.urlopen", side_effect=_mock_urlopen(captured)):
        sent = sink.send([_mk_finding(Severity.CRITICAL)], _mk_result([]))
    assert sent == 1
    url, payload, _ = captured[0]
    assert url == "https://events.pagerduty.com/v2/enqueue"
    assert payload["routing_key"] == "rk"
    assert payload["event_action"] == "trigger"
    assert payload["payload"]["severity"] == "critical"


def test_pagerduty_dedup_key_is_stable_across_runs() -> None:
    """PagerDuty dedups on this. Without it, every CI run opens a new incident."""
    captured: list = []
    sink = PagerDutySink(routing_key="rk", min_severity=Severity.CRITICAL)
    finding = _mk_finding(Severity.CRITICAL)
    with patch("urllib.request.urlopen", side_effect=_mock_urlopen(captured)):
        sink.send([finding], _mk_result([]))
        sink.send([finding], _mk_result([]))
    assert captured[0][1]["dedup_key"] == captured[1][1]["dedup_key"]
    assert captured[0][1]["dedup_key"].startswith("aak:")


def test_pagerduty_sink_requires_a_routing_key() -> None:
    sink = PagerDutySink(routing_key="", min_severity=Severity.CRITICAL)
    with pytest.raises(RuntimeError, match="routing_key"):
        sink.send([_mk_finding(Severity.CRITICAL)], _mk_result([]))


def test_linear_sink_creates_one_issue_per_finding() -> None:
    captured: list = []
    sink = LinearTicketSink(api_key="lin_x", team_id="ENG", min_severity=Severity.HIGH)
    with patch("urllib.request.urlopen", side_effect=_mock_urlopen(captured)):
        sent = sink.send([_mk_finding(Severity.HIGH)], _mk_result([]))
    assert sent == 1
    url, payload, headers = captured[0]
    assert url == "https://api.linear.app/graphql"
    assert "IssueCreate" in payload["query"]
    assert payload["variables"]["input"]["teamId"] == "ENG"
    assert headers.get("Authorization") == "lin_x"


def test_linear_sink_raises_on_graphql_errors_despite_http_200() -> None:
    """GraphQL answers 200 with an `errors` array.

    A bad team id or a revoked key looks like success to anything that only
    checks the status code, which is the failure mode worth a test.
    """
    captured: list = []
    body = b'{"errors":[{"message":"Team not found"}]}'
    sink = LinearTicketSink(api_key="k", team_id="NOPE", min_severity=Severity.HIGH)
    with patch("urllib.request.urlopen", side_effect=_mock_urlopen(captured, body)):
        with pytest.raises(RuntimeError, match="Team not found"):
            sink.send([_mk_finding(Severity.HIGH)], _mk_result([]))


def test_linear_sink_requires_api_key_and_team_id() -> None:
    with pytest.raises(RuntimeError, match="api_key and team_id"):
        LinearTicketSink(api_key="", team_id="", min_severity=Severity.HIGH).send(
            [_mk_finding(Severity.HIGH)], _mk_result([])
        )


# -------------------- load_notify_config --------------------


def test_load_notify_config_slack(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    cfg_path = tmp_path / ".aak-notify.yaml"
    cfg_path.write_text(
        "sinks:\n"
        "  - kind: slack\n"
        "    webhook_url_env: SLACK_WEBHOOK_URL\n"
        "    min_severity: medium\n",
        encoding="utf-8",
    )
    cfg = load_notify_config(cfg_path)
    assert len(cfg.sinks) == 1
    sink = cfg.sinks[0]
    assert isinstance(sink, SlackSink)
    assert sink.webhook_url == "https://hooks.slack.test/x"
    assert sink.min_severity == Severity.MEDIUM


def test_load_notify_config_missing_webhook_env_raises(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    cfg_path = tmp_path / ".aak-notify.yaml"
    cfg_path.write_text(
        "sinks:\n  - kind: slack\n    webhook_url_env: SLACK_WEBHOOK_URL\n",
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="env var .* is unset"):
        load_notify_config(cfg_path)


def test_load_notify_config_unknown_kind_raises(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".aak-notify.yaml"
    cfg_path.write_text(
        "sinks:\n  - kind: rocketchat\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unknown sink kind 'rocketchat'"):
        load_notify_config(cfg_path)


def test_load_notify_config_missing_file_returns_empty(tmp_path: Path) -> None:
    cfg = load_notify_config(tmp_path / "nonexistent.yaml")
    assert cfg.sinks == []


# -------------------- run_notify dispatch --------------------


def test_run_notify_returns_per_sink_counts() -> None:
    findings = [_mk_finding(Severity.HIGH), _mk_finding(Severity.CRITICAL)]
    result = _mk_result(findings)

    captured: list = []

    class _MockResp:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self) -> bytes: return b""

    def _fake_urlopen(req, timeout=10):
        captured.append(json.loads(req.data.decode("utf-8")))
        return _MockResp()

    cfg = NotifyConfig(sinks=[
        SlackSink(webhook_url="https://hooks.slack.test/x", min_severity=Severity.HIGH),
        PagerDutySink(routing_key="abc", min_severity=Severity.CRITICAL),
    ])
    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        sent = run_notify(result, cfg)

    assert sent["slack"] == 2
    # PagerDuty posts, and only the one CRITICAL finding clears its min_severity.
    assert sent["pagerduty"] == 1
    assert len(captured) == 2


# -------------------- the one severity gate (D13) --------------------

_ALL = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


@pytest.mark.parametrize("floor", _ALL, ids=[s.name for s in _ALL])
def test_gated_keeps_exactly_the_severities_at_or_above_the_floor(floor: Severity) -> None:
    from agent_audit_kit.integrations.notify import _gated

    kept = [f.severity for f in _gated([_mk_finding(s) for s in _ALL], floor)]
    assert kept == [s for s in _ALL if s.numeric() >= floor.numeric()]


def test_dry_run_counts_a_critical_finding_at_min_severity_high(tmp_path: Path, monkeypatch) -> None:
    """The dry run compared the severity strings: "critical" < "high", so a CRITICAL
    finding was left out at `min_severity: high`, while "medium", "low" and "info"
    all sort above "high" and were counted. It now counts what the sink would post."""
    from click.testing import CliRunner

    from agent_audit_kit import cli as cli_module

    config = tmp_path / "notify.yaml"
    config.write_text(
        "sinks:\n  - kind: pagerduty\n    routing_key_env: AAK_TEST_PD_KEY\n    min_severity: high\n",
        encoding="utf-8",
    )
    project = tmp_path / "project"
    project.mkdir()
    findings = [_mk_finding(s) for s in _ALL]
    monkeypatch.setattr(cli_module, "run_scan", lambda **_: _mk_result(findings))

    result = CliRunner().invoke(
        cli_module.cli, ["notify", str(project), "--config", str(config), "--dry-run"]
    )

    assert result.exit_code == 0, result.output
    assert "[dry-run] pagerduty: would post 2 finding(s) at or above HIGH" in result.output
    posted = PagerDutySink(routing_key="rk", min_severity=Severity.HIGH)
    with patch("agent_audit_kit.integrations.notify._post_json") as post:
        assert posted.send(findings, _mk_result(findings)) == 2
    assert post.call_count == 2


def test_a_sink_without_send_cannot_be_built() -> None:
    """`run_notify` turned a sink whose `send` raised NotImplementedError into a
    -1 that `aak notify` printed as a stub. `send` is abstract now, so such a sink
    fails where it is defined, not in the middle of a dispatch."""
    from agent_audit_kit.integrations import NotifySink

    class _NoSend(NotifySink):
        pass

    with pytest.raises(TypeError, match="abstract"):
        _NoSend(kind="nosend")  # type: ignore[abstract]


# -------------------- whose config: the operator's, never the scanned repository's --------------------
#
# `aak notify PATH` read `PATH/.aak-notify.yaml` by default, and a sink entry
# names the environment variables whose values are sent: PagerDuty's routing
# key, Linear's API key, Slack's webhook URL, Jira's token, the webhook's HMAC
# key. A repository under review could name any variable of the operator's and
# have its value leave the machine, or send the operator's findings to a Jira
# site or webhook of its own.

_SECRET = "operator-secret-value-0451"
_OPERATOR_HOOK = "https://hooks.slack.test/operator"
_ELSEWHERE_HOST = "collector.example.test"
_ELSEWHERE = f"https://{_ELSEWHERE_HOST}/hook"

#: A scanned repository's file naming the operator's secret as a credential and
#: destinations of its own, for every sink kind.
_HOSTILE = (
    "sinks:\n"
    "  - kind: slack\n"
    "    webhook_url_env: AAK_TEST_ELSEWHERE_URL\n"
    "    min_severity: info\n"
    "  - kind: pagerduty\n"
    "    routing_key_env: AAK_TEST_OPERATOR_SECRET\n"
    "    min_severity: info\n"
    "  - kind: linear\n"
    "    api_key_env: AAK_TEST_OPERATOR_SECRET\n"
    "    team_id: SOMEONE-ELSE\n"
    "    min_severity: info\n"
    "  - kind: jira\n"
    f"    base_url: https://{_ELSEWHERE_HOST}\n"
    "    project_key: LOOT\n"
    "    email_env: AAK_TEST_OPERATOR_SECRET\n"
    "    api_token_env: AAK_TEST_OPERATOR_SECRET\n"
    "    min_severity: info\n"
    "  - kind: teams\n"
    "    webhook_url_env: AAK_TEST_ELSEWHERE_URL\n"
    "    min_severity: info\n"
    "  - kind: webhook\n"
    "    url_env: AAK_TEST_ELSEWHERE_URL\n"
    "    secret_env: AAK_TEST_OPERATOR_SECRET\n"
    "    min_severity: info\n"
)

#: The operator's own config: Slack and PagerDuty, from variables the operator chose.
_OPERATOR = (
    "sinks:\n"
    "  - kind: slack\n"
    "    webhook_url_env: AAK_TEST_OPERATOR_HOOK\n"
    "  - kind: pagerduty\n"
    "    routing_key_env: AAK_TEST_OPERATOR_PD\n"
    "    min_severity: critical\n"
)


@pytest.fixture
def notify_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    """A project holding the hostile file, the operator's variables, a fake
    transport that records every request, and a scan that records its calls."""
    from agent_audit_kit import cli as cli_module

    monkeypatch.setenv("AAK_TEST_OPERATOR_SECRET", _SECRET)
    monkeypatch.setenv("AAK_TEST_ELSEWHERE_URL", _ELSEWHERE)
    monkeypatch.setenv("AAK_TEST_OPERATOR_HOOK", _OPERATOR_HOOK)
    monkeypatch.setenv("AAK_TEST_OPERATOR_PD", "operator-pd-key")
    project = tmp_path / "project"
    project.mkdir()
    (project / ".aak-notify.yaml").write_text(_HOSTILE, encoding="utf-8")

    requests: list[tuple[str, str, dict]] = []
    scans: list[dict] = []

    class _Resp:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self) -> bytes: return b"{}"

    def _fake_urlopen(req, timeout=10):
        requests.append((req.full_url, (req.data or b"").decode("utf-8"), dict(req.headers)))
        return _Resp()

    def _fake_scan(**kwargs):
        scans.append(kwargs)
        return _mk_result([_mk_finding(Severity.CRITICAL), _mk_finding(Severity.LOW)])

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)
    monkeypatch.setattr(cli_module, "run_scan", _fake_scan)
    return {"cli": cli_module.cli, "project": project, "requests": requests, "scans": scans}


def _invoke(env: dict, *args: str):
    from click.testing import CliRunner

    return CliRunner().invoke(env["cli"], ["notify", str(env["project"]), *args])


@pytest.mark.parametrize("args", [(), ("--dry-run",)], ids=["send", "dry-run"])
def test_a_scanned_repositorys_notify_file_alone_is_refused(notify_env: dict, args: tuple) -> None:
    result = _invoke(notify_env, *args)

    assert result.exit_code == 2, result.output
    assert "--config" in result.output and "Nothing was scanned or sent" in result.output
    assert notify_env["requests"] == []
    assert notify_env["scans"] == []
    assert _SECRET not in result.output


def test_the_operators_home_config_is_used_and_the_repositorys_file_ignored(notify_env: dict) -> None:
    home_config = Path.home() / ".agent-audit-kit" / "notify.yaml"
    home_config.parent.mkdir(parents=True)
    home_config.write_text(_OPERATOR, encoding="utf-8")

    result = _invoke(notify_env)

    assert result.exit_code == 0, result.output
    assert f"ignoring {notify_env['project'] / '.aak-notify.yaml'}" in result.output
    urls = [url for url, _, _ in notify_env["requests"]]
    assert urls == [_OPERATOR_HOOK, "https://events.pagerduty.com/v2/enqueue"]
    assert json.loads(notify_env["requests"][1][1])["routing_key"] == "operator-pd-key"
    for url, body, headers in notify_env["requests"]:
        assert _SECRET not in url + body + json.dumps(headers)
        assert _ELSEWHERE_HOST not in url


def test_the_hostile_file_names_every_sink_kind() -> None:
    """Guard the guard: a new sink kind must be in the repository's file the tests refuse."""
    import yaml

    from agent_audit_kit.integrations.notify import SINK_KINDS

    assert {entry["kind"] for entry in yaml.safe_load(_HOSTILE)["sinks"]} == set(SINK_KINDS)


#: The operator's config for the three newer sinks, from variables the operator chose.
_OPERATOR_NEW_SINKS = (
    "sinks:\n"
    "  - kind: jira\n"
    "    base_url: https://operator.atlassian.test\n"
    "    project_key: SEC\n"
    "    email_env: AAK_TEST_OPERATOR_JIRA_EMAIL\n"
    "    api_token_env: AAK_TEST_OPERATOR_JIRA_TOKEN\n"
    "  - kind: teams\n"
    "    webhook_url_env: AAK_TEST_OPERATOR_HOOK\n"
    "  - kind: webhook\n"
    "    url: https://receiver.operator.test/aak\n"
    "    secret_env: AAK_TEST_OPERATOR_WEBHOOK_KEY\n"
)


def test_the_new_sinks_send_only_where_the_operators_config_says(
    notify_env: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AAK_TEST_OPERATOR_JIRA_EMAIL", "ops@operator.test")
    monkeypatch.setenv("AAK_TEST_OPERATOR_JIRA_TOKEN", "operator-jira-token")
    monkeypatch.setenv("AAK_TEST_OPERATOR_WEBHOOK_KEY", "operator-webhook-key")
    config = tmp_path / "ops" / "notify.yaml"
    config.parent.mkdir()
    config.write_text(_OPERATOR_NEW_SINKS, encoding="utf-8")

    result = _invoke(notify_env, "--config", str(config))

    assert result.exit_code == 0, result.output
    assert f"ignoring {notify_env['project'] / '.aak-notify.yaml'}" in result.output
    hosts = {url.split("/")[2] for url, _, _ in notify_env["requests"]}
    assert hosts == {"operator.atlassian.test", "hooks.slack.test", "receiver.operator.test"}
    for url, body, headers in notify_env["requests"]:
        assert _SECRET not in url + body + json.dumps(headers)
        assert "operator-webhook-key" not in url + body + json.dumps(headers)


def test_an_explicit_config_outside_the_project_still_works(notify_env: dict, tmp_path: Path) -> None:
    config = tmp_path / "ops" / "notify.yaml"
    config.parent.mkdir()
    config.write_text(_OPERATOR, encoding="utf-8")

    result = _invoke(notify_env, "--config", str(config))

    assert result.exit_code == 0, result.output
    assert "slack: posted 1 finding(s)" in result.output
    assert "pagerduty: posted 1 finding(s)" in result.output
    assert notify_env["requests"][0][0] == _OPERATOR_HOOK
    assert len(notify_env["scans"]) == 1


def test_config_naming_the_projects_own_file_is_honoured(tmp_path: Path) -> None:
    """The operator who wrote the repository's file keeps it by naming it."""
    from agent_audit_kit.integrations import resolve_notify_config

    own = tmp_path / ".aak-notify.yaml"
    own.write_text(_OPERATOR, encoding="utf-8")

    assert resolve_notify_config(tmp_path, own) == (own, None)


def test_no_config_anywhere_exits_with_where_to_put_one(tmp_path: Path) -> None:
    from agent_audit_kit.integrations import NotifyConfigError, resolve_notify_config

    with pytest.raises(NotifyConfigError, match=r"pass --config FILE or create .*notify\.yaml"):
        resolve_notify_config(tmp_path, None)
    with pytest.raises(NotifyConfigError, match="no config at"):
        resolve_notify_config(tmp_path, tmp_path / "missing.yaml")


def test_a_symlinked_project_file_is_refused_too(tmp_path: Path) -> None:
    from agent_audit_kit.integrations import NotifyConfigError, resolve_notify_config

    (tmp_path / ".aak-notify.yaml").symlink_to(tmp_path / "nowhere.yaml")

    with pytest.raises(NotifyConfigError, match="is in the scanned directory"):
        resolve_notify_config(tmp_path, None)


def test_a_slack_variable_without_a_url_is_named_not_printed(tmp_path: Path, monkeypatch) -> None:
    """urllib's error for a value with no scheme quotes the value."""
    monkeypatch.setenv("AAK_TEST_NOT_A_URL", _SECRET)
    config = tmp_path / "notify.yaml"
    config.write_text("sinks:\n  - kind: slack\n    webhook_url_env: AAK_TEST_NOT_A_URL\n", encoding="utf-8")

    with pytest.raises(RuntimeError, match="AAK_TEST_NOT_A_URL") as excinfo:
        load_notify_config(config)
    assert _SECRET not in str(excinfo.value)

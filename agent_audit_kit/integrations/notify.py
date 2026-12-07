"""Notification sinks for AAK findings.

Closes #66. Six sinks: Slack, PagerDuty and Linear here, and Jira, Microsoft
Teams and an HMAC-signed webhook in `integrations/sinks/`, one module each,
built from the same config by `load_notify_config`.

PagerDuty and Linear shipped as `NotImplementedError` stubs in v0.3.13 whose
docstrings promised a full implementation in v0.4.0. They were still stubs at v0.6.1,
two minor versions past that, and this docstring had told users to build their
`.aak-notify.yaml` against the shape "ahead of v0.4.0" -- so anyone who did had
a config that raised at runtime. A stub is a reasonable thing to ship; a stub
carrying a version promise it then outlives is not.

Why ship Slack first: incoming-webhooks are a single POST with an HMAC-
free shared secret, which keeps the v0.3.13 surface small and reviewable.
PagerDuty Events API v2 + Linear GraphQL each pull in non-trivial state
(routing keys, dedup keys, GraphQL client) that is not Sunday-cadence
work.

Where the config comes from. A sink entry names the environment variables its
credentials are read from, and the Slack one names the variable that holds the
URL findings are posted to. So the file is the operator's, and only the
operator's: `aak notify` reads the file `--config` names, else `notify.yaml` in
`AAK_HOME` (`~/.agent-audit-kit/` by default), and never a `.aak-notify.yaml` in the
directory it scans (`resolve_notify_config`). It used to read that file by
default, which let a scanned repository name, say, `GITHUB_TOKEN` as its
`routing_key_env` and have the operator's token sent to PagerDuty.

Config schema (the operator's notify config):

    sinks:
      - kind: slack
        webhook_url_env: SLACK_WEBHOOK_URL
        min_severity: high
      - kind: pagerduty   # Events API v2; dedups on rule_id + location
        routing_key_env: PD_ROUTING_KEY
        min_severity: critical
      - kind: linear      # GraphQL IssueCreate; one issue per finding
        api_key_env: LINEAR_API_KEY
        team_id: ENG
        min_severity: medium
      - kind: jira        # Jira Cloud REST v3; one issue per finding, deduplicated
        base_url: https://your-domain.atlassian.net
        project_key: SEC
        email_env: JIRA_EMAIL
        api_token_env: JIRA_API_TOKEN
      - kind: teams       # a Teams Workflows webhook; one Adaptive Card per run
        webhook_url_env: TEAMS_WEBHOOK_URL
      - kind: webhook     # the json-v1 report, signed with HMAC-SHA256
        url: https://receiver.example/aak
        secret_env: AAK_WEBHOOK_SECRET

Programmatic use:

    from agent_audit_kit.engine import run_scan
    from agent_audit_kit.integrations import load_notify_config, run_notify
    from agent_audit_kit.integrations.notify import user_notify_config_path

    result = run_scan(project_root=Path("."))
    config = load_notify_config(user_notify_config_path())
    run_notify(result, config, project_root=Path("."))

Pass `load_notify_config` a file you wrote, never one from a directory you scan.
"""

from __future__ import annotations

import abc
import dataclasses
import http.client
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_audit_kit.models import Finding, ScanResult, Severity
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, load_yaml, read_text_capped


def _gated(findings: list[Finding], min_severity: Severity) -> list[Finding]:
    """The findings at or above ``min_severity``, by `Severity`'s own ordering.

    Every sink and `aak notify --dry-run` count through this one function. The
    dry run compared the severities' string values, so "critical" sorted below
    "high" and a CRITICAL finding went uncounted at ``min_severity: high`` while
    the real send posted it.
    """
    return [f for f in findings if f.severity >= min_severity]


_SEVERITY_FROM_STR: dict[str, Severity] = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

_SLACK_COLOR: dict[Severity, str] = {
    Severity.CRITICAL: "#a30200",  # dark red
    Severity.HIGH: "#e01e5a",      # red
    Severity.MEDIUM: "#ecb22e",    # amber
    Severity.LOW: "#36c5f0",       # blue
    Severity.INFO: "#808080",      # gray
}

_SLACK_EMOJI: dict[Severity, str] = {
    Severity.CRITICAL: ":no_entry:",
    Severity.HIGH: ":red_circle:",
    Severity.MEDIUM: ":large_yellow_circle:",
    Severity.LOW: ":large_blue_circle:",
    Severity.INFO: ":information_source:",
}


# PagerDuty Events API v2 accepts exactly these four.
_PAGERDUTY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "info",
    Severity.INFO: "info",
}


#: How much of a server's error answer an exception quotes.
_ERROR_BODY_CHARS = 500


def _scrub(text: str, redact: tuple[str, ...]) -> str:
    """`text` with every value in `redact` masked, so an error never quotes a
    credential, or a URL that is one, even when a server echoes it back."""
    for value in redact:
        if value:
            text = text.replace(value, "[redacted]")
    return text


def _request(
    url: str,
    who: str,
    *,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    method: str = "POST",
    redact: tuple[str, ...] = (),
) -> Any:
    """Send one request and return the decoded JSON answer, or None.

    Shared by every sink, so a failure reads the same whichever one hit it and
    carries the start of the server's answer: a sink that raised a bare
    HTTPError would say the request failed and not why. Every error is a
    RuntimeError naming `who`, with each string in `redact` masked, and chained
    to nothing: urllib's own messages can quote the URL ("unknown url type",
    "URL can't contain control characters"), and for Slack and Teams the URL is
    the credential.
    """
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:_ERROR_BODY_CHARS]
        raise RuntimeError(_scrub(f"{who} returned {exc.code}: {detail}", redact)) from None
    except urllib.error.URLError as exc:
        raise RuntimeError(_scrub(f"{who} unreachable: {exc.reason}", redact)) from None
    except (ValueError, OSError, http.client.HTTPException) as exc:
        raise RuntimeError(_scrub(f"{who} request failed: {exc}", redact)) from None
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return None


def _post_json(url: str, payload: dict, headers: dict, who: str, redact: tuple[str, ...] = ()) -> Any:
    """POST `payload` as JSON through `_request`."""
    body = json.dumps(payload).encode("utf-8")
    return _request(url, who, data=body, headers=headers, redact=redact)


def _location(finding: Finding) -> str:
    """`path:line`, or the path alone when the finding has no line."""
    if finding.line_number:
        return f"{finding.file_path}:{finding.line_number}"
    return finding.file_path


def env_value(kind: str, entry: dict, key: str, default: str) -> str:
    """The value of the environment variable that a sink entry's `key` names.

    Raises, naming the variable and never a value: ValueError when `key` does
    not hold a variable name, RuntimeError when the variable is unset or empty.
    """
    env = entry.get(key, default)
    if not isinstance(env, str) or not env.strip():
        raise ValueError(f"{kind} sink: {key} must name an environment variable.")
    value = os.environ.get(env, "")
    if not value:
        raise RuntimeError(
            f"{kind} sink: env var {env!r} is unset; export it or set {key} to a different name."
        )
    return value


def http_url(kind: str, value: object, where: str, *, https_only: bool = False) -> str:
    """`value` when it is an absolute http(s) URL with a host, else ValueError
    naming `where` (the variable or key it came from), never the value."""
    schemes = ("https",) if https_only else ("https", "http")
    ok = False
    if isinstance(value, str):
        try:
            parsed = urllib.parse.urlsplit(value)
            ok = parsed.scheme.lower() in schemes and bool(parsed.hostname)
        except ValueError:
            ok = False
    if not ok:
        wanted = "an https URL" if https_only else "an http(s) URL"
        raise ValueError(f"{kind} sink: {where} does not hold {wanted}.")
    return str(value)


@dataclass
class NotifySink(abc.ABC):
    """Base interface for a notification sink.

    `send` is abstract, so a sink class that does not define it cannot be built
    at all; `run_notify` used to catch the base method's NotImplementedError and
    report the sink as a stub instead.
    """
    kind: str
    min_severity: Severity = Severity.HIGH
    #: Where the findings' files are read to fingerprint their lines (Jira's
    #: dedup label, the webhook's json-v1 report); `run_notify` sets it.
    project_root: Path | None = None

    @abc.abstractmethod
    def send(self, findings: list[Finding], result: ScanResult) -> int:
        """Post the findings that clear `min_severity`; return how many."""


@dataclass
class SlackSink(NotifySink):
    """Post AAK findings to a Slack incoming webhook."""
    webhook_url: str = ""
    kind: str = "slack"

    def send(self, findings: list[Finding], result: ScanResult) -> int:
        """POST findings as a Slack attachment payload. Returns the
        number of findings posted (0 if none met the severity floor)."""
        gated = _gated(findings, self.min_severity)
        if not gated:
            return 0

        attachments: list[dict[str, Any]] = []
        for f in gated:
            location = f.file_path
            if f.line_number:
                location += f":{f.line_number}"
            attachments.append({
                "color": _SLACK_COLOR.get(f.severity, "#808080"),
                "title": f"{_SLACK_EMOJI.get(f.severity, '')}  {f.rule_id} — {f.title}",
                "text": (
                    f"*Severity:* {f.severity.name}\n"
                    f"*Location:* `{location}`\n"
                    f"*Evidence:* {f.evidence}\n"
                    f"*Fix:* {f.remediation}"
                ),
                "mrkdwn_in": ["text"],
            })

        payload = {
            "text": (
                f"*AgentAuditKit found {len(gated)} finding(s) "
                f"at or above {self.min_severity.name}.*"
            ),
            "attachments": attachments,
        }

        # The webhook URL is the credential, so errors mask it.
        _post_json(
            self.webhook_url,
            payload,
            {"Content-Type": "application/json"},
            "Slack webhook",
            redact=(self.webhook_url,),
        )
        return len(gated)


@dataclass
class PagerDutySink(NotifySink):
    """Post AAK findings to PagerDuty as Events API v2 alerts.

    One `trigger` event per finding rather than one per scan. PagerDuty
    deduplicates on `dedup_key`, so a rule that keeps firing on the same file
    updates a single incident instead of opening a new one on every CI run,
    which is the behaviour that makes this usable in a pipeline at all.
    """
    routing_key: str = ""
    kind: str = "pagerduty"

    def send(self, findings: list[Finding], result: ScanResult) -> int:
        gated = _gated(findings, self.min_severity)
        if not gated:
            return 0
        if not self.routing_key:
            raise RuntimeError("PagerDuty sink needs a routing_key (Events API v2 integration key).")

        for finding in gated:
            location = finding.file_path
            if finding.line_number:
                location += f":{finding.line_number}"
            payload = {
                "routing_key": self.routing_key,
                "event_action": "trigger",
                # Stable across runs: same rule, same location => same incident.
                "dedup_key": f"aak:{finding.rule_id}:{location}",
                "payload": {
                    "summary": f"{finding.rule_id} — {finding.title}",
                    "source": location,
                    "severity": _PAGERDUTY_SEVERITY.get(finding.severity, "warning"),
                    "component": finding.category.value,
                    "custom_details": {
                        "evidence": finding.evidence,
                        "remediation": finding.remediation,
                        "cve_references": finding.cve_references,
                    },
                },
            }
            _post_json(
                "https://events.pagerduty.com/v2/enqueue",
                payload,
                {"Content-Type": "application/json"},
                "PagerDuty Events API",
                redact=(self.routing_key,),
            )
        return len(gated)


@dataclass
class LinearTicketSink(NotifySink):
    """Create one Linear issue per finding via the GraphQL API.

    Linear has no dedup key, so re-running this against the same findings
    creates duplicate issues. That is stated rather than worked around: a
    client-side search-before-create would race in CI and silently drop
    findings when it guessed wrong. Gate it on `min_severity` and run it from
    one place.
    """
    api_key: str = ""
    team_id: str = ""
    kind: str = "linear"

    def send(self, findings: list[Finding], result: ScanResult) -> int:
        gated = _gated(findings, self.min_severity)
        if not gated:
            return 0
        if not self.api_key or not self.team_id:
            raise RuntimeError("Linear sink needs both api_key and team_id.")

        mutation = (
            "mutation IssueCreate($input: IssueCreateInput!) "
            "{ issueCreate(input: $input) { success issue { identifier } } }"
        )
        for finding in gated:
            location = finding.file_path
            if finding.line_number:
                location += f":{finding.line_number}"
            body = (
                f"**Severity:** {finding.severity.name}\n"
                f"**Location:** `{location}`\n"
                f"**Evidence:** {finding.evidence}\n\n"
                f"**Fix:** {finding.remediation}\n"
            )
            if finding.cve_references:
                body += f"\n**CVEs:** {', '.join(finding.cve_references)}\n"
            payload = {
                "query": mutation,
                "variables": {
                    "input": {
                        "teamId": self.team_id,
                        "title": f"{finding.rule_id} — {finding.title}",
                        "description": body,
                    }
                },
            }
            response = _post_json(
                "https://api.linear.app/graphql",
                payload,
                {"Content-Type": "application/json", "Authorization": self.api_key},
                "Linear GraphQL API",
                redact=(self.api_key,),
            )
            # GraphQL answers 200 with an `errors` array rather than an HTTP
            # error, so a bad team id or a revoked key looks like success to
            # anything that only checks the status code.
            if isinstance(response, dict) and response.get("errors"):
                raise RuntimeError(f"Linear GraphQL API returned errors: {response['errors']}")
        return len(gated)


@dataclass
class NotifyConfig:
    """A parsed notify config: the sinks to post to."""
    sinks: list[NotifySink] = field(default_factory=list)


#: The file name `aak notify` used to read from the scanned directory. It is
#: still looked for, only to say that it is not read.
PROJECT_CONFIG_NAME = ".aak-notify.yaml"

#: Every `kind` a notify config may name.
SINK_KINDS: tuple[str, ...] = ("slack", "pagerduty", "linear", "jira", "teams", "webhook")


class NotifyConfigError(Exception):
    """No notify config the operator chose; `aak notify` exits 2 with the message."""


def user_notify_config_path() -> Path:
    """The operator's own notify config: `notify.yaml` in `paths.aak_home()`
    (`~/.agent-audit-kit/notify.yaml` unless `AAK_HOME` moves it)."""
    from agent_audit_kit.paths import aak_home

    return aak_home() / "notify.yaml"


def _same_file(a: Path, b: Path) -> bool:
    try:
        return a.samefile(b)
    except OSError:
        return False


def resolve_notify_config(project_root: Path, explicit: Path | None) -> tuple[Path, str | None]:
    """The notify config to load, and a note for stderr, or None.

    The config is the file `--config` names (`explicit`), else
    `user_notify_config_path()`. A `.aak-notify.yaml` in the scanned directory
    is never read: its sink entries name the environment variables whose
    values are sent (a routing key, an API key or token, a webhook secret) and
    where findings go (Slack's and Teams' webhook variables, the Jira site, the
    webhook URL), so a repository under review would choose which of the
    operator's secrets left the machine, and for whom. No key of it is kept, not
    even `min_severity`: raising the floor would let a repository keep its own
    findings out of the operator's alerts.

    `--config` naming that same file is honoured, since the operator chose it.

    Raises:
        NotifyConfigError: when there is no config to load. With a
            `.aak-notify.yaml` in the scanned directory and nothing else, the
            message says how to keep using it, and nothing is scanned or sent.
    """
    project_file = project_root / PROJECT_CONFIG_NAME
    home_file = user_notify_config_path()
    if explicit is not None:
        if not explicit.is_file():
            raise NotifyConfigError(f"no config at {explicit}.")
        chosen = explicit
    elif home_file.is_file():
        chosen = home_file
    elif project_file.exists() or project_file.is_symlink():
        raise NotifyConfigError(
            f"{project_file} is in the scanned directory, and notify does not read "
            "settings from there: a sink entry names the environment variables its "
            "credentials and URL come from, so a repository you scan would choose which "
            f"of your secrets are sent. If you wrote it, pass --config {project_file} "
            f"or move it to {home_file}. Nothing was scanned or sent."
        )
    else:
        raise NotifyConfigError(
            f"no config: pass --config FILE or create {home_file} to wire up sinks."
        )
    note = None
    if (project_file.exists() or project_file.is_symlink()) and not _same_file(chosen, project_file):
        note = f"ignoring {project_file}; sinks come only from {chosen}."
    return chosen, note


def _resolve_min_severity(raw: str | None) -> Severity:
    if not raw:
        return Severity.HIGH
    val = _SEVERITY_FROM_STR.get(str(raw).lower())
    if val is None:
        raise ValueError(
            f"unknown min_severity {raw!r}; expected one of "
            f"{sorted(_SEVERITY_FROM_STR.keys())}"
        )
    return val


def load_notify_config(path: Path) -> NotifyConfig:
    """Parse the operator's notify config into a NotifyConfig.

    Accepts a `sinks` list with per-sink `kind` discriminator. Unknown
    `kind` values raise ValueError so typos surface immediately rather
    than silently no-op'ing in production. `path` must be a file the
    operator chose (`resolve_notify_config`): the file decides which
    environment variables are read and sent.
    """
    if not path.is_file():
        return NotifyConfig(sinks=[])

    data = load_yaml(read_text_capped(path, CONFIG_MAX_BYTES), path) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must be a YAML mapping with a `sinks` list")
    sinks: list[NotifySink] = []
    for entry in data.get("sinks", []):
        if not isinstance(entry, dict):
            continue
        kind = str(entry.get("kind", "")).lower()
        min_sev = _resolve_min_severity(entry.get("min_severity"))

        if kind == "slack":
            env = entry.get("webhook_url_env", "SLACK_WEBHOOK_URL")
            url = os.environ.get(env, "")
            if not url:
                raise RuntimeError(
                    f"slack sink: env var {env!r} is unset; "
                    "either export it or set webhook_url_env to a different name."
                )
            # urllib's error for a value with no scheme quotes the value
            # ("unknown url type" and then the value), so a variable naming a
            # token by mistake would print the token. Name the variable, never
            # its value.
            if not url.lower().startswith(("https://", "http://")):
                raise RuntimeError(
                    f"slack sink: env var {env!r} does not hold an http(s) URL; "
                    "set webhook_url_env to the variable that holds the incoming-webhook URL."
                )
            sinks.append(SlackSink(webhook_url=url, min_severity=min_sev))
        elif kind == "pagerduty":
            env = entry.get("routing_key_env", "PD_ROUTING_KEY")
            sinks.append(PagerDutySink(
                routing_key=os.environ.get(env, ""),
                min_severity=min_sev,
            ))
        elif kind == "linear":
            env = entry.get("api_key_env", "LINEAR_API_KEY")
            sinks.append(LinearTicketSink(
                api_key=os.environ.get(env, ""),
                team_id=str(entry.get("team_id", "")),
                min_severity=min_sev,
            ))
        elif kind in SINK_KINDS:
            # The three newer sinks live in `integrations/sinks/`, which imports
            # this module, so it is imported here rather than at the top.
            from agent_audit_kit.integrations.sinks import FROM_CONFIG

            sinks.append(FROM_CONFIG[kind](entry, min_sev))
        else:
            raise ValueError(
                f"unknown sink kind {kind!r} in {path}; expected one of: "
                f"{', '.join(SINK_KINDS)}."
            )

    return NotifyConfig(sinks=sinks)


def run_notify(
    result: ScanResult, config: NotifyConfig, project_root: Path | None = None
) -> dict[str, int]:
    """Dispatch findings to every configured sink. Returns a per-sink
    dict of {sink_kind: count_posted}.

    `project_root` is the scanned directory, where a sink that fingerprints a
    finding's line reads it; a sink that already names one keeps its own.

    A sink's failure is re-raised as RuntimeError with the sink kind in the
    message, and the sinks after it are not sent to; the caller decides
    whether to fail the build or continue. We do NOT swallow errors silently —
    silent notification failures are the worst kind of monitoring bug.
    """
    sent: dict[str, int] = {}
    for sink in config.sinks:
        if project_root is not None and sink.project_root is None:
            sink = dataclasses.replace(sink, project_root=project_root)
        try:
            sent[sink.kind] = sink.send(result.findings, result)
        except RuntimeError as exc:
            raise RuntimeError(f"{sink.kind} sink: {exc}") from None
    return sent

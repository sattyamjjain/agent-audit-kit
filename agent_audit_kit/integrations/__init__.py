"""Notification sinks for AAK findings: Slack, PagerDuty, Linear, Jira, Teams, webhook.

Closes #66. Slack posts to an incoming webhook, PagerDuty through Events API
v2, Linear through the GraphQL IssueCreate mutation; Jira Cloud, a Teams
Workflows webhook and an HMAC-signed generic webhook are in `sinks/`.
PagerDuty and Linear were stubs from v0.3.13 until v0.6.2. The config comes
only from the operator (`resolve_notify_config`), never from a scanned directory.
"""
from __future__ import annotations

from agent_audit_kit.integrations.notify import (
    LinearTicketSink,
    NotifyConfig,
    NotifyConfigError,
    NotifySink,
    PagerDutySink,
    SlackSink,
    load_notify_config,
    resolve_notify_config,
    run_notify,
)
from agent_audit_kit.integrations.sinks import JiraSink, TeamsSink, WebhookSink

__all__ = [
    "JiraSink",
    "LinearTicketSink",
    "NotifyConfig",
    "NotifyConfigError",
    "NotifySink",
    "PagerDutySink",
    "SlackSink",
    "TeamsSink",
    "WebhookSink",
    "load_notify_config",
    "resolve_notify_config",
    "run_notify",
]

"""The notify sinks after Slack, PagerDuty and Linear: Jira, Teams and a signed webhook.

Each module holds one sink class and the function that builds it from a
`kind:` entry of the operator's notify config; `load_notify_config` looks the
function up in `FROM_CONFIG`. They share `notify.py`'s severity gate
(`_gated`), its transport (`_request`, which masks credentials in errors) and
its config readers (`env_value`, `http_url`), which name a variable in an
error and never print its value.
"""

from __future__ import annotations

from typing import Callable

from agent_audit_kit.integrations.notify import NotifySink
from agent_audit_kit.integrations.sinks.jira import JiraSink, jira_from_config
from agent_audit_kit.integrations.sinks.teams import TeamsSink, teams_from_config
from agent_audit_kit.integrations.sinks.webhook import WebhookSink, webhook_from_config
from agent_audit_kit.models import Severity

#: `kind` -> the function that builds that sink from its config entry.
FROM_CONFIG: dict[str, Callable[[dict, Severity], NotifySink]] = {
    "jira": jira_from_config,
    "teams": teams_from_config,
    "webhook": webhook_from_config,
}

__all__ = ["FROM_CONFIG", "JiraSink", "TeamsSink", "WebhookSink"]

"""Microsoft Teams sink: one Adaptive Card per run, through a Workflows webhook.

Office 365 Connectors in Teams, the incoming webhooks this sink would once have
used, "were retired in May 2026"; a webhook URL now comes from the Workflows
app's "When a Teams webhook request is received" trigger (for instance the
"Send webhook alerts to a channel" template). The payload is the one that
trigger documents: `type: "message"` and an `attachments` list whose item has
`contentType: "application/vnd.microsoft.card.adaptive"`, `contentUrl: null`
and the card as `content`. Checked 2026-12-06 against
https://learn.microsoft.com/en-us/connectors/teams/#microsoft-teams-webhook and
https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook,
which also gives the 28 KB message limit the card is kept under.

The URL carries the workflow's signature in its query, so it is a credential:
it is read from the variable `webhook_url_env` names, and no error quotes it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from agent_audit_kit import __version__
from agent_audit_kit.integrations.notify import (
    NotifySink,
    _gated,
    _location,
    _post_json,
    env_value,
    http_url,
)
from agent_audit_kit.models import Finding, ScanResult, Severity

#: The most the card may take as JSON. Teams refuses a message over 28 KB, and
#: the trigger's own wrapping takes some of that.
CARD_BUDGET_BYTES = 24_000
#: Evidence and fix text quoted per finding.
_FACT_CHARS = 300

_COLOR: dict[Severity, str] = {
    Severity.CRITICAL: "Attention",
    Severity.HIGH: "Attention",
    Severity.MEDIUM: "Warning",
    Severity.LOW: "Default",
    Severity.INFO: "Default",
}


def _clip(text: str) -> str:
    return text if len(text) <= _FACT_CHARS else text[: _FACT_CHARS - 3] + "..."


def _finding_block(finding: Finding) -> dict[str, Any]:
    facts = [
        {"title": "Severity", "value": finding.severity.name},
        {"title": "Location", "value": _location(finding)},
    ]
    if finding.evidence:
        facts.append({"title": "Evidence", "value": _clip(finding.evidence)})
    if finding.remediation:
        facts.append({"title": "Fix", "value": _clip(finding.remediation)})
    return {
        "type": "Container",
        "separator": True,
        "items": [
            {
                "type": "TextBlock",
                "text": f"{finding.rule_id}: {finding.title}",
                "weight": "Bolder",
                "color": _COLOR.get(finding.severity, "Default"),
                "wrap": True,
            },
            {"type": "FactSet", "facts": facts},
        ],
    }


def card_payload(findings: list[Finding], min_severity: Severity) -> dict[str, Any]:
    """The Workflows webhook body for `findings`, which already cleared the floor.

    Findings are added in order until the card would pass `CARD_BUDGET_BYTES`;
    the card then says how many it left out.
    """
    body: list[dict[str, Any]] = [{
        "type": "TextBlock",
        "text": f"AgentAuditKit found {len(findings)} finding(s) at or above {min_severity.name}.",
        "size": "Medium",
        "weight": "Bolder",
        "wrap": True,
    }]
    used = len(json.dumps(body)) + 600  # the envelope and the closing line
    shown = 0
    for finding in findings:
        block = _finding_block(finding)
        size = len(json.dumps(block)) + 2
        if used + size > CARD_BUDGET_BYTES:
            break
        body.append(block)
        used += size
        shown += 1
    closing = f"Sent by AgentAuditKit {__version__}."
    if shown < len(findings):
        closing = (
            f"{len(findings) - shown} more not shown, to keep the card under Teams' message "
            f"size limit; the scan report lists them all. {closing}"
        )
    body.append({"type": "TextBlock", "text": closing, "isSubtle": True, "wrap": True})
    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.2",
                "body": body,
            },
        }],
    }


@dataclass
class TeamsSink(NotifySink):
    """Post one Adaptive Card listing the findings to a Teams Workflows webhook."""

    webhook_url: str = ""
    kind: str = "teams"

    def send(self, findings: list[Finding], result: ScanResult) -> int:
        """POST the card. Returns how many findings cleared the floor (0 posts nothing)."""
        gated = _gated(findings, self.min_severity)
        if not gated:
            return 0
        if not self.webhook_url:
            raise RuntimeError("Teams sink needs a webhook_url.")
        _post_json(
            self.webhook_url,
            card_payload(gated, self.min_severity),
            {"Content-Type": "application/json", "User-Agent": f"agent-audit-kit/{__version__}"},
            "Teams workflow webhook",
            redact=(self.webhook_url,),
        )
        return len(gated)


def teams_from_config(entry: dict, min_severity: Severity) -> TeamsSink:
    """A TeamsSink from one `kind: teams` entry: the URL comes from the variable
    `webhook_url_env` names (default `TEAMS_WEBHOOK_URL`)."""
    env = entry.get("webhook_url_env", "TEAMS_WEBHOOK_URL")
    url = env_value("teams", entry, "webhook_url_env", "TEAMS_WEBHOOK_URL")
    return TeamsSink(
        webhook_url=http_url("teams", url, f"env var {env!r}"),
        min_severity=min_severity,
    )

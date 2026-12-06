"""Generic webhook sink: the json-v1 report, signed with HMAC-SHA256.

One POST per run whose body is the scan's json-v1 report
(`output/json_report.py`, `schema/scan-report-v1.schema.json`) with the sink's
`min_severity` as the report's floor. Two headers let the receiver check that
the body came from someone holding the shared secret and is recent:

    X-AAK-Timestamp: <Unix seconds>
    X-AAK-Signature: sha256=<hex HMAC-SHA256(secret, "<timestamp>." + body)>

The signature covers the exact bytes sent, so a receiver verifies the raw body
before parsing it; re-serialising the JSON changes the bytes. The timestamp is
signed with the body, so a receiver that refuses one older than a few minutes
refuses a replay too. `verify_signature` is the check in Python, and
docs/integrations/notify.md shows it for a receiver without AAK installed.
The signature header's name is the config's `header` (header names are
case-insensitive; urllib sends `X-aak-signature`).
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import re
import time
from dataclasses import dataclass

from agent_audit_kit import __version__
from agent_audit_kit.integrations.notify import NotifySink, _gated, _request, env_value, http_url
from agent_audit_kit.models import Finding, ScanResult, Severity

TIMESTAMP_HEADER = "X-AAK-Timestamp"
SIGNATURE_HEADER = "X-AAK-Signature"
#: How old a timestamp `verify_signature` accepts by default, in seconds.
DEFAULT_TOLERANCE_SECONDS = 300

_HEADER_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")
#: Headers the sink sets itself, which `header` may not replace.
_RESERVED_HEADERS = frozenset({"content-type", "user-agent", "host", "content-length", TIMESTAMP_HEADER.lower()})


def signature(secret: bytes, timestamp: str, body: bytes) -> str:
    """`sha256=` and the hex HMAC-SHA256 of `<timestamp>.<body>` under `secret`."""
    mac = hmac.new(secret, timestamp.encode("ascii") + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def verify_signature(
    secret: bytes,
    timestamp: str,
    body: bytes,
    received: str,
    *,
    now: float | None = None,
    tolerance: int = DEFAULT_TOLERANCE_SECONDS,
) -> bool:
    """True when `received` signs `body` and `timestamp`, and the timestamp is
    within `tolerance` seconds of `now` (default: the clock)."""
    if not timestamp.isdigit():
        return False
    current = time.time() if now is None else now
    if abs(current - int(timestamp)) > tolerance:
        return False
    return hmac.compare_digest(signature(secret, timestamp, body), received)


@dataclass
class WebhookSink(NotifySink):
    """POST the json-v1 report, signed, to a URL the operator chose."""

    url: str = ""
    secret: str = ""
    header: str = SIGNATURE_HEADER
    kind: str = "webhook"

    def send(self, findings: list[Finding], result: ScanResult) -> int:
        """POST the report when a finding clears `min_severity`; returns how many did."""
        gated = _gated(findings, self.min_severity)
        if not gated:
            return 0
        if not self.url or not self.secret:
            raise RuntimeError("webhook sink needs a url and a secret.")
        from agent_audit_kit.output.json_report import format_results

        if findings is not result.findings:
            result = dataclasses.replace(result, findings=list(findings))
        body = format_results(result, min_severity=self.min_severity, project_root=self.project_root).encode("utf-8")
        timestamp = str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"agent-audit-kit/{__version__}",
            TIMESTAMP_HEADER: timestamp,
            self.header: signature(self.secret.encode("utf-8"), timestamp, body),
        }
        _request(self.url, "webhook", data=body, headers=headers, redact=(self.secret, self.url))
        return len(gated)


def webhook_from_config(entry: dict, min_severity: Severity) -> WebhookSink:
    """A WebhookSink from one `kind: webhook` entry.

    The URL is `url`, or the variable `url_env` names when the URL itself is a
    secret; the HMAC secret comes from the variable `secret_env` names (default
    `AAK_WEBHOOK_SECRET`), never from the file.
    """
    if ("url" in entry) == ("url_env" in entry):
        raise ValueError("webhook sink: give exactly one of url and url_env.")
    if "url" in entry:
        url = http_url("webhook", entry.get("url"), "url")
    else:
        env = entry.get("url_env")
        url = http_url("webhook", env_value("webhook", entry, "url_env", ""), f"env var {env!r}")
    header = entry.get("header", SIGNATURE_HEADER)
    if (
        not isinstance(header, str)
        or not _HEADER_NAME_RE.fullmatch(header)
        or header.lower() in _RESERVED_HEADERS
    ):
        raise ValueError(
            "webhook sink: header must be an HTTP header name (letters, digits and dashes) "
            "other than the ones the sink sets itself."
        )
    if "secret" in entry:
        raise ValueError("webhook sink: put the secret in an environment variable and name it with secret_env.")
    return WebhookSink(
        url=url,
        secret=env_value("webhook", entry, "secret_env", "AAK_WEBHOOK_SECRET"),
        header=header,
        min_severity=min_severity,
    )

# Notifications: `aak notify`

`aak notify PATH` scans `PATH` and sends the findings to the sinks in your
notify config: Slack, PagerDuty, Linear, Jira Cloud, a Microsoft Teams channel,
or any HTTPS endpoint as a signed JSON report. Each sink has its own
`min_severity` (default `high`) and sends only the findings at or above it.

```bash
aak notify . --dry-run                     # what each sink would send; no network
aak notify . --config ops/notify.yaml      # send
```

## Where the config comes from

A sink entry names the environment variables its credentials come from, and
where findings go. So the config is yours only: `aak notify` reads the file
`--config` names, else `~/.agent-audit-kit/notify.yaml`. A `.aak-notify.yaml`
in the scanned directory is never read; on its own it makes `aak notify` exit 2
before scanning, so a repository under review cannot name your `GITHUB_TOKEN`
as a Jira token or send your findings to its own webhook. If you wrote that
file yourself, pass it with `--config`. A CI job that keeps its notify config
inside the checkout reads whatever a pull request puts there, so keep the file
outside the checkout or under code-owner review.

Secrets are never written in the file. Every credential, and every URL that is
itself a credential (Slack's and Teams' webhook URLs), is read from an
environment variable the entry names with a `*_env` key. An unset variable
stops the run with exit 2 and names the variable; no error prints a value.

## The config file

```yaml
sinks:
  - kind: slack
    webhook_url_env: SLACK_WEBHOOK_URL
    min_severity: high
  - kind: pagerduty
    routing_key_env: PD_ROUTING_KEY
    min_severity: critical
  - kind: linear
    api_key_env: LINEAR_API_KEY
    team_id: ENG
    min_severity: medium
  - kind: jira
    base_url: https://your-domain.atlassian.net
    project_key: SEC
    issue_type: Bug                 # optional, default Bug
    labels: [agent-audit-kit]       # optional, added to every issue
    email_env: JIRA_EMAIL
    api_token_env: JIRA_API_TOKEN
    min_severity: high
  - kind: teams
    webhook_url_env: TEAMS_WEBHOOK_URL
    min_severity: critical
  - kind: webhook
    url: https://receiver.example.com/aak   # or url_env: NAME
    secret_env: AAK_WEBHOOK_SECRET
    header: X-AAK-Signature                 # optional, the signature header's name
    min_severity: medium
```

| Sink | Sends | Repeats across runs |
|---|---|---|
| `slack` | One message per run, one attachment per finding | Every run posts again |
| `pagerduty` | One Events API v2 `trigger` per finding | PagerDuty deduplicates on `aak:<rule>:<path:line>` |
| `linear` | One issue per finding | Every run files again; Linear has no dedup key |
| `jira` | One issue per finding | Not while an issue with the finding's label is open ([below](#jira-cloud)) |
| `teams` | One Adaptive Card per run | Every run posts again |
| `webhook` | One POST per run: the [json-v1 report](../reference/json-report.md), signed | Every run posts again |

Each sink sends the rule id, title, severity, file and line, the evidence
(with credential values masked) and the fix. A sink with no finding at or above
its floor sends nothing.

## Jira Cloud

One issue per finding, through Jira Cloud's REST API v3 (`POST
/rest/api/3/issue`), with Basic auth from the account email in `email_env` and
an [API token](https://id.atlassian.com/manage-profile/security/api-tokens) in
`api_token_env`. `base_url` must be `https://`: the token goes in every request.
The description is an Atlassian Document Format document with the rule, the
severity, the location, the evidence in a code block, the fix, the CVE ids and
a link to the rule's page.

Each issue carries a label `aak-` plus 16 hex digits, a hash of the finding's
file path and its SARIF `primaryLocationLineHash`, the value GitHub code
scanning matches alerts on. It stays the same when code above the line moves
and changes when the flagged line itself changes. Before filing, the sink
searches the project (`GET /rest/api/3/search/jql`) for an issue with that
label whose status category is not Done, and files nothing when it finds one.
So:

- a finding whose issue is open is not filed again, run after run;
- a finding whose issue was closed but still fires is filed again on the next
  run. To stop that, accept the finding with a
  [waiver](../how-to/suppress-and-baseline.md), which also keeps it out of
  `aak scan`'s verdict;
- Jira's search is eventually consistent, so two runs a few seconds apart can
  both file the same finding. Within one run a label is filed once.

The sink works with Jira Cloud only. Jira Data Center's REST API is v2, takes a
plain-text description and authenticates with a personal access token.
`aak notify` prints how many issues it created; findings that already had one
are not counted.

Atlassian's references: [create issue](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-post),
[search with JQL](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/#api-rest-api-3-search-jql-get)
(the older `/rest/api/3/search` has been
[removed from Jira Cloud](https://confluence.atlassian.com/jirakb/run-jql-search-query-using-jira-cloud-rest-api-1289424308.html)),
and [Atlassian Document Format](https://developer.atlassian.com/cloud/jira/platform/apis/document/structure/).

## Microsoft Teams

Office 365 Connectors in Teams, and with them the old incoming-webhook URLs,
[were retired in May 2026](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook).
Create the URL with the Workflows app instead: on the channel, choose
**Workflows**, then a template such as **Send webhook alerts to a channel**,
and copy the URL it gives you into the variable `webhook_url_env` names. Leave
the trigger's "who can trigger" setting at **Anyone**: the sink sends no
authentication token, and the URL's own signature is what protects it.

The sink posts one Adaptive Card per run, in the shape the
[webhook trigger](https://learn.microsoft.com/en-us/connectors/teams/#microsoft-teams-webhook)
documents (`type: "message"`, one attachment of type
`application/vnd.microsoft.card.adaptive`). Teams refuses a message over 28 KB,
so the card lists findings until it reaches 24,000 bytes and then says how many
it left out; evidence and fix text are cut at 300 characters each.

## Signed webhook

One POST per run to `url` (or to the URL in the variable `url_env` names), whose
body is the scan's [json-v1 report](../reference/json-report.md) with the
sink's `min_severity` as the report's floor (`summary.minSeverity`). Two headers
let the receiver check it:

```text
X-AAK-Timestamp: 1765000000
X-AAK-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>" under the shared secret>
```

The HMAC covers the timestamp, a full stop and the exact body bytes. A receiver
must verify the raw bytes it received before parsing them, because
re-serialising the JSON changes them, and should refuse a timestamp more than a
few minutes old, which refuses a replayed request too. `header` renames the
signature header (for a receiver that expects, say, `X-Hub-Signature-256`);
header names are case-insensitive, and Python's urllib sends them as
`X-aak-signature`. The secret is read from the variable `secret_env` names;
writing `secret:` in the file is refused.

A receiver in Python, with nothing from AAK installed:

```python
import hashlib
import hmac
import time


def verify_aak_signature(secret: bytes, headers, body: bytes, tolerance: int = 300) -> bool:
    """True when `body`, the raw request bytes, carries a valid AAK signature."""
    timestamp = headers.get("X-AAK-Timestamp", "")
    received = headers.get("X-AAK-Signature", "")
    if not timestamp.isdigit() or abs(time.time() - int(timestamp)) > tolerance:
        return False
    expected = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest("sha256=" + expected, received)
```

In Flask that is `verify_aak_signature(SECRET, request.headers, request.get_data())`;
web frameworks give a header mapping that ignores case, so the names match
however they arrive. With AAK installed,
`agent_audit_kit.integrations.sinks.webhook.verify_signature` does the same.

## Dry run, errors and exit codes

`--dry-run` scans and prints, for each sink, how many findings clear its floor,
without a network call. The config is still loaded, so an unset variable is
reported there too.

| Exit | When |
|---|---|
| 0 | Every sink sent, or had nothing at or above its floor |
| 2 | No config; a `.aak-notify.yaml` in the scanned directory and nothing else; an entry that is malformed or names an unset variable (before the scan); a sink's request failed (the sinks after it are not sent to) |

An error names the sink and the variable or the server's answer, never a
credential or a webhook URL.

## From Python

```python
from pathlib import Path

from agent_audit_kit.engine import run_scan
from agent_audit_kit.integrations import load_notify_config, run_notify

root = Path(".")
result = run_scan(project_root=root)
config = load_notify_config(Path.home() / ".agent-audit-kit" / "notify.yaml")
run_notify(result, config, project_root=root)
```

Pass `load_notify_config` a file you wrote, never one from a directory you scan.
Every network use, with what it sends, is listed in
[Data handling](../trust/data-handling.md).

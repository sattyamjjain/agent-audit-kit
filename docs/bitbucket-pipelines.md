# Bitbucket Pipelines Integration

Bitbucket shows a commit's security findings in its pull requests through Code
Insights. AgentAuditKit's Bitbucket step scans the repository, and
`aak bitbucket-insights` posts the SARIF as a Code Insights report with
annotations on the changed lines.

## Use the step

Copy [`ci/bitbucket/bitbucket-pipelines.yml`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/ci/bitbucket/bitbucket-pipelines.yml)
to the repository root, or its step into your `bitbucket-pipelines.yml`:

```yaml
pipelines:
  default:
    - step:
        name: AgentAuditKit
        image: ghcr.io/sattyamjjain/agent-audit-kit:0.6.39
        script:
          - mkdir -p test-results
          - agent-audit-kit scan . --format sarif -o aak.sarif --extra-report junit=test-results/aak-junit.xml --fail-on high
        after-script:
          - agent-audit-kit bitbucket-insights aak.sarif --fail-on high
        artifacts:
          - aak.sarif
```

Pipelines replaces an image's entrypoint with its own shell
([Atlassian](https://support.atlassian.com/bitbucket-cloud/kb/bitbucket-pipelines-does-not-execute-the-build-images-entrypoint-cmd-script/)),
so the step runs the release's image as it is.

Code Insights needs a token. Create a repository access token (**Repository
settings > Access tokens**) and store it as a secured repository variable named
`AAK_BITBUCKET_TOKEN`. Bitbucket's API reference names the `repository` scope for
the reports endpoints.

## What appears where

| Where | What |
|---|---|
| The pull request's **Reports** panel and the changed lines | A Code Insights security report: counts per severity, PASSED or FAILED at `--fail-on`, and up to 1,000 annotations, in severity order |
| The step's **Tests** tab | JUnit from `test-results/`: one failed test per finding the scan fails on |
| The step's **Artifacts** | `aak.sarif` |

`bitbucket-insights` runs in `after-script`, so it posts when the scan fails the
step too, and it never changes the step's result: the scan's exit code is the
gate. Its `--fail-on` sets only the report's PASSED or FAILED, so give it the
scan's value.

## `aak bitbucket-insights`

```
agent-audit-kit bitbucket-insights SARIF [--report-id ID] [--fail-on SEVERITY] [--dry-run]
```

It reads the SARIF file the scan wrote rather than scanning again, so the report
holds exactly what the gate judged. Accepted suppressions are left out and
counted. It then:

1. deletes the commit's report with the same id (clearing the last run's
   annotations; none there is fine),
2. puts the report (`report_type: SECURITY`, reporter `agent-audit-kit X.Y.Z`),
3. posts the annotations, 100 per request, at most 1,000. Each carries the rule
   id and title, severity (INFO as LOW), file and line, the finding's message
   and remediation, and a link to the rule's page.

What it sends, and to whom:

- only to `api.bitbucket.org`, over HTTPS on port 443, with the certificate and
  host name checked, connecting directly (no proxy) and following no redirect;
- the workspace, repository and commit from `BITBUCKET_WORKSPACE`,
  `BITBUCKET_REPO_SLUG` and `BITBUCKET_COMMIT`, which Pipelines sets; outside
  Pipelines a missing one exits 2 and names it;
- `AAK_BITBUCKET_TOKEN` as a bearer token, never printed. An error prints the
  status and the start of the answer with the token masked;
- at most 12 requests, each with a 10-second timeout; a SARIF file over 32 MiB is
  refused unread. Evidence was redacted when the scan wrote it and is redacted
  again before it is sent.

`--dry-run` prints the requests as JSON and connects to nothing; it needs no
token. The command exits 0 when every request succeeded and 2 on any error.
[Data handling](trust/data-handling.md) lists it with AAK's other network uses.

## Verify the image

Check the image once, when you adopt a release, then pin its digest
(`image: ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z@sha256:<digest>`):

```bash
gh attestation verify oci://ghcr.io/sattyamjjain/agent-audit-kit@sha256:<digest> \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml
```

Each GitHub release also attaches `ci-templates-X.Y.Z.tar.gz`, with this step
already pinned to that digest ([Verify a release](verify.md#the-ci-templates)).

Checked by `tests/test_ci_templates.py` and, for the command, against a local
fake of the API in `tests/test_bitbucket_insights.py`; no live Bitbucket run is
recorded yet.

# GitLab CI Integration

Add AgentAuditKit to your `.gitlab-ci.yml` to scan MCP agent configurations on every push.

## Include the template

The quickest setup is the template in this repository. Include it from a release
tag, not from `main`:

```yaml
# .gitlab-ci.yml
include:
  - remote: 'https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/v0.7.16/ci/gitlab/agent-audit-kit.gitlab-ci.yml'
```

It adds two jobs to the `test` stage. Both run the release's image,
`ghcr.io/sattyamjjain/agent-audit-kit` tagged with the version the URL names
(each release image carries a SLSA provenance attestation), so neither job
installs anything.

| Job | What it does |
|---|---|
| `agent-audit-kit` | The gate: fails the pipeline on findings at `AAK_FAIL_ON` or above, and files `aak-junit.xml` under `artifacts:reports:junit`, whose failures are exactly the findings it fails on. |
| `agent-audit-kit-report` | The report: runs with `--fail-on none`, so it always succeeds, and files `gl-sast-report.json` (`--format gitlab-sast`, schema 15.2.4) under `artifacts:reports:sast`, with the same findings as `aak.sarif` kept beside it. |

They are two jobs because GitLab ingests a security report only from a job that
succeeds (see [With SARIF Output](#with-sarif-output)), while it reads a JUnit
report from a failed job too (`artifacts:when: always`).

| Tier | What you see |
|---|---|
| Free, Premium | The merge request's test summary and the pipeline's **Tests** tab (JUnit); the SAST report as a download on the pipeline. |
| Ultimate | Also the pipeline's **Security** tab, the merge request security widget and the vulnerability report. |

On Ultimate 19.1 or later you can file the SARIF instead of the SAST report: the
template carries the `sarif: aak.sarif` line, commented out, under
`reports:`.

The template at each release tag runs that release's image, so upgrading is one
edit: the tag in the URL. Check the image once, when you adopt a release, then
pin its digest:

```bash
gh attestation verify oci://ghcr.io/sattyamjjain/agent-audit-kit@sha256:<digest> \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml
```

Each GitHub release also attaches `ci-templates-X.Y.Z.tar.gz`, with this template
already pinned to the release's digest; include that copy from your own
repository to run exactly the image you verified ([Verify a
release](verify.md#the-ci-templates)). The template's source is
[`ci/gitlab/agent-audit-kit.gitlab-ci.yml`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/ci/gitlab/agent-audit-kit.gitlab-ci.yml).

| Variable | Default | Meaning |
|---|---|---|
| `AAK_VERSION` | the release the include URL names | Image tag both jobs run |
| `AAK_SEVERITY` | `low` | Lowest severity reported |
| `AAK_FAIL_ON` | `high` | The gate's threshold (`critical`, `high`, `medium`, `low` or `none`) |

Both jobs pass `--fail-on` themselves (`AAK_FAIL_ON` and `none`), so the CLI's
own default (`critical` from 0.7.0) does not change what they do.

To change a variable, or to limit when the jobs run, define a job of the same
name in your own file; GitLab merges it into the template's job:

```yaml
agent-audit-kit:
  variables:
    AAK_FAIL_ON: "critical"
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

The template declares no `stages:`, so it does not replace your pipeline's
stages. If your project declares `stages:` without `test`, move both jobs to a
stage it has:

```yaml
agent-audit-kit:
  stage: security
agent-audit-kit-report:
  stage: security
```

The jobs run on every pipeline rather than only when a listed file changes. AAK
reads instruction files, hook settings, lockfiles and skills as well as MCP
configs, and a change to a file a path list leaves out skips the scan without a
message.

## Basic Setup

To write the jobs yourself instead:

```yaml
# .gitlab-ci.yml
agent-security-scan:
  stage: test
  image: python:3.11-slim
  script:
    - pip install "agent-audit-kit==0.7.16"
    - agent-audit-kit scan . --fail-on high --format json
```

## With the SAST and JUnit reports

What the template does, written out. The gate files JUnit, which GitLab reads
from a failed job; the report job files the SAST report, which it reads only from
a job that succeeds:

```yaml
agent-security-scan:
  stage: test
  image: python:3.12-slim
  script:
    - pip install "agent-audit-kit==0.7.16"
    - agent-audit-kit scan . --fail-on high --extra-report junit=aak-junit.xml
  artifacts:
    when: always
    reports:
      junit: aak-junit.xml

agent-security-sast:
  stage: test
  image: python:3.12-slim
  script:
    - pip install "agent-audit-kit==0.7.16"
    - agent-audit-kit scan . --format gitlab-sast -o gl-sast-report.json --fail-on none
  artifacts:
    when: always
    reports:
      sast: gl-sast-report.json
```

## With SARIF Output

```yaml
agent-security-report:
  stage: test
  image: python:3.11-slim
  script:
    - pip install "agent-audit-kit==0.7.16"
    - agent-audit-kit scan . --format sarif -o agent-audit-results.sarif --fail-on none
  artifacts:
    reports:
      sarif: agent-audit-results.sarif
    paths:
      - agent-audit-results.sarif
    when: always
```

`artifacts:reports:sarif` puts the findings in the pipeline's **Security** tab,
the vulnerability report, the security dashboard and the merge request security
widget. It needs GitLab Ultimate 19.1 or later, where it is on by default (18.11
and 19.0 have it behind the `sarif_ingestion` feature flag). `reports:sast` is for
GitLab's own SAST report format and does not read SARIF. On other tiers the
`paths:` entry still keeps the file as a job artifact.

GitLab ingests SARIF only from a job that succeeds, and `allow_failure` does not
change that, so this job reports with `--fail-on none` and leaves the gate to a
separate job such as [Basic Setup](#basic-setup). See GitLab's
[SARIF reports](https://docs.gitlab.com/user/application_security/detect/sarif/).

## With Security Score

```yaml
agent-security-scan:
  stage: test
  image: python:3.11-slim
  script:
    - pip install "agent-audit-kit==0.7.16"
    - agent-audit-kit scan . --fail-on high --score
```

`--score` prints the grade in the job log. Run the SARIF job above beside it to
publish the findings: this one fails on them, so GitLab would not ingest its
report.

## Compliance Scanning

```yaml
agent-compliance:
  stage: test
  image: python:3.11-slim
  script:
    - pip install "agent-audit-kit==0.7.16"
    - agent-audit-kit scan . --compliance eu-ai-act
    - agent-audit-kit scan . --compliance soc2
  only:
    - main
    - merge_requests
```

## Using Docker Image

```yaml
agent-security-scan:
  stage: test
  image:
    name: ghcr.io/sattyamjjain/agent-audit-kit:0.7.16
    entrypoint: [""]
  script:
    - agent-audit-kit scan . --fail-on high
```

`entrypoint: [""]` lets GitLab start its shell in the image; without it the
runner's `sh -c` reaches the image's entrypoint as arguments. Image tags are the
release version without the `v`. Pin one: `latest` is rebuilt nightly and carries
no provenance attestation.

## Exit Codes

| Code | Meaning |
|:----:|---------|
| 0 | Scan passed |
| 1 | Findings exceed `--fail-on` threshold (pipeline fails) |
| 2 | Error (invalid config, etc.) |

Checked by parsing and by `tests/test_ci_templates.py`; no live GitLab run is recorded yet.

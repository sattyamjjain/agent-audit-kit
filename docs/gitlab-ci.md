# GitLab CI Integration

Add AgentAuditKit to your `.gitlab-ci.yml` to scan MCP agent configurations on every push.

## Include the template

The quickest setup is the template in this repository. Include it from a release
tag, not from `main`:

```yaml
# .gitlab-ci.yml
include:
  - remote: 'https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/v0.6.39/ci/gitlab/agent-audit-kit.gitlab-ci.yml'
```

It adds two jobs to the `test` stage. Both run the release's image,
`ghcr.io/sattyamjjain/agent-audit-kit` tagged with the version the URL names
(each release image carries a SLSA provenance attestation), so neither job
installs anything.

| Job | What it does |
|---|---|
| `agent-audit-kit` | The gate: fails the pipeline on findings at `AAK_FAIL_ON` or above. Files no report. |
| `agent-audit-kit-sarif` | The report: runs with `--fail-on none`, so it always succeeds, and files `agent-audit-results.sarif` under `artifacts:reports:sarif`. |

They are two jobs because GitLab ingests a report only from a job that succeeds
(see [With SARIF Output](#with-sarif-output)). `reports:sarif` needs GitLab
Ultimate 19.1 or later. On Free and Premium the SARIF file is still kept as a
job artifact; AAK does not yet write GitLab's own SAST report format, which
those tiers can download from the pipeline.

The template at each release tag runs that release's image, so upgrading is one
edit: the tag in the URL.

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
agent-audit-kit-sarif:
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
    - pip install agent-audit-kit
    - agent-audit-kit scan . --fail-on high --format json
```

## With SARIF Output

```yaml
agent-security-report:
  stage: test
  image: python:3.11-slim
  script:
    - pip install agent-audit-kit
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
    - pip install agent-audit-kit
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
    - pip install agent-audit-kit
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
    name: ghcr.io/sattyamjjain/agent-audit-kit:0.6.39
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

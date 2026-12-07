# Other CI Systems

GitHub Actions, GitLab, Azure Pipelines, Jenkins, Bitbucket, CircleCI and Tekton
have tested templates ([CI/CD integration](ci-cd.md)). Any other CI system runs
AgentAuditKit the same two ways: the release's image, or the package from PyPI.
The fragments below are starting points for four common ones; this project does
not test them.

Every fragment passes `--fail-on` itself, so the CLI's own default (`critical`
from 0.7.0) does not change what it does, and writes JUnit with
`--extra-report junit=...`, whose failures are exactly the findings the scan
fails on.

## The image

The canonical run. The image's entrypoint is the CLI, so arguments go straight
to it:

```bash
docker run --rm -v "$PWD":/project ghcr.io/sattyamjjain/agent-audit-kit:0.6.39 \
  scan /project --format sarif -o /project/aak.sarif --fail-on high
```

A CI system that starts its own shell in the image (as GitLab, Jenkins and the
Buildkite plugin below do) needs that entrypoint cleared. To pin what you run,
read the digest of the tag once and check its attestation:

```bash
docker buildx imagetools inspect ghcr.io/sattyamjjain/agent-audit-kit:0.6.39
gh attestation verify oci://ghcr.io/sattyamjjain/agent-audit-kit@sha256:<digest> \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml
```

then write the image as `ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z@sha256:<digest>`
([Verify a release](verify.md)).

## Buildkite

The [Docker plugin](https://github.com/buildkite-plugins/docker-buildkite-plugin)
runs the step's command in the image; `entrypoint: ""` clears the CLI entrypoint
and `shell` runs the command:

```yaml
steps:
  - label: "AgentAuditKit"
    command: agent-audit-kit scan . --format sarif -o aak.sarif --extra-report junit=aak-junit.xml --fail-on high
    artifact_paths:
      - aak.sarif
      - aak-junit.xml
    plugins:
      - docker#v5.14.0:
          image: ghcr.io/sattyamjjain/agent-audit-kit:0.6.39
          entrypoint: ""
          shell: ["/bin/sh", "-e", "-c"]
```

## AWS CodeBuild

Installed from PyPI, so the build needs no privileged Docker. CodeBuild's
`reports:` section shows the JUnit file in the build's **Reports** tab:

```yaml
version: 0.2
phases:
  install:
    runtime-versions:
      python: 3.12
    commands:
      - pip install "agent-audit-kit==0.6.39"
  build:
    commands:
      - mkdir -p reports
      - agent-audit-kit scan . --format sarif -o aak.sarif --extra-report junit=reports/aak-junit.xml --fail-on high
reports:
  agent-audit-kit:
    files:
      - aak-junit.xml
    base-directory: reports
    file-format: JUNITXML
artifacts:
  files:
    - aak.sarif
```

## Google Cloud Build

A step whose `name` is the image runs its entrypoint, the CLI, with `args`:

```yaml
steps:
  - name: ghcr.io/sattyamjjain/agent-audit-kit:0.6.39
    args: [scan, /workspace, --format, sarif, -o, /workspace/aak.sarif,
           --extra-report, junit=/workspace/aak-junit.xml, --fail-on, high]
artifacts:
  objects:
    location: gs://YOUR_BUCKET/agent-audit-kit/
    paths: [aak.sarif, aak-junit.xml]
```

Cloud Build uploads `artifacts` only from a build that succeeds, so to keep the
reports of a failing scan, run it with `--fail-on none` and gate in a later step.

## Harness CI

A Run step with Python's image and the package from PyPI; `reports` shows the
JUnit file in the build's **Tests** tab:

```yaml
- step:
    type: Run
    name: AgentAuditKit
    identifier: agent_audit_kit
    spec:
      connectorRef: YOUR_DOCKER_CONNECTOR
      image: python:3.12-slim
      shell: Sh
      command: |
        pip install "agent-audit-kit==0.6.39"
        agent-audit-kit scan . --format sarif -o aak.sarif --extra-report junit=aak-junit.xml --fail-on high
      reports:
        type: JUnit
        spec:
          paths:
            - aak-junit.xml
```

# Azure Pipelines Integration

AgentAuditKit's Azure Pipelines template runs the scan and publishes the findings
where Azure DevOps shows them: Advanced Security code scanning alerts, the run's
**Tests** tab and the `CodeAnalysisLogs` artifact.

## Use the template

[`ci/azure-pipelines/agent-audit-kit.yml`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/ci/azure-pipelines/agent-audit-kit.yml)
is a steps template. Use it from a release tag through a repository resource:

```yaml
# azure-pipelines.yml
resources:
  repositories:
    - repository: aak
      type: github
      endpoint: my-github-connection
      name: sattyamjjain/agent-audit-kit
      ref: refs/tags/v0.7.16

pool:
  vmImage: ubuntu-latest

steps:
  - checkout: self
  - template: ci/azure-pipelines/agent-audit-kit.yml@aak
    parameters:
      failOn: high
```

`endpoint` is a GitHub service connection in your project. The steps run the
release's image with `docker run`: an Azure container job needs an image with no
`ENTRYPOINT`, and this image's entrypoint is the CLI. So the job needs a Linux
agent with Docker, which Microsoft-hosted Ubuntu agents have.

| Parameter | Default | Meaning |
|---|---|---|
| `image` | `ghcr.io/sattyamjjain/agent-audit-kit:0.7.16` | The image the scan runs; pin a digest here |
| `path` | `.` | The directory to scan, below the checkout |
| `failOn` | `high` | The gate (`critical`, `high`, `medium`, `low` or `none`) |
| `severity` | `low` | Lowest severity reported |
| `category` | `agent-audit-kit` | The Advanced Security category of the results |
| `advancedSecurity` | `true` | Publish to Advanced Security; set `false` on a repository without it |

The template passes `--fail-on` itself, so the CLI's own default (`critical` from
0.7.0) does not change what it does.

## What appears where

| Step | Where the findings appear | Needs |
|---|---|---|
| `AdvancedSecurity-Publish@1` | The repository's **Advanced Security** code scanning alerts | GitHub Advanced Security for Azure DevOps on the repository; agent 2.209.0 or later |
| `PublishTestResults@2` | The run's **Tests** tab: one failed test per finding the scan fails on | Nothing |
| `PublishBuildArtifacts@1` | The `CodeAnalysisLogs` artifact, which Microsoft Defender for Cloud and the SARIF SAST Scans Tab extension read | Nothing |

The three publish steps carry `condition: succeededOrFailed()`, so a scan that
fails the job still publishes. The Advanced Security category keeps these
results apart from other tools' ([AdvancedSecurity-Publish@1 reference](https://learn.microsoft.com/en-us/azure/devops/pipelines/tasks/reference/advanced-security-publish-v1)).

## Verify the image

Check the image once, when you adopt a release, then pin its digest through the
`image` parameter (`ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z@sha256:<digest>`):

```bash
gh attestation verify oci://ghcr.io/sattyamjjain/agent-audit-kit@sha256:<digest> \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml
```

Each GitHub release also attaches `ci-templates-X.Y.Z.tar.gz`, with this template
already pinned to that digest ([Verify a release](verify.md#the-ci-templates)).

## Without the template

The same scan, installed from PyPI:

```yaml
steps:
  - task: UsePythonVersion@0
    inputs:
      versionSpec: '3.12'

  - script: pip install "agent-audit-kit==0.7.16"

  - script: |
      mkdir -p .aak/CodeAnalysisLogs
      agent-audit-kit scan . \
        --format sarif -o .aak/CodeAnalysisLogs/agent-audit-kit.sarif \
        --extra-report junit=.aak/aak-junit.xml \
        --fail-on high
    displayName: AgentAuditKit scan

  - task: PublishTestResults@2
    condition: succeededOrFailed()
    inputs:
      testResultsFormat: JUnit
      testResultsFiles: .aak/aak-junit.xml
```

## Pull-request gating

```yaml
trigger: none

pr:
  branches:
    include:
      - main

steps:
  - task: UsePythonVersion@0
    inputs:
      versionSpec: '3.12'
  - script: pip install "agent-audit-kit==0.7.16"
  - script: |
      git fetch origin $(System.PullRequest.TargetBranch)
      agent-audit-kit scan . \
        --diff origin/$(System.PullRequest.TargetBranch) \
        --fail-on high
    displayName: 'Diff-aware MCP security scan'
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | No findings at or above `--fail-on` threshold |
| `1`  | Findings found, or the scan did not complete (build fails) |
| `2`  | Scanner error (config / parse / I/O failure) |

Checked by parsing and by `tests/test_ci_templates.py`; no live Azure DevOps run
is recorded yet.

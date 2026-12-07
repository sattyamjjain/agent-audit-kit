# Jenkins Integration

AgentAuditKit's Jenkinsfile runs the scan in the release's image and publishes
the findings in the two places a Jenkins build shows them: the Warnings Next
Generation view, from SARIF, and the Test Result page, from JUnit.

## Use the Jenkinsfile

Copy [`ci/jenkins/Jenkinsfile`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/ci/jenkins/Jenkinsfile)
into the repository as `Jenkinsfile`, or its stage and `post` block into yours.
It needs the Docker Pipeline, Warnings Next Generation and JUnit plugins and an
agent that can run Docker.

```groovy
pipeline {
    agent {
        docker {
            image 'ghcr.io/sattyamjjain/agent-audit-kit:0.6.39'
            args '--entrypoint='
        }
    }
    stages {
        stage('AgentAuditKit') {
            steps {
                sh 'agent-audit-kit scan . --format sarif -o aak.sarif --extra-report junit=aak-junit.xml --fail-on high'
            }
        }
    }
    post {
        always {
            recordIssues(
                tools: [sarif(pattern: 'aak.sarif', id: 'agent-audit-kit', name: 'AgentAuditKit')],
                qualityGates: [[threshold: 1, type: 'TOTAL_ERROR', criticality: 'FAILURE']]
            )
            junit testResults: 'aak-junit.xml'
        }
    }
}
```

`args '--entrypoint='` clears the image's entrypoint, which is the CLI: Jenkins
starts its own command in the container and runs each `sh` step inside it.

## What appears where

| Step | Where | What |
|---|---|---|
| `recordIssues` with `sarif(...)` | The build's **AgentAuditKit** Warnings NG view | Every finding, by severity, file and rule ([supported formats](https://github.com/jenkinsci/warnings-ng-plugin/blob/main/SUPPORTED-FORMATS.md)) |
| `qualityGates` | The build result | FAILURE on any error-level result: CRITICAL and HIGH findings are SARIF errors |
| `junit` | The build's **Test Result** page | One failed test per finding the scan fails on (`--fail-on`); the rest pass |

The `post { always { } }` block publishes both when the scan fails the stage.
The `sh` step passes `--fail-on` itself, so the CLI's own default (`critical`
from 0.7.0) does not change what it does. To gate in Warnings NG alone, run the
scan with `--fail-on none` and keep the quality gate.

## Verify the image

Check the image once, when you adopt a release, then pin its digest
(`image 'ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z@sha256:<digest>'`):

```bash
gh attestation verify oci://ghcr.io/sattyamjjain/agent-audit-kit@sha256:<digest> \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml
```

Each GitHub release also attaches `ci-templates-X.Y.Z.tar.gz`, with this
Jenkinsfile already pinned to that digest ([Verify a
release](verify.md#the-ci-templates)).

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | No findings at or above `--fail-on` threshold |
| `1`  | Findings found, or the scan did not complete (stage fails) |
| `2`  | Scanner error (config / parse / I/O failure) |

Checked by `tests/test_ci_templates.py`; no live Jenkins run is recorded yet.

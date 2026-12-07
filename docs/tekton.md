# Tekton Integration

AgentAuditKit's Tekton Task scans a checked-out repository in the release's
image, writes SARIF and JUnit into the workspace, and fails the TaskRun when the
scan fails. Tekton has no security or test view of its own, so a later task
publishes the reports where your platform shows them.

## Use the Task

[`ci/tekton/agent-audit-kit-task.yaml`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/ci/tekton/agent-audit-kit-task.yaml)
is a `tekton.dev/v1` Task. Apply it from a release tag:

```bash
kubectl apply -f https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/v0.6.39/ci/tekton/agent-audit-kit-task.yaml
```

and run it in a Pipeline after the task that clones the repository into the
shared workspace:

```yaml
    - name: agent-audit-kit
      runAfter: [fetch-source]
      taskRef:
        name: agent-audit-kit
      params:
        - name: fail-on
          value: high
      workspaces:
        - name: source
          workspace: shared-data
```

| Param | Default | Meaning |
|---|---|---|
| `image` | `ghcr.io/sattyamjjain/agent-audit-kit:0.6.39` | The image both steps run; pin a digest here |
| `path` | `.` | The directory to scan, relative to the workspace |
| `fail-on` | `high` | The gate (`critical`, `high`, `medium`, `low` or `none`) |

The Task passes `--fail-on` itself, so the CLI's own default (`critical` from
0.7.0) does not change what it does.

## What it writes

| Output | What |
|---|---|
| `aak.sarif` in the workspace root | Every finding, for a later task to upload to a SARIF viewer |
| `aak-junit.xml` in the workspace root | One failed test per finding the scan fails on |
| The `exit-code` result | The scan's exit code: 0 clean, 1 findings at `fail-on` or above (or an incomplete scan), 2 an error |

The `scan` step sets `command: ["agent-audit-kit"]` and `onError: continue`; the
`gate` step records its exit code in the result and then exits with it, so the
TaskRun fails when the scan did. A `finally` task in your Pipeline can publish
the reports either way.

## Verify the image

Check the image once, when you adopt a release, then pin its digest through the
`image` param (`ghcr.io/sattyamjjain/agent-audit-kit:X.Y.Z@sha256:<digest>`):

```bash
gh attestation verify oci://ghcr.io/sattyamjjain/agent-audit-kit@sha256:<digest> \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml
```

Each GitHub release also attaches `ci-templates-X.Y.Z.tar.gz`, with this Task
already pinned to that digest ([Verify a release](verify.md#the-ci-templates)).

Checked by parsing and by `tests/test_ci_templates.py`; no live Tekton run is
recorded yet.

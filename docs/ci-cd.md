# CI/CD Integration

## GitHub Actions

```yaml
name: MCP Security Scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sattyamjjain/agent-audit-kit@v0.7.16
        with:
          severity: low
          fail-on: high
```

## Pre-commit

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/sattyamjjain/agent-audit-kit
    rev: v0.7.16
    hooks:
      - id: agent-audit-kit
        # Stricter: fail on MEDIUM and above. `args` replaces the hook's own
        # arguments, so repeat the ones you want to keep.
        # args: ['--fail-on', 'medium', '--severity', 'medium', '--quiet', '--no-step-summary']
```

Two hooks are published:

- `agent-audit-kit` runs when a commit changes a file AAK reads other than source
  code: an MCP config, hook settings, a skill or plugin manifest, an instruction
  file (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.mdc` rules), a package manifest
  or lockfile, a workflow, a Dockerfile or Compose file, or an env file. A commit
  that changes only source code skips it.
- `agent-audit-kit-all` runs on every commit, source-only commits included. Use it
  for an MCP server, whose source files carry the taint and sink rules:

  ```yaml
      hooks:
        - id: agent-audit-kit-all
  ```

Both scan the whole project with `--fail-on high --severity high --quiet
--no-step-summary`: they fail on HIGH and CRITICAL findings, print only those
findings, and write no report file. pre-commit shows the output only when the hook
fails. The instruction-file rules `AAK-AGENT-001`, `-003` and `-006` report but don't
fail the hook until their precision is published (see the
[exit codes](reference/exit-codes.md)).

Releases up to 0.6.39 published a hook whose file selection matched nothing, so it
reported Skipped on every commit and never scanned. If your config pins one of them,
run `pre-commit autoupdate`.

## GitLab CI

Include the [template](gitlab-ci.md#include-the-template) from a release tag.
It adds a gating job that files JUnit and a report job that files GitLab's SAST
report:

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/v0.7.16/ci/gitlab/agent-audit-kit.gitlab-ci.yml'
```

Or write the report job yourself:

```yaml
agent-audit:
  image: python:3.12
  script:
    - pip install "agent-audit-kit==0.7.16"
    - agent-audit-kit scan . --severity high --format sarif -o gl-agent-audit.sarif --fail-on none
  artifacts:
    reports:
      sarif: gl-agent-audit.sarif
```

`reports:sarif` needs GitLab Ultimate 19.1 or later, and GitLab ingests it only
from a job that succeeds, hence `--fail-on none`: gate in a separate job. See
[GitLab CI](gitlab-ci.md#with-sarif-output).

## Other CI systems

Each has a tested template under `ci/` that reaches the platform's own view of
the findings:

| Platform | Where the findings appear | Page |
|---|---|---|
| Azure Pipelines | Advanced Security alerts, the Tests tab, `CodeAnalysisLogs` | [Azure Pipelines](azure-pipelines.md) |
| Jenkins | The Warnings NG view (SARIF), the Test Result page | [Jenkins](jenkins.md) |
| Bitbucket Pipelines | Code Insights on the pull request (`aak bitbucket-insights`), the Tests tab | [Bitbucket Pipelines](bitbucket-pipelines.md) |
| CircleCI | The Tests tab, SARIF and HTML artifacts | [CircleCI](circleci.md) |
| Tekton | SARIF and JUnit in the workspace, an `exit-code` result | [Tekton](tekton.md) |
| Buildkite, AWS CodeBuild, Google Cloud Build, Harness | Untested fragments | [Other CI systems](ci-generic-container.md) |

Each template pins one release, and each GitHub release attaches
`ci-templates-X.Y.Z.tar.gz`, the same files pinned to that release's image digest.

## Evidence Artifacts

Generate the SBOM and its companion exploitability document in the same job.
Both are offline and deterministic, so re-running does not churn the artifact:

```yaml
      - name: Evidence bundle
        run: |
          pip install "agent-audit-kit==0.7.16"
          agent-audit-kit sbom . --format cyclonedx -o sbom.cdx.json
          agent-audit-kit vex  .                    -o vex.openvex.json
      - uses: actions/upload-artifact@v4
        with:
          name: supply-chain-evidence
          path: |
            sbom.cdx.json
            vex.openvex.json
```

The two documents identify products by the same purl, so consumers join them
without a mapping table. `vex` is an evidence command, not a gate: it exits 0
on a clean emit regardless of findings. See [VEX and SBOM](vex.md).

## Diff-Aware Scanning

Only scan files changed in a PR:
```bash
agent-audit-kit scan . --diff origin/main
```

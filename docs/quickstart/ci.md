# Quickstart: CI

Run the scan on every pull request, show the findings in code review, and fail the
build only on what you choose.

## GitHub Actions

Save this as `.github/workflows/agent-audit-kit.yml`:

```yaml
name: agent-audit-kit
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # for the SARIF upload

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sattyamjjain/agent-audit-kit@v0.6.39
        id: scan
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()         # upload even when the scan failed the build
        with:
          sarif_file: ${{ steps.scan.outputs.sarif-file }}
```

The Action writes SARIF and never uploads it itself; the last step puts the findings
in the Security tab and on the pull request's diff. The Action fails on HIGH by
default, the CLI on CRITICAL. Every input is in the
[GitHub Action reference](../github-action.md).

## A repository that already has findings

Record today's findings once and fail only on new ones:

```bash
aak scan . --create-baseline .aak-baseline.json
git add .aak-baseline.json
```

Then add `baseline: .aak-baseline.json` under the Action's `with:`.
[Gate PRs on new findings only](../how-to/new-findings-only.md) compares this with
`--diff` and `aak diff --fail-on-new`.

## Before the commit

`aak install-precommit` adds AAK's hook to `.pre-commit-config.yaml`. It runs when a
commit changes an agent config, an instruction file, a manifest or lockfile, a
workflow or a Dockerfile, and fails the commit on HIGH or CRITICAL. [CI/CD
integration](../ci-cd.md#pre-commit) shows the YAML, and the `agent-audit-kit-all`
hook for an MCP server's own source.

## Other CI systems

Each page has a working pipeline and says how its exit codes and reports land:

- [GitLab CI](../gitlab-ci.md), with a template to include and a GitLab SAST report
- [Azure Pipelines](../azure-pipelines.md), [Jenkins](../jenkins.md),
  [Bitbucket Pipelines](../bitbucket-pipelines.md), [CircleCI](../circleci.md) and
  [Tekton](../tekton.md)
- [Any other system that runs a container](../ci-generic-container.md)

A runner with no network needs the feeds brought in:
[Run in air-gapped CI](../how-to/air-gapped-ci.md).

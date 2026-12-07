# CircleCI Integration

CircleCI has no security view, so the most it shows of a scan is a test report
and the files a job keeps. AgentAuditKit's CircleCI config fills both: JUnit for
the job's **Tests** tab, and the SARIF and HTML reports as artifacts.

## Use the config

Copy [`ci/circleci/config.yml`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/ci/circleci/config.yml)
to `.circleci/config.yml`, or its job into yours:

```yaml
# .circleci/config.yml
version: 2.1

jobs:
  agent-audit-kit:
    docker:
      - image: cimg/python:3.12
    steps:
      - checkout
      - run:
          name: Install agent-audit-kit
          command: pip install "agent-audit-kit==0.6.39"
      - run:
          name: AgentAuditKit scan
          command: |
            mkdir -p test-results/aak
            agent-audit-kit scan . --format sarif -o aak.sarif --extra-report junit=test-results/aak/results.xml --extra-report html=aak.html --fail-on high
      - store_test_results:
          path: test-results
      - store_artifacts:
          path: aak.sarif
      - store_artifacts:
          path: aak.html

workflows:
  agent-audit-kit:
    jobs:
      - agent-audit-kit
```

It installs from PyPI rather than running the image, so nothing depends on how
CircleCI treats an image's entrypoint.

## What appears where

| Step | Where | What |
|---|---|---|
| `store_test_results` | The job's **Tests** tab | One failed test per finding the scan fails on (`--fail-on`); the rest pass ([CircleCI test data](https://circleci.com/docs/guides/test/collect-test-data/)) |
| `store_artifacts` | The job's **Artifacts** tab | `aak.sarif` for any SARIF viewer, and `aak.html`, one page of the findings that loads nothing and runs no script |

CircleCI runs both steps after a failed step too, so a scan that fails the job
still reports. The config passes `--fail-on` itself, so the CLI's own default
(`critical` from 0.7.0) does not change what it does.

## Verify the package

Each GitHub release attaches `ci-templates-X.Y.Z.tar.gz`, where this config's
install step downloads the wheel and checks it against the SHA-256 of the wheel
the release built, before installing it. That wheel carries an attestation:

```bash
pip download agent-audit-kit==0.6.39 --no-deps --dest aak-dl
gh attestation verify aak-dl/agent_audit_kit-0.6.39-py3-none-any.whl \
  --repo sattyamjjain/agent-audit-kit \
  --signer-workflow sattyamjjain/agent-audit-kit/.github/workflows/build-and-attest.yml
```

([Verify a release](verify.md#the-ci-templates).)

## Diff-aware scanning on pull requests

CircleCI exposes the base branch via `CIRCLE_PR_BASE_BRANCH` (or
`main` when not set). Scan only the diff to keep PR runs fast:

```yaml
      - run:
          name: Diff-aware MCP security scan
          command: |
            BASE="${CIRCLE_PR_BASE_BRANCH:-main}"
            git fetch origin "$BASE"
            agent-audit-kit scan . --diff "origin/$BASE" --fail-on high
```

## Scheduled nightly scan

```yaml
workflows:
  nightly-scan:
    triggers:
      - schedule:
          cron: "23 6 * * *"
          filters:
            branches:
              only: main
    jobs:
      - agent-audit-kit
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | No findings at or above `--fail-on` threshold |
| `1`  | Findings found, or the scan did not complete (build fails) |
| `2`  | Scanner error (config / parse / I/O failure) |

Checked by parsing and by `tests/test_ci_templates.py`; no live CircleCI run is
recorded yet.

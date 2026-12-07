# Module: .github

<!-- AUTO-MANAGED: module-description -->
## Purpose

The GitHub Actions workflows, plus Dependabot, CODEOWNERS, the issue and PR templates and the `main` ruleset JSON. The root CLAUDE.md says what gates a release; this file has the rules for writing a workflow and what each release, bot and cron job checks, and what it does not.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Module Architecture

```
.github/workflows/
  ci.yml                 # test + counts jobs
  release.yml            # on a tag: the gates, then build, pypi, bundle-and-sign, github-release, metadata-sync;
                         # then mcp-registry, plugin-mirror, vscode-extension (each needs pypi; none blocks a publish job),
                         # feeds-bundle(-attach), and verify-attestations (docs/verify.md's checks, gates nothing)
  build-and-attest.yml   # reusable: builds and attests the wheel, sdist, image, CI templates archive and six standalone binaries (the SLSA signer;
                         # binaries from packaging/, matrix = packaging/assets.py TARGETS, each smoke-tested offline on its
                         # own runner); release.yml's `build` calls it, build-dry-run.yml runs it by hand with push: false
  sync-rule-count.yml, coverage-page.yml, badge-ox-coverage.yml, sync-repo-metadata.yml, malicious-feed-bundle.yml
                         # the bots: each pushes its own branch and opens a PR via scripts/bot_pr.py, never pushing main (docs/RELEASING.md §6)
  registry-parity.yml    # daily: does the declared version exist on PyPI?
  link-check.yml         # lychee, the `index-cadence` job, daily nav liveness
  mcp-security-index.yml # deploys the docs site to gh-pages
  cve-watcher.yml        # files CVE issues through scripts/cve_watcher.py; the daily ageing gate
  vscode-extension.yml, zed-extension.yml
                         # build, test and package the editor extensions on a change under their trees; neither publishes
  agent-plugin.yml       # on a change under integrations/: skills-ref, `claude plugin validate --strict`, `mcp-publisher validate`
  self-scan.yml, llm-scan-canary.yml (weekly, needs its API-key secret), docker-nightly.yml, ...
```

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Module-Specific Conventions

- Workflows pin every action to a commit SHA, grant read only at the top level with write scopes on the job that uses them, and pass `persist-credentials: false` on a checkout unless its job pushes (#1251, #1252, #1254).
- `sync-rule-count.yml` runs on a push to main touching `rules.json`, `agent_audit_kit/rules/`, `agent_audit_kit/scanners/`, `bundle.py` or the two sync scripts; it only catches drift a PR left behind.
- `release.yml`: `test` re-runs the suite on the tagged commit on `ubuntu-24.04`, since 26.04 has no 3.9 build. `description-liveness`, `count-liveness` and `cve-latency` turn the run red but gate nothing, as do `mcp-registry`, `plugin-mirror` and `vscode-extension`, which skip with a step-summary notice when an owner secret or account is missing (`github-release` runs whatever `vscode-extension` did, so `metadata-sync` carries an explicit `if:`); `docs/RELEASING.md` names every job, held to the workflow by `tests/test_releasing_doc.py`. `build` calls `build-and-attest.yml` with no secrets (a called workflow gets `GITHUB_TOKEN` anyway); attesting there, not in `release.yml`, keeps the signer apart from the publishing environment, and no step there may use the `type=gha` cache (`tests/test_release_supply_chain.py`). Its `image` job runs the documented `docker run` on the loaded amd64 image before pushing, then pushes amd64 and arm64 (arm64 under QEMU, #885) and runs `--version` on the pushed arm64 image, so arm64 is checked only after the tags move. Trivy scans the image here and in `docker-nightly.yml` (#1061), but neither step sets an exit code, so it gates nothing, and only the nightly uploads its SARIF. `bundle-and-sign` builds its SBOM with `scripts/release_sbom.py` from the package alone in an empty venv rather than with `aak sbom .` on this repo.
- Time-based checks run on crons, never as release gates: `registry-parity` daily (declared version on PyPI), nav liveness daily in `link-check.yml`, `--check-queue` beside the ageing gate on `cve-watcher.yml`'s daily cron, and the `--llm-scan` canary weekly in `llm-scan-canary.yml` (#979), which only reports that it did not run until its API-key secret exists.

<!-- END AUTO-MANAGED -->

<!-- MANUAL -->
## Notes

Add workflow notes here. This section is never auto-modified.

<!-- END MANUAL -->

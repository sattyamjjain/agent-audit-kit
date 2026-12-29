# Module: .github

<!-- AUTO-MANAGED: module-description -->
## Purpose

The GitHub Actions workflows, plus Dependabot, CODEOWNERS, the issue and PR templates and the `main` ruleset JSON. The root CLAUDE.md says what gates a release; this file has the rules for writing a workflow and what each release, bot and cron job checks, and what it does not.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Module Architecture

```
.github/workflows/
  ci.yml                 # test (Python 3.9 to 3.13, pytest-xdist, -m "not timing"); timing (the `timing` tests on 3.9 and 3.13,
                         # in parts split by tests/_shards.py, one runner each; "Timing tests" is their one required check);
                         # timing-after-merge (3.10 to 3.12, pushes to main); reports (SARIF, OWASP, score, proxy client);
                         # test-os (Windows; pull requests only); counts. release.yml's test job runs every version's timing tests
  macos.yml              # the suite on macOS: nightly, by hand, and called by release.yml, whose build waits for it;
                         # not a pull-request check (a macOS minute is billed at ten Linux minutes)
  release.yml            # on a tag: the gates, then build, pypi, bundle-and-sign, github-release (a draft), publish-release, metadata-sync;
                         # then mcp-registry, plugin-mirror, vscode-extension (each needs pypi; none blocks a publish job),
                         # the package-manager channels homebrew-tap, scoop-bucket and winget (after publish-release),
                         # feeds-bundle(-attach) and ci-templates (both attach to the draft), and verify-attestations
                         # (docs/verify.md's checks, gates nothing)
  build-and-attest.yml   # reusable, the attestations' signer: `version` (a pushing run refuses a version that is not its tag),
                         # `wheel` (wheel + sdist), `image`, `ci-templates` (pushing runs only), and the standalone `binaries`
                         # from packaging/ (matrix = packaging/assets.py TARGETS, each smoke-tested offline on its own runner)
                         # plus their checksums; release.yml's `build` calls it, build-dry-run.yml runs it by hand with push: false
  sync-rule-count.yml, coverage-page.yml, badge-ox-coverage.yml, sync-repo-metadata.yml, malicious-feed-bundle.yml
                         # the bots: each pushes its own branch and opens a PR via scripts/bot_pr.py, never pushing main (docs/RELEASING.md §6)
  registry-parity.yml    # daily: does the declared version exist on PyPI?
  link-check.yml         # lychee, docs-build, reviewed-dates, the `index-cadence` job, daily nav liveness
  mcp-security-index.yml # weekly index snapshot; deploys the docs site to gh-pages, on a change to agent_audit_kit/ too
                         # (a new rule has no page until it runs)
  cve-watcher.yml        # files CVE issues through scripts/cve_watcher.py; the daily ageing gate
  vscode-extension.yml, zed-extension.yml
                         # build, test and package the editor extensions on a change under their trees; neither publishes
  agent-plugin.yml       # on a change under integrations/, agent_audit_kit/{integrate,gate,mcp_server}/ or the two plugin
                         # scripts: skills-ref, `claude plugin validate --strict`, `mcp-publisher validate`
  playground.yml         # runs the built wheel in Node's pyodide at the version docs/playground/ pins
  self-scan.yml, llm-scan-canary.yml (weekly, needs its API-key secret), docker-nightly.yml, codeql.yml, scorecard.yml, ...
```

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Module-Specific Conventions

- Workflows pin every action to a commit SHA, grant read only at the top level with write scopes on the job that uses them, and pass `persist-credentials: false` on a checkout unless its job pushes (#1251, #1252, #1254). In `release.yml` only `plugin-mirror`, `homebrew-tap` and `scoop-bucket` keep a checkout's credential, each for its own repository (`tests/test_releasing_doc.py`).
- A workflow that runs on `pull_request` sets a top-level `concurrency` group keyed on `github.event.pull_request.number || github.sha`, cancelling in progress only for `pull_request` events, so a newer push (a rebase in a merge queue included) cancels the outdated run and a push to main never cancels another (`tests/test_pr_run_concurrency.py`). A job that must report after a failure uses `if: ${{ !cancelled() }}`, never `always()`: `always()` runs it even in a cancelled run, which then holds the group while the newer run waits for it. On 20 Dec 2026, before every such workflow had one, 41 outdated runs kept going for about 876 minutes on the account's shared runners.
- `sync-rule-count.yml` runs on a push to main touching `rules.json`, `agent_audit_kit/rules/`, `agent_audit_kit/scanners/`, `bundle.py` or the two sync scripts; it only catches drift a PR left behind.
- `release.yml`: `test` re-runs the suite on the tagged commit on `ubuntu-24.04`, since 26.04 has no 3.9 build, on every Python ci.yml tests, timing tests included: pull requests time only 3.9 and 3.13, so this is where 3.10 to 3.12 gate a release. `description-liveness`, `count-liveness` and `cve-latency` turn the run red but gate nothing, as do the jobs after PyPI: `mcp-registry` (OIDC login, no secret), and `plugin-mirror`, `vscode-extension` and the `distribution`-environment channels `homebrew-tap`, `scoop-bucket` and `winget`, each of which skips with a step-summary notice and stays green when its owner secret, account or first listing is missing (docs/RELEASING.md section 8). `github-release` runs whatever `vscode-extension` did, so every job behind it or `publish-release` carries an explicit `if: ${{ !cancelled() && ... }}`. `publish-release` publishes only a draft that holds exactly the files those jobs attached; immutable releases are on, so no step may attach a file after it (`tests/test_release_publish_order.py`), and a failed attach job leaves a draft to finish with "Re-run failed jobs"; `docs/RELEASING.md` names every job and states how many, held to the workflow by `tests/test_releasing_doc.py`. `build` calls `build-and-attest.yml` with no secrets (a called workflow gets `GITHUB_TOKEN` anyway); attesting there, not in `release.yml`, keeps the signer apart from the publishing environment, and no step there may use the `type=gha` cache (`tests/test_release_supply_chain.py`). Its `image` job runs the documented `docker run` on the loaded amd64 image before pushing, then pushes amd64 and arm64 (arm64 under QEMU, #885) and runs `--version` on the pushed arm64 image, so arm64 is checked only after the tags move. Trivy scans the image here and in `docker-nightly.yml` (#1061), but neither step sets an exit code, so it gates nothing, and only the nightly uploads its SARIF. `bundle-and-sign` builds its SBOM with `scripts/release_sbom.py` from the package alone in an empty venv rather than with `aak sbom .` on this repo.
- Time-based checks run on crons, never as release gates: `registry-parity` daily (declared version on PyPI), the live repo description daily in `description-liveness.yml`, nav liveness daily in `link-check.yml`, `--check-queue` beside the ageing gate on `cve-watcher.yml`'s daily cron, and the `--llm-scan` canary weekly in `llm-scan-canary.yml` (#979), which only reports that it did not run until its API-key secret exists.
- The README's index-cadence line is derived from the live MCP Security Index history, so it goes stale with no commit: each snapshot `mcp-security-index.yml` publishes turns the `index-cadence` job in `link-check.yml` red on any PR touching `**/*.md`, `docs/**` or `mkdocs.yml` until `python scripts/index_cadence.py` (network) re-renders it. A snapshot older than `--max-age-days` fails the job too, and re-rendering does not clear that.

<!-- END AUTO-MANAGED -->

<!-- MANUAL -->
## Notes

Add workflow notes here. This section is never auto-modified.

<!-- END MANUAL -->

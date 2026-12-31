---
owners: [sattyamjjain]
last_verified: 2026-12-31
---
# Releases

A release is a `chore(release): X.Y.Z` pull request that cuts the version, then a tag on its merge
commit. The tag runs `.github/workflows/release.yml`, which publishes to PyPI, GHCR, six standalone
binaries, the Sigstore-signed rule bundle and SBOMs, the VS Code Marketplace and Open VSX, the MCP
Registry, the plugin mirror and the package managers. Then every asset is checked by hand, from outside
the repo, the way a user would get it.

`docs/RELEASING.md` is the step list and `.github/CLAUDE.md` says what each job checks. This page holds
the rulings behind them, who made them, and the traps. Related pages:
[cve-dispositions](cve-dispositions.md) (the CVE-response gate and disposition batches),
[advisory-feeds](advisory-feeds.md) (what the bundled feeds hold),
[counts-and-generated-pages](counts-and-generated-pages.md) (the About text and count surfaces),
[ci-and-repo-governance](ci-and-repo-governance.md) (merging, the `main` ruleset).

## Where things stand (31 Dec 2026)

- 0.7.19 goes out on 31 Dec out of band, on Sattyam's yes, under the KEV-or-CRITICAL case (below), for
  ARTEX's CVE-2026-162819 and CVE-2026-162826. It also stops 0.7.18's false CRITICAL on the fixed
  agent-infra 1.2.30 ([why](../decisions/2026-12-31-0719-early-for-a-false-critical.md)).
- 0.7.18 went out on 30 Dec out of band, on Sattyam's yes, under the KEV-or-CRITICAL case (below), for
  CVE-2026-82515 (`@pulumi/mcp-server`) and CVE-2026-81735 (two `@agent-infra` servers). The second
  reaches users only as a rule ([why](../decisions/2026-12-30-0718-early-for-critical-cves.md)).
- 0.7.17 went out on 28 Dec out of band, on Sattyam's yes, under the security-fix case (below). It
  carries everything that was waiting for the January cut, the 1,800-second scan time limit included
  ([why](../decisions/2026-12-28-0717-early-for-a-security-fix.md)).
- A security fix, its version cut and its tag go out in one pull request on one day. Public text
  states the behaviour that changed; the advisory describes the issue, and publishing it is Sattyam's.
- 0.7.16 went out on 23 Dec out of band, on Sattyam's yes, under the KEV-or-CRITICAL and broken-scan
  cases (below), for #1592: 28 malicious npm lookalikes of the MCP package names that only the bundled
  list reports at CRITICAL, and false CRITICAL findings that failed `aak scan` on the current repomix
  (CVE-2026-59702) and DB-GPT's v0.8.3 image (CVE-2026-73034).
- 0.7.15 went out on 22 Dec out of band under the monthly cadence's KEV-or-CRITICAL case (below), for
  mcp-memory-service's CRITICAL CVE-2026-157275, CVE-2026-157276, CVE-2026-157277 and CVE-2026-157279,
  which reach users only as pins: OSV holds none of them and the Action's update reads no NVD.
  0.7.14 (22 Dec) went out under the same case, for LiteLLM's CRITICAL repository advisories and
  Logfire's CRITICAL CVE-2026-156489; 0.7.13 (19 Dec) under the security-fix case and 0.7.12 (19 Dec)
  under the KEV-or-CRITICAL case. The next planned cut is in the first week of January 2027, on or
  after 5 Jan.
- Between 0.7.4 (12 Dec) and 0.7.12 a patch went out almost daily. That pace is what the cadence ruling
  ended.
- 0.6.32 and 0.6.33 were tagged but never published. 0.6.34 was the first installable version after
  0.6.31 (see "When a tag publishes nothing").

## Who may merge, tag and release

- Since 8 Dec the session merges on green and cuts, tags and verifies patch releases without asking,
  then reports ([why](../decisions/2026-12-08-standing-merge-and-patch-tag-ownership.md)). Before that,
  release tags needed his OK ([superseded](../decisions/2026-12-06-release-tags-need-owner-ok.md)).
  Since 19 Dec that covers the monthly cut and the three out-of-band cases below, nothing else.
- Still Sattyam's: a minor release tag, the rulesets, the immutable-releases setting, secrets and account
  setup, outside submissions in his name, and the About text, which changes only on his yes
  ([why](../decisions/2026-12-11-about-edits-on-owner-yes.md)).
- Publishing to PyPI waits for his own approval on GitHub since 28 Dec: he is the required reviewer on
  the `pypi` environment. A release run that pauses there is waiting for him, not failing. No session
  approves it or changes that setting ([why](../decisions/2026-12-28-pypi-publish-needs-owner-approval.md)), unless he
  tells it to in its own chat, for that run, once the run is waiting, as he did for 0.7.18
  ([why](../decisions/2026-12-30-0718-pypi-approval-submitted-by-the-session.md)).
- The `distribution` approval (Homebrew, Scoop, winget) is his on each release. On 12 Dec he told the
  session to approve it, but that does not carry over: ask in one line each time. When a newer patch
  supersedes a release before its store jobs run, reject the older run's `distribution` deployment
  and publish only the newer one ([why](../decisions/2026-12-20-programme-closeout-without-waiting.md)).
  On his yes for that run the session approves it with `gh api -X POST
  .../actions/runs/RUN/pending_deployments`, which needs a `comment` field (HTTP 422 without one).
- Trap: the auto-mode classifier has refused `gh pr merge` and pushes to `main` until Sattyam types
  "merge" in the session itself; a yes relayed by ForMe was not accepted (11 Dec). Tag pushes went
  through.

## Release cadence

Sattyam's ruling of 19 Dec 2026 ([why](../decisions/2026-12-19-monthly-release-cadence.md)):

- At most one planned release a calendar month, cut in the first week. The first is on or after
  5 Jan 2027.
- A patch goes out between cuts only for (a) a security fix in AAK itself, (b) a disposition whose
  record is KEV-listed or CRITICAL, or (c) a bug that breaks `aak scan`, the GitHub Action or
  installation. Name the case and the record or issue in the release PR. Under (b) the record may be
  a CVE or an advisory with no CVE, such as one a project publishes on its own repository
  ([why](../decisions/2026-12-21-advisories-count-for-an-out-of-band-patch.md)).
- Everything else, disposition batches included, merges to `main` and waits for the next cut. Between
  cuts users get current feeds through `aak update` and the Action's `update-feeds` input.
- The CVE-latency page keeps measuring what it measured. Its release dates now move in monthly steps,
  and no measure on it is redefined to hide that.
- Record each skipped cut and each out-of-band cut, with its reason, in the order's ledger.
- Until 31 Mar 2027 no minor release is cut. A change that needs one under `docs/trust/versioning.md`
  is held and the tag left for Sattyam
  ([why](../decisions/2026-12-19-programme-q1-2027-proof-before-features.md)).
- The rest of this page still applies to every cut: the feed refresh, the gates, the hand check.
- The public statement of the cadence is `docs/trust/versioning.md` (Release cadence) and
  `docs/RELEASING.md`; the CVE watcher's issue checklist and `docs/cve-latency.md` say the same. Change
  them together.

## Versioning

- Patch or minor follows `docs/trust/versioning.md`. A minor release is needed when a default changes, a
  deprecated surface is removed, a published contract gets a new major version, or users must act.
  Everything else is a patch.
- One exception: `--max-scan-time`'s default ships in 0.7.17, a patch
  ([why](../decisions/2026-12-27-hold-0717-time-limit-in-a-patch.md)).
- 0.7.0 was a minor because `aak scan` began failing on CRITICAL by default
  ([why](../decisions/2026-12-07-cut-070-as-minor.md)).
- A deprecated surface keeps working for two minor releases. The Action's `upload-sarif` input, the
  hidden `watch-cve --emit` and `discover`'s legacy keys go in 0.9.0, not 0.8.0
  ([why](../decisions/2026-12-08-removals-in-090.md)). Draft PR #1380 holds the removals. The published
  v0.7.0 Action still prints "removed in 0.8.0"; check every version a cut script writes against the
  policy, since the 0.7.0 script got this wrong.
- Only a release PR bumps the version. Feature, disposition and bot PRs leave it alone and put their
  notes under `## [Unreleased]` ([why](../decisions/2026-10-30-version-bumps-only-in-release-prs.md)).
  When two branches claim the same version, the one that lands second takes the next patch.
- `pyproject.toml` is the version source of truth. v0.3.11 was tagged with pyproject still at 0.3.10;
  PyPI refused the duplicate and the tag was abandoned for v0.3.12. Re-read the file after the bump; an
  edit tool's success is not proof of what is on disk.
- A hand-written rule page's "Shipped" row names the next version; the cut relabels it.

## The release PR (the cut)

Commits, in order:
1. `chore(feeds): refresh the bundled feeds for X.Y.Z` from `make bundled-feeds`, unless the PR being
   shipped already refreshed every feed that day (0.7.4 relied on #1426's)
   ([why](../decisions/2026-12-09-every-cut-refreshes-bundled-feeds.md)).
2. Test fixes the refresh forces.
3. `chore(release): X.Y.Z`: the version, the CHANGELOG heading, the CVE-ledger relabels,
   `sync_repo_metadata.py --write`, the CVE-latency page, the determinism stamp and the public OWASP JSON.

Rules for the cut:
- The cut runs from a per-version script kept in the session notes, not in the repo. Copy the last one,
  change its constants, and rehearse it on a copy of the branch first. It fails loudly when a pin or a
  section count is not where it expects.
- `## [Unreleased]` becomes `## [X.Y.Z] - YYYY-MM-DD` in the same commit as the bump.
  `test_changelog_tags_agree` fails a tagged version with no dated heading, and the CVE ledger reads the
  release from that heading.
- After the cut, sections run Added, Changed, Fixed, Security. Two `### Security` headings in
  `[Unreleased]` (placed apart to avoid merge conflicts) are folded into one by moving lines, never
  rewording. The feed-refresh line goes first under Changed. A minor release adds `### Migration`.
- `CITATION.cff` `date-released` equals the CHANGELOG heading's date, the UTC day;
  `sync_repo_metadata.py --write` sets it. Two releases on one day keep the date (0.6.37, 0.6.38).
- Trap: `tests/test_repo_metadata_sync.py` runs `--write` on the real tree mid-suite, which hides a stale
  CITATION date. Check `git status --short` is clean after the gate.
- Relabel only `## YYYY-MM-DD (unreleased):` ledger headings, colon included. Older headings without a
  colon are history.
- Render the CVE-latency page with `TZ=UTC`, `--today <UTC day>` and the live queue (empty at a cut),
  then rebuild the coverage page. Regenerate the determinism stamp and run `gen_owasp_coverage.py`
  (0.7.0's cut missed it).
- Leave `envvars.UNRELEASED` at the version that shipped its keys.
- Bump live surfaces only. Historical strings stay: a test docstring's `0.6.35`, AutoGPT's own `0.7.1`
  inside a rule's text.
- After the count syncs, `sleep 1; touch agent_audit_kit/__init__.py`. A same-size rewrite inside one
  second leaves a stale `.pyc` with the old count.
- Re-record the README demo (`vhs docs/assets/demo.tape`) after the full suites finish, and after
  `aak update --nvd-days 0` in a scratch HOME, as the Action runs; against the bundled copies alone it
  prints a feed note. The tape runs whatever `aak` is on PATH, and the editable install points at the main
  checkout, so check a frame shows the new version and rule count. The alt text must match the GIF.
- On the release branch, `test_version_consistency` and the README Action-pin test skip as "release in
  flight". Those two skips are normal; `release.yml` runs both at full strength on the tag.
- At a minor, bump SECURITY.md's supported line (`test_security_policy_names_the_current_major_minor`).

## Order of operations

- Disposition batches are their own PRs and carry no version bump
  ([why](../decisions/2026-12-06-cve-batches-are-their-own-prs.md)). Sattyam prefers disposing open issues
  to deferring them before a release ([why](../decisions/2026-12-04-dispose-before-release.md)). When a
  batch lands after the cut, re-cut the release PR onto it so the release carries those ledger rows and an
  empty queue (#1307 after #1308; #1315 after #1316). Prepare the re-cut on the batch's head in its own
  worktree; after the squash merge the tree is the same.
- While a release PR is open, nothing else merges and no other agent edits CHANGELOG. A green feature PR
  waits until after the tag, so the release ships the exact tree its CI tested (#1374 waited for 0.7.2).
- Merge the release PR only when every leg is green and the merged tree equals the tested head. Replay the
  branch onto `main` after any merge ahead of it. A jump in PR numbers mid-release means new items were
  opened: look before merging.
- Right before tagging: re-read the CVE gate exactly as `release.yml` queries it (the watcher can file at
  any time; an issue filed after the tag does not affect that release), make sure the About matches the
  rendered text, and tag the merge commit within 2 days of the feed refresh. With an empty queue, tag
  before the watcher's next run.
- Tags: v0.6.38 and earlier are lightweight; v0.6.39 onward are annotated. Match the previous tag.
  `docs/RELEASING.md` section 2 still shows the lightweight command (open question).
- Then watch the run, check every asset, update Sattyam's status page after each step, and check `main`
  after the metadata-sync bot's PR.

## Gates

`docs/RELEASING.md` section 2 names all 23 jobs. What readers get wrong:
- Publishing waits on three gates: the tagged-commit suite (Python 3.9, 3.12 and 3.13 on `ubuntu-24.04`,
  since Ubuntu 26.04 has no 3.9), the CVE-response gate, and Bundled feeds fresh at tag. PyPI also waits
  for the whole build, so an image failure holds PyPI. The tagged-commit suite exists because until
  v0.3.86 a red build still published.
- Bundled feeds fresh at tag fails when a bundled feed or the KEV copy is more than 2 days older than the
  tagged commit, and then nothing publishes ([why](../decisions/2026-12-06-release-pr-refreshes-feeds.md)).
- The CVE-response gate is on [cve-dispositions](cve-dispositions.md). Ten untriaged issues also stop the
  watcher filing, so an undisposed queue freezes intake as well as releases.
- Red but blocking nothing: Repo description liveness, Repo-wide count liveness, the CVE-latency doc, the
  jobs that publish beyond PyPI, and Verify the published release. A stale About is the usual red job
  (0.6.39, 0.7.2); 0.7.3 passed because the About was set before the tag.
- Trivy scans the image but sets no exit code, so it gates nothing (open question).
- A job whose owner secret or account is missing skips green with a notice. A green leaf job does not
  prove it published: read the VS Code, MCP Registry, plugin mirror and store jobs' summaries.
- Every job that needs `github-release` or `publish-release` carries `!cancelled()` in its `if:`, and a test
  requires it. A failed VS Code job once also skipped attaching the feed bundle.
- Date-dependent tests can fail a later tag. 0.6.32 failed because two tests recomputed the CVE-latency
  figure with the run's date against a page built the day before; #1178 made them read the date the page
  records.
- Run mypy and the suite on Python 3.9 locally before a release. The gate runs mypy on 3.12 only, and a
  3.9-only typeshed error once reached `main`.
- Run the suite and self-scan in a clean `git worktree add --detach .claude/worktrees/<name>`, never from
  the main checkout's root: the walkers read its nested worktrees and the `benchmarks/data` crawl. A
  `git archive` copy fails the git-dependent tests by design.

## The draft, and the release lock

- The GitHub Release is a draft until `publish-release`, the last job that touches it. That job publishes
  only when the draft holds exactly the files the jobs before it attached, by SHA-256
  ([why](../decisions/2026-12-29-release-tags-locked.md)). Sattyam switches on GitHub's immutable releases
  once that workflow is on `main`; until he has, a published release can still be changed.
- A failed feed bundle or CI-templates job holds the GitHub Release back, because a locked release could never
  gain the file. PyPI and the image are out by then. "Re-run failed jobs" finishes it.
- A failed VS Code extension job does not hold it back, so a job that fails before packaging leaves that
  release without its `.vsix` for good.
- The setting covers only releases published after it is on. GitHub never frees the tag name of a locked
  release, even when the release is deleted.

## When a tag's run fails

- No `v*` tag is moved or deleted; a ruleset with no bypass blocks both since 29 Dec
  ([why](../decisions/2026-12-29-release-tags-locked.md)). Re-run the failed jobs, after disposing the
  issues when the CVE gate failed. If a file has to change, cut the next patch, whether or not anything was
  published.
- Stale bundled feeds always mean the next patch: the gate reads the tagged commit, so a re-run fails again.
- From 9 to 29 Dec a tag that had published nothing could be re-created, as v0.7.2 was on 9 Dec
  ([superseded](../decisions/2026-12-09-recreate-tag-that-published-nothing.md)). Before that no pushed tag
  was moved ([superseded](../decisions/2026-11-10-failed-tag-cut-next-patch.md)). That is why 0.6.32 (kept by
  Sattyam's 7 Nov order, [why](../decisions/2026-11-07-v0632-tag-not-moved.md)) and 0.6.33 (a 3.9 timing
  test failed twice) never reached PyPI. The CHANGELOG says so.
- If PyPI still lacks the version an hour after the tag, stop and report. Do not tag again (10 Nov order).
- Re-run a failed job by the current attempt's job id; an old attempt's id is refused.
- `gh run watch --exit-status` can exit 1 on a passing GitHub API blip; read
  `gh run view --json status,conclusion,jobs`. The run sits "waiting" on the `distribution` approval, so
  poll the publish jobs, not the run.
- The tagged-commit test legs, one per Python 3.9 to 3.13, run the suite in parallel and the timing tests
  serially after it (pull requests time only 3.9 and 3.13, so this is where every version gates), so expect
  about 30 to 40 minutes; publishing takes about 13 minutes after the tests. A slow 3.9 leg is not a hang.
  The release's macOS job ("Test suite (macOS)") gates `build` too; one cancelled early with no log is a lost
  runner: re-run it when the rest finishes. The darwin arm64 binary build in `build-and-attest.yml` (`macos-15`)
  loses its runner the same way: GitHub cancels it after about 15 minutes queued, with "not acquired by Runner
  of type hosted even after multiple attempts". No publish job runs until it passes, so re-run the failed jobs
  until it gets a runner; 0.7.15 needed six attempts.
- Put a timeout on every `gh` call in a polling loop; one hung call stalled a loop for 52 minutes.
- Re-running one job of a finished release run also re-queues every job that needs it, the store jobs
  among them, which then wait on the `distribution` approval. Cancel the run once the job you wanted
  finishes, unless Sattyam approves that run.

## Verifying a published release

Every asset is used the way a user would use it, from outside the repo. `docs/RELEASING.md` section 4 has the
list and a local asset-check script runs most of it. Why each part exists:
- Install into a fresh venv outside the repo, with an empty HOME and no `aak update`, call the venv's
  binaries by absolute path and print `agent_audit_kit.__file__`. From inside the checkout the cwd
  shadows the installed package (hit on v0.6.5).
- Re-run the work order's fixtures offline against the published wheel and confirm each new rule fires
  (for 0.7.4: vite 8.3.6 CRITICAL with KEV dates, and the uv 0.13.9 row for CVE-2026-149508).
- The SBOMs must list components. Through v0.6.9 they listed none, because the job ran the SBOM command
  on the repo; now the SBOM is built from the package installed alone and checked with the CycloneDX and
  SPDX validators.
- `aak verify-bundle --signature --tag vX` must pass on rules.json, both SBOMs, the checksums file and the
  feed bundle, and must exit 2 for a wrong tag and for one changed byte. Import the signed feed bundle into
  an empty HOME with `--require-signature`.
- `docker run` both platforms, wrapped in `timeout`. `docker run IMAGE --version` prints AAK's version,
  so check the interpreter with `--entrypoint python`. Until 0.6.9 the documented `docker run` exited with
  an error; the release job now runs it before pushing. With the local Docker daemon down, read the
  registry manifest (`crane manifest`) and the release job's smoke steps.
- Download each binary on its own, with retries, and compare its size with GitHub's listing. Bulk
  downloads were cut short (a 39 MB binary arrived as 114 KB) and the release CDN ran near 11 KB/s. The
  tarball ships `agent-audit-kit` as a link to `aak`, so a check that wants a regular file fails falsely.
  Test the asset-check script on the previous release before the new one publishes.
- Confirm `gh attestation verify` with JSON output: an exit 0 with no output has been seen.
- PyPI's JSON page lags a publish by minutes. Use `/pypi/<pkg>/<ver>/json` or the simple index, and check
  `--version` before trusting a smoke run. PyPI's provenance needed a 10-minute retry (#1367) after the
  verify job failed twice on 0.7.1.
- Read PyPI's stored README through its JSON API (the page serves curl a script challenge). It must hold
  no relative links.
- Afterwards: PyPI latest, GHCR tags, the GitHub release marked latest, the About (`--check-live`), the
  MCP Registry entry, the metadata-sync PR, `main`'s CI, and `make registry-parity`. The daily parity
  check allows about one day of `main` declaring a version PyPI lacks.
- Correct a wrong published release note with `gh release edit --notes-file`, adding a dated "Corrected"
  note and keeping GitHub's "What's Changed".

## Channels and owner setup

| Channel | State on 25 Dec 2026 |
|---|---|
| PyPI | Trusted publishing with PEP 740 provenance. Sattyam is the `pypi` environment's required reviewer. |
| GHCR image | amd64 and arm64, provenance and SBOM attestations from `build-and-attest.yml`. |
| Binaries (six targets) | Since 0.7.0. Unsigned for 0.7.x ([why](../decisions/2026-12-10-binaries-stay-unsigned.md)); checksums and attestations instead. |
| MCP Registry | Live since 0.7.0; the job publishes each release through OIDC. |
| VS Code Marketplace | Trusted publishing (`vsce --oidc`) only: global PATs were retired on 2026-12-01. Publisher id `sattyamjjain` can never change. The 0.7.3 job's publish steps ran. |
| Open VSX | Trusted publishing (`ovsx publish --trusted-publishing`), registered on open-vsx.org for `release.yml` and the `vscode-marketplace` environment and selected by the repo variable `OVSX_TRUSTED_PUBLISHING=true`. The variable without a matching registration fails the step red, so the two move together. 0.7.2 was uploaded by hand, 0.7.3 skipped, 0.7.4 published on 13 Dec. Revoke the first-publish token if it is still live (owner). |
| Plugin mirror | `agent-audit-kit-plugin`, created 10 Dec, a plain repo ([why](../decisions/2026-12-10-plain-tap-bucket-mirror-repos.md)). Has 0.7.2 onward. |
| Homebrew tap | `homebrew-tap`, which also holds another project's formula. Serves 0.7.2 (backfilled 10 Dec) onward, except 0.7.5 and 0.7.12, whose `distribution` deployment was rejected. |
| Scoop bucket | Plain repo. Serves 0.7.2 onward, with the tap's two gaps. |
| winget | First submission (0.7.2) by hand, microsoft/winget-pkgs #502875. Its validation passed on 17 Dec, and it waits on a moderator's approval. `WINGET_TOKEN` comes after it merges; until then the job skips. |
| aqua | aquaproj/aqua-registry #65977 merged on 11 Dec: in the standard registry from v4.601.0. A maintainer added a cosign check of the checksums file (#66121), and their bot moves the tested version (0.7.16 in #66954, which installed it on six platforms). `packaging/aqua/registry.yaml` is still the pre-merge draft, without either. |
| mise | Cannot list AAK (no outside PRs, a stars bar). `docs/install.md` gives the `github:` backend; the `aqua:` backend became possible when the aqua entry merged. Neither has been run. |

- `docs/install.md` marks Homebrew and Scoop "published", aqua "listed" and mise "needs no listing", each "not
  yet verified": `docs/RELEASING.md` section 4 marks a channel available only after a real `brew install` or
  `scoop install`, which nobody has run (open question).
- The `distribution` environment has Sattyam as required reviewer with self-review allowed and a `v*` tag
  rule; `vscode-marketplace` has only the tag rule
  ([why](../decisions/2026-12-10-release-environments.md)).
- No admin tokens: the About is set by hand ([why](../decisions/2026-12-10-no-admin-tokens.md)).
- The tap and bucket share one fine-grained token, stored as `HOMEBREW_TAP_TOKEN` and `SCOOP_BUCKET_TOKEN`
  in `distribution`, with Contents read and write on those two repos only. It expires on 2027-03-10;
  renew it before then or both jobs fail.
- A new fine-grained token's Contents permission defaults to "No access" (the first Homebrew backfill
  failed on it). Editing a token's permissions keeps its value, so the secrets need not be set again.
- Trust a secret's last-written timestamp, not a report that it was stored: on 10 Dec the timestamps
  showed a new token never reached the secrets. Sessions read secret names, never values.
- When adding a required reviewer, pick the name in the dropdown so it shows as a chip; typed text alone
  does not save. Read the environment back.
- winget needs a classic `public_repo` token (fine-grained is unsupported), which can write to every
  public repo Sattyam owns. Widen it to `repo` only on a permission failure.
- Outside registry PRs (aqua, winget) are opened under Sattyam's account with his signing key set in that
  clone only. aqua takes only PRs scaffolded with its `argd s` tool: add commits, never amend or
  force-push, and include an AI-disclosure line.

## The Docker image

- Python 3.13 pinned by digest, the version CI tests
  ([why](../decisions/2026-12-06-docker-image-python-313.md)).
- The Dockerfile's `apt-get --only-upgrade` line installs Debian's OpenSSL, zstd and glibc fixes the
  pinned base lacks. Drop it once Dependabot moves the `python:3.13-slim` digest to one that carries
  them.
- A data file a rule reads must ship in the wheel and the image (`.dockerignore` is an allow-list; a
  packaging test checks).

## CHANGELOG

- Each user-facing change gets one `## [Unreleased]` line naming its PR, written once in final wording,
  in one commit. A released line is never edited, even when a later PR renames what it describes
  ([why](../decisions/2026-10-17-changelog-lines-written-once.md)).
- A new rule id gets an `### Added` line, a detection fix `### Fixed`, a widened scope `### Changed`.
- Never quote a rule's trigger phrase verbatim: the self-scan reads CHANGELOG.md and can fire the rule at
  CRITICAL.

## If you are changing this

- `tests/test_releasing_doc.py` holds `docs/RELEASING.md` to `release.yml`'s 23 jobs. Change the
  workflow and the doc in one PR.
- After any change to `build-and-attest.yml`, the Dockerfile or `packaging/`, run the Release build dry
  run on the branch before the next tag. Re-lock `packaging/pyinstaller/requirements.txt` at each cut.
- Keep `bundled-feeds`, `cve-response-gate` and `test` ahead of every publishing job.
- A job that adds a release asset goes before `publish-release` and hands it the file's digest;
  `tests/test_release_publish_order.py` fails otherwise.
- A new owner-gated job must skip green with a notice; then check after each release that it published.
- Needs Sattyam's yes: secrets, environment reviewers, the About, binary signing, outside submissions, a
  minor version, any removal, and a change to the tag ruleset or the immutable-releases setting.

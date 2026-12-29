# Releasing agent-audit-kit

This file documents the manual + automated steps for cutting a release.
The atomic claims-vs-code chain is enforced by `scripts/sync_*.py` (run
by `.github/workflows/sync-rule-count.yml` and the local pre-commit
hook). Most surfaces are anchor-pinned. **One surface is not** — see §3.

## When to cut a release

One planned release a month, in the first week of the month; the first is on or
after 5 January 2027. Between planned cuts, a patch release goes out only for a
security fix in AgentAuditKit itself, a CVE or advisory disposition whose record is
KEV-listed or CRITICAL, or a bug that breaks `aak scan`, the GitHub Action or
installation. Name which of the three in the release PR, with the record or
issue; for a security fix, name only the case, and let the advisory describe
the issue once the release is on PyPI (`SECURITY.md`). Everything else, disposition batches included, waits on `main` for the
next planned cut. The policy users read is in
[the versioning page](trust/versioning.md#release-cadence).

## 1. Pre-tag

- Bump `pyproject.toml` `version`.
- Bump `agent_audit_kit/__init__.py` `__version__` (and re-Read after the bump
  per the v0.3.11 lesson — the on-disk grep is the authoritative pin).
- ~~Bump `tests/test_phase5.py` version assertion.~~ **No longer needed** (v0.3.88):
  it derives from `pyproject.toml`. It used to be a hardcoded literal, so every
  release hand-edited a test file — and the assertion could only disagree with a
  bump that had already happened, never catch a missed one.
- Run `make bundled-feeds` (network: CISA's KEV catalog, about 2 MB, then about
  300 MB from OSV plus NVD's last 120 days; the advisory half took 14 minutes
  without `NVD_API_KEY` on 2026-12-06) and commit `agent_audit_kit/data/kev.json`,
  `agent_audit_kit/data/malicious_releases.json` and
  `agent_audit_kit/data/advisories.json`. A fresh install scans against these
  copies; 0.6.39 shipped an advisory feed nearly 22 days older than its tag. The
  KEV catalog goes first: the advisory refresh reads it to keep every KEV-listed
  record, and prints how many entries and bytes that adds. Run it with
  `GITHUB_TOKEN` set (`GITHUB_TOKEN=$(gh auth token) make bundled-feeds`): the
  advisory refresh then reads the security advisories the repositories in
  `agent_audit_kit/data/repo_advisory_sources.json` publish, the file's
  `repo_advisories` list, plus NVD's record of each such advisory's CVE whose
  range start the feed would guess (65 requests on 2026-12-26, one every six
  seconds without `NVD_API_KEY`, with `--nvd-days 0` too); without a token it
  keeps the list the file has and says so. If the
  malicious-feed step prints a `REVIEW` line (its lane cap held packages back),
  run it again until it does not, or `checked_at` stays where it was. Then
  `make bundled-feeds-check`: it fails when any of the three files is more than 2
  days older than HEAD's commit, as the Bundled feeds fresh at tag job will on the
  tag, so merge and tag within 2 days of the refresh. The benchmarks read the
  committed snapshot in `benchmarks/feed_snapshot`, so the refresh moves no
  published figure.
- Re-lock what the standalone binaries bundle: run the `uv pip compile` command
  at the top of `packaging/pyinstaller/requirements.in`, which rewrites
  `requirements.txt` with every version and hash. Nothing else moves those pins,
  so a release that skips this ships the previous release's cryptography,
  sigstore and tree-sitter. When it changes the file, run the dry run (§2) on
  the branch before tagging.
- Run `python3 scripts/sync_rule_count.py --regenerate`.
- Run `python3 scripts/sync_scanner_count.py`.
- Run `python3 scripts/sync_repo_metadata.py --write`. Besides the docs pins and
  CITATION.cff, it moves the VS Code extension's `package.json` version, the Zed
  extension's `extension.toml`, `Cargo.toml` and `Cargo.lock`, every agent plugin
  manifest version and `integrations/mcp-registry/server.json`
  (`PLUGIN_VERSION_FIELDS`) to the release. The MCP Registry, plugin mirror and
  VS Code extension jobs each refuse a tag their manifest does not name.
- Re-grep `pyproject.toml` `^version` and `__init__.py` `__version__`. Both must read the new version.
- `pytest -q && ruff check . && mypy agent_audit_kit/ && agent-audit-kit rule lint`.
- Update `CHANGELOG.md` and `CHANGELOG.cves.md`.

## 2. Tag

- `git tag vX.Y.Z <merge-commit>` after the PR is squash-merged.
- `git push origin vX.Y.Z` triggers `release.yml`. A pushed `v*` tag is final: a
  ruleset refuses to move or delete it, for everyone. Read the CVE gate and
  `make bundled-feeds-check` before pushing.
- Watch the 23 release jobs, named as `release.yml` names them. Seven start at once:
  Test suite (tagged commit), Test suite (macOS), CVE-response gate, Bundled
  feeds fresh at tag, Repo description liveness, Repo-wide count liveness and
  CVE-to-rule latency doc. Test suite (macOS) calls `.github/workflows/macos.yml`,
  the suite on macOS that pull requests do not run. Build and attest the wheel,
  image and binaries waits for both test suites, the CVE gate and the
  bundled-feeds gate; Feed bundle (Sigstore) waits for the tagged-commit test
  suite and the same two gates. Build and attest the wheel, image and binaries calls
  `.github/workflows/build-and-attest.yml`, whose jobs the run shows under it:
  Release version, Build and attest the wheel and sdist, Build, smoke-test and
  attest the image, which pushes the image to GHCR, Render and attest the CI
  templates, which pins the templates under `ci/` to the pushed image's digest and
  the wheel's hash (`scripts/render_ci_templates.py`), six Build, smoke-test and
  attest the binary jobs, one per target on its own runner (Linux, macOS and
  Windows on x64 and arm64, `packaging/assets.py`), each building from the
  attested wheel and smoke-testing its archive offline before attesting it, and
  Checksum the binaries. That reusable workflow, not `release.yml`, signs the
  SLSA provenance of the wheel, the sdist, the image, the templates archive and
  each binary archive, and the image's SBOM attestation ([Verify a
  release](verify.md)). Rule bundle + SBOM (Sigstore) waits for the same three
  gates and the build, and signs the rule bundle, the package SBOMs and the
  binaries' checksums file. Publish
  to PyPI waits for the same three gates, the build, and Sattyam's approval of the
  `pypi` environment (Review deployments on the run's page), and publishes the wheel
  and sdist the build attested. The run pauses there until he approves; nobody approves
  it for him. Three more publish what the release describes,
  once PyPI has it: Publish the VS Code extension waits for the same three gates
  and PyPI; Publish to the MCP Registry waits for PyPI and the build; Mirror the
  agent plugin waits for PyPI. Draft the GitHub Release waits for PyPI, the build
  and the signed bundle, and makes a draft that only maintainers see, with the
  six binary archives and their checksums file. It also waits for the VS Code extension job to finish,
  but runs whatever that job's result, and attaches its `.vsix` when the job
  packaged one, beside the Codex directory zip it builds itself. Attach the feed
  bundle waits for the draft and the feed bundle, and adds
  `aak-feeds-X.Y.Z.tar.gz` with its `.sha256` and `.sigstore.json` to the
  draft. The feed bundle refreshes the feeds itself (`update --nvd-days 30`,
  with `NVD_API_KEY` from the repository secret when set), so a slow or failed
  download holds the GitHub Release back, but not PyPI or the image. Attach the
  CI templates waits for the draft and the build,
  and adds `ci-templates-X.Y.Z.tar.gz`, whose image digest the release notes
  print. Publish the GitHub Release waits for those three jobs, checks that the
  draft holds exactly the files they attached, by SHA-256, and publishes it
  (`scripts/release_assets.py`). Nothing is attached after that.
  Update the Homebrew tap, Update the Scoop bucket and Submit to winget
  wait for the published release, render their formula and manifests from its checksums
  file (`scripts/render_packaging.py`), and point each package manager at its
  binaries (§8). Two jobs run last, once the release is published: Verify the
  published release runs the checks of [Verify a release](verify.md) against
  what was published (§4), and Sync repo metadata proposes the README and docs
  pins as a pull request (§6), which you merge after the tag.
- The two liveness jobs, the latency doc, the six jobs above that publish
  beyond PyPI and Verify the published release turn the run red but gate
  nothing. A publishing job whose owner setup is missing (§8) does not fail: it
  writes what to set up to the run's step summary and stays green. When Bundled
  feeds fresh at tag fails, nothing publishes: cut the next patch version with a
  fresh `make bundled-feeds`, since the tag cannot move. When the build fails, nothing reaches PyPI or the
  release; the image may already be on GHCR if only a later step failed. A
  binary that fails its smoke test on any one runner fails the build.
- When a job fails, choose "Re-run failed jobs" on the same run. It repeats the
  failed jobs and the jobs that wait on them, on the same tagged commit; GitHub
  allows it for 30 days. For the CVE-response gate, dispose or date the issues
  first (§5). When the fix needs a changed file, leave the tag where it is and
  cut the next patch version; the CHANGELOG says which version never published.
- When a job fails between the draft and Publish the GitHub Release, PyPI and the
  image already have the version and the GitHub Release is still a draft: the
  run is red, the releases page shows "Draft" to maintainers, and "Latest" stays
  on the previous version. The package-manager jobs, Sync repo metadata and
  Verify the published release have not run. "Re-run failed jobs" carries on
  from the draft. Do not add a file to the draft by hand: the publish job refuses
  one that no job attached. If a draft is beyond repair, delete it with
  `gh release delete vX.Y.Z` (without `--cleanup-tag`), then re-run Draft the
  GitHub Release. When the version is abandoned for the next patch, delete its
  draft too.
- Re-running a job after the release is published is safe. It checks that the
  published files are the ones it holds and changes nothing; it fails when they
  differ, as they do after re-running Feed bundle (Sigstore), which builds a new
  bundle.
- A VS Code extension job that fails does not hold the release back. If it fails
  before it packages the `.vsix`, that release never carries one.
- GitHub's "immutable releases" setting gets switched on once `main` has the
  draft-then-publish workflow. It then locks each newly published release: no
  asset can be added, replaced or deleted, and a tag name is never usable again,
  even after its release is deleted. The title, the notes and the "Latest" mark
  stay editable.
- Before the first tag after a change to `build-and-attest.yml`, the
  `Dockerfile` or `packaging/`, run Release build dry run (`build-dry-run.yml`;
  Actions > Release build dry run > Run workflow) on the branch. It runs the
  same build with `push: false`: the wheel, the sdist, both image platforms, the
  smoke test, Trivy and the image SBOM, and the six binaries with their smoke
  tests and checksums file, with no push and no attestation (an attestation of
  this public repository is written to Sigstore's public log for good).

## 3. Post-tag — re-PATCH the GitHub repo description

> The GitHub repo `description` field is the highest-leverage marketing
> surface (procurement reviewers read it first) and is **not** wired into
> the sync scripts. It is a one-time-set field unless we re-set it on
> every release.

After every tag push, re-PATCH the description so it matches the live
RULE_COUNT and the canonical framework count — both read from code, never
laundered from the README's own claim:

```bash
# Use the renderer. Do NOT retype the sentence: `scripts/render_repo_metadata.py`
# is the single source the `description-liveness` job compares against, and the
# hand-written command that used to live here drifted from it by one character
# (an em-dash where the template has a full stop). Following the documented step
# then produced a description that failed the guard -- observed at v0.4.0.
gh repo edit sattyamjjain/agent-audit-kit \
  --description "$(PYTHONPATH=. python scripts/render_repo_metadata.py)"

# Verify with the same comparison the job runs, rather than by eye:
PYTHONPATH=. python scripts/render_repo_metadata.py --check-live sattyamjjain/agent-audit-kit
```

This drift was observed at v0.3.15 ship time: the description still
read "77 rules, 13 scanners" when the live RULE_COUNT was 193.

**Wired at v0.6.1.** The commands above are now the fallback, not the
procedure. `release.yml`'s final job renders the line and, when a
`REPO_ADMIN_TOKEN` secret is present, sets it with `gh repo edit` and verifies
the result with the same `--check-live` comparison the liveness job runs. With
no such secret the job prints the line to the step summary and the release still
succeeds, so a missing secret degrades to the old behaviour rather than breaking
a tag.

`REPO_ADMIN_TOKEN` is a fine-grained PAT with **Administration: write** on this
repository. The default `GITHUB_TOKEN` cannot set a repo description, which is
the whole reason this was manual. Administration write is close to owner power:
it can delete the repository, change its visibility, delete the `main` ruleset,
add collaborators or deploy keys, and remove the `distribution` environment's
reviewer, and this token would sit in a job that runs on every tag with no
reviewer. The maintainer does not set it (nor `METADATA_SYNC_TOKEN`, which needs
the same permission), and pastes the printed line instead.

This paragraph previously read "Manual is acceptable until v0.4.0; wire it
then." It stayed manual through v0.4.0, v0.5.0 and v0.5.1, and on 2026-09-12 the
description was set by hand three times in one day. A deadline a file sets for
itself and then passes without comment is the same class of defect as the stale
counts the sync scripts exist to prevent, so it is recorded here rather than
quietly deleted.

**v0.3.16 self-bug:** the original `len(FRAMEWORKS)` form shipped here
on 2026-05-09 returned 6 (dict size), not 12 (README claim). Fixed
inline above; `gh repo edit` re-PATCH was redone post-tag with the
correct number. Future releases use the README-grep form.

## 4. Verify

- PyPI index shows new version as `latest`. Index can lag the workflow's `Publish to PyPI: success` by 1–2 minutes; poll until propagated.
- GitHub Release published, non-draft, non-prerelease. A draft means a job before
  Publish the GitHub Release failed (§2).
- GHCR Docker image pushed.
- Verify the published release is green: the image's provenance and SBOM
  attestations and the wheel's and sdist's provenance verify with
  `--signer-workflow` set to `build-and-attest.yml` at the tag, PyPI serves the
  attested bytes and its PEP 740 attestations name this repository, the image
  runs its documented `docker run`, `verify-bundle` accepts the rule bundle
  and refuses a wrong tag and a changed byte, and the six binary archives match
  the signed checksums file, each verifies against `build-and-attest.yml`, and
  the Linux x86_64 binary runs a scan. Run the `gh attestation verify`
  commands of [Verify a release](verify.md) once yourself, from outside the
  repository.
- On each OS you have, download that platform's binary as a user would (a
  browser download on macOS and Windows), unpack it, and run `aak --version`
  and `aak scan` on a project with no Python on PATH. Note any antivirus or
  SmartScreen warning in the release's discussion.
- Sigstore SBOM + bundle uploaded, and `sbom.cdx.json` lists the runtime
  dependencies (`jq '.components[].name' sbom.cdx.json`); through v0.6.9 it
  listed none.
- README badges (rule count, framework count, version pin) all atomic.
- GitHub repo description re-PATCHED per §3.
- The GitHub Release carries `agent-audit-kit-codex-X.zip` and, when the VS Code
  extension job packaged it, `agent-audit-kit-X.vsix`.
- The MCP Registry lists X: the Publish to the MCP Registry job's summary links
  `https://registry.modelcontextprotocol.io/v0.1/servers/io.github.sattyamjjain%2Fagent-audit-kit/versions/X`.
- Once §8's prerequisites are in place: the mirror has tag `vX`
  (`git ls-remote --tags https://github.com/sattyamjjain/agent-audit-kit-plugin vX`),
  and the Visual Studio Marketplace and Open VSX both show X for
  `sattyamjjain.agent-audit-kit` (`npx ovsx show sattyamjjain.agent-audit-kit`).
- Once §8's package-manager prerequisites are in place:
  `brew install sattyamjjain/tap/agent-audit-kit && aak --version` on a Mac and
  on Linux, `scoop install sattyamjjain/agent-audit-kit` on Windows, and the pull
  request Submit to winget opened in `microsoft/winget-pkgs` passes Microsoft's
  checks. Then mark that channel available in `docs/install.md` and the README.
- Smoke the release from outside the repository, so the checkout cannot shadow
  the published package: `uvx agent-audit-kit==X mcp tools | head`,
  `uvx agent-audit-kit==X check-file <a .mcp.json in a temp dir>` and
  `uvx agent-audit-kit==X vet --command "npx -y left-pad"`.
- A clean Claude Code profile installs the plugin from the mirror
  (`/plugin marketplace add sattyamjjain/agent-audit-kit-plugin`, then
  `/plugin install agent-audit-kit@agent-audit-kit`), and VS Code installs the
  `.vsix` (or the Marketplace build) in a clean profile and reports AAK-MCP-001
  on an unsaved `.mcp.json` buffer with a remote server and no auth.

## 5. CVE-gate hygiene

Before tagging, **disposition** every open `cve-response` issue (the `sla-48h`
label was retired with the 48h SLA in PR #432). The release workflow's
**CVE-response gate** blocks the tag-push pipeline on anything untriaged. Each
issue ends in exactly one of:

| Disposition | Action |
|---|---|
| rule shipped | close (`completed`), citing the rule and the `CHANGELOG.cves.md` row |
| out of scope / unreachable | close (`not planned`) with the one-line reason, label `wontfix-static` |
| in scope, rule queued | **stays open**, label `cve-deferred`, dated disposition comment |

A disposition comment carries three fields and nothing else, so the queue can be
read by a person and by a script:

```
disposition:  NEW-RULE | DEFERRED | OUT-OF-SCOPE
target date:  YYYY-MM-DD    (required for DEFERRED, omitted otherwise)
reason:       one sentence
```

`cve-deferred` does not block the gate. That exemption was added on 2026-09-01
and it is not a loophole — it is the difference between "has this disclosure
been looked at?" and "is the queue empty?". Those were the same question while
every triage ended in a close, and they came apart when the watcher's 6-hour
cron outran the triage rate: 27 issues open, so `count == 0` was a state the
repo could not reach on purpose, and v0.3.91 sat declared-but-unpublished for a
day. Untriaged issues still block exactly as before.

The rule for using it honestly: label `cve-deferred` only when the issue has a
disposition comment naming what is queued and why. A label without that comment
turns the gate off rather than satisfying it.

**And it has to say when.** That obligation used to be prose, checked by nobody.
The 2026-08-31 wave honoured it — all ten of those deferrals carry a
`**Target: YYYY-MM-DD.**` line — which is precisely why it took until 2026-09-04
to notice that nothing enforced it. A deferral with no date is not a deferral;
it is a silent drop wearing the one label that switches the gate off.
`scripts/check_cve_deferrals.py` now runs inside the CVE-response gate and
refuses the tag when a `cve-deferred` issue names no `target date:`. It accepts
the older `**Target: …**` spelling too, because the obligation is *say when*,
not *say when in the approved punctuation*.

A target date in the **past** is listed on every run and fails nothing. Making it
fatal was the obvious next step and is a trap: it would turn every scheduling
note in the tree into a time bomb that detonates on an unrelated release, some
morning nobody chose. Visibility at the moment somebody is already looking at the
queue is the useful half; holding a tag hostage to a date typed a month ago is
not.

The cve-watcher dedup bug (issue #163) re-fired closed CVE IDs across
daily cycles. **Fixed in v0.3.20** — `scripts/cve_watcher.py` now queries
`state=all` so a closed issue still suppresses a re-file. This line read
"Fix queued for v0.3.17" until 2026-09-12, three patch releases after the fix
had actually shipped.

## 6. Bot pull requests

No workflow pushes to `main`. The five that regenerate committed files hand
them to `scripts/bot_pr.py`, which pushes the bot's own branch, rebuilt from
`main` on every run, and opens or updates one pull request from it:

| Workflow | Branch | Proposes |
|---|---|---|
| `sync-rule-count.yml` | `bot/rule-count-sync` | count surfaces the sync scripts rewrote |
| `coverage-page.yml` | `bot/coverage-page` | `site/coverage/`, nightly |
| `badge-ox-coverage.yml` | `bot/ox-coverage-badge` | `public/badges/ox-coverage.json` |
| `sync-repo-metadata.yml` | `bot/repo-metadata` | README and docs pins, after each release |
| `malicious-feed-bundle.yml` | `chore/malicious-feed-bundle` | the bundled malicious-release feed, daily |

- GitHub holds the CI runs of a pull request that `GITHUB_TOKEN` opens or
  updates. Click "Approve workflows to run" in its merge box, wait for the
  checks, then merge.
- When a regenerator finds nothing to change on `main`, it closes its open
  pull request (except the feed bundle, whose run reads only the last 3 days of
  advisories), because `main` already carries what it proposed.
- Merge the coverage-page pull request at least weekly: the counts job fails
  every pull request once the committed page's CVE-latency figure is more than
  7 days old.
- While Settings > Actions > General > "Allow GitHub Actions to create and
  approve pull requests" is off, the branch is pushed, GitHub refuses the pull
  request, and the run stays green with a warning naming the setting; the job
  summary links to the page that opens it by hand. Any other failure fails the
  run. Turning the setting on, and the ruleset that then requires pull requests
  and status checks on `main`, are owner steps in `launch/repo-controls.md` §6.

## 7. Who can release

A maintainer with release rights, as
[MAINTAINERS.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/MAINTAINERS.md)
lists them. That file also lists every setting release rights touch: the
repository role, the reviewers on the `pypi`, `vscode-marketplace` and
`distribution` environments, PyPI, container-registry and extension-registry
access, the plugin, tap and bucket repositories, and the repository secrets.

## 8. Publishing beyond PyPI

Six release jobs publish what PyPI, GHCR and the GitHub Release already carry
to the places assistants, editors and package managers install from. None of
them gates a release.

| Job | Publishes | Needs from the owner | Without it |
|---|---|---|---|
| Publish to the MCP Registry | `integrations/mcp-registry/server.json` as `io.github.sattyamjjain/agent-audit-kit`, with `mcp-publisher` v1.8.9 (verified with cosign) and the workflow's OIDC token | nothing | runs on every tag |
| Mirror the agent plugin | `scripts/build_plugin_dist.py`'s tree to `sattyamjjain/agent-audit-kit-plugin`, one `release vX` commit and tag `vX` | the repository and its deploy key (1 below) | skipped, with a notice in the run's summary |
| Publish the VS Code extension | the `.vsix` to the Visual Studio Marketplace (`vsce publish --oidc`) and Open VSX (`ovsx publish`); the GitHub Release attaches it either way | the Marketplace publisher (2 below) and the Open VSX namespace (3 below) | each registry skipped on its own, with a notice; the `.vsix` is still attached |
| Update the Homebrew tap | `Formula/agent-audit-kit.rb` to `sattyamjjain/homebrew-tap`, one commit per release | the tap and its token (5 below) | skipped, with a notice |
| Update the Scoop bucket | `bucket/agent-audit-kit.json` to `sattyamjjain/scoop-bucket`, one commit per release | the bucket and its token (5 below) | skipped, with a notice |
| Submit to winget | the three manifests of `Sattyamjjain.AgentAuditKit` X as a pull request to `microsoft/winget-pkgs`, with `wingetcreate submit` (one pinned release, its SHA-256 checked) | the first submission and a token (6 below) | skipped, with a notice; also skipped while winget-pkgs does not list the package, and when it already lists X |

The last three render their files with `scripts/render_packaging.py` from the
templates under `packaging/` and the checksums file the release carries, so a
formula or manifest names only archives the release has, with their SHA-256.
They run in the `distribution` environment and read their tokens from it.

Draft the GitHub Release also builds `agent-audit-kit-codex-X.zip`
(`build_plugin_dist.py --target codex-directory --zip`), the plugin without its
hooks, for OpenAI's plugin directory.

### Owner prerequisites, before the first tag that should publish

1. Plugin mirror (O3-2).
   1. Create the public repository `sattyamjjain/agent-audit-kit-plugin` with
      the Apache-2.0 licence chosen on the create page, so it has a first
      commit on `main` (the job checks out that branch and replaces its tree).
   2. Add the topic `gemini-cli-extension` to it.
   3. Make a key pair (`ssh-keygen -t ed25519 -N "" -f plugin-deploy-key`),
      add `plugin-deploy-key.pub` there under Settings > Deploy keys with
      **Allow write access**, and save the private key in this repository as
      the secret `PLUGIN_REPO_DEPLOY_KEY`. Then delete both files.
2. Visual Studio Marketplace (O3-3).
   1. Confirm or create the publisher `sattyamjjain` at
      marketplace.visualstudio.com/manage.
   2. Add a trusted publishing policy to it: owner `sattyamjjain`, repository
      `agent-audit-kit`, workflow `release.yml`, environment
      `vscode-marketplace`.
   3. In this repository, create the environment `vscode-marketplace`
      (Settings > Environments). If you limit its deployment branches, allow
      tags matching `v*`. If you give it required reviewers, Draft the GitHub
      Release waits for that approval too, because it attaches the `.vsix`.
   4. In that environment, add the variable `VSCE_TRUSTED_PUBLISHING` with the
      value `true`. The job publishes only when it is set, so set it after the
      policy exists.
   The workflow has no token path for the Marketplace: Azure DevOps retired
   global personal access tokens on 2026-12-01, and trusted publishing needs no
   stored secret.
3. Open VSX (O3-4).
   1. Create an eclipse.org account with the same GitHub login and sign the
      publisher agreement on open-vsx.org.
   2. Create the namespace (`npx ovsx create-namespace sattyamjjain -p <token>`)
      and claim its ownership.
   3. Publish the first version with an access token. Open VSX lets a trusted
      publisher in only when the namespace has an owner, the publisher
      agreement is signed and the extension has at least one active version,
      so a new extension cannot start with trusted publishing. Publishing a
      release's `.vsix` from your own machine with `OVSX_PAT` in the
      environment keeps the token out of GitHub; saving it as the
      `vscode-marketplace` environment's secret `OVSX_PAT` and letting a tag
      publish works too.
   4. Then register this repository's `release.yml` as the extension's trusted
      publisher (environment `vscode-marketplace`), add the variable
      `OVSX_TRUSTED_PUBLISHING` with the value `true` to that environment, and
      delete the `OVSX_PAT` secret if you saved one: a token wins when both are
      set.
4. MCP Registry: nothing. The workflow's OIDC token proves the
   `io.github.sattyamjjain/` namespace on the first run.
5. Homebrew tap and Scoop bucket (O4-7).
   1. In this repository, create the environment `distribution` (Settings >
      Environments) with yourself as a required reviewer and deployment
      branches limited to tags matching `v*`. GitHub creates an environment a
      job names on its first run, with no reviewer, so create it first.
   2. Create the public repositories `sattyamjjain/homebrew-tap` and
      `sattyamjjain/scoop-bucket`, each with a first commit on `main` (a
      README is enough; the jobs check out the default branch). Make the bucket
      a plain repository, not one from Scoop's BucketTemplate: the template's
      scheduled autoupdate would rewrite the manifest the release job writes.
   3. For each, create a fine-grained token with Contents: write on that one
      repository and nothing else, and save them in the `distribution`
      environment as the secrets `HOMEBREW_TAP_TOKEN` and `SCOOP_BUCKET_TOKEN`.
   The next tag writes `Formula/agent-audit-kit.rb` and
   `bucket/agent-audit-kit.json`. Users then run
   `brew install sattyamjjain/tap/agent-audit-kit`, or
   `scoop bucket add sattyamjjain https://github.com/sattyamjjain/scoop-bucket`
   and `scoop install sattyamjjain/agent-audit-kit`.
6. winget (O4-7). Microsoft reviews a new package by hand, so the first
   version goes in by hand.
   1. After the first release with binaries, render its manifests:
      `python scripts/render_packaging.py --version X --checksums
      agent-audit-kit_X_checksums.txt --out rendered`, with the checksums file
      from the release.
   2. Submit them from a Windows machine with `wingetcreate submit --prtitle
      "New package: Sattyamjjain.AgentAuditKit version X"
      rendered/winget/manifests/s/Sattyamjjain/AgentAuditKit/X` (or build the
      set with `wingetcreate new`), and answer Microsoft's review until the
      pull request merges. Without a Windows machine, fork
      `microsoft/winget-pkgs` on the web, upload the three files to
      `manifests/s/Sattyamjjain/AgentAuditKit/X/` on a new branch of the fork,
      and open the pull request with the same title; its validation pipeline
      is then the first check.
   3. Create a classic token with the `public_repo` scope (wingetcreate opens
      each pull request from that account's fork of `microsoft/winget-pkgs`)
      and save it in the `distribution` environment as the secret
      `WINGET_TOKEN`. From then on Submit to winget opens one pull request per
      release.

### After a release: submissions only the owner can make

Each listing below is reviewed by its host. Re-submit only when what it lists
changes.

1. MCP Registry: confirm the entry (the job's summary links it) and that
   GitHub's MCP registry picks it up.
2. GitHub Marketplace, on every release: a release the workflow creates is not
   listed there, so edit it on GitHub, tick "Publish this Action to the GitHub
   Marketplace", click Update release and confirm access. GitHub's Confirm access
   page can drop the first save, so check that the release page shows the
   Marketplace badge and the listing shows X. It stayed on 0.7.4 until 0.7.17.
   GitHub's documentation does not say whether that box can be ticked on an
   immutable release, so check it on the first one.
3. Anthropic plugin directory: work through
   `claude.com/docs/plugins/pre-submission-checklist`, then submit the mirror
   repository at claude.ai/directory/manage (needs a paid claude.ai plan).
4. Codex and ChatGPT plugin directory: complete the verified developer identity
   at platform.openai.com, then upload `agent-audit-kit-codex-X.zip` from the
   GitHub Release through "Submit desktop-only plugins". The zip carries no
   hooks, which that directory does not accept. Its `mcp.json` starts a local
   stdio server, and OpenAI takes local MCP submissions only from partners an
   OpenAI representative has allowlisted. A package without `mcp.json`, marked
   `requires_local_executor`, was the self-serve route until OpenAI refused it on
   29 December 2026: it takes no more skills-only submissions for now. Read its
   rules again before building one.
5. Copilot `awesome-copilot`: open an external-plugin issue (not a pull request
   to `plugins/external.json`) naming the mirror repository,
   `source.source: "github"`, tag `vX` and the 40-hex commit the Mirror the
   agent plugin job printed.
6. Grok Build marketplace: open a pull request to `xai-org/plugin-marketplace`
   adding one remote-source entry to `.grok-plugin/marketplace.json`, pinned
   to a 40-hex commit, as its CONTRIBUTING.md describes. Its keywords must name
   the product, not generic terms.
7. Kiro: submit the mirror repository's URL at kiro.dev/registry/submit
   (kiro.dev/powers/submit redirects there).
8. Zed: open a pull request to `zed-industries/extensions` that adds this
   repository as the submodule `extensions/agent-audit-kit-lsp`, an
   `extensions.toml` entry `[agent-audit-kit-lsp]` with
   `submodule = "extensions/agent-audit-kit-lsp"`, `path = "editors/zed"` and
   `version = "X"`, and runs `pnpm sort-extensions`. Repeat it only when
   `editors/zed/` changes.
9. Glama: claim the server's listing, then open the punkpeye/awesome-mcp-servers
   pull request that links it.
10. Set the GitHub About text (§3) if the CLI command count in it moved.
11. aqua (once): open a pull request to `aquaproj/aqua-registry` adding
    `pkgs/sattyamjjain/agent-audit-kit/registry.yaml` from the draft in
    `packaging/aqua/registry.yaml`, with the version constraint that leaves
    out the releases before the first one with binaries, following that
    repository's contributing guide. Users then run
    `aqua g -i sattyamjjain/agent-audit-kit`.
12. mise: nothing to submit. mise accepts no outside pull requests, and its
    registry normally takes tools with thousands of stars. Users run
    `mise use github:sattyamjjain/agent-audit-kit`, which reads the release
    assets directly, or `mise use aqua:sattyamjjain/agent-audit-kit` once the
    aqua entry merges.

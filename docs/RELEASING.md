# Releasing agent-audit-kit

This file documents the manual + automated steps for cutting a release.
The atomic claims-vs-code chain is enforced by `scripts/sync_*.py` (run
by `.github/workflows/sync-rule-count.yml` and the local pre-commit
hook). Most surfaces are anchor-pinned. **One surface is not** — see §3.

## 1. Pre-tag

- Bump `pyproject.toml` `version`.
- Bump `agent_audit_kit/__init__.py` `__version__` (and re-Read after the bump
  per the v0.3.11 lesson — the on-disk grep is the authoritative pin).
- ~~Bump `tests/test_phase5.py` version assertion.~~ **No longer needed** (v0.3.88):
  it derives from `pyproject.toml`. It used to be a hardcoded literal, so every
  release hand-edited a test file — and the assertion could only disagree with a
  bump that had already happened, never catch a missed one.
- Run `make bundled-feeds` (network: about 300 MB from OSV plus NVD's last 120
  days; the advisory half took 14 minutes without `NVD_API_KEY` on 2026-12-06) and commit both
  `agent_audit_kit/data/malicious_releases.json` and
  `agent_audit_kit/data/advisories.json`. A fresh install scans against these
  copies; 0.6.39 shipped an advisory feed nearly 22 days older than its tag. If the
  malicious-feed step prints a `REVIEW` line (its lane cap held packages back),
  run it again until it does not, or `checked_at` stays where it was. Then
  `make bundled-feeds-check`: it fails when either file is more than 2 days
  older than HEAD's commit, as the Bundled feeds fresh at tag job will on the
  tag, so merge and tag within 2 days of the refresh. The benchmarks read the
  committed snapshot in `benchmarks/feed_snapshot`, so the refresh moves no
  published figure.
- Run `python3 scripts/sync_rule_count.py --regenerate`.
- Run `python3 scripts/sync_scanner_count.py`.
- Run `python3 scripts/sync_repo_metadata.py --write`. Besides the docs pins and
  CITATION.cff, it moves the VS Code extension's `package.json` version and the Zed
  extension's `extension.toml`, `Cargo.toml` and `Cargo.lock` to the release.
- Re-grep `pyproject.toml` `^version` and `__init__.py` `__version__`. Both must read the new version.
- `pytest -q && ruff check . && mypy agent_audit_kit/ && agent-audit-kit rule lint`.
- Update `CHANGELOG.md` and `CHANGELOG.cves.md`.

## 2. Tag

- `git tag vX.Y.Z <merge-commit>` after the PR is squash-merged.
- `git push origin vX.Y.Z` triggers `release.yml`.
- Watch the 11 release jobs, named as `release.yml` names them. Six start at once:
  Test suite (tagged commit), CVE-response gate, Bundled feeds fresh at tag,
  Repo description liveness, Repo-wide count liveness and CVE-to-rule latency
  doc. Publish to PyPI, Push Docker image to GHCR and Rule bundle + SBOM
  (Sigstore) wait for the test suite, the CVE gate and the bundled-feeds gate;
  Create GitHub Release waits for those three; Sync repo metadata runs last and
  proposes the README and docs pins as a pull request (§6), which you merge
  after the tag. The two liveness jobs and the latency doc turn the run red but
  gate nothing. When Bundled feeds fresh at tag fails, nothing publishes: run
  `make bundled-feeds` in a new PR and tag its merge.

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
the whole reason this was manual.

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
- GitHub Release published, non-draft, non-prerelease.
- GHCR Docker image pushed.
- Sigstore SBOM + bundle uploaded, and `sbom.cdx.json` lists the runtime
  dependencies (`jq '.components[].name' sbom.cdx.json`); through v0.6.9 it
  listed none.
- README badges (rule count, framework count, version pin) all atomic.
- GitHub repo description re-PATCHED per §3.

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
repository role, the reviewers on the `pypi` environment, PyPI and
container-registry access, and the repository secrets.

# Maintainers

Who maintains AgentAuditKit, how a contributor becomes a maintainer, and what
release rights involve. How decisions are made is in
[GOVERNANCE.md](GOVERNANCE.md). What happens if the maintainer is unreachable
is in [docs/trust/succession.md](docs/trust/succession.md).

## Current maintainers

| Handle | Role | Areas | Release rights | Since |
|---|---|---|---|---|
| [@sattyamjjain](https://github.com/sattyamjjain) (Sattyam Jain) | Maintainer | Everything | Yes | 2026-04-05 |

## Emeritus

None yet. A maintainer who steps down moves here, with the dates they served.

## The path to maintainer

There are three steps. Each one is an invitation, not something a count of
pull requests earns on its own: the bars below are what a nomination is
judged against.

1. **Contributor.** Anyone who opens an issue, answers in Discussions or sends
   a pull request, as [CONTRIBUTING.md](CONTRIBUTING.md) describes. Good first
   areas are a CVE pin with its fixtures, a rule limitation written down with
   a fixture that proves it, and a docs page.
2. **Maintainer, with merge rights.** The bar:
   - at least 10 merged pull requests over at least 3 months, beyond typo
     fixes;
   - at least 5 reviews of other people's pull requests that found a problem
     or asked a question the author had to answer;
   - one CVE disposition batch done end to end (the ledger row, the fixture
     that proves the pin or the detection, the `CHANGELOG.cves.md` entry), as
     `docs/cve-triage.md` and section 5 of `docs/RELEASING.md` describe.

   A new maintainer gets the Maintain role on the repository and lines for
   their areas in `.github/CODEOWNERS`.
3. **Release rights.** The bar: two releases shadowed with a maintainer who
   has release rights, from the pre-tag steps to the post-release checks in
   `docs/RELEASING.md`, then one release cut while that maintainer watches.
   The rights themselves are the settings in the next section.

A nomination is a pull request that adds a row to the table above, opened by
any maintainer. Until there are three maintainers, the original maintainer
decides; from three, a majority of maintainers decides.

## What release rights involve

Release rights are several settings in several places, not one repository
role. The maintainer granting them works down this list; when someone steps
down, the same list is worked in reverse.

| What | Where | Who can change it |
|---|---|---|
| Merge pull requests and push release tags | The repository role Maintain. Admin adds settings, rulesets and secrets | A repository admin |
| Approve a publish | Settings > Environments > `pypi` > Required reviewers, with "Prevent self-review" on. The `pypi` job in `.github/workflows/release.yml` runs in that environment, so with a reviewer set a tag reaches PyPI only after a second maintainer approves it. While there is one maintainer the environment has no reviewer, because nobody else could approve | A repository admin |
| The PyPI project `agent-audit-kit` | On pypi.org, the project's Manage page > Collaborators, role Owner. Publishing uses Trusted Publishing from the release workflow, so nobody holds an upload token | A PyPI owner of the project |
| The container image `ghcr.io/sattyamjjain/agent-audit-kit` | The package's settings > Manage access, role Admin. The release workflow pushes with its own token, so this is for managing tags and visibility, not for releasing | An admin of the package |
| Approve an extension publish | Settings > Environments > `vscode-marketplace`. The `vscode-extension` job in `.github/workflows/release.yml` runs in that environment, the Marketplace's trusted publishing policy names it, and its variables `VSCE_TRUSTED_PUBLISHING` and `OVSX_TRUSTED_PUBLISHING` turn each registry's publish on ([RELEASING.md §8](docs/RELEASING.md#8-publishing-beyond-pypi)). Required reviewers work as on `pypi` | A repository admin |
| The VS Code Marketplace publisher `sattyamjjain` | marketplace.visualstudio.com/manage, the publisher's members. The release publishes through the publisher's trusted publishing policy, so nobody holds a token | An owner of the publisher |
| The Open VSX namespace `sattyamjjain` | open-vsx.org, the namespace's members. The release publishes as a trusted publisher or with the `OVSX_PAT` token | An owner of the namespace |
| The plugin repository `sattyamjjain/agent-audit-kit-plugin` | That repository's settings: role Admin, and the deploy key the release pushes with | An admin of that repository |
| Approve a package-manager publish | Settings > Environments > `distribution`. The `homebrew-tap`, `scoop-bucket` and `winget` jobs in `.github/workflows/release.yml` run in that environment and read their tokens from it ([RELEASING.md §8](docs/RELEASING.md#8-publishing-beyond-pypi)). Required reviewers work as on `pypi` | A repository admin |
| The Homebrew tap `sattyamjjain/homebrew-tap` and Scoop bucket `sattyamjjain/scoop-bucket` | Each repository's settings: role Admin. The release pushes to each with a fine-grained token scoped to that repository alone | An admin of that repository |
| The winget package `Sattyamjjain.AgentAuditKit` | The GitHub account whose token is `WINGET_TOKEN`: its fork of `microsoft/winget-pkgs` opens each version's pull request. Microsoft's moderators merge them | The holder of that account |
| Private vulnerability reports | The repository's security advisories, which the Admin role covers | A repository admin |
| Repository secrets | The inventory below | A repository admin |
| Review ownership | The release-owner lines in `.github/CODEOWNERS` | Any maintainer, by pull request |

### Secrets inventory

A repository admin can replace a secret's value but never read it back. A
handover is a new key from the new holder, saved over the old secret, and the
old key revoked by whoever created it. Every secret here is optional: the
workflow that reads it says when it is missing and carries on.

| Secret | Read by | Without it |
|---|---|---|
| `REPO_ADMIN_TOKEN` | `.github/workflows/release.yml` | The release does not set the repository description; the job prints the text to paste. Not set on purpose: it needs Administration write, close to owner power, in an unreviewed tag job |
| `PLUGIN_REPO_DEPLOY_KEY` | `.github/workflows/release.yml` | The release does not update `sattyamjjain/agent-audit-kit-plugin`; the job says so in its summary |
| `OVSX_PAT` | `.github/workflows/release.yml` | Unless Open VSX trusted publishing is set up, the extension is not published to Open VSX; the job says so in its summary |
| `HOMEBREW_TAP_TOKEN` | `.github/workflows/release.yml`, from the `distribution` environment | The release does not update `sattyamjjain/homebrew-tap`; the job says so in its summary |
| `SCOOP_BUCKET_TOKEN` | `.github/workflows/release.yml`, from the `distribution` environment | The release does not update `sattyamjjain/scoop-bucket`; the job says so in its summary |
| `WINGET_TOKEN` | `.github/workflows/release.yml`, from the `distribution` environment | The release opens no winget pull request; the job says so in its summary |
| `METADATA_SYNC_TOKEN` | `.github/workflows/sync-repo-metadata.yml` | The README and docs pins are still proposed; the description edit is skipped with a notice. Not set on purpose, for the same reason as `REPO_ADMIN_TOKEN` |
| `NVD_API_KEY` | `.github/workflows/cve-watcher.yml`, `.github/workflows/release.yml` | The watcher and the release's feed bundle read NVD at its slower keyless rate |
| `LLM_CANARY_ANTHROPIC_API_KEY` | `.github/workflows/llm-scan-canary.yml` | The weekly canary reports that it did not run |

## Release checklist

[docs/RELEASING.md](docs/RELEASING.md) is the checklist: the pre-tag steps,
the tag, the jobs to watch, the checks after publishing, and how to clear the
CVE-response gate. A maintainer with release rights runs it as written; when a
step is wrong, the fix goes into that file in the same release.

## Stepping down

A maintainer can step down at any time with a pull request that moves their
row to Emeritus; a maintainer with release rights then reverses the settings
above. A maintainer with no activity for 12 months is asked first, then moved
the same way.

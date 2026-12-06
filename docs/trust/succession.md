# Maintainers and succession

AgentAuditKit has one maintainer, listed in
[MAINTAINERS.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/MAINTAINERS.md).
This page says what that means for you as a user: what keeps working if the
maintainer stops, what does not, what is planned to change that, and what a
second maintainer may do while the first is unreachable. It states the intent
and the process. It names no successor, and it promises nothing beyond what
is written here.

## Who holds what today

One person holds every right: the repository (on a personal GitHub account),
merging and release tags, the repository settings and secrets, the PyPI
project `agent-audit-kit`, the container image
`ghcr.io/sattyamjjain/agent-audit-kit`, and the private vulnerability reports.
[MAINTAINERS.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/MAINTAINERS.md)
lists each of those settings and where it lives.

## If the maintainer stops

What keeps working:

- Every published version stays on PyPI and in the container registry. A
  default scan reads files and makes no network connection
  ([data handling](data-handling.md)), so nothing an installed copy does
  depends on the project being maintained.
- `aak update` downloads the malicious-release and advisory feeds from OSV
  and NVD, not from this project, so those stay current without a release. A
  scan says when a feed is older than `--max-feed-age`.
- The code is Apache-2.0. Anyone may fork it and publish the fork under
  another name.

What stops:

- New releases: no new rules, no new CVE pins, no fixes, security fixes
  included.
- Answers to issues and to private vulnerability reports.
- The two files `aak` reads from this repository's `main` branch stay as last
  committed: the vulnerability database `aak update` downloads
  (`agent_audit_kit/data/vuln_db.json`) and the manifest `aak corpus update`
  reads (`public/corpora/manifest.json`).

## The plan

| Step | Status |
|---|---|
| The path to maintainer, and every setting release rights touch, written down | Done, in MAINTAINERS.md |
| A second maintainer with release rights | Not yet. The bar is in MAINTAINERS.md |
| PyPI owner and container-image admin access for that maintainer | After a second maintainer joins |
| A required reviewer on the `pypi` environment, so no single person can publish | After a second maintainer joins |
| A successor named in the maintainer's GitHub account settings | Not recorded here yet. This row gets the date once it is set |

## When the maintainer is unreachable

This applies once a second maintainer with release rights exists. If the
original maintainer has not answered in issues, pull requests or security
advisories for 30 days, that second maintainer may:

- cut a release that fixes a security problem or a broken install, following
  the release checklist
  ([RELEASING](../RELEASING.md));
- triage the `cve-response` queue, so the release gate stays clear.

They do not change rule severities, the default gate or the governance while
the original maintainer is away; those wait for the decision rules in
[GOVERNANCE.md](https://github.com/sattyamjjain/agent-audit-kit/blob/main/GOVERNANCE.md).

While there is one maintainer, nobody can do any of this. That gap is the
reason this page exists.

## What a GitHub account successor covers

GitHub lets an account owner name a successor (Settings > Account >
Successor settings). Under
[GitHub's documentation](https://docs.github.com/en/repositories/creating-and-managing-repositories/access-to-repositories),
a successor can archive the account's public repositories, or transfer them
to their own account or to an organization, after GitHub's process for a
deceased user. A successor cannot sign in to the account. It does not cover:

- The PyPI project, which has its own owners. Without a second PyPI owner,
  the name can move only through PyPI's process for abandoned projects
  ([PEP 541](https://peps.python.org/pep-0541/)).
- The container image. A package's account does not change when its
  repository is transferred
  ([GitHub's documentation](https://docs.github.com/en/packages/learn-github-packages/about-permissions-for-github-packages)),
  so the image would stay under a personal account nobody can sign in to.
- Repository secrets, which cannot be read back. A new holder creates new
  keys.

That is why the plan puts a second maintainer, with their own PyPI and
registry access, ahead of an account successor.

## Why the repository stays on a personal account

Moving the repository to a GitHub organization with two owners would cover
the repository, but not the image. The image would have to be published under
the organization's name, and every user who pins
`ghcr.io/sattyamjjain/agent-audit-kit` by tag or digest would have to change
the name. A move would need a period of releases that push both names. It is
not planned now, and is looked at again when a second maintainer joins.

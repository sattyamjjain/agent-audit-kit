# Governance

How AgentAuditKit is run today. It describes one maintainer, because there is
one, and changes when that does.

## Roles

| Role | Who | Can |
|---|---|---|
| Maintainer | Sattyam Jain ([@sattyamjjain](https://github.com/sattyamjjain)) | Merge pull requests, push release tags, publish to PyPI and the container registry, change repository settings, triage security reports |
| Contributor | Anyone who opens an issue, a discussion or a pull request | Propose changes; a merged pull request is credited in the git history |

The maintainer owns every path in `.github/CODEOWNERS`. The repository and
the container image belong to the maintainer's personal GitHub account, and
the PyPI project to the maintainer's PyPI account.

## How decisions are made

Changes are proposed as issues or pull requests and discussed there in public.
The maintainer decides, and says why in the issue or pull request when the
decision is not the obvious one. A security report is discussed privately in
its advisory until a fix is released (SECURITY.md).

## Releases

Only a maintainer pushes a release tag. The release workflow
(`.github/workflows/release.yml`) publishes nothing unless the test suite
passes on the tagged commit, no `cve-response` issue is open without a
deferral and a target date, and the bundled feeds are fresh. The steps are in
`docs/RELEASING.md`, and what each release may change is in the
[versioning policy](docs/trust/versioning.md).

## Becoming a maintainer

A contributor with a record of merged pull requests and reviews over at least
three months can be invited by the maintainer. A new maintainer gets merge
rights first; release rights follow when the maintainer grants them, and are
listed here.

## Code of conduct

`CODE_OF_CONDUCT.md` applies to every project space. The maintainer handles
reports, through the contacts that file names.

## Changing this document

By pull request, like any other change.

## Succession

Today one person holds every right listed above, so the project depends on
that person. The intent is to remove that single point: a second maintainer
with release rights, and the repository and package access written down where
a successor can reach it. Until that is done, this section makes no promise
beyond the intent.

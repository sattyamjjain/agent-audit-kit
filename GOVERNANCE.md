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
the PyPI project to the maintainer's PyPI account. The current list of
maintainers is in [MAINTAINERS.md](MAINTAINERS.md).

## How decisions are made

Changes are proposed as issues or pull requests and discussed there in public.
A security report is discussed privately in its advisory until a fix is
released (SECURITY.md).

- With one maintainer, as today, the maintainer decides, and says why in the
  issue or pull request when the decision is not the obvious one.
- With two or more, a pull request merges once a maintainer other than its
  author approves it and no maintainer has asked for changes.
- When maintainers disagree, the original maintainer decides until there are
  three maintainers; from three, a majority of maintainers decides. The same
  rule decides a nomination ([MAINTAINERS.md](MAINTAINERS.md)).

## How changes are written

AI coding agents (Claude Code sessions) write most of the code, tests and
documentation. On the maintainer's instruction they also merge pull requests
once the required checks pass, through the maintainer's account, so a merge does
not show that a person read every line. The maintainer decides what gets built
and answers for it, and approves each publication to PyPI by hand.
[The threat model](docs/trust/threat-model.md) covers the risks.

## Review wanted

With one maintainer, most changes merge without a second reader. An outside
review helps most in these areas:

- Readers of scanned files (`agent_audit_kit/scanners/_helpers.py` and the
  scanners that call it): a crafted file must cost only itself.
  `tests/test_stalls_line_lookups.py` holds the cases found so far.
- The config-gate decisions (`agent_audit_kit/gate/protect.py`), which run
  inside an assistant before each edit.
- Evidence redaction (`agent_audit_kit/redaction.py`): no report may carry a
  credential.
- Data flow in Go, Java, Kotlin, C#, Ruby, PHP and Swift
  (`agent_audit_kit/scanners/_taint/`), held out of build gates until measured.
  If you write MCP servers in one of these languages, you can tell us whether
  the handler shapes match real code.
- The release workflows (`.github/workflows/release.yml`,
  `.github/workflows/build-and-attest.yml`): what gets signed, attested and
  published.
- The benchmark method (the RESULTS.md page in each `benchmarks/` folder, and
  `benchmarks/adjudication.py`): the pre-registered decision rules and the
  statistics.

A review means someone who did not write the change reads it and leaves what
they found on the pull request. No bot, AI assistant session or second account
approves a pull request here.

To start smaller, pick an issue labelled
[good first issue](https://github.com/sattyamjjain/agent-audit-kit/labels/good%20first%20issue).

## Releases

Only a maintainer pushes a release tag. The release workflow
(`.github/workflows/release.yml`) publishes nothing unless the test suite
passes on the tagged commit, no `cve-response` issue is open without a
deferral and a target date, and the bundled feeds are fresh. The steps are in
`docs/RELEASING.md`, and what each release may change is in the
[versioning policy](docs/trust/versioning.md).

## Becoming a maintainer

[MAINTAINERS.md](MAINTAINERS.md) has the path: the bar for merge rights, the
bar for release rights, and every setting that release rights touch. A new
maintainer gets merge rights first, and release rights after shadowing two
releases. Each maintainer's rights are listed there.

## Code of conduct

`CODE_OF_CONDUCT.md` applies to every project space. The maintainer handles
reports, through the contacts that file names.

## Changing this document

By pull request, like any other change.

## Succession

Today one person holds every right listed above, so the project depends on
that person. The intent is to remove that single point: a second maintainer
with release rights, and the repository and package access written down where
a successor can reach it.

[Maintainers and succession](docs/trust/succession.md) says what keeps
working if the maintainer stops, what does not, the steps toward a second
maintainer and how far they have got, and what a second maintainer may do
while the first is unreachable. This document names no succession contact,
and neither page promises more than it states.

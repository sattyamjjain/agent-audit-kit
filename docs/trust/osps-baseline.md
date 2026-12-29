# OSPS Baseline self-assessment

A self-assessment of AgentAuditKit against Level 1 of the OpenSSF
[Open Source Project Security Baseline](https://baseline.openssf.org/),
version 2026.08.28, made on 2026-12-06 by the maintainer. Nobody outside the
project has reviewed it. Levels 2 and 3 are not assessed here.

The project also holds the OpenSSF Best Practices badge at the passing level
([project 17948](https://www.bestpractices.dev/projects/17948)), self-certified
by the maintainer on 2026-12-10. Each of its 67 answers carries a justification
with a link to the evidence; the badge site does not check them itself.

Each row names the evidence, so it can be checked. Repository settings that
only show through GitHub's API were read on 2026-12-06 with
`gh api repos/sattyamjjain/agent-audit-kit` and
`gh api repos/sattyamjjain/agent-audit-kit/rulesets`; they can change without a
commit, so read them again before relying on them.

Status is one of: **Met**, **Partly met**, **Not met**, or **Owner to
confirm** (true or false only the account owner can see).

| Control | What it asks | Status | Evidence |
|---|---|---|---|
| OSPS-AC-01.01 | Multi-factor authentication for anyone reading or changing sensitive resources in the repository | Met | One maintainer holds write access (`GOVERNANCE.md`), and he confirmed on 2026-12-11 that two-factor sign-in is on for that account. An account's two-factor setting is not visible from the repository, so this rests on his confirmation |
| OSPS-AC-02.01 | A new collaborator gets permissions assigned by hand, or the lowest by default | Partly met | This is a personal-account repository: a collaborator is added only by the owner's invitation, but GitHub gives every collaborator on such a repository the same access, with no lower role to choose ([GitHub's permission levels for a personal account repository](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/repository-access-and-collaboration/permission-levels-for-a-personal-account-repository)). An organization account would allow choosing one |
| OSPS-AC-03.01 | A direct commit to the primary branch is blocked | Met | The ruleset named `main` on GitHub applies `.github/ruleset-main-step-b.json` to the default branch: every change arrives by pull request and needs the nine CI checks the file names (the macOS leg left them on 2026-12-13 and runs nightly and before every release; the timing tests and the report checks became their own checks on 2026-12-20), force-pushes and deletion are blocked, and nobody can bypass it. Applied 2026-12-09, updated 2026-12-20, and read back with `gh api repos/sattyamjjain/agent-audit-kit/rules/branches/main` |
| OSPS-AC-03.02 | Deleting the primary branch needs explicit confirmation | Met | GitHub refuses to delete a repository's default branch. Step A's `deletion` rule also blocks it once applied |
| OSPS-BR-01.01 | CI/CD sanitizes untrusted metadata before use | Met | No workflow expands a pull-request, issue or comment field inside a `run:` script. The one event field a script reads, `github.event.issue.number` in `.github/workflows/cve-deferral-date.yml`, is a number passed through `env:`. `.github/workflows/scorecard.yml` runs OpenSSF Scorecard, whose Dangerous-Workflow check looks for script injection |
| OSPS-BR-01.03 | CI/CD running untrusted code cannot reach privileged credentials | Met | No workflow runs on `pull_request_target` or `workflow_run`, so pull-request code runs under `pull_request`, where GitHub gives a fork no secrets. Every workflow sets read-only `permissions` at the top and grants write scopes on the job that needs them; checkouts pass `persist-credentials: false` unless the job pushes |
| OSPS-BR-03.01 | Official project URIs use encrypted channels | Met | Every URL in `pyproject.toml`'s `[project.urls]` is `https://`, as are the repository, the documentation site and the container registry |
| OSPS-BR-03.02 | Official distribution channels are authenticated against tampering in transit | Met | PyPI and `ghcr.io` serve over HTTPS. Releases are published to PyPI through Trusted Publishing, the image carries a build-provenance attestation, and `rules.json` and the SBOMs are signed with Sigstore ([how to check a release](threat-model.md#how-to-check-a-release)) |
| OSPS-BR-07.01 | Unencrypted secrets are kept out of version control | Met | `.gitignore` excludes `.env` and `.env.*`. GitHub secret scanning and push protection were enabled on 2026-12-06. `.github/workflows/self-scan.yml` runs AgentAuditKit's own secret rules on every pull request |
| OSPS-DO-01.01 | User guides for the basic functionality | Met | `docs/getting-started.md`, `docs/cli.md` (generated from the commands) and the rest of the documentation site |
| OSPS-DO-02.01 | A guide for reporting defects | Met | `SUPPORT.md`, [Support](support.md) and `.github/ISSUE_TEMPLATE/bug_report.md` |
| OSPS-GV-02.01 | A public place to discuss changes and problems | Met | GitHub Issues and Discussions, both enabled on 2026-12-06. `.github/ISSUE_TEMPLATE/config.yml` sends questions to Discussions Q&A |
| OSPS-GV-03.01 | The contribution process is documented | Met | `CONTRIBUTING.md` and `GOVERNANCE.md` |
| OSPS-LE-02.01 | The source license is OSI- or FSF-approved | Met | Apache-2.0: `LICENSE`, and `license = "Apache-2.0"` in `pyproject.toml` |
| OSPS-LE-02.02 | The released assets' license is OSI- or FSF-approved | Met | The wheel and sdist carry the `pyproject.toml` license, Apache-2.0. The image is labelled `org.opencontainers.image.licenses=Apache-2.0` in `.github/workflows/release.yml` |
| OSPS-LE-03.01 | The source license is in a LICENSE or COPYING file or directory | Met | `LICENSE` at the repository root |
| OSPS-LE-03.02 | The released assets include the license | Met | The sdist includes `LICENSE`, the wheel carries it under `*.dist-info/licenses/`, `.dockerignore` lets `LICENSE` into the image, and each binary archive holds `LICENSE` and, under `licenses/`, the licence of every package it bundles (`packaging/pyinstaller/build.py`) |
| OSPS-QA-01.01 | The repository is publicly readable at a static URL | Met | https://github.com/sattyamjjain/agent-audit-kit |
| OSPS-QA-01.02 | A public record of every change, who made it and when | Met | The [commit history](https://github.com/sattyamjjain/agent-audit-kit/commits/main) on GitHub, with each commit's author and date |
| OSPS-QA-02.01 | A list of the direct dependencies | Met | `dependencies` and the optional extras in `pyproject.toml`, and the hash-pinned `requirements-lock.txt` |
| OSPS-QA-04.01 | A list of codebases, for a project with several repositories | Met | The project is this one repository. `vscode-extension/` and `editors/` live inside it |
| OSPS-QA-05.01 | No generated executable artifacts in version control | Met | No wheel, executable, shared library, `.pyc` or `.vsix` file is tracked, and `.gitignore` excludes `dist/`, `build/` and `__pycache__/` |
| OSPS-QA-05.02 | No unreviewable binary artifacts in version control | Met | The tracked non-text files are the demo animation and its still (`docs/assets/demo.gif`, `demo.png`), the State of MCP report PDF (built from the committed `results.json` by `make report-pdf`, its source stamp checked by `make report-pdf-check`), a grant application PDF under `docs/grants/`, and three gzip-compressed JSONL files of model answers under `benchmarks/llm_scan_eval/receipts/`, which are text once decompressed. None is a program |
| OSPS-VM-02.01 | Security contacts are documented | Met | `SECURITY.md` names the private advisory form; the issue chooser and `SUPPORT.md` link to it |

## Open items

- **OSPS-AC-02.01** stays partly met while the repository belongs to a
  personal account.

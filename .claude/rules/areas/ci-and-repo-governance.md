---
paths:
  - ".github/**"
  - "Makefile"
  - ".dockerignore"
  - "GOVERNANCE.md"
  - "MAINTAINERS.md"
  - "SECURITY.md"
  - "SUPPORT.md"
  - "CONTRIBUTING.md"
  - "CODE_OF_CONDUCT.md"
  - "funding.json"
  - "AGENTS.md"
  - ".claude/settings.json"
  - "docs/trust/**"
  - "docs/disclosure-policy.md"
  - "docs/roadmap.md"
  - "docs/roadmap/**"
---
# CI and repo governance: read before changing
- `main` takes changes only through a PR with its nine required checks green (macOS is nightly and release-only, in `macos.yml`). Wait for every CI leg to report before merging, even on "merge now".
- Bot workflows push their own branch and open a PR through `scripts/bot_pr.py`. No workflow pushes to `main`.
- Pin every action to a commit SHA, keep top-level permissions read-only, and drop the checkout credential unless the job pushes.
- Keep Scorecard's 15-minute timeout on the step, not the job, so a hang fails the run instead of cancelling it.
- Every test leg deselects only `timing` tests; the timing jobs run them one at a time in parts (`AAK_TEST_SHARD`), and `tests/test_python_versions.py` and `tests/test_ci_timing_split.py` pin both.
- Every intentionally vulnerable fixture folder carries an `osv-scanner.toml` from `make osv-ignores`.
- CodeQL fails a PR on any new high alert, tests included. Never check a host with a substring test; call the anchored parser.
- Ruleset changes, repo settings, secrets, admin tokens and the trust pages (support, succession, disclosure policy) are Sattyam's calls. Report them; do not change them.
Full context: kb/areas/ci-and-repo-governance.md

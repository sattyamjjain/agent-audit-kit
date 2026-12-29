---
paths:
  - ".github/workflows/release.yml"
  - ".github/workflows/build-and-attest.yml"
  - "packaging/**"
  - "Dockerfile"
  - "pyproject.toml"
  - "CITATION.cff"
  - "CHANGELOG.md"
  - "docs/RELEASING.md"
  - "scripts/sync_repo_metadata.py"
  - "deploy/**"
---
# Releases: read before changing
- Only a `chore(release)` PR bumps the version. `pyproject.toml` is the source of truth: re-read it after the bump.
- Every cut runs `make bundled-feeds` (unless the shipped PR refreshed every feed that day) and passes `make bundled-feeds-check`. A tag more than 2 days after the refresh publishes nothing.
- `CITATION.cff` `date-released` equals the CHANGELOG heading's UTC date. A test rewrites the real tree mid-suite, so check `git status --short` after the gate.
- CHANGELOG: one line per change with its PR number, written once; a released line is never edited; never quote a rule's trigger phrase.
- Keep `bundled-feeds`, `cve-response-gate` and `test` ahead of every publishing job, and `!cancelled()` on jobs that need `github-release` or `publish-release`. Change `docs/RELEASING.md` with `release.yml` (`tests/test_releasing_doc.py`).
- A pushed `v*` tag never moves (a ruleset blocks it): re-run the failed jobs, or cut the next patch. Nothing may attach a release asset after `publish-release` (`tests/test_release_publish_order.py`).
- A default change needs a minor release; a deprecated surface works for two minors (`upload-sarif` goes in 0.9.0). Minor tags, secrets, the About and the `distribution` approval are Sattyam's.
- Verify every published asset from outside the repo with an empty HOME. A green owner-gated job may have skipped.
Full context: kb/areas/releases.md

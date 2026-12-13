---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: completeness research defect D1; PR #1330 (`fix/precommit-hook-files`), merged 6 Dec 2026
---
The published pre-commit hooks set no `types`. Their `files` regex selects every file a scanner reads
(agent configs, instruction files, manifests, lockfiles, workflows, Dockerfiles), checked against the
surface table by a test that runs pre-commit's own classifier. Both hooks fail on HIGH, as `--ci` does,
and write no SARIF into the tree. A second hook, `agent-audit-kit-all`, runs on every commit for MCP
server authors whose source files carry the taint rules.

Why: `types: [json, yaml]` is an AND in pre-commit, so the published hook selected zero files. Everyone
following the README saw "Skipped" and believed they were gated. It also wrote a SARIF file into the
repository on every commit and never fired on SKILL.md, CLAUDE.md or `.env` changes.

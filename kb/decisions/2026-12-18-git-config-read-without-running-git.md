---
date: 2026-12-18
decided_by: Claude (session lead), on the 18 Dec work order's item 1
recorded_by: sattyamjjain
area: scanners
status: accepted
source: 18 Dec work order, item 1; agent_audit_kit/scanners/git_config.py
---
AAK-GIT-CONFIG-EXEC-001 parses git's config and attributes files itself and never runs git on the
scanned tree, since running git there is the attack. It reports HIGH in the project's own git
directory (its config, config.worktree and the submodule configs under `.git/modules`) and CRITICAL
in a nested repository or a `gitdir:` target inside the project, where nobody looking at the
project's `.git` would see it. It stays silent on `core.fsmonitor` booleans, on git's own
fsmonitor-watchman sample by bytes, and on `git-lfs` filters, and reports a filter or diff driver
only when an attributes line in the same repository applies it.

Why: a scanner that shelled out to `git config --list` would run the planted fsmonitor the moment it
asked git anything that touches the index. Reporting every driver, applied or not, would flag the
many repositories that configure LFS or a diff tool globally and never apply it.

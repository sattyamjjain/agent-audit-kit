---
date: 2026-12-18
decided_by: Claude (session lead), on the 18 Dec work order's item 2
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: 18 Dec work order, item 2; agent_audit_kit/_safe_git.py and tests/test_diff_git_safety.py
---
Every git command AAK runs in a scanned directory goes through `agent_audit_kit/_safe_git.py`. A
read (`aak scan --diff`, `aak evidence create`, `--auto-pr`'s status and ignore checks) runs with
`core.fsmonitor` off, `core.hooksPath` set to the null device, each configured filter driver's
clean, smudge and process emptied with `required` off, `--no-ext-diff --no-textconv` on diff, log
and show, and `--ignore-submodules=dirty` on diff and status. `--auto-pr`'s checkout, add, commit and
push keep the repository's fsmonitor off but its filters and hooks on, and it does not set
`core.hooksPath`.

Why: a read must not run anything the scanned repository names. `git diff` rewrites the index even
with GIT_OPTIONAL_LOCKS=0, which runs `post-index-change`, so hooks are off for reads too, which the
order's "hooks run only on commit" did not cover. The order asked for every autopr call to be
neutralised; the writes are not, because an emptied git-crypt or LFS filter would commit plaintext or
pointer-less content, and skipping `pre-commit` would bypass the user's own checks on a branch they
asked AAK to open. The threat model says so, so a user runs `--auto-pr` only where they trust `.git`.

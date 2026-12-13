---
date: 2026-12-10
decided_by: Sattyam Jain (owner), applying Claude's setup recommendation
recorded_by: sattyamjjain
area: releases
status: accepted
source: owner setup session of 10 Dec 2026
---
The `distribution` environment (the Homebrew, Scoop and winget jobs) has Sattyam as required reviewer, "Prevent self-review" off, and a deployment rule for `v*` tags. The tap and bucket token lives there. The `vscode-marketplace` environment has only the `v*` tag rule and no reviewer.

Why: with self-review prevented he could not approve his own release. A reviewer on `vscode-marketplace` would also hold the GitHub Release, which waits for the VS Code job.

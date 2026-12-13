---
date: 2026-12-13
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: Sattyam's "yes" on 13 Dec 2026 to Claude's CI cost review (PR #1429 and the follow-up it proposed)
---
The macOS test leg stops being a required check on every pull request. It runs nightly and before every
release instead; the Windows leg stays required on pull requests.

Why: from 1 to 13 Dec 2026 the macOS leg was 39% of the repository's gross Actions cost (152 runs, about
25 minutes each, a macOS minute billed at about ten Linux minutes), and it had not caught a defect the
Linux and Windows legs missed. The repository is public, so GitHub discounts the gross, but the cost
tracks how much CI runs, and Sattyam asked for less of it without over-engineering.

What it needs: the live `main` ruleset must drop "Tests (macos-15, Python 3.12)" before the change merges,
or every pull request waits forever for a check nothing reports. Changing the ruleset is Sattyam's call.

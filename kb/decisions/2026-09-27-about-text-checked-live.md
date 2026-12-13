---
date: 2026-09-27
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: counts-and-generated-pages
status: accepted
source: PR #826
---
`make count-check` ends by comparing the live GitHub About text with the text
`scripts/render_repo_metadata.py` renders from the counts. A daily workflow and two release jobs run
the same comparison. None of them blocks publishing. The About is set right after a count change
merges, never before.

Why: the About is the first number most visitors read, and nothing compared it with the code, so it
lagged every release. Set early, it runs ahead of main and turns the daily check red instead.

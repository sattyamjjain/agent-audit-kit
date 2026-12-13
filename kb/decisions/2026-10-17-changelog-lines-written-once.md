---
date: 2026-10-17
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: releases
status: accepted
source: CVE batch brief of 17 Oct 2026 (#1027); released-line practice restated 2 Dec 2026
---
Each CHANGELOG line is written once, in its final wording, in one commit. A line that has shipped under a version heading is never edited, even when a later pull request renames what it describes.

Why: rebases that kept both sides duplicated reworded lines (#1027). A released line is the record of what shipped.

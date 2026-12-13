---
date: 2026-12-06
decided_by: Claude (completeness research), adopted in the build Sattyam Jain approved on 6 Dec 2026
recorded_by: sattyamjjain
area: counts-and-generated-pages
status: accepted
source: completeness gap analysis, defects D9 and D10; one network table (#20), CLI reference check
---
A number or claim on a public page is either generated from code and checked by a test, or carries
a reviewed date that a check ages. Examples built since: the CLI reference and its Network column
come from Click and `scripts/network_surfaces.py`; README report figures come from `results.json`.

Why: the research found public pages (comparisons, CLI reference, example counts) out of step with
the code. A reviewer who checks one public claim and finds it false discounts all the others.

---
paths:
  - "scripts/check_counts.py"
  - "scripts/sync_rule_count.py"
  - "scripts/sync_scanner_count.py"
  - "scripts/render_repo_metadata.py"
  - "scripts/gen_*.py"
  - "scripts/build_coverage_page.py"
  - "site/**"
  - "public/**"
  - "README.md"
  - "mkdocs.yml"
  - "scripts/mkdocs_hooks.py"
  - "docs/playground/**"
  - "agent_audit_kit/playground.py"
  - "scripts/playground_check.mjs"
---
# Counts and generated pages: read before changing
- Generated files and count surfaces are regenerated, never hand-edited or hand-merged. In a conflict, take main's side and regenerate from the merged registry, then fix only the prose lines `check_counts.py` names.
- Never `git checkout --ours` or `--theirs` a whole README. Resolve numbers-only hunks in place, then regenerate.
- After any edit to a rule's text, run `PYTHONPATH=. python scripts/sync_rule_count.py --regenerate`. Its `--check` compares counts only.
- README stays under 2,500 words: move detail into `docs/` and link it. A PR that adds or removes tests regenerates the `test-count:total` anchor.
- Drop a regeneration whose whole diff is a timestamp or wall-clock line, but read `public/owasp-agentic-coverage.json`'s diff before reverting it; real updates were lost that way.
- A count written in prose uses a `PATTERNS` phrasing from `scripts/check_counts.py`, or adds one there. Unguarded phrasings rot silently.
- The GitHub About text comes from `make repo-description`, is set only after merge and only on Sattyam's yes. `make count-check` stays red on it until then; that is expected.
- A coverage-page change landing on main leaves PRs that touch it conflicting, and a conflicting PR runs no CI. Merge main in and rebuild `site/coverage/index.html`.
Full context: kb/areas/counts-and-generated-pages.md

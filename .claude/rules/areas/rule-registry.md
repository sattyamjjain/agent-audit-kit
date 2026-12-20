---
paths:
  - "agent_audit_kit/rules/**"
  - "rules.json"
  - "agent_audit_kit/rule_lint.py"
  - "agent_audit_kit/rule_owners.py"
  - "docs/rules/**"
  - "scripts/rule_pages.py"
---
# Rule registry: read before changing
- Never reuse or recycle a rule id; retire it into `RETIRED_RULE_IDS`. Rename a wrong new id before merge, and never under a prefix `output/coverage_map.py` reserves.
- A title is the same on every finding and states bounds in words; put scope in the evidence, and give a case that would make the title false its own id.
- A new HIGH or CRITICAL rule that judges text an agent reads goes in `rules/gating.py` `HELD`; nothing leaves `HELD` until its RESULTS.md publishes a number under the pre-registered bar.
- Report-only rules are INFO. No rule compares against today's date; thresholds live in a data file.
- Every stated limitation has a `tests/fixtures/limitations/<RULE>/{positive,blind_spot}` pair, and a cap added for speed is named in it with a pinning test.
- Rule prose is pinned by tests: grep `tests/` for the ids you edit, keep a final sentence final, run `PYTHONPATH=. python scripts/sync_rule_count.py --regenerate`, and merge only on CI's full suite.
- A CVE in a title or description must be in `cve_references`; KEV dates and other non-CVE ids go in `incident_references`; name another rule whose id embeds a CVE in words.
- Changing a published rule's severity, its gating, a shipped id or AAK-MCP-001 needs Sattyam's yes.
Full context: kb/areas/rule-registry.md

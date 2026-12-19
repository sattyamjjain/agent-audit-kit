---
date: 2026-12-19
decided_by: Sattyam Jain (owner), in the programme order of 19 Dec 2026 (item W7: "Update the `mcp-2026-07-28` profile")
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: programme order of 19 Dec 2026, W7
---
`--profile mcp-2026-07-28` runs every rule AAK has for the MCP 2026-07-28 revision (36 rules on
19 Dec 2026), grouped as the revision's changelog groups them, where it ran only AAK-OAUTH-006, -007
and -008. A new rule for a requirement or deprecation of that revision joins the profile;
`tests/test_preset_mcp_2026_07_28.py` fails when a rule of a 2026-07-28 row in `SPEC_FEATURES` is
missing from it.

The readiness report (`docs/reports/mcp-2026-07-28-readiness.md`) still measures only the three
authorization rules: `scripts/mcp_2026_07_28_readiness.py` filters to them, and the report's
reproduce command names them with `--rules` instead of the profile.

Why: the profile is the one-command answer to what the revision changes or forbids in a project, and
a profile of three rules answered only the authorization part. The report's figures are a dated
measurement of those three rules and do not move.

Consequence: a scan with the profile can report findings it did not on 0.7.12. On the readiness
report's 748 configs it adds AAK-TRANSPORT-003's 38 findings to AAK-OAUTH-008's 36.

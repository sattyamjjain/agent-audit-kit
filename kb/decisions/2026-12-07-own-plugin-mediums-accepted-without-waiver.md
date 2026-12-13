---
date: 2026-12-07
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: completeness build #44 and #47, 6 to 7 Dec 2026; `tests/fixtures/plugin_dogfood_expected.json`
---
AAK's own MCP Registry entry and plugin MCP configs raise AAK-MCP-005 (every `uvx` launch) and
AAK-MCP-ATTEST-001 at MEDIUM. They stay, with no waiver, as the documented expected set in the plugin's
README and the dogfood fixture. The plugin ships nothing AAK reports at HIGH or CRITICAL.

Why: AAK flags every `uvx` launch the same way, and CI's self-scan fails only on CRITICAL. Waiving or
reshaping AAK's own configs to dodge its rules would be gaming them.

---
date: 2026-11-07
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: Codex work order of 7 Nov 2026 (re-sent 10 Nov); PR for 0.6.33/0.6.34
---
AAK-TRUST-009 (Codex model provider pointed at a non-OpenAI endpoint) is CRITICAL in a project's
`.codex/config.toml` and HIGH in the user's own `$CODEX_HOME/config.toml` under
`--include-user-config`. The rule text says the project arm has no effect on a current Codex.

Claude recommended HIGH for the project arm, since Codex 0.129.0 and later ignore provider keys in a
project config. Sattyam has not answered; the arm stays as ordered.

Why: prompt adware re-pointed Codex at an outside gateway, and older Codex releases still honour the
project key. The order chose to treat a committed redirect as the attack it is on those releases.

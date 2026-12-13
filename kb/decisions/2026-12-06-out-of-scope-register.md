---
date: 2026-12-06
decided_by: Sattyam Jain (owner), adopting the completeness audit's recommendation
recorded_by: sattyamjjain
area: domain
status: accepted
source: completeness audit of 6 Dec 2026, built as item P0-16 in 0.7.0
---
AAK keeps a published register of what it will not do. An item is recorded, not built, when a
static read cannot judge it, when it would break the offline and no-SaaS stance, or when demand
is too thin. Each entry gives the reason, what AAK offers instead, and when to revisit. Examples:
a hosted dashboard, an enforcing gateway, red teaming and fuzzing, injected tool responses at run
time, and whether a remote server really enforces auth. Every coverage page links it, and each
taxonomy entry carries a static, opt-in or out-of-scope label.

Why: a scanner that claims completeness must say what it will never do. The register turns
"complete" from a slogan into a checkable statement. Revisit an entry only when its trigger
happens, such as a gateway vendor asking to consume AAK policy.

---
date: 2026-12-07
decided_by: Claude (session lead), subject to Sattyam's confirmation
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: completeness build #66 and F4, 7 Dec 2026; shipped in 0.7.0
---
Only `aak scan` downloads an org policy, and only under `--allow-policy-fetch` with a `#sha256=` pin.
Every other path reads `AAK_ORG_POLICY` or the config's `extends` and never downloads. The config-gate
hooks keep their own `fail-on`; the policy floor does not tighten them.

Built this way and listed for Sattyam's sign-off with the other O4-5 items; no answer is recorded yet.

Why: a hook or an editor check runs on every edit, offline. A network fetch there would break the
offline promise and add latency to each keystroke-level check. Hooks have their own threshold
decision (deny HIGH and CRITICAL).

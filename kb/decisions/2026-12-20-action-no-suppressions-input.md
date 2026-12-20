---
date: 2026-12-20
decided_by: Claude Opus 5.5 (session lead), on the LFD126 course brief Sattyam asked for (item 6)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: LFD126 brief relayed by the ForMe session, 20 Dec 2026, item 6 (requirements C7, C23)
---
The GitHub Action has a `no-suppressions` input (slot 24) that passes the CLI's existing
`--no-suppressions`. It defaults to `'false'`.

- Chosen over reading `.agent-audit-kit.yml` from the base ref: that needs the base commit in the
  checkout (`actions/checkout` fetches one commit by default), means running git in the scanned
  repository from the Action, and still leaves the baseline file and inline comments, which live in the
  head commit. The CLI flag already turns all three suppressions off.
- Not the default: a team that adopted AAK with a baseline would see every accepted finding reopen and
  fail on upgrade, which is the opposite of what the baseline promised them.
- The config's other loosening keys (`rules`, `exclude-rules`, `ignore-paths`, `severity`, `fail-on`)
  are not this input's job; an `org-policy` floor pinned with `require-policy-sha256` holds them. The
  threat model's residual-risk cell names both.
- With `no-suppressions: true` the `baseline` input is dropped with a warning, rather than passed to a
  scan that would ignore it in silence.

Why: a pull request could accept the finding it introduces by adding a waiver, a baseline entry or a
comment, and the Action gave a workflow no way to refuse that (C7: the check must be one the change
under review cannot alter; C23: put the check where an attacker cannot bypass it).

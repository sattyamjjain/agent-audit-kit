# How the score works

`aak score .` and `aak scan . --score` turn a scan into a number from 0 to 100 and a
letter. The arithmetic is in `agent_audit_kit/scoring/__init__.py`, and it is short.

## The sum

Start at 100 and subtract, for each finding:

| Severity | Points |
|---|---:|
| CRITICAL | 20 |
| HIGH | 10 |
| MEDIUM | 5 |
| LOW | 2 |
| INFO | 0 |

The result is clamped to 0 to 100 and mapped to a letter:

| Grade | Score |
|---|---|
| A | 90 and above |
| B | 75 to 89 |
| C | 60 to 74 |
| D | 40 to 59 |
| F | below 40 |

The [MCP Security Index](../guides/secure-your-mcp-server.md#how-the-mcp-security-index-grades)
uses the same sum with stricter letters, so a 78 is a B here and a C there.

## Which findings count

The score reads the findings the report lists, after everything that removes one:

- a finding an `aak-ignore` comment, a waiver or the baseline suppressed costs
  nothing ([Suppress findings and adopt a baseline](../how-to/suppress-and-baseline.md));
- a finding of an [advisory-tier rule](../cli.md#advisory-findings), a posture check
  that fires on nearly every MCP config, costs nothing unless you pass
  `--include-advisory`;
- an org policy's or the config's severity override changes what a finding costs.

Rules that report but do not fail a build yet (the instruction-file rules held until
their precision is published) still cost points. When a scanner did not finish, the
score prints a warning: the findings it would have made are missing from the sum, so
the number is an upper bound.

## Why a grade is not a verdict

The sum counts findings. It does not weigh them by what they put at risk:

- One CRITICAL leaves 80, a B. A project with an unauthenticated remote MCP server
  can still show a B badge. Gate a build with `--fail-on`, which looks at each
  finding's severity, and use the grade as a trend.
- Ten LOWs cost as much as one CRITICAL.
- A project in which the scan read no agent configuration scores 100, and the scan
  prints a `NOTICE:` saying it read nothing. An A there means nothing was checked.
- The score covers what the rules can see in files. [What AAK does not
  do](../coverage/out-of-scope.md) lists what that leaves out.

## The badge

`aak score . --badge` writes an SVG badge of the grade and score. `--badge-json`
writes a shields.io endpoint badge and a provenance file beside it (the release, the
rule bundle's SHA-256, the commit, the date and the counts), so anyone can check the
badge against the run that made it. [Secure your MCP
server](../guides/secure-your-mcp-server.md#publish-a-badge-others-can-verify)
publishes and attests one.

## AIVSS

`aak score run.sarif --aivss` reads a SARIF report instead of a project and adds an
AIVSS v0.8 score to each result. The base comes from the severity (9.5 for CRITICAL,
7.5 HIGH, 5.5 MEDIUM, 3.5 LOW, 1.0 INFO) and is multiplied by an autonomy factor
between 0.5 and 1.6: tool use, internet egress and persistent memory each add 0.15,
and a human in the loop takes 0.25 away. Each rule starts from defaults in
`agent_audit_kit/data/aivss-v08-defaults.json`. The final score is clamped to 0 to 10.
It ranks one finding against another; the project grade above does not use it.

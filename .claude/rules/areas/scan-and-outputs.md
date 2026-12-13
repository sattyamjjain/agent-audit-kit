---
paths:
  - "agent_audit_kit/cli.py"
  - "agent_audit_kit/commands/scan.py"
  - "agent_audit_kit/commands/_*.py"
  - "agent_audit_kit/output/**"
  - "agent_audit_kit/sarif/**"
  - "agent_audit_kit/suppression/**"
  - "agent_audit_kit/policy/**"
  - "agent_audit_kit/scoring/**"
  - "agent_audit_kit/config_tree.py"
  - "agent_audit_kit/evidence.py"
  - "agent_audit_kit/presets/**"
  - "agent_audit_kit/custom_rules/**"
---
# Scan and outputs: read before changing
- `aak scan` fails on an unaccepted CRITICAL by default (Sattyam, 0.7.0); changing any surface's default `fail-on` needs his yes.
- Never change a byte of `sarif/fingerprints.py` output: GitHub alerts, waivers and baselines key on it.
- A scanned repository's config must not choose where a scan writes, what it starts or connects to, or that findings are ignored: such keys are `repo_settable=False`, and every new network flag is command-line only.
- `aak-ignore` comments cannot silence rules in `suppression/policy.CONTENT_RULE_IDS`; INCOMPLETE findings are never suppressible; every waiver needs `expires`.
- Every report path applies suppressions, advisory tier, org policy and overrides exactly as `aak scan` does, through `_policy_scan` or `configured_check`.
- Output documents carry a string `schemaVersion: "<name>-v<N>"`; the JSON report only grows within v1, and a new key edits `schema/scan-report-v1.schema.json` in the same PR.
- Ask Click whether a flag was given (`given_params`); never compare with its default.
- `cli.py` stays under 1,300 lines; command bodies live in `commands/`.
Full context: kb/areas/scan-and-outputs.md

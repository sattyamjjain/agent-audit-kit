---
paths:
  - "action.yml"
  - "entrypoint.sh"
  - "agent_audit_kit/integrate/**"
  - "agent_audit_kit/gate/**"
  - "agent_audit_kit/mcp_server/**"
  - "integrations/**"
  - "vscode-extension/**"
  - "editors/**"
  - "ci/**"
  - "agent_audit_kit/commands/hook.py"
  - "agent_audit_kit/commands/integrate.py"
  - "agent_audit_kit/commands/install_precommit.py"
  - ".pre-commit-hooks.yaml"
---
# Integrations: read before changing
- Action inputs are fixed positional slots: a new input takes the next slot, a removed one leaves `''`; never renumber (`tests/test_action_inputs.py`).
- The Action never uploads SARIF; `upload-sarif` is a deprecated alias of `write-sarif`, removed only at 0.9.0.
- The config gate denies HIGH and CRITICAL and fails closed on any error; it never answers "allow", and an agent may not weaken it (`gate/protect.py`).
- `aak mcp serve` stays stdlib and offline: never import `live`, `verification`, `llm_scan`, `pq_probe` or `advisories`, and never scan a plugin's own folder as the project.
- Skills pre-approve only exact command lines, never a fix; `aak integrate` never writes `enabledMcpjsonServers`.
- AAK-HOOK-007's 15-handler threshold is never raised for AAK's own plugin; regroup the plugin's hooks instead.
- An editor must never hide a finding: no Hint severity, and an unfinished check must not read as clean.
- Pinned AAK versions in templates, skills, manifests and extensions move only at the release cut; store submissions and accounts are Sattyam's.
Full context: kb/areas/integrations.md

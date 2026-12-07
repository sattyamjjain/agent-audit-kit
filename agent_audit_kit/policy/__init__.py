"""Org policy: defaults, a floor a repository cannot loosen, severity overrides,
and allow and deny lists of MCP servers, hosts and packages.

A platform team writes one `policy-v1` YAML file (`model`) and names it to every
scan with `--org-policy` or `AAK_ORG_POLICY` (`source`; a repository's
`extends:` is the convenience form). `aak scan` layers it under the repository's
config and clamps the result to its floor (`merge`), applies severity overrides
after the advisory tier (`overrides`), and runs the `org_policy` scanner over its
lists (AAK-ORGPOLICY-*). `aak policy validate` and `aak policy show` read the
same modules. The only network use is `fetch`, under `--allow-policy-fetch`.

The JSON Schema of the file is `schema/policy-v1.schema.json`;
docs/reference/policy.md is generated from it.
"""

from __future__ import annotations

from agent_audit_kit.policy.model import OrgPolicy, PolicyError, parse_policy
from agent_audit_kit.policy.source import PolicyRefused, PolicySource, chosen_source, load_policy

__all__ = [
    "OrgPolicy",
    "PolicyError",
    "PolicyRefused",
    "PolicySource",
    "chosen_source",
    "load_policy",
    "parse_policy",
]

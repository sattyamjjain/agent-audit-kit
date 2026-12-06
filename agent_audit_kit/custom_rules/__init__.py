"""Custom rules: a team's own checks, written in YAML and run beside AAK's rules.

A rule file (`schemaVersion: custom-rules-v1`, `schema/custom-rules-v1.schema.json`)
holds rules with `CUSTOM-` ids, each judging one target (an MCP server, a hook
handler, a skill or an instruction file) with a match written in selectors and
operators, never code. docs/custom-rules.md is the reference.

- `loader`: reads and validates rule files (`load_rule_file`, `load_files`,
  `load_for_scan`), errors as `path:line: message`;
- `selectors`, `regex`: the match language, and the linear-time matcher its
  `regex` operator runs on;
- `documents`: the documents of each target, from the surface table;
- `evaluate`: the scan's "Custom rules" step (`run`), with its caps;
- `testing`: `aak rule test`;
- `model`: `CustomRule`, its registry-shaped `CustomRuleDefinition`, and
  `make_custom_finding`.

A custom rule never joins `rules.builtin.RULES`; reports find it through
`rules.lookup` while a scan that loaded it runs.
"""

from __future__ import annotations

from agent_audit_kit.custom_rules.loader import Loaded, RuleFileError, load_files, load_for_scan, load_rule_file
from agent_audit_kit.custom_rules.model import CustomRule, CustomRuleDefinition, make_custom_finding

__all__ = [
    "CustomRule",
    "CustomRuleDefinition",
    "Loaded",
    "RuleFileError",
    "load_files",
    "load_for_scan",
    "load_rule_file",
    "make_custom_finding",
]

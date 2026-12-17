"""Which findings a suppression may hide, and which only a config waiver may.

Two bars:

* `never_suppressed`: a finding that says the scan did not cover what it was
  asked to cover (`models.INCOMPLETE_RULE_IDS`: a scanner that crashed or
  refused a file, a tool `--llm-scan` did not analyze). Suppressing it would
  make an incomplete run read as a clean one, the failure #743 fixed, so no
  comment, waiver or baseline hides it.
* `inline_allowed`: an `aak-ignore` comment sits in the file it excuses. For
  most rules that file is the user's own code or config. For the rules in
  `CONTENT_RULE_IDS` it is not: they judge text an agent reads (a tool
  description, a skill, an instruction file) or a release a malware feed
  lists, and that text can carry its own comment. A poisoned tool description
  in a YAML block scalar or a FastMCP docstring, or a vendored skill, would
  otherwise silence the rule that judges it. These rules accept only a waiver
  in `.agent-audit-kit.yml` (or the baseline), which the repository owner
  writes. Over-including a rule here costs the user a waiver; leaving one out
  is a bypass.

`tests/test_suppression_policy.py` reads every rule id string in the modules
`CONTENT_MODULES` names and fails when one is missing from `CONTENT_RULE_IDS`,
so a rule added to one of those scanners cannot become inline-suppressible by
accident.
"""

from __future__ import annotations

from agent_audit_kit.models import INCOMPLETE_RULE_IDS

__all__ = ["CONTENT_MODULES", "CONTENT_RULE_IDS", "CONTENT_TARGETS", "inline_allowed", "never_suppressed"]

#: Scanner modules whose every rule judges agent-read text or a malware feed's
#: verdict. `agent_audit_kit.llm_scan` is one too (its ids are listed below).
CONTENT_MODULES: tuple[str, ...] = (
    "agent_config",
    "agentic_skills",
    "customer_ai",
    "deepseek_v4_tool_injection",
    "ipi_wild_corpus",
    "malicious_extensions",
    "malicious_releases",
    "mcp_fhi",
    "pin_drift",
    "prtitle_ipi",
    "skill_install_names",
    "skill_poisoning",
    "skill_untrusted_exec_path",
    "tool_poisoning",
)

CONTENT_RULE_IDS: frozenset[str] = frozenset({
    # scanners/agent_config.py: instruction files (CLAUDE.md, AGENTS.md, ...).
    "AAK-AGENT-001",
    "AAK-AGENT-002",
    "AAK-AGENT-003",
    "AAK-AGENT-004",
    "AAK-AGENT-005",
    "AAK-AGENT-006",
    "AAK-AGENT-REPO-SCRIPT-001",
    "AAK-CLAUDE-WIN-001",
    # scanners/agentic_skills.py, skill_poisoning.py, skill_untrusted_exec_path.py.
    "AAK-AST02-001",
    "AAK-AST03-001",
    "AAK-AST03-002",
    "AAK-AST04-001",
    "AAK-AST05-001",
    "AAK-AST10-001",
    "AAK-SKILL-001",
    "AAK-SKILL-002",
    "AAK-SKILL-003",
    "AAK-SKILL-004",
    "AAK-SKILL-005",
    "AAK-SKILL-006",
    "AAK-SKILL-UNTRUSTED-EXEC-PATH",
    # scanners/skill_install_names.py: what a skill tells the agent to install.
    "AAK-SKILL-INSTALL-MALICIOUS-001",
    "AAK-SKILL-INSTALL-UNPINNED-002",
    # Tool text: tool_poisoning.py, deepseek_v4_tool_injection.py,
    # ipi_wild_corpus.py, mcp_fhi.py, prtitle_ipi.py, pin_drift.py.
    "AAK-POISON-001",
    "AAK-POISON-002",
    "AAK-POISON-003",
    "AAK-POISON-004",
    "AAK-POISON-005",
    "AAK-POISON-006",
    "AAK-POISON-007",
    "AAK-POISON-008",
    "AAK-DEEPSEEK-V4-MOE-TOOL-INJ-001",
    "AAK-IPI-WILD-CORPUS-001",
    "AAK-MCP-FHI-001",
    "AAK-PRTITLE-IPI-001",
    "AAK-RUGPULL-001",
    "AAK-RUGPULL-002",
    "AAK-RUGPULL-003",
    # Malware feeds: malicious_releases.py, malicious_extensions.py.
    "AAK-MALICIOUS-RELEASE-001",
    "AAK-MALICIOUS-RELEASE-002",
    "AAK-MALICIOUS-EXTENSION-001",
    # Instruction and context files read by other scanners.
    "AAK-AGENT-TRUST-004",
    "AAK-AGENT-TRUST-012",
    # scanners/customer_ai.py: the persona and system-prompt text a customer-facing
    # agent reads, which a vendored persona or agent card could carry a comment in.
    "AAK-CUSTOMER-AI-001",
    "AAK-CUSTOMER-AI-002",
    # `scan --llm-scan`: the model's verdict on tool text (llm_scan.py).
    "AAK-LLM-001",
    "AAK-LLM-002",
})


def never_suppressed(rule_id: str) -> bool:
    """True for a finding that records an incomplete run, which nothing may hide."""
    return rule_id in INCOMPLETE_RULE_IDS


#: Custom rule targets whose documents are text an agent reads, which an
#: `aak-ignore` comment inside that text must not be able to silence.
CONTENT_TARGETS = frozenset({"skill", "instruction"})


def inline_allowed(rule_id: str) -> bool:
    """True when an `aak-ignore` comment may suppress a finding of `rule_id`.

    A custom rule on a skill or an instruction file judges text an agent reads,
    as the rules in `CONTENT_RULE_IDS` do, so it takes a waiver instead.
    """
    if rule_id in CONTENT_RULE_IDS or never_suppressed(rule_id):
        return False
    from agent_audit_kit.rules.lookup import custom_rule

    custom = custom_rule(rule_id)
    return custom is None or custom.target not in CONTENT_TARGETS

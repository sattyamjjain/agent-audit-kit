"""A custom rule as loaded from a rule file, and the registry entry it stands in for.

A custom rule is never added to `rules.builtin.RULES`: every count, page and report
that describes AAK's own rules reads that dict, and a repository's rule file must
not move them. The formatters reach a custom rule through `rules.lookup`, which
holds the rules of the run in progress.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from agent_audit_kit.models import Category, Finding, Severity
from agent_audit_kit.rules.builtin import RuleDefinition

if TYPE_CHECKING:
    from agent_audit_kit.custom_rules.selectors import Condition, Message

__all__ = [
    "CATEGORIES",
    "DEFAULT_CATEGORY",
    "FIELDS",
    "ID_RE",
    "LINE_CHARS",
    "MAX_FINDINGS_PER_FILE",
    "MAX_FINDINGS_PER_SCAN",
    "MAX_RULES",
    "MESSAGE_VALUE_CHARS",
    "ORIGIN",
    "SCHEMA_VERSION",
    "TARGETS",
    "TEXT_FIELDS",
    "CustomRule",
    "CustomRuleDefinition",
    "make_custom_finding",
]

#: The value a rule file's `schemaVersion` must hold.
SCHEMA_VERSION = "custom-rules-v1"
#: What a custom finding's JSON `origin` says.
ORIGIN = "custom"
#: A custom rule id. Built-in ids start `AAK-`, so the two can never meet.
ID_RE = re.compile(r"CUSTOM-[A-Z0-9][A-Z0-9-]{2,80}")

#: What a rule can judge, and the fields of the document it is given for each.
TARGETS: tuple[str, ...] = ("mcp-server", "hook", "skill", "instruction")
FIELDS: dict[str, tuple[str, ...]] = {
    "mcp-server": ("name", "client", "file", "transport", "command", "args", "env", "url", "headers", "cwd", "raw"),
    "hook": ("client", "file", "event", "matcher", "type", "command", "timeout", "raw"),
    "skill": ("file", "name", "frontmatter", "allowed_tools", "body", "bundle_files"),
    "instruction": ("file", "client", "kind", "text"),
}
#: The field whose lines a `report: each-match` leaf reports one by one.
TEXT_FIELDS: dict[str, str] = {"skill": "body", "instruction": "text"}
DEFAULT_CATEGORY: dict[str, Category] = {
    "mcp-server": Category.MCP_CONFIG,
    "hook": Category.HOOK_INJECTION,
    "skill": Category.AGENTIC_SKILL,
    "instruction": Category.AGENT_CONFIG,
}
#: The categories a rule may name. `composition` is left out: the engine drops a
#: composition finding that another finding covers, by keys only AAK's own chains carry.
CATEGORIES: tuple[str, ...] = tuple(c.value for c in Category if c is not Category.COMPOSITION)

#: The most custom rules one scan loads.
MAX_RULES = 500
#: The most findings one rule reports in one file, and in one scan for every rule.
MAX_FINDINGS_PER_FILE = 100
MAX_FINDINGS_PER_SCAN = 10_000
#: A line longer than this is matched on its first `LINE_CHARS` characters.
LINE_CHARS = 4_096
#: A `{selector}` value in a message is cut to this many characters.
MESSAGE_VALUE_CHARS = 200


@dataclass
class CustomRuleDefinition(RuleDefinition):
    """A custom rule as the formatters see it: a `RuleDefinition` with what only a
    custom rule has. The schema-4 taxonomy fields stay empty; a rule file maps only
    the three OWASP lists."""

    origin: str = ORIGIN
    target: str = ""
    gating: bool = True
    help_uri: str = ""
    references: list[str] = field(default_factory=list)
    #: `path:line` of the rule in its rule file, and that file as the user named it.
    source: str = ""
    rule_file: str = ""


@dataclass(eq=False)
class CustomRule:
    """One rule of a rule file, validated (`loader.load_rule_file`)."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    category: Category
    target: str
    remediation: str
    match: Condition
    references: tuple[str, ...] = ()
    owasp_mcp: tuple[str, ...] = ()
    owasp_agentic: tuple[str, ...] = ()
    owasp_ast: tuple[str, ...] = ()
    gating: bool = True
    help_uri: str = ""
    message: Message | None = None
    #: The rule file, as the user named it, and the line the rule starts on.
    source: str = ""
    line: int | None = None
    #: The rule file read.
    file: Path | None = None
    #: The directory below the root of the nested config that named it
    #: (`config_tree.load_custom`): it judges only the files there. "" for a rule
    #: the command line or the root config named, which judges every file.
    scope: str = ""
    _definition: CustomRuleDefinition | None = field(default=None, repr=False)

    @property
    def where(self) -> str:
        return f"{self.source}:{self.line}" if self.line else self.source

    def to_rule_definition(self) -> CustomRuleDefinition:
        """The registry-shaped entry the formatters read (built once)."""
        if self._definition is None:
            self._definition = CustomRuleDefinition(
                rule_id=self.rule_id,
                title=self.title,
                description=self.description,
                severity=self.severity,
                category=self.category,
                remediation=self.remediation,
                sarif_name=self.rule_id.replace("-", ""),
                owasp_mcp_references=list(self.owasp_mcp),
                owasp_agentic_references=list(self.owasp_agentic),
                owasp_ast_references=list(self.owasp_ast),
                target=self.target,
                gating=self.gating,
                help_uri=self.help_uri,
                references=list(self.references),
                source=self.where,
                rule_file=self.source,
            )
        return self._definition


def make_custom_finding(rule: CustomRule, file_path: str, evidence: str, line_number: int | None) -> Finding:
    """A finding of `rule`, its fields from the rule as `make_finding` takes a built-in's."""
    definition = rule.to_rule_definition()
    return Finding(
        rule_id=rule.rule_id,
        title=definition.title,
        description=definition.description,
        severity=definition.severity,
        category=definition.category,
        file_path=file_path,
        line_number=line_number,
        evidence=evidence,
        remediation=definition.remediation,
        owasp_mcp_references=list(definition.owasp_mcp_references),
        owasp_agentic_references=list(definition.owasp_agentic_references),
        owasp_ast_references=list(definition.owasp_ast_references),
    )

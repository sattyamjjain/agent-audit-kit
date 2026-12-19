"""Which MITRE ATLAS, OWASP LLM 2025, CoSAI MCP, NIST AI 600-1 and MAESTRO ids each rule carries.

The tables of ids and titles are in ``output/taxonomies.py``; this module decides
the mapping and records how each one was made. ``builtin.py`` calls
``apply_taxonomy_overlay`` once every rule is registered, so no ``_r()`` call
names these ids and a new rule gets them the moment it lands.

A rule's references come from three layers, in this order:

1. **By category** (``CATEGORY_MAESTRO``, ``CATEGORY_NIST``, ``CATEGORY_COSAI``):
   the MAESTRO layer, the NIST AI 600-1 risk and, for transport rules, the CoSAI
   threat that every rule of a category shares.
2. **Through the rule's OWASP references** (``OWASP_TO_LLM``, ``OWASP_TO_ATLAS``,
   ``OWASP_TO_NIST``, ``MCP_TO_COSAI``), which a person reviewed when the OWASP ids
   were corrected (#971). An OWASP id maps only to the ids that name the same
   risk, and to none when nothing does: the LLM list has no entry for
   authentication or shadow servers, so MCP07 and MCP09 give no LLM id. CoSAI's
   threats are MCP's, so only a rule with an OWASP MCP reference gets one, through
   the row of CoSAI's own OWASP crosswalk (section 3.3.3) whose threat names that
   risk. ATLAS describes what an adversary does; a pin for a published
   vulnerability names a flaw, not a technique, so a rule with CVE references, or
   one of the ``ADVISORY_MATCHES`` that read an advisory feed, gets ATLAS ids only
   from ``EXPLICIT``. Supply Chain Compromise comes from MCP04 and AST02, which
   name tampering, and not from ASI04, which also covers plain vulnerable
   components.
3. **Per rule** (``EXPLICIT``): a field written here replaces the derived one
   whole.

``NOT_MAPPED`` rules record the scan itself (a scanner that failed, a tool
``--llm-scan`` did not cover, a file that could not be parsed) and carry none.

Every reference is either ``reviewed`` (a person confirmed it: the rule and field
are in ``REVIEWED``) or ``derived``. The per-rule rows in ``EXPLICIT`` were written
by the build that added these taxonomies and nobody has reviewed them yet, so they
are ``derived`` too until the owner moves them into ``REVIEWED``. The coverage pages
print both counts, so a derived id is never presented as a judgement.
"""

from __future__ import annotations

from typing import Any

from agent_audit_kit.models import Category
from agent_audit_kit.output.taxonomies import (
    COSAI_MCP,
    MAESTRO,
    MITRE_ATLAS,
    NIST_AI_600_1,
    OWASP_LLM_2025,
)

ATLAS = "atlas_references"
LLM = "owasp_llm_references"
COSAI = "cosai_mcp_references"
NIST = "nist_ai_600_1_references"
MAESTRO_FIELD = "maestro_references"

#: The five reference fields, each with the table its ids come from.
FIELDS: dict[str, dict[str, str]] = {
    ATLAS: MITRE_ATLAS,
    LLM: OWASP_LLM_2025,
    COSAI: COSAI_MCP,
    NIST: NIST_AI_600_1,
    MAESTRO_FIELD: MAESTRO,
}

PROVENANCE_VALUES = ("reviewed", "derived")

#: Rules that record the scan rather than a risk in the project.
NOT_MAPPED: dict[str, str] = {
    "AAK-INTERNAL-SCANNER-FAIL": "a scanner did not finish; it says nothing about the project",
    "AAK-LLM-002": "a tool --llm-scan did not analyse; it says nothing about the tool",
    "AAK-LIVE-001": "a server --live did not contact; it says nothing about the server",
    "AAK-LIVE-002": "a server --live could not list; it says nothing about the server",
    "AAK-IDE-TASK-004": "a task file could not be parsed; the finding is the gap in the scan",
    "AAK-MARKETPLACE-005": "a marketplace manifest could not be read; the finding is the gap in the scan",
}

#: Rules that match a project's releases against an advisory feed. Like a pin
#: with CVE references, each names a published flaw, so it gets no derived ATLAS id.
ADVISORY_MATCHES: frozenset[str] = frozenset({
    "AAK-KNOWN-VULN-001",
    "AAK-KNOWN-VULN-002",
    "AAK-KNOWN-VULN-003",
    "AAK-SUPPLY-002",
    "AAK-SUPPLY-006",
})

# ---------------------------------------------------------------------------
# Layer 1: by category
# ---------------------------------------------------------------------------

#: One MAESTRO layer per category: where in an agent system the rule's surface sits.
CATEGORY_MAESTRO: dict[Category, str] = {
    Category.MCP_CONFIG: "MAESTRO-L4",  # how servers are launched and reached
    Category.HOOK_INJECTION: "MAESTRO-L3",  # the agent harness's lifecycle hooks
    Category.TRUST_BOUNDARY: "MAESTRO-L3",  # the harness's permission settings
    Category.SECRET_EXPOSURE: "MAESTRO-L4",
    Category.SUPPLY_CHAIN: "MAESTRO-L3",  # agent frameworks, SDKs and servers
    Category.AGENT_CONFIG: "MAESTRO-L3",  # instruction files and agent settings
    Category.TOOL_POISONING: "MAESTRO-L7",  # what third-party tools tell the model
    Category.TAINT_ANALYSIS: "MAESTRO-L3",  # tool handler code
    Category.TRANSPORT_SECURITY: "MAESTRO-L4",
    Category.A2A_PROTOCOL: "MAESTRO-L7",
    Category.LEGAL_COMPLIANCE: "MAESTRO-L6",
    Category.MCP_SERVER_CARD: "MAESTRO-L7",  # what a server advertises to the ecosystem
    Category.COMPOSITION: "MAESTRO-L7",  # chains across components
    Category.AGENTIC_SKILL: "MAESTRO-L7",
}

#: The NIST AI 600-1 risk a category's rules share. Statutory duties get none by
#: category; the ones that match a NIST risk say so in ``EXPLICIT``.
CATEGORY_NIST: dict[Category, tuple[str, ...]] = {
    **{c: ("NIST-600-1-09",) for c in Category if c not in (Category.SUPPLY_CHAIN, Category.LEGAL_COMPLIANCE)},
    Category.SUPPLY_CHAIN: ("NIST-600-1-12",),
    Category.LEGAL_COMPLIANCE: (),
}

#: A category whose CoSAI threat is the same for every MCP rule in it.
CATEGORY_COSAI: dict[Category, tuple[str, ...]] = {
    Category.TRANSPORT_SECURITY: ("MCP-T7",),
}

# ---------------------------------------------------------------------------
# Layer 2: through the rule's OWASP references
# ---------------------------------------------------------------------------

OWASP_TO_LLM: dict[str, tuple[str, ...]] = {
    "MCP01:2025": ("LLM02:2025",),
    "MCP02:2025": ("LLM06:2025",),
    "MCP03:2025": ("LLM01:2025",),
    "MCP04:2025": ("LLM03:2025",),
    "MCP05:2025": ("LLM05:2025",),
    "MCP06:2025": ("LLM01:2025",),
    "MCP10:2025": ("LLM02:2025",),
    "ASI01": ("LLM01:2025",),
    "ASI02": ("LLM06:2025",),
    "ASI04": ("LLM03:2025",),
    "ASI08": ("LLM10:2025",),
}

OWASP_TO_ATLAS: dict[str, tuple[str, ...]] = {
    "MCP01:2025": ("AML.T0055",),
    "MCP03:2025": ("AML.T0110.000",),
    "MCP04:2025": ("AML.T0010",),
    "MCP06:2025": ("AML.T0051.001",),
    "MCP07:2025": ("AML.T0132",),
    "ASI01": ("AML.T0051",),
    "ASI05": ("AML.T0050",),
    "ASI06": ("AML.T0080",),
    "AST01": ("AML.T0110",),
    "AST02": ("AML.T0010",),
}

OWASP_TO_NIST: dict[str, tuple[str, ...]] = {
    "MCP04:2025": ("NIST-600-1-12",),
    "MCP10:2025": ("NIST-600-1-04",),
    "ASI04": ("NIST-600-1-12",),
    "ASI09": ("NIST-600-1-07",),
    "AST02": ("NIST-600-1-12",),
}

#: OWASP MCP id -> CoSAI threats, each a row of CoSAI's section 3.3.3 crosswalk
#: whose threat text names the OWASP entry's risk.
MCP_TO_COSAI: dict[str, tuple[str, ...]] = {
    "MCP01:2025": ("MCP-T1",),
    "MCP02:2025": ("MCP-T2",),
    "MCP03:2025": ("MCP-T4",),
    "MCP04:2025": ("MCP-T11",),
    "MCP05:2025": ("MCP-T3",),
    "MCP06:2025": ("MCP-T4",),
    "MCP07:2025": ("MCP-T1", "MCP-T2"),
    "MCP08:2025": ("MCP-T12",),
    "MCP09:2025": ("MCP-T8",),
    "MCP10:2025": ("MCP-T5",),
}

# ---------------------------------------------------------------------------
# Layer 3: per rule
# ---------------------------------------------------------------------------


def _rows(rule_ids: tuple[str, ...], **fields: tuple[str, ...]) -> dict[str, dict[str, tuple[str, ...]]]:
    return {rid: {_FIELD_ALIASES[k]: v for k, v in fields.items()} for rid in rule_ids}


_FIELD_ALIASES = {"atlas": ATLAS, "llm": LLM, "cosai": COSAI, "nist": NIST, "maestro": MAESTRO_FIELD}

_DOS_PINS = (
    "AAK-MCPFRAME-001",
    "AAK-NEXT-AI-DRAW-001",
    "AAK-MCP-STDIO-UNBOUNDED-BUFFER-001",
)
_FEED_MALWARE = (
    "AAK-MALICIOUS-RELEASE-001",
    "AAK-MALICIOUS-RELEASE-002",
    "AAK-MALICIOUS-EXTENSION-001",
    "AAK-SKILL-INSTALL-MALICIOUS-001",
)
_HOOK_COMMANDS = (
    "AAK-HOOK-001",
    "AAK-HOOK-003",
    "AAK-HOOK-004",
    "AAK-HOOK-REPO-SCRIPT-001",
    "AAK-GIT-CONFIG-EXEC-001",
    "AAK-HOOK-005",
    "AAK-HOOK-008",
    "AAK-HOOK-009",
    "AAK-HOOK-RCE-001",
    "AAK-HOOK-RCE-002",
    "AAK-IDE-TASK-001",
    "AAK-IDE-TASK-002",
    "AAK-IDE-TASK-003",
)
_INSTRUCTION_FILES = ("AAK-AGENT-003", "AAK-AGENT-006", "AAK-AGENT-TRUST-012")
_MODEL_ENDPOINT = ("AAK-TRUST-002", "AAK-TRUST-005", "AAK-TRUST-009")
_MODEL_LOADS = ("AAK-MODEL-LOAD-001", "AAK-MODEL-REMOTE-CODE-001")

#: Per-rule rows. A field written here replaces the derived one whole.
EXPLICIT: dict[str, dict[str, tuple[str, ...]]] = {
    # Rug pulls: a definition that changed after it was pinned.
    **_rows(("AAK-RUGPULL-001", "AAK-RUGPULL-002", "AAK-RUGPULL-003"),
            atlas=("AML.T0109",), cosai=("MCP-T6",)),
    # Hidden or encoded text in what the model reads.
    **_rows(("AAK-POISON-001", "AAK-POISON-004"), atlas=("AML.T0068", "AML.T0110.000")),
    "AAK-SKILL-002": {ATLAS: ("AML.T0051", "AML.T0068", "AML.T0110")},
    "AAK-AGENT-005": {ATLAS: ("AML.T0051", "AML.T0068", "AML.T0081")},
    # Releases the malicious-release feed lists.
    **_rows(_FEED_MALWARE, atlas=("AML.T0010", "AML.T0011.001")),
    # Credentials kept in an agent's own configuration.
    **_rows(("AAK-MCP-003", "AAK-SECRET-007", "AAK-SECRET-010"), atlas=("AML.T0083",)),
    "AAK-MCP-ENV-PLACEHOLDER-EXFIL-001": {ATLAS: ("AML.T0055",)},
    # Names that pass for something trusted.
    "AAK-MARKETPLACE-003": {ATLAS: ("AML.T0010", "AML.T0074")},
    "AAK-SKILL-004": {ATLAS: ("AML.T0074", "AML.T0110")},
    "AAK-TOOL-NEAR-DUPLICATE-001": {ATLAS: ("AML.T0074", "AML.T0110.000"), COSAI: ("MCP-T6",)},
    "AAK-A2A-007": {ATLAS: ("AML.T0073",)},
    # Exfiltration through tools the agent calls.
    "AAK-COMPOSE-001": {ATLAS: ("AML.T0086",)},
    "AAK-SKILL-003": {ATLAS: ("AML.T0086", "AML.T0110")},
    # A tool schema that lets the model turn its own sandbox off.
    "AAK-MCP-SANDBOX-SELFDISABLE-001": {ATLAS: ("AML.T0105",)},
    "AAK-MCP-TOOL-UNSAFE-EVAL-001": {ATLAS: ("AML.T0050",)},
    # Injection that arrives through content the agent reads, not the user.
    **_rows(("AAK-IPI-WILD-CORPUS-001", "AAK-PRTITLE-IPI-001"), atlas=("AML.T0051.001",)),
    # Hooks and folder-open tasks run commands when an event fires.
    **_rows(_HOOK_COMMANDS, atlas=("AML.T0050", "AML.T0142")),
    "AAK-HOOK-002": {ATLAS: ("AML.T0142",)},
    "AAK-HOOK-006": {ATLAS: ("AML.T0142",)},
    # Instruction files are agent configuration an attacker can plant; three of
    # these rules read a command to run in them as well.
    **_rows(("AAK-AGENT-001", "AAK-AGENT-REPO-SCRIPT-001", "AAK-AGENT-TRUST-004"),
            atlas=("AML.T0050", "AML.T0051", "AML.T0081")),
    **_rows(_INSTRUCTION_FILES, atlas=("AML.T0051", "AML.T0081")),
    # A credential in an instruction file sits in what the model is told.
    "AAK-AGENT-004": {LLM: ("LLM02:2025", "LLM07:2025")},
    # Missing size, quota and output limits.
    "AAK-MCP-016": {ATLAS: ("AML.T0029",), LLM: ("LLM10:2025",), COSAI: ("MCP-T10",)},
    "AAK-TASKS-004": {ATLAS: ("AML.T0029",), COSAI: ("MCP-T10",)},
    **_rows(_DOS_PINS, llm=("LLM03:2025", "LLM10:2025"), cosai=("MCP-T10", "MCP-T11")),
    "AAK-MCP-TSSDK-CVE-2026-111768-001": {COSAI: ("MCP-T10", "MCP-T11")},
    "AAK-LLM-NO-MAX-TOKENS-001": {MAESTRO_FIELD: ("MAESTRO-L1", "MAESTRO-L3")},
    # Integrity and provenance of what a server ships.
    "AAK-MCP-ATTEST-001": {COSAI: ("MCP-T6",)},
    # Repository hygiene, not a tampered component.
    **_rows(("AAK-SEC-MD-001", "AAK-SUPPLY-005"), atlas=()),
    # Endpoint settings CoSAI files under transport and resource management.
    **_rows(("AAK-MCP-013", "AAK-MCP-017"), cosai=("MCP-T7",)),
    "AAK-MCP-018": {COSAI: ("MCP-T10",)},
    "AAK-MCP-CARD-003": {COSAI: ("MCP-T6",)},
    "AAK-AGENT-TRUST-003": {COSAI: ("MCP-T2", "MCP-T9")},
    # A vector store's filter injection.
    "AAK-MCP-LANGCHAIN-REDIS-CVE-2026-105799-001": {
        LLM: ("LLM03:2025", "LLM08:2025"), MAESTRO_FIELD: ("MAESTRO-L2", "MAESTRO-L3"),
    },
    # Settings that send the model's traffic to another endpoint.
    **_rows(_MODEL_ENDPOINT, maestro=("MAESTRO-L1", "MAESTRO-L3")),
    # Model files are code when they are pickles: one that imports a code-running
    # callable is an artifact with a payload in it (LLM04 names malicious
    # pickling); code that loads models through pickle or with remote code runs
    # what an artifact carries.
    "AAK-MODEL-PICKLE-001": {
        ATLAS: ("AML.T0011.000", "AML.T0148"), LLM: ("LLM03:2025", "LLM04:2025"),
        MAESTRO_FIELD: ("MAESTRO-L1",),
    },
    **_rows(_MODEL_LOADS, atlas=("AML.T0011.000",), maestro=("MAESTRO-L1", "MAESTRO-L3")),
    # LLM gateways and vector stores are infrastructure an agent's model traffic
    # and retrieval run through: a credential left in a gateway config is an
    # unsecured credential, a gateway or store left open is an exposed AI service,
    # and a vector store is the data layer LLM08 names.
    "AAK-LLMGW-001": {ATLAS: ("AML.T0055",), MAESTRO_FIELD: ("MAESTRO-L4",)},
    **_rows(("AAK-LLMGW-002", "AAK-LLMGW-003"), atlas=("AML.T0132",), maestro=("MAESTRO-L4",)),
    "AAK-RAG-VECTORDB-001": {
        ATLAS: ("AML.T0080", "AML.T0132"), LLM: ("LLM08:2025",), MAESTRO_FIELD: ("MAESTRO-L2", "MAESTRO-L4"),
    },
    # A database a compose file publishes with a guessable password: an unsecured
    # credential on an exposed service, in the data and deployment layers.
    "AAK-DB-DEFAULT-CRED-001": {
        ATLAS: ("AML.T0055", "AML.T0132"), MAESTRO_FIELD: ("MAESTRO-L2", "MAESTRO-L4"),
    },
    # A server key that falls back to a placeholder printed in its source or example
    # env file: an unsecured credential, in the deployment layer.
    "AAK-AUTH-PLACEHOLDER-KEY-001": {ATLAS: ("AML.T0055",), MAESTRO_FIELD: ("MAESTRO-L4",)},
    # Logging and audit trails.
    "AAK-LOGINJ-001": {MAESTRO_FIELD: ("MAESTRO-L3", "MAESTRO-L5")},
    "AAK-ROUTINE-003": {MAESTRO_FIELD: ("MAESTRO-L3", "MAESTRO-L5")},
    "AAK-MCP-DEPRECATED-003": {MAESTRO_FIELD: ("MAESTRO-L4", "MAESTRO-L5")},
    **_rows(("AAK-SPLUNK-TOKLOG-001", "AAK-SPLUNK-MCP-TOKEN-LEAK-001"),
            maestro=("MAESTRO-L4", "MAESTRO-L5")),
    "AAK-SKILL-LIFECYCLE-ATTRIBUTION-001": {MAESTRO_FIELD: ("MAESTRO-L5", "MAESTRO-L7")},
    **_rows(("AAK-MCP-AUDIT-001", "AAK-MCP-AUDIT-002"), maestro=("MAESTRO-L4", "MAESTRO-L5")),
    "AAK-TELEMETRY-OFF-001": {MAESTRO_FIELD: ("MAESTRO-L3", "MAESTRO-L5")},
    # Statutory duties that match a NIST AI 600-1 risk.
    **_rows(("AAK-AIACT50-001", "AAK-HEALTHCARE-AI-001", "AAK-HEALTHCARE-AI-002",
             "AAK-HEALTHCARE-AI-003", "AAK-HEALTHCARE-AI-004", "AAK-CUSTOMER-AI-001",
             "AAK-CUSTOMER-AI-002"), nist=("NIST-600-1-07",)),
    **_rows(("AAK-AIACT50-002", "AAK-AIACT50-003"), nist=("NIST-600-1-08",)),
    "AAK-HEALTHCARE-AI-005": {NIST: ("NIST-600-1-03",)},
    **_rows(("AAK-STATE-PRIVACY-001", "AAK-STATE-PRIVACY-002", "AAK-STATE-PRIVACY-003"),
            nist=("NIST-600-1-04",)),
    **_rows(("AAK-ADMT-001", "AAK-ADMT-002", "AAK-ADMT-003", "AAK-EU-AI-ACT-ART15-LOCALE-001"),
            nist=("NIST-600-1-06",)),
    "AAK-ADMT-004": {NIST: ("NIST-600-1-06", "NIST-600-1-07")},
}

#: (rule id, field) pairs a person has reviewed. Empty until the owner signs off
#: on the rows above; every reference is ``derived`` until then.
REVIEWED: frozenset[tuple[str, str]] = frozenset()

#: Ids of the five taxonomies that no rule carries, and why.
UNMAPPED: dict[str, str] = {
    "LLM09:2025": "Whether a model's output is true is model behaviour, which a scan of files cannot judge.",
    "NIST-600-1-01": "Model output about chemical, biological, radiological or nuclear weapons; model behaviour.",
    "NIST-600-1-02": "Confabulation is model behaviour, not a property of any file.",
    "NIST-600-1-05": "The energy a model uses is not a security property of a project's files.",
    "NIST-600-1-10": (
        "Copyright in training data and model output. AAK's licence rules judge a "
        "package's declared licence, which is not this risk."
    ),
    "NIST-600-1-11": "Obscene or abusive model output; model behaviour.",
}


def _ordered(ids: set[str], table: dict[str, str]) -> list[str]:
    order = {code: i for i, code in enumerate(table)}
    return sorted(ids, key=lambda code: order[code])


def _owasp_ids(rule: Any) -> list[str]:
    return [*rule.owasp_mcp_references, *rule.owasp_agentic_references, *rule.owasp_ast_references]


def derive(rule: Any) -> dict[str, list[str]]:
    """The references layers 1 and 2 give a rule, before ``EXPLICIT``."""
    if rule.rule_id in NOT_MAPPED:
        return {field: [] for field in FIELDS}
    owasp = _owasp_ids(rule)
    atlas: set[str] = set()
    if not rule.cve_references and rule.rule_id not in ADVISORY_MATCHES:
        atlas = {a for code in owasp for a in OWASP_TO_ATLAS.get(code, ())}
    cosai: set[str] = set()
    if rule.owasp_mcp_references:
        cosai = set(CATEGORY_COSAI.get(rule.category, ())) or {
            t for code in rule.owasp_mcp_references for t in MCP_TO_COSAI.get(code, ())
        }
    nist = set(CATEGORY_NIST[rule.category]) | {n for code in owasp for n in OWASP_TO_NIST.get(code, ())}
    refs = {
        ATLAS: atlas,
        LLM: {x for code in owasp for x in OWASP_TO_LLM.get(code, ())},
        COSAI: cosai,
        NIST: nist,
        MAESTRO_FIELD: {CATEGORY_MAESTRO[rule.category]},
    }
    return {field: _ordered(ids, FIELDS[field]) for field, ids in refs.items()}


def references_for(rule: Any) -> tuple[dict[str, list[str]], dict[str, str]]:
    """A rule's five reference lists and, for each non-empty one, its provenance."""
    refs = derive(rule)
    for field, ids in EXPLICIT.get(rule.rule_id, {}).items():
        refs[field] = _ordered(set(ids), FIELDS[field])
    provenance = {
        field: "reviewed" if (rule.rule_id, field) in REVIEWED else "derived"
        for field, ids in refs.items()
        if ids
    }
    return refs, provenance


def apply_taxonomy_overlay(rules: dict[str, Any]) -> None:
    """Set the five reference fields and their provenance on every rule. Idempotent."""
    for rule in rules.values():
        refs, provenance = references_for(rule)
        for field, ids in refs.items():
            setattr(rule, field, ids)
        rule.reference_provenance = provenance


def provenance_counts(rules: dict[str, Any], field: str) -> dict[str, int]:
    """How many references in ``field`` are reviewed and how many derived."""
    counts = {value: 0 for value in PROVENANCE_VALUES}
    for rule in rules.values():
        ids = getattr(rule, field)
        if ids:
            counts[rule.reference_provenance.get(field, "derived")] += len(ids)
    return counts


__all__ = [
    "ADVISORY_MATCHES",
    "ATLAS",
    "CATEGORY_COSAI",
    "CATEGORY_MAESTRO",
    "CATEGORY_NIST",
    "COSAI",
    "EXPLICIT",
    "FIELDS",
    "LLM",
    "MAESTRO_FIELD",
    "MCP_TO_COSAI",
    "NIST",
    "NOT_MAPPED",
    "OWASP_TO_ATLAS",
    "OWASP_TO_LLM",
    "OWASP_TO_NIST",
    "PROVENANCE_VALUES",
    "REVIEWED",
    "UNMAPPED",
    "apply_taxonomy_overlay",
    "derive",
    "provenance_counts",
    "references_for",
]

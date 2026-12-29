"""The compliance frameworks: one table, read by every command that names one.

`aak scan --compliance` (the console report, `output/compliance.py`) and
`aak report --framework` (the PDF and its text version, `output/pdf_report.py`)
used to read two tables. The console one keyed eight frameworks to OWASP
Agentic (ASI) tokens and rule ids; the report one keyed fourteen to finding
categories. Seven frameworks were in both, so the same finding sat under one
control in the console and under another in the PDF. Here each framework has
one control set, and both reports group findings with `group_findings`.

A control (`ControlSpec`) covers a finding when the finding's ASI references
meet ``asi``, its rule id is in ``rule_ids`` or in one of the ``rule_sets``
(`RULE_SETS`: a set too large or too live to list, such as every version pin),
or its category is in ``categories``; one finding can evidence several
controls. A finding no control covers goes under `UNMAPPED`, which both reports
print. A framework's ``unmapped_categories`` names the categories no control
covers on purpose, and `tests/test_frameworks.py` holds that list to the
registry.

A framework whose rows are a small slice of a long control list (NIST SP 800-53
under FedRAMP, NIST SP 800-171) carries that list as its `Scope`, and every
report prints `scope_line`: how many of the list's controls are mapped, out of
how many, counted from the list.

Two report modes are not frameworks and are not in the table: ``aicm`` (scan
only, the CSA AI Controls Matrix as CSV, `output/aicm.py`) and
``standards-crosswalk`` (report only, a static rule mapping with no scan,
`output/crosswalk.py`). `COMPLIANCE_CHOICES` and `REPORT_CHOICES` add each to
the keys for its own command.

`FRAMEWORK_COUNT`, the number the docs state as "N compliance frameworks",
counts the frameworks whose kind is not ``conformance``: the MCP 2026 Roadmap is
a protocol conformance bar, not a regulation or a standard.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Callable, Iterable

from agent_audit_kit.output.auditor_index import (
    APPROVAL_GATE_RULES,
    CHANGE_CONTROL_RULES,
    INVENTORY_RULES,
    LEAST_PRIVILEGE_RULES,
    TOOL_CALL_LOG_RULES,
)
from agent_audit_kit.output.federal_baselines import FEDRAMP_REV5_MODERATE, NIST_SP_800_171_R2

if TYPE_CHECKING:
    from agent_audit_kit.models import Finding

#: The control every report lists findings under when no control covers them.
UNMAPPED = "Unmapped"

#: What a framework is. Only `conformance` stays out of `FRAMEWORK_COUNT`.
KINDS = ("regulation", "standard", "conformance")


@dataclass(frozen=True)
class RuleSet:
    """A named set of rule ids a control can map, worked out when first asked for.

    ``label`` is how docs and reports name it; ``members`` returns the ids. A
    set is computed, never listed, when listing would go stale with every
    release (the version pins grow with each CVE batch)."""

    label: str
    members: Callable[[], frozenset[str]]


def _version_pins() -> frozenset[str]:
    # The pins module reads the scanners' pin tables, which import the registry,
    # so it is imported here, when a control first asks, never at import.
    from agent_audit_kit.rules.builtin import RULES
    from agent_audit_kit.rules.pins import pin_rule_ids

    return pin_rule_ids() & frozenset(RULES)


#: AAK-TAINT-* rules that are not an input left unchecked: AAK-TAINT-008 counts
#: the kinds of sink a tool calls whether or not any input reaches them.
_TAINT_NOT_INPUT = frozenset({"AAK-TAINT-008"})


def _taint_flows() -> frozenset[str]:
    from agent_audit_kit.rules.builtin import RULES

    return frozenset(r for r in RULES if r.startswith("AAK-TAINT-")) - _TAINT_NOT_INPUT


#: The rule sets a `ControlSpec` can name in ``rule_sets``.
RULE_SETS: dict[str, RuleSet] = {
    # A version pin reports a declared, locked or installed release inside a CVE's
    # affected range (`rules/pins.py`).
    "version-pins": RuleSet("every per-CVE version pin", _version_pins),
    # A tool argument reaching a shell, eval, file, HTTP, SQL or deserialization
    # sink, in any language, or a tool with no input validation (AAK-TAINT-007).
    "taint-flows": RuleSet("every AAK-TAINT-* rule except AAK-TAINT-008", _taint_flows),
}


@lru_cache(maxsize=None)
def rule_set(name: str) -> frozenset[str]:
    """The rule ids of a `RULE_SETS` entry. Raises KeyError on an unknown name."""
    return RULE_SETS[name].members()


@dataclass(frozen=True)
class ControlSpec:
    """What evidences one control: ASI tokens, rule ids, named rule sets, finding categories."""

    asi: tuple[str, ...] = ()
    rule_ids: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()
    rule_sets: tuple[str, ...] = ()

    def covers(self, rule_id: str, category: str, asi_refs: Iterable[str]) -> bool:
        return (
            rule_id in self.rule_ids
            or category in self.categories
            or not set(self.asi).isdisjoint(asi_refs)
            or any(rule_id in rule_set(name) for name in self.rule_sets)
        )


@dataclass(frozen=True)
class Scope:
    """The whole control list a framework's rows are a slice of.

    ``ids`` is every control in it, as its source lists them, so the counts a
    report prints are counted, never typed. Each control row's name starts
    with its id (`control_id`)."""

    #: How the list is named in a sentence: "the FedRAMP Rev. 5 Moderate baseline".
    name: str
    #: What the list counts: "controls and control enhancements".
    unit: str
    ids: tuple[str, ...]


@dataclass(frozen=True)
class Framework:
    key: str
    title: str
    kind: str
    controls: dict[str, ControlSpec]
    #: Citation block printed above the controls (document id, title, URL...).
    source: dict[str, str] = field(default_factory=dict)
    #: Categories no control covers by design; their findings go to `UNMAPPED`.
    unmapped_categories: tuple[str, ...] = ()
    #: Clauses of the framework that no file can evidence, each with where the
    #: evidence lives instead. Both reports print them apart from the controls,
    #: never as NO FINDING and never in "Controls with no finding", because no rule judged them.
    not_evidenced: tuple[tuple[str, str], ...] = ()
    #: The control list the rows are a slice of; every report prints `scope_line`.
    scope: Scope | None = None


def _asi(*tokens: str) -> ControlSpec:
    return ControlSpec(asi=tokens)


#: The three categories added after the per-category packs were written. No
#: clause of those packs was read against them, so they map to nothing rather
#: than to a guessed clause.
_LATER_CATEGORIES = ("mcp-server-card", "composition", "agentic-skill")

#: The categories whose findings bear on a duty to keep data or a system secure.
_SECURITY_CATEGORIES = (
    "mcp-config", "hook-injection", "trust-boundary", "secret-exposure", "supply-chain", "agent-config",
    "tool-poisoning", "taint-analysis", "transport-security", "a2a-protocol",
)
_SECURITY = ControlSpec(categories=_SECURITY_CATEGORIES)

#: What a pack that lists only its own law's rules leaves out.
_ALL_BUT_LEGAL = _SECURITY_CATEGORIES + _LATER_CATEGORIES

#: The legal-compliance rules evidence licences, privacy statutes and the EU AI
#: Act packs; none carries an ASI token or rule id these controls list.
_LEGAL_ONLY = ("legal-compliance",)

_NSA_CSI_SOURCE = {
    "doc_id": "U/OO/6030316-26 | PP-26-1834",
    "title": (
        "Model Context Protocol (MCP): Security Design "
        "Considerations for AI-Driven Automation"
    ),
    "publisher": "NSA Artificial Intelligence Security Center (AISC)",
    "published": "May 2026 Ver. 1.0",
    "url": "https://www.nsa.gov/Portals/75/documents/Cybersecurity/CSI_MCP_SECURITY.pdf",
}

# NSA AISC Cybersecurity Information Sheet U/OO/6030316-26 / PP-26-1834, May
# 2026 Ver. 1.0. The CSI body is prose; section 2, "Recommendations" (pp.10-14),
# has nine named sections, reproduced verbatim with their page. Each lists the
# rule ids that evidence it and the ASI tokens that fan out to related rules, so
# a new rule with one of those tokens lands under its section unedited.
_NSA_CSI_CONTROLS = {
    "Choose supported MCP projects when possible (p.10)": ControlSpec(
        rule_ids=(
            "AAK-RUGPULL-001", "AAK-RUGPULL-002", "AAK-RUGPULL-003",
            "AAK-SUPPLY-001", "AAK-SUPPLY-002", "AAK-SUPPLY-003",
            "AAK-SUPPLY-004", "AAK-SUPPLY-005", "AAK-SUPPLY-006",
            "AAK-MARKETPLACE-001", "AAK-MARKETPLACE-002",
            "AAK-MARKETPLACE-003", "AAK-MARKETPLACE-004",
            "AAK-MCP-LINEAGE-STAINLESS-001",
            "AAK-MCP-INSPECTOR-CVE-2026-23744-001",
            "AAK-DNS-REBIND-002",
        ),
        asi=("ASI04",),
    ),
    "Design for boundaries (p.10)": ControlSpec(
        rule_ids=(
            "AAK-TASKS-004",
            "AAK-TRUST-001", "AAK-TRUST-002", "AAK-TRUST-003",
            "AAK-TRUST-004", "AAK-TRUST-005", "AAK-TRUST-006",
            "AAK-TRUST-007", "AAK-TRUST-008", "AAK-TRUST-009",
            "AAK-TRUST-010", "AAK-TRUST-011",
            "AAK-A2A-001", "AAK-A2A-002", "AAK-A2A-008",
            "AAK-A2A-009", "AAK-A2A-010",
            "AAK-MCP-ATTEST-001", "AAK-MCP-TUNNEL-001",
            "AAK-MCP-TUNNEL-002", "AAK-MCP-010",
        ),
        asi=("ASI02", "ASI03", "ASI05"),
    ),
    "Validate parameters (p.11)": ControlSpec(
        rule_ids=(
            "AAK-MCP-ROUTING-DESYNC-001",
            "AAK-POISON-002", "AAK-MCP-FHI-001",
            "AAK-IPI-WILD-CORPUS-001", "AAK-PRTITLE-IPI-001",
            "AAK-LANGCHAIN-PROMPT-LOADER-PATH-001",
            "AAK-LANGCHAIN-001", "AAK-LANGCHAIN-002",
            "AAK-MCP-015",
            "AAK-A2A-003", "AAK-DEEPSEEK-V4-MOE-TOOL-INJ-001",
        ),
        asi=("ASI02", "ASI05"),
    ),
    "Constrain and sandbox tool execution (p.11)": ControlSpec(
        rule_ids=(
            "AAK-MCP-APPS-001",
            "AAK-MCP-002", "AAK-MCP-006",
            "AAK-MCP-STDIO-CMD-INJ-001", "AAK-MCP-STDIO-CMD-INJ-002",
            "AAK-MCP-STDIO-CMD-INJ-003", "AAK-MCP-STDIO-CMD-INJ-004",
            "AAK-MCP-TOOL-UNSAFE-EVAL-001", "AAK-MCP-010",
            "AAK-HOOK-RCE-001", "AAK-HOOK-RCE-002", "AAK-HOOK-RCE-003",
            # Egress sandboxing of tool execution: a tool that can
            # reach arbitrary outbound hosts is not sandboxed.
            "AAK-SSRF-001", "AAK-SSRF-004", "AAK-SSRF-005",
        ),
        asi=("ASI02", "ASI05"),
    ),
    "Sign and verify MCP messages (p.12)": ControlSpec(
        rule_ids=(
            "AAK-MCP-ATTEST-001",
            "AAK-A2A-004", "AAK-A2A-005", "AAK-A2A-006", "AAK-A2A-011",
            "AAK-MCP-LINEAGE-STAINLESS-001",
            "AAK-MCP-TUNNEL-003",
        ),
        # ASI07 is where message integrity (TLS, replay, signing) now lives.
        asi=("ASI03", "ASI04", "ASI07"),
    ),
    "Filter and monitor output pipelines and chained execution (p.12)": ControlSpec(
        rule_ids=(
            "AAK-MCP-APPS-002",
            "AAK-POISON-001", "AAK-POISON-002", "AAK-POISON-003",
            "AAK-POISON-004", "AAK-POISON-005", "AAK-POISON-006", "AAK-POISON-008",
            "AAK-RUGPULL-001", "AAK-RUGPULL-002", "AAK-RUGPULL-003",
            "AAK-MCP-FHI-001",
            "AAK-MCP-OPENAPI-LAZY-DESCRIPTION-001",
            "AAK-MCP-OPENAPI-BLOATED-PARAMS-001",
            "AAK-MCP-OPENAPI-TANGLED-METHODS-001",
            "AAK-SKILL-001", "AAK-SKILL-002", "AAK-SKILL-003",
            "AAK-SKILL-004", "AAK-SKILL-005",
            "AAK-METIS-REFUSAL-REFEED-001",
            "AAK-METIS-SCORING-SINK-001",
            # Hidden content in an instruction file is a chained-
            # execution injection vector that output filtering catches.
            "AAK-AGENT-005",
        ),
        asi=("ASI05",),
    ),
    "Instrument for logging and detection (p.13)": ControlSpec(
        rule_ids=(
            "AAK-LOGINJ-001",
            "AAK-SPLUNK-TOKLOG-001",
            "AAK-SPLUNK-MCP-TOKEN-LEAK-001",
            "AAK-AGENT-001", "AAK-AGENT-002", "AAK-AGENT-003",
            "AAK-AGENT-004",
        ),
        asi=("ASI08", "ASI10"),
    ),
    "Track and patch MCP related vulnerabilities (p.13)": ControlSpec(
        rule_ids=(
            "AAK-MCP-INSPECTOR-CVE-2026-23744-001",
            "AAK-NEO4J-001",
            "AAK-CHATGPT-MCP-CVE-2026-7061-PIN-001",
            "AAK-CREWAI-CVE-2026-2275-001",
            "AAK-CREWAI-CVE-2026-2285-001",
            "AAK-CREWAI-CVE-2026-2286-001",
            "AAK-CREWAI-CVE-2026-2287-001",
            "AAK-DOCSGPT-MCP-STDIO-MITM-001",
            "AAK-GPTRESEARCHER-MCP-STDIO-MITM-001",
            "AAK-LITELLM-CVE-2026-30623-PIN-001",
            "AAK-DORIS-001", "AAK-EXCEL-MCP-001", "AAK-FLOWISE-001",
            "AAK-ASTROMCP-SQLI-CVE-2026-7591-001",
            "AAK-CLAUDECODE-CVE-2026-40068-PIN-001",
            "AAK-MCP-ATLASSIAN-CVE-2026-27825-001",
            "AAK-MCP-ATLASSIAN-CVE-2026-27826-001",
            "AAK-LANGCHAIN-SSRF-REDIR-001",
            "AAK-LMDEPLOY-VL-SSRF-001",
            # MCP-stack CVE/patch hygiene: framework DoS, a removed
            # protocol method still in use, and the Claude Code
            # managed-settings path-trust CVE.
            "AAK-MCPFRAME-001",
            "AAK-MCP-STATELESS-002",
            "AAK-CLAUDE-WIN-001",
        ),
        asi=("ASI04",),
    ),
    "Scan local network for open or vulnerable MCP servers (p.14)": ControlSpec(
        rule_ids=(
            "AAK-MCP-001",
            "AAK-AZURE-MCP-NOAUTH-001",
            "AAK-MCP-009",
            "AAK-MCPWN-001",
            "AAK-MCP-INSPECTOR-CVE-2026-23744-001",
            # Lateral-movement reach: a tool that can hit loopback or
            # the cloud-metadata endpoint is the SSRF-to-internal class
            # this recommendation warns about.
            "AAK-SSRF-002", "AAK-SSRF-003",
        ),
        asi=("ASI03", "ASI04"),
    ),
}

_RBI_MRM_SOURCE = {
    "doc_id": "DoR.ORG.REC.271/26-01-001/2026-27",
    "title": "Guidance on Regulatory Principles for Model Risk Management, 2026",
    "publisher": "Reserve Bank of India",
    "published": "3 December 2026",
    "url": "https://www.rbi.org.in/scripts/bs_viewcontent.aspx?Id=5240",
}

# Reserve Bank of India, Guidance on Regulatory Principles for Model Risk
# Management, 2026, Chapter V "Specific Models", B "Models Employing Artificial
# Intelligence", read on 2026-12-11 from the URL in `_RBI_MRM_SOURCE`. The page
# states no effective date. Para 55 covers models "having interface with
# customers": (i) disclosures and warnings that the customer is interacting with
# an AI system, along with its limitations; (ii) an option to avail human
# assistance when requested. Each row lists only the rules that read that
# clause, and each is evidence toward it: no file in a repository says whether
# the entity is regulated by the RBI or whether a surface faces customers.
#
# Rules read and left out of 55:
#   AAK-HEALTHCARE-AI-004 is AAK-AIACT50-001's test (a conversational surface
#     with no AI disclosure) narrowed to text with a clinical word. Listing both
#     would count one missing disclosure twice where both read the file, and
#     the clinical scope says nothing more about a customer.
#   AAK-HEALTHCARE-AI-005 asks for a crisis line where self-harm is discussed:
#     an emergency escalation, not assistance on the customer's request.
#   AAK-ADMT-004 is a developer-documentation duty under Colorado law, not a
#     notice to the customer.
#
# Para 54 is left out. Read verbatim, 54(i) asks for cyber security controls
# against prompt injection, jailbreaking, data and model poisoning, leakage of
# sensitive or system information or prompts, and anomalous usage, and 54(ii)
# asks, for a model that invokes tools or acts on its own, a defined scope of
# usage, limits on actions (including those needing intervention or prior
# authorisation), least-privilege access, end-to-end traceability and periodic
# access review. Many rules touch a piece of that, each for one product's switch
# (AAK-GUARDRAIL-001; AAK-PERM-AUTOAPPROVE-001, AAK-AGENT-TRUST-003, AAK-CODEX-001,
# AAK-PERM-ASK-BYPASS-001, AAK-TRUST-011, AAK-MCP-META-002 for actions taken
# without approval; AAK-MCP-AUDIT-001, -002, AAK-TELEMETRY-OFF-001,
# AAK-ROUTINE-003 for traceability), and none reads a model's scope of usage or
# a periodic access review. A row built from a handful of them would print PASS
# for a project whose gap sits in a rule the row does not list, which is a claim
# the scan cannot make; choosing that list is a review of its own.
_RBI_MRM_CONTROLS = {
    "Para 55(i) Disclosure that the customer is interacting with AI, with its limitations": ControlSpec(
        rule_ids=("AAK-AIACT50-001", "AAK-CUSTOMER-AI-001"),
    ),
    "Para 55(ii) Option to avail human assistance when requested": ControlSpec(
        rule_ids=("AAK-CUSTOMER-AI-002",),
    ),
}

_CERT_IN_SOURCE = {
    "doc_id": "CISG-2026-04 (CERT-In's list of guidelines); the document itself reads "
              "AI Security Auditing Guidelines v1.0",
    "title": "Artificial Intelligence (AI) Security Auditing Guidelines",
    "publisher": "Indian Computer Emergency Response Team (CERT-In)",
    "published": "Version 1.0, 04 November 2026",
    "url": "https://www.cert-in.org.in/PDF/AI_Security_Auditing_Guidelines.pdf",
    "mapping": "Derived: AAK's reading of the clauses by section number, reviewed by neither CERT-In "
               "nor an auditor. Control names are AAK's own short words, not the document's text; read "
               "each clause in the document. Every row is evidence of configured design, never of "
               "operating effectiveness (s.7.5).",
}

# CERT-In, Artificial Intelligence (AI) Security Auditing Guidelines, Version 1.0,
# 04 November 2026, numbered CISG-2026-04 in CERT-In's list of guidelines; read in
# full on 2026-12-19 from the URL in `_CERT_IN_SOURCE` (107 pages, SHA-256
# 38eb1fa895f8b356acd8cc28f79c6e13259b35fd5bc9ac4f9237470fd637d0a5).
#
# The document carries no licence, and CERT-In's copyright policy allows
# reproduction only with permission, so no clause text is copied here: each
# control is a section number and a short name in AAK's words. Cite sections,
# never table numbers, which the document repeats and skips.
#
# Only clauses a read of files can bear on are controls, and each maps the rules
# that read that clause's configured design. s.9.7 is the agentic clause: its
# inventory, least-privilege, approval-gate, logging and new-connection
# sentences map the five rule lists the evidence bundle's auditor index uses
# (`output/auditor_index.py`), so the two never disagree. Clauses that need run-time
# records, testing or judgement are `not_evidenced`, printed apart and never PASS.
_CERT_IN_SERVICE_AUTH_RULES = (
    "AAK-AGENT-SERVER-NOAUTH-001", "AAK-AUTH-PREFIX-001", "AAK-AZURE-MCP-NOAUTH-001",
    "AAK-MCP-001", "AAK-MCP-011", "AAK-MCP-020", "AAK-MCP-HTTP-NOAUTH-SERVER-001",
    "AAK-MCP-META-001", "AAK-MCP-META-002", "AAK-MCP-NOAUTH-DEFAULT", "AAK-MCP-SIDECAR-NOAUTH-001",
    "AAK-MCP-TRANSPORT-SESSION-UNAUTH-001",
)

# Rule ids, not the secret-exposure category: that category also holds the
# India PII rules and a cache-scope rule, which are not s.10.3's secrets.
_CERT_IN_SECRET_RULES = (
    "AAK-AUTH-PLACEHOLDER-KEY-001", "AAK-GHA-SECRET-DUMP-001", "AAK-LLMGW-001", "AAK-MCP-003",
    "AAK-MCP-ENV-DUMP-001", "AAK-MCP-ENV-PLACEHOLDER-EXFIL-001", "AAK-MCP-SCHEMA-002",
    "AAK-SECRET-001", "AAK-SECRET-002", "AAK-SECRET-003", "AAK-SECRET-004", "AAK-SECRET-005",
    "AAK-SECRET-006", "AAK-SECRET-007", "AAK-SECRET-008", "AAK-SECRET-009", "AAK-SECRET-010",
    "AAK-SECRET-011", "AAK-SPLUNK-MCP-TOKEN-LEAK-001", "AAK-SPLUNK-TOKLOG-001",
)

# Rule ids, not the transport-security category: that category also holds DNS
# rebinding, SSRF and denial-of-service rules, and the post-quantum key-exchange
# rules, which ask for more than s.10.3's TLS 1.2 floor.
_CERT_IN_TRANSIT_RULES = (
    "AAK-A2A-004", "AAK-A2A-017", "AAK-MCP-017", "AAK-TRANSPORT-001", "AAK-TRANSPORT-002", "AAK-TRUST-008",
)

_CERT_IN_CONTROLS = {
    "s.8.6 Supply-chain security: vulnerable or malicious third-party components": ControlSpec(
        categories=("supply-chain",),
    ),
    "s.9.2 Improper output handling: model-chosen input reaching code, shell, SQL or file sinks": ControlSpec(
        categories=("taint-analysis",),
    ),
    "s.9.7 Approved inventory of permitted connections (configured servers, hosts and packages)": ControlSpec(
        rule_ids=INVENTORY_RULES,
    ),
    "s.9.7 Tool and service identities authenticated (as configured)": ControlSpec(
        rule_ids=_CERT_IN_SERVICE_AUTH_RULES,
    ),
    "s.9.7 Least privilege, no inherited permissions (configured grants)": ControlSpec(
        rule_ids=LEAST_PRIVILEGE_RULES,
    ),
    "s.9.7 Human approval gates for consequential actions (as configured)": ControlSpec(
        rule_ids=APPROVAL_GATE_RULES,
    ),
    "s.9.7 Tool descriptions and connection metadata validated": ControlSpec(
        categories=("tool-poisoning",), rule_ids=("AAK-MCP-CARD-001", "AAK-MCP-CARD-002"),
    ),
    "s.9.7 Security-relevant tool calls logged (logging as configured)": ControlSpec(
        rule_ids=TOOL_CALL_LOG_RULES,
    ),
    "s.9.7 New tool connections assessed before production use (pins and exact versions)": ControlSpec(
        rule_ids=CHANGE_CONTROL_RULES,
    ),
    "s.9.9 Multi-agent: authenticated agents, bounded delegation, untrusted messages": ControlSpec(
        categories=("a2a-protocol",),
    ),
    "s.10.3 Secrets management: credentials hard-coded or exposed in files (s.9.4 instructions included)":
        ControlSpec(rule_ids=_CERT_IN_SECRET_RULES),
    "s.10.3 Encryption in transit: cleartext transports, disabled certificate checks, CA overrides": ControlSpec(
        rule_ids=_CERT_IN_TRANSIT_RULES,
    ),
}

_CERT_IN_NOT_EVIDENCED: tuple[tuple[str, str], ...] = (
    ("s.5 Risk tier", "A judgement on impact, autonomy, data, scale and reversibility. Findings show some "
     "of what an agent can do; a scan sets no tier."),
    ("s.7.5 Operating effectiveness of each control", "The rows above read configured design. Whether a "
     "control operated through the audit period takes run-time records and testing."),
    ("s.8.3 AI bill of materials", "Not judged as findings. An evidence bundle's aibom.cdx.json lists what "
     "the files declare; datasets, risk tier, validation status and owner are not in files."),
    ("s.9.7 Execution chain logged and protected from change", "Whether a log was written and kept "
     "unaltered: the agent host's audit log, or an MCP gateway's or proxy's call log."),
    ("s.9.7 Approval given for a consequential action", "The approval record of the agent host or a "
     "policy enforcement point at run time; the row above shows only whether a gate is configured."),
    ("s.9.7 Emergency interruption, credential revocation and rollback", "A run-time capability; test it "
     "(s.10.4)."),
    ("s.9.9 Cascading failure, action traceability and emergency containment", "Behaviour of running "
     "agents and their logs."),
    ("s.10.4 Agentic security testing", "Approval-gate bypass, permission abuse and emergency stop are "
     "tested, not read; the findings above can scope the test."),
    ("s.10.5 Detection of unusual tool invocation", "Monitoring at run time, in the SOC."),
)

# NIST SP 800-53 Rev. 5 under FedRAMP, and NIST SP 800-171 Rev. 2 (CMMC Level 2,
# DFARS 252.204-7012). Read on 2026-12-20; `output/federal_baselines.py` says where
# each control list came from. Both are US government works, so control titles
# and requirement text are NIST's own. Each row lists only rules that read the
# control's configured design in files, and the 800-171 rows pair with the
# 800-53 controls NIST's Appendix D maps them to, over the same rules
# (`tests/test_federal_frameworks.py`). Read and left out:
#   SC-13 / 3.13.11: FedRAMP's SC-13 parameter and 3.13.11 ask for FIPS-validated
#     (or NSA-approved) cryptography; no rule reads a module's validation, and
#     the AAK-PQC-* rules read post-quantum readiness, which neither asks for.
#   3.5.10 for hard-coded credentials: its discussion is salted one-way hashes of
#     stored passwords, the verifier's copy; a key a client keeps to send cannot
#     be hashed. IA-5(7) is the 800-53 control for it, and 800-171 Rev. 2 has none.
#   SI-10 and SI-7 have no 800-171 Rev. 2 requirement; their findings go to
#     Unmapped there. Approval gates (APPROVAL_GATE_RULES) match no control of
#     either list: neither asks a person to approve an agent's action.
_FEDERAL_MAPPING = (
    "AAK's reading, reviewed by neither NIST, FedRAMP nor DoD. Each row is evidence about configured "
    "design toward one control, never a finding that the control is met or operating."
)

_NIST_800_53_SOURCE = {
    "doc_id": "NIST SP 800-53 Rev. 5 controls, as FedRAMP's Rev. 5 Moderate baseline selects them",
    "title": "Security and Privacy Controls for Information Systems and Organizations",
    "publisher": "NIST (controls); FedRAMP, GSA (baseline)",
    "published": "FedRAMP Security Controls Baseline workbook, Moderate Baseline sheet (legacy notice of "
                 "23 June 2026)",
    "url": "https://www.fedramp.gov/legacy/assets/LEGACY%20FedRAMP_Security_Controls_Baseline.xlsx",
    "baseline": "323 controls and enhancements in the Moderate sheet of FedRAMP_Security_Controls_Baseline.xlsx. "
                "The workbook carries a legacy notice: FedRAMP's Consolidated Rules for 2026 list Rev5 baselines "
                "by class instead (rule FRC-CSF-BSL), Class C being the Moderate list without CA-5 (322), and "
                "FedRAMP says a class is not a one-for-one replacement for Moderate. Every control mapped here "
                "is in both.",
    "mapping": _FEDERAL_MAPPING,
}

_NIST_800_171_SOURCE = {
    "doc_id": "NIST SP 800-171 Rev. 2",
    "title": "Protecting Controlled Unclassified Information in Nonfederal Systems and Organizations",
    "publisher": "NIST",
    "published": "February 2020 (includes updates as of January 28, 2021); withdrawn by NIST on "
                 "14 May 2024 for Revision 3",
    "url": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171r2.pdf",
    "revision": "Revision 2, the one both rules name in December 2026. 32 CFR 170.14(c)(3): CMMC Level 2 "
                "requirements \"are identical to the requirements in NIST SP 800-171 R2\" (eCFR current to "
                "17 December 2026, https://www.ecfr.gov/current/title-32/subtitle-A/chapter-I/subchapter-G/part-170). "
                "DFARS 252.204-7012 (b)(2)(i), as Class Deviation 2026-O0025, Revision 3 (3 September 2026) "
                "prints it, names Revision 2; the codified clause (MAY 2024) says only the revision \"in effect "
                "at the time the solicitation is issued\".",
    "mapping": _FEDERAL_MAPPING,
}

#: Rules that read logging switched off in a config. TOOL_CALL_LOG_RULES also holds
#: AAK-LOGINJ-001, unescaped input in a log, which is input validation (SI-10).
_LOGGING_OFF_RULES = ("AAK-MCP-AUDIT-001", "AAK-MCP-AUDIT-002", "AAK-ROUTINE-003", "AAK-TELEMETRY-OFF-001")

#: Allow and deny lists for software that runs: the org policy's package and server
#: lists, and the client settings that turn an allow list off. The policy's host
#: lists judge endpoints, not software, so they are not here.
_SOFTWARE_ALLOW_LIST_RULES = (
    "AAK-ORGPOLICY-PACKAGE-DENIED-001", "AAK-ORGPOLICY-PACKAGE-UNAPPROVED-001",
    "AAK-ORGPOLICY-SERVER-DENIED-001", "AAK-ORGPOLICY-SERVER-UNAPPROVED-001",
    "AAK-TRUST-001", "AAK-TRUST-007",
)

#: A server that serves calls without authenticating the caller. The CERT-In list
#: also holds AAK-MCP-META-002, a client that trusts a server's self-reported name:
#: the client's trust in a server, not a server identifying who calls it.
_CALLER_NOT_AUTHENTICATED_RULES = (
    "AAK-AGENT-SERVER-NOAUTH-001", "AAK-AUTH-PREFIX-001", "AAK-AZURE-MCP-NOAUTH-001",
    "AAK-MCP-001", "AAK-MCP-011", "AAK-MCP-020", "AAK-MCP-HTTP-NOAUTH-SERVER-001",
    "AAK-MCP-META-001", "AAK-MCP-NOAUTH-DEFAULT", "AAK-MCP-SIDECAR-NOAUTH-001",
    "AAK-MCP-TRANSPORT-SESSION-UNAUTH-001",
)

#: A credential kept in clear text where it persists: a committed file, a config,
#: a log. Exposure in flight (an environment returned by a tool, a header) and
#: files merely not ignored by git are left out.
_CLEARTEXT_AT_REST_RULES = (
    "AAK-AUTH-PLACEHOLDER-KEY-001", "AAK-GHA-SECRET-DUMP-001", "AAK-LLMGW-001", "AAK-MCP-003",
    "AAK-SECRET-001", "AAK-SECRET-002", "AAK-SECRET-003", "AAK-SECRET-004", "AAK-SECRET-005",
    "AAK-SECRET-007", "AAK-SECRET-008", "AAK-SECRET-009", "AAK-SECRET-010",
    "AAK-SPLUNK-MCP-TOKEN-LEAK-001", "AAK-SPLUNK-TOKLOG-001",
)

_KNOWN_VULN_RULES = ("AAK-KNOWN-VULN-001", "AAK-KNOWN-VULN-002", "AAK-KNOWN-VULN-003")

_MALWARE_RULES = (
    "AAK-MALICIOUS-EXTENSION-001", "AAK-MALICIOUS-RELEASE-001", "AAK-MALICIOUS-RELEASE-002",
    "AAK-SKILL-INSTALL-MALICIOUS-001",
)

#: Input reaching a sink, a prompt or a log unchecked, beyond the taint-flows set.
_INPUT_VALIDATION_RULES = (
    "AAK-LOGINJ-001", "AAK-MCP-HEADER-CLASS-001", "AAK-PROMPT-DELIMITER-001", "AAK-PROMPT-TEMPLATE-001",
    "AAK-PRTITLE-IPI-001", "AAK-SHELL-QUOTED-INTERP-001", "AAK-SPRING-AI-FILTER-EXPR-001",
)

_FLAWS = ControlSpec(rule_ids=_KNOWN_VULN_RULES, rule_sets=("version-pins",))

_NIST_800_53_CONTROLS = {
    "AC-6 Least Privilege": ControlSpec(rule_ids=LEAST_PRIVILEGE_RULES),
    "AU-12 Audit Record Generation": ControlSpec(rule_ids=_LOGGING_OFF_RULES),
    "CM-3 Configuration Change Control": ControlSpec(rule_ids=CHANGE_CONTROL_RULES),
    "CM-7(5) Least Functionality | Authorized Software - Allow-by-exception": ControlSpec(
        rule_ids=_SOFTWARE_ALLOW_LIST_RULES,
    ),
    "IA-2 Identification and Authentication (Organizational Users)": ControlSpec(
        rule_ids=_CALLER_NOT_AUTHENTICATED_RULES,
    ),
    "IA-5(7) Authenticator Management | No Embedded Unencrypted Static Authenticators": ControlSpec(
        rule_ids=_CLEARTEXT_AT_REST_RULES,
    ),
    "SC-8(1) Transmission Confidentiality and Integrity | Cryptographic Protection": ControlSpec(
        rule_ids=_CERT_IN_TRANSIT_RULES,
    ),
    "SI-2 Flaw Remediation": _FLAWS,
    "SI-3 Malicious Code Protection": ControlSpec(rule_ids=_MALWARE_RULES),
    # The pin checks found a change; an unsigned server card leaves none to verify.
    "SI-7 Software, Firmware, and Information Integrity": ControlSpec(
        rule_ids=("AAK-MCP-CARD-003", "AAK-RUGPULL-001", "AAK-RUGPULL-002", "AAK-RUGPULL-003"),
    ),
    "SI-10 Information Input Validation": ControlSpec(
        rule_ids=_INPUT_VALIDATION_RULES, rule_sets=("taint-flows",),
    ),
}

_NIST_800_171_CONTROLS = {
    "3.1.5 Employ the principle of least privilege, including for specific security functions and "
    "privileged accounts.": ControlSpec(rule_ids=LEAST_PRIVILEGE_RULES),
    "3.3.1 Create and retain system audit logs and records to the extent needed to enable the monitoring, "
    "analysis, investigation, and reporting of unlawful or unauthorized system activity.": ControlSpec(
        rule_ids=_LOGGING_OFF_RULES,
    ),
    "3.4.3 Track, review, approve or disapprove, and log changes to organizational systems.": ControlSpec(
        rule_ids=CHANGE_CONTROL_RULES,
    ),
    "3.4.8 Apply deny-by-exception (blacklisting) policy to prevent the use of unauthorized software or "
    "deny-all, permit-by-exception (whitelisting) policy to allow the execution of authorized software.":
        ControlSpec(rule_ids=_SOFTWARE_ALLOW_LIST_RULES),
    "3.5.2 Authenticate (or verify) the identities of users, processes, or devices, as a prerequisite to "
    "allowing access to organizational systems.": ControlSpec(rule_ids=_CALLER_NOT_AUTHENTICATED_RULES),
    "3.13.8 Implement cryptographic mechanisms to prevent unauthorized disclosure of CUI during "
    "transmission unless otherwise protected by alternative physical safeguards.": ControlSpec(
        rule_ids=_CERT_IN_TRANSIT_RULES,
    ),
    "3.14.1 Identify, report, and correct system flaws in a timely manner.": _FLAWS,
    "3.14.2 Provide protection from malicious code at designated locations within organizational "
    "systems.": ControlSpec(rule_ids=_MALWARE_RULES),
}

_FRAMEWORK_LIST: tuple[Framework, ...] = (
    Framework(
        key="eu-ai-act",
        title="EU AI Act — High-risk system requirements (Art. 9, 10, 13, 14, 15)",
        kind="regulation",
        source={
            "title": "Regulation (EU) 2024/1689, Articles 9 to 15, as amended by the AI Omnibus Regulation",
            "url": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
            "applies_to": "High-risk AI systems only. A scan cannot tell whether a project is one.",
            "in_force": "2 December 2027 for Annex III uses, 2 August 2028 for AI inside Annex I products; "
                        "not in force before those dates",
            "checked": "29 December 2026",
        },
        controls={
            "Art. 9 - Risk Management": _asi("ASI01", "ASI02", "ASI05", "ASI10"),
            "Art. 10 - Data Governance": _asi("ASI06", "ASI04"),
            "Art. 13 - Transparency": _asi("ASI09", "ASI01"),
            "Art. 14 - Human Oversight": _asi("ASI09", "ASI10"),
            "Art. 15 - Robustness & Security": _asi("ASI03", "ASI04", "ASI05", "ASI08"),
        },
    ),
    Framework(
        key="eu-ai-act-art55",
        title="EU AI Act — Article 55 GPAI Systemic Risk Obligations",
        kind="regulation",
        source={
            "title": "Regulation (EU) 2024/1689, Article 55(1)(a) to (d)",
            "url": "https://artificialintelligenceact.eu/article/55/",
            "applies_to": "Only providers of general-purpose AI models with systemic risk. A project that uses "
                          "such a model is not one.",
            "in_force": "2 August 2025",
            "checked": "29 December 2026",
        },
        # (d) is the only paragraph a scan of files bears on. (a) to (c) are the
        # provider's own work on the model, listed below instead.
        controls={"Art. 55(1)(d) Cybersecurity protection for the model and its physical infrastructure": _SECURITY},
        not_evidenced=(
            ("Art. 55(1)(a) Model evaluation, including adversarial testing", "the provider's evaluation records"),
            ("Art. 55(1)(b) Assessing and mitigating systemic risks", "the provider's risk assessment"),
            ("Art. 55(1)(c) Tracking, documenting and reporting serious incidents", "the incident register"),
        ),
        unmapped_categories=_LATER_CATEGORIES + _LEGAL_ONLY,
    ),
    Framework(
        key="soc2",
        title="SOC 2 — Trust Services Criteria (CC6, CC7, CC8)",
        kind="standard",
        controls={
            "CC6.1 - Access Control": _asi("ASI03", "ASI06"),
            "CC6.3 - Role-Based Access": _asi("ASI03"),
            "CC6.6 - System Boundaries": _asi("ASI05", "ASI02"),
            # Transport rules (cleartext, TLS off, deprecated SSE) carry ASI07,
            # Insecure Inter-Agent Communication. They used to carry ASI03, which
            # is why this row read ASI03; it follows them, not the old label.
            "CC6.7 - Data Transmission": _asi("ASI07"),
            "CC7.1 - Vulnerability Management": _asi("ASI04"),
            "CC7.2 - Incident Detection": _asi("ASI08", "ASI10"),
            "CC8.1 - Change Management": _asi("ASI04", "ASI06"),
        },
        unmapped_categories=_LEGAL_ONLY,
    ),
    Framework(
        key="iso27001",
        title="ISO/IEC 27001:2022 — Information Security Management",
        kind="standard",
        controls={
            "A.8.9 - Configuration Management": _asi("ASI02", "ASI05"),
            "A.8.24 - Cryptography": _asi("ASI03", "ASI07"),
            "A.8.25 - Secure Development": _asi("ASI05", "ASI04"),
            "A.8.28 - Secure Coding": _asi("ASI05", "ASI02"),
            "A.5.23 - Cloud Security": _asi("ASI03", "ASI04"),
            "A.8.12 - Data Leakage Prevention": ControlSpec(categories=("secret-exposure",)),
        },
        unmapped_categories=_LEGAL_ONLY,
    ),
    Framework(
        key="iso42001",
        title="ISO/IEC 42001:2023 — AI Management System",
        kind="standard",
        source={
            "title": "ISO/IEC 42001:2023, Annex A controls",
            "url": "https://airc.nist.gov/docs/NIST_AI_RMF_to_ISO_IEC_42001_Crosswalk.pdf",
            "mapping": "Control titles are read from NIST's crosswalk, which lists them by their Annex B number "
                       "(B.6.2.5 guides A.6.2.5), not from the standard itself. Which findings bear on a "
                       "control is AAK's own reading, reviewed by no auditor.",
            "checked": "29 December 2026",
        },
        controls={
            "A.6.2.5 — AI system deployment": _asi("ASI01", "ASI02", "ASI03", "ASI05", "ASI07"),
            "A.6.2.6 — AI system operation and monitoring": _asi("ASI08", "ASI10"),
            "A.6.2.8 — AI system recording of event logs": ControlSpec(rule_ids=_LOGGING_OFF_RULES),
            "A.7.4 — Quality of data for AI systems": _asi("ASI06"),
            "A.10.3 — Suppliers": _asi("ASI04"),
        },
        not_evidenced=(
            ("Clauses 6.1.2 and 8.2 AI risk assessment", "the organisation's risk register"),
            ("Clauses 6.1.3 and 8.3 AI risk treatment", "the risk treatment plan and statement of applicability"),
            ("Clauses 6.1.4 and 8.4 AI system impact assessment", "the impact assessments"),
        ),
        unmapped_categories=_LEGAL_ONLY,
    ),
    Framework(
        key="hipaa",
        title="HIPAA Security Rule — Administrative and Technical Safeguards",
        kind="regulation",
        controls={
            "164.312(a) - Access Control": _asi("ASI03", "ASI06"),
            "164.312(c) - Integrity": _asi("ASI04", "ASI06"),
            "164.312(d) - Authentication": _asi("ASI03"),
            "164.312(e) - Transmission Security": _asi("ASI07"),
            "164.308(a)(1) - Security Management": _asi("ASI01", "ASI10"),
        },
        unmapped_categories=_LEGAL_ONLY,
    ),
    Framework(
        key="nist-ai-rmf",
        title="NIST AI RMF 1.0 — GOVERN, MAP, MEASURE, MANAGE",
        kind="standard",
        controls={
            "GOVERN 1.1 - Legal and Regulatory Requirements": ControlSpec(categories=("legal-compliance",)),
            "MEASURE 2.6 - Safety Risks": _asi("ASI05", "ASI08"),
            "MEASURE 2.7 - Security and Resilience": _asi(
                "ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI07",
            ),
            "MANAGE 3.1 - Risks from Third-Party Resources": _asi("ASI04"),
            "MANAGE 4.1 - Post-Deployment Monitoring": _asi("ASI08", "ASI10"),
        },
    ),
    Framework(
        key="nsa-mcp-csi-2026",
        title="NSA MCP Security CSI — U/OO/6030316-26 (May 2026)",
        kind="standard",
        controls=_NSA_CSI_CONTROLS,
        source=_NSA_CSI_SOURCE,
        unmapped_categories=_LEGAL_ONLY,
    ),
    Framework(
        key="singapore-agentic",
        title="Singapore Model AI Governance Framework for Agentic AI (version 1.5, May 2026)",
        kind="standard",
        source={
            "title": "Model AI Governance Framework for Agentic AI, version 1.5, sections 2.1 to 2.4",
            "publisher": "Infocomm Media Development Authority (IMDA), Singapore",
            "published": "20 May 2026, updated 5 June 2026",
            "url": "https://www.imda.gov.sg/-/media/imda/files/about/emerging-tech-and-research/"
                   "artificial-intelligence/mgf-for-agentic-ai.pdf",
            "applies_to": "Voluntary guidance for organisations that deploy AI agents. It is not a law.",
            "checked": "29 December 2026",
        },
        controls={
            # 2.1.2: bound risks through design by defining agents' limits and permissions.
            "2.1 Assess and bound the risks upfront": ControlSpec(categories=("trust-boundary", "agent-config")),
            # 2.2.2: design for meaningful human oversight.
            "2.2 Make humans meaningfully accountable": ControlSpec(rule_ids=APPROVAL_GATE_RULES),
            "2.3 Implement technical controls and processes": ControlSpec(categories=(
                "mcp-config", "hook-injection", "secret-exposure", "supply-chain", "tool-poisoning",
                "taint-analysis", "transport-security", "a2a-protocol",
            )),
        },
        not_evidenced=(
            ("2.4 Enable end-user responsibility", "user training and the information given to users"),
        ),
        unmapped_categories=_LATER_CATEGORIES + _LEGAL_ONLY,
    ),
    Framework(
        key="india-dpdp",
        title="India Digital Personal Data Protection Act 2023",
        kind="regulation",
        source={
            "title": "Digital Personal Data Protection Act, 2023 (No. 22 of 2023), section 8; Digital Personal "
                     "Data Protection Rules, 2025, rule 6",
            "publisher": "Ministry of Electronics and Information Technology, Government of India",
            "url": "https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf",
            "applies_to": "A Data Fiduciary: whoever decides why and how digital personal data is processed. "
                          "A scan cannot tell whether a project processes any.",
            "in_force": "13 May 2027 for section 8 and rule 6; not in force before that date",
            "checked": "29 December 2026 (the Act read directly; the dates and the rule from published summaries "
                       "of notifications G.S.R. 843(E) and 846(E))",
        },
        controls={"s.8(5) Reasonable security safeguards (DPDP Rules 2025, rule 6)": _SECURITY},
        not_evidenced=(
            ("s.5 and s.6 Notice and consent", "the notices shown and the consent records"),
            ("s.8(2) Engaging a Data Processor only under a valid contract", "the processor contracts"),
            ("s.8(3) Completeness, accuracy and consistency of personal data", "the data-quality records"),
            ("s.8(6) Intimation of a personal data breach", "the breach register and the notices sent"),
            ("s.8(7) Erasure of personal data", "the retention schedule and the deletion records"),
        ),
        unmapped_categories=_LATER_CATEGORIES + _LEGAL_ONLY,
    ),
    Framework(
        key="alabama-dppa",
        title="Alabama Personal Data Protection Act (HB 351, 2026)",
        kind="regulation",
        source={
            "title": "HB351 Enrolled, 2026 Regular Session, sections 3 to 12",
            "publisher": "Alabama Legislature",
            "url": "https://alison.legislature.state.al.us/files/pdf/SearchableInstruments/2026RS/HB351-enr.pdf",
            "applies_to": "Controllers over the thresholds in section 3 and outside the exemptions in section 4. "
                          "A scan cannot tell whether a project is one.",
            "in_force": "1 May 2027; not in force before that date",
            "checked": "29 December 2026",
        },
        controls={
            "Section 7(a)(2) Data security practices": _SECURITY,
            "Section 7(c) Disclosing sale and targeted advertising, and how to opt out": ControlSpec(
                rule_ids=("AAK-STATE-PRIVACY-001",),
            ),
            "Section 7(d) Privacy notice: contact and how to exercise rights": ControlSpec(
                rule_ids=("AAK-STATE-PRIVACY-002", "AAK-STATE-PRIVACY-003"),
            ),
        },
        not_evidenced=(
            ("Section 5 Answering consumer requests within 45 days", "the request log"),
            ("Section 7(b)(2) Consent before processing sensitive data", "the consent records"),
            ("Section 8 Contracts between controllers and processors", "the processor contracts"),
        ),
        unmapped_categories=_LATER_CATEGORIES,
    ),
    Framework(
        key="tennessee-sb1580",
        title="Tennessee SB 1580 — AI represented as a mental health professional",
        kind="regulation",
        source={
            "title": "SB 1580 (signed 1 April 2026)",
            "url": "https://www.sheppard.com/insights/blogs/tennessee-joins-states-regulating-use-of-ai-in-mental-health",
            "applies_to": "Anyone who develops or deploys an AI system and advertises or represents it to the public",
            "in_force": "1 July 2026",
            "checked": "29 December 2026, from published summaries; the act's own text was not read",
        },
        # The act has one prohibition, so one rule bears on it. A leaked key or
        # an unsafe MCP config is not evidence about it and stays Unmapped.
        controls={
            "Prohibition on representing an AI system as a qualified mental health professional": ControlSpec(
                rule_ids=("AAK-HEALTHCARE-AI-001",),
            ),
        },
        unmapped_categories=_ALL_BUT_LEGAL,
    ),
    Framework(
        key="colorado-admt",
        title="Colorado SB 26-189 — Automated Decision-Making Technology (eff. 2027-01-01)",
        kind="regulation",
        source={
            "title": "Senate Bill 26-189, C.R.S. 6-1-1702 (developer responsibilities)",
            "publisher": "Colorado General Assembly",
            "url": "https://leg.colorado.gov/bill_files/116489/download",
            "applies_to": "Developers of a covered ADMT: one used to materially influence a consequential "
                          "decision. A scan cannot tell whether a project is one.",
            "in_force": "1 January 2027; not in force before that date",
            "checked": "29 December 2026",
        },
        # Only the four rules written for this act bear on it. Every row is
        # EVIDENCE TOWARD a duty, never a determination that the duty attaches:
        # 6-1-1702 binds the developer of a "covered ADMT", which 6-1-1701(5)
        # defines as an ADMT "USED TO MATERIALLY INFLUENCE A CONSEQUENTIAL
        # DECISION", and a scan of files does not establish that.
        controls={
            "6-1-1702(1)(a) Statement of intended uses and known harmful or inappropriate uses": ControlSpec(
                rule_ids=("AAK-ADMT-001",),
            ),
            "6-1-1702(1)(b) Categories of data, including personal data, used to train": ControlSpec(
                rule_ids=("AAK-ADMT-001", "AAK-ADMT-002"),
            ),
            "6-1-1702(1)(c) Known limitations, risks and circumstances of non-use": ControlSpec(
                rule_ids=("AAK-ADMT-001", "AAK-ADMT-003"),
            ),
            "6-1-1702(1)(d) Instructions for appropriate use, monitoring and human review": ControlSpec(
                rule_ids=("AAK-ADMT-001", "AAK-ADMT-004"),
            ),
        },
        not_evidenced=(
            ("6-1-1702(1)(e) Information the deployer needs to meet 6-1-1704", "what was sent to each deployer"),
            ("6-1-1702(2)(a) Notice of material updates and substantial modifications", "the notices sent"),
            ("6-1-1702(4) Three-year retention of version identifiers, changelogs and notices", "the record store"),
        ),
        unmapped_categories=_ALL_BUT_LEGAL,
    ),
    Framework(
        key="eu-ai-act-art50",
        title="EU AI Act — Article 50 Transparency Obligations (in force 2026-08-02)",
        kind="regulation",
        source={
            "title": "Regulation (EU) 2024/1689, Article 50",
            "url": "https://artificialintelligenceact.eu/article/50/",
            "applies_to": "Providers and deployers of the AI systems each paragraph names. The exemptions, such "
                          "as a fact obvious from context, cannot be judged from files.",
            "in_force": "2 August 2026",
            "checked": "12 September 2026",
        },
        # Only the rules written for the article bear on it. Every row is
        # evidence toward a duty, not a determination that it applies.
        controls={
            "Art. 50(1) Informing people that they are interacting with an AI system": ControlSpec(
                rule_ids=("AAK-AIACT50-001", "AAK-HEALTHCARE-AI-004"),
            ),
            "Art. 50(2) Machine-readable marking of synthetic output": ControlSpec(rule_ids=("AAK-AIACT50-002",)),
            "Art. 50(4) Disclosing deep fakes and generated public-interest text": ControlSpec(
                rule_ids=("AAK-AIACT50-003",),
            ),
            "Art. 50(5) Clear and distinguishable, at first interaction or exposure": ControlSpec(
                rule_ids=("AAK-AIACT50-001", "AAK-AIACT50-003"),
            ),
        },
        not_evidenced=(
            ("Art. 50(3) Emotion recognition and biometric categorisation", "the notices given to the people exposed"),
        ),
        unmapped_categories=_ALL_BUT_LEGAL,
    ),
    Framework(
        key="rbi-mrm-2026",
        title="RBI Model Risk Management Guidance 2026, para 55: customer-facing AI (evidence, not a determination)",
        kind="regulation",
        source=_RBI_MRM_SOURCE,
        controls=_RBI_MRM_CONTROLS,
        # Every category but legal-compliance: the two controls list rule ids
        # alone, so no category is covered as a whole, and the legal-compliance
        # rules they do not list (licences, privacy statutes, the other packs)
        # are printed under Unmapped.
        unmapped_categories=tuple(
            c for c in (
                "mcp-config", "hook-injection", "trust-boundary", "secret-exposure",
                "supply-chain", "agent-config", "tool-poisoning", "taint-analysis",
                "transport-security", "a2a-protocol",
            ) + _LATER_CATEGORIES
        ),
    ),
    Framework(
        key="cert-in-ai-audit-2026",
        title="CERT-In AI Security Auditing Guidelines v1.0 (CISG-2026-04): clauses a scan of files "
              "bears on (derived mapping; design evidence, not effectiveness)",
        kind="standard",
        source=_CERT_IN_SOURCE,
        controls=_CERT_IN_CONTROLS,
        not_evidenced=_CERT_IN_NOT_EVIDENCED,
        # Licence and privacy-statute rules are not s.8.6's third-party
        # components, and composition chains are not a clause of their own.
        unmapped_categories=("legal-compliance", "composition"),
    ),
    Framework(
        key="nist-800-53",
        title="NIST SP 800-53 Rev. 5, FedRAMP Rev. 5 Moderate baseline: the controls a scan of files "
              "bears on (design evidence, not an assessment)",
        kind="standard",
        source=_NIST_800_53_SOURCE,
        controls=_NIST_800_53_CONTROLS,
        scope=Scope(
            name="the FedRAMP Rev. 5 Moderate baseline",
            unit="controls and control enhancements",
            ids=FEDRAMP_REV5_MODERATE,
        ),
        unmapped_categories=("composition", "legal-compliance"),
    ),
    Framework(
        key="nist-800-171",
        title="NIST SP 800-171 Rev. 2 (CMMC Level 2, DFARS 252.204-7012): the requirements a scan of files "
              "bears on (design evidence, not an assessment)",
        kind="standard",
        source=_NIST_800_171_SOURCE,
        controls=_NIST_800_171_CONTROLS,
        scope=Scope(
            name="NIST SP 800-171 Rev. 2",
            unit="security requirements",
            ids=NIST_SP_800_171_R2,
        ),
        # No 800-171 Rev. 2 requirement reads a hard-coded credential or input
        # validation (see the note above `_FEDERAL_MAPPING`).
        unmapped_categories=("composition", "legal-compliance", "secret-exposure", "taint-analysis"),
    ),
    Framework(
        key="mcp-2026-roadmap",
        title="MCP 2026 Roadmap",
        # A protocol conformance bar, not a regulation or a standard, so it is
        # left out of FRAMEWORK_COUNT.
        kind="conformance",
        controls={
            # Transport-flip resistance, the central hardening item. A flip to
            # stdio is a protocol downgrade (ASI07) that ends in a spawned
            # command (ASI05).
            "Transport Hardening (no stdio override)": _asi("ASI05", "ASI07"),
            "Tool Provenance / Signed Tools": _asi("ASI04", "ASI05"),
            # Manifest discipline; downgrade resistance.
            "Protocol Version Pinning": _asi("ASI04", "ASI07"),
            "Authenticated Endpoints (STDIO deprecation)": _asi("ASI03", "ASI05"),
            "Marketplace Source Provenance": _asi("ASI04"),
        },
        unmapped_categories=_LEGAL_ONLY,
    ),
)

FRAMEWORKS: dict[str, Framework] = {fw.key: fw for fw in _FRAMEWORK_LIST}

#: The keys both commands accept, sorted.
FRAMEWORK_KEYS: tuple[str, ...] = tuple(sorted(FRAMEWORKS))
#: `aak scan --compliance`: every framework, plus the AICM CSV route.
COMPLIANCE_CHOICES: tuple[str, ...] = FRAMEWORK_KEYS + ("aicm",)
#: `aak report --framework`: every framework, plus the static crosswalk.
REPORT_CHOICES: tuple[str, ...] = FRAMEWORK_KEYS + ("standards-crosswalk",)
#: "N compliance frameworks" in the docs: every kind but `conformance`.
FRAMEWORK_COUNT: int = sum(1 for fw in _FRAMEWORK_LIST if fw.kind != "conformance")


def control_id(name: str) -> str:
    """The id a control row's name starts with: `SC-8(1)`, `3.13.8`."""
    return name.split(" ", 1)[0]


def scope_counts(framework: Framework) -> tuple[int, int] | None:
    """(controls of the scope the rows map, controls in the scope), or None without a scope."""
    if framework.scope is None:
        return None
    mapped = {control_id(name) for name in framework.controls} & set(framework.scope.ids)
    return len(mapped), len(framework.scope.ids)


def scope_line(framework: Framework) -> str:
    """What the console, text and PDF reports say about the slice a framework maps.

    Empty for a framework with no `Scope`."""
    counts = scope_counts(framework)
    if counts is None or framework.scope is None:
        return ""
    mapped, total = counts
    return (
        f"Scope: {mapped} of the {total} {framework.scope.unit} in {framework.scope.name} are mapped here. "
        f"A scan of an agent's files evidences only these; the other {total - mapped} are not judged, and "
        "NO FINDING means only that no rule mapped to that control found anything."
    )


#: Printed on every framework report, so no row or total reads as more than it is.
LIMITS_NOTE = (
    "This report groups a scan's findings under related controls to help your own review. It is not an audit, "
    "a certification or legal advice, and a control with no findings is not evidence that it is met."
)


def applicability_lines(framework: Framework) -> list[str]:
    """`LIMITS_NOTE`, then who the framework binds, from when, and when its text was last read."""
    lines = [LIMITS_NOTE]
    for field_name, label in (("applies_to", "Applies to"), ("in_force", "In force from"),
                              ("checked", "Text last checked")):
        if framework.source.get(field_name):
            lines.append(f"{label}: {framework.source[field_name]}")
    return lines


def _finding_asi(finding: Finding) -> set[str]:
    """The finding's ASI references, with its rule's from the registry.

    A finding built by `make_finding` carries its rule's references already;
    one built by hand (tests, external adapters) may carry none, and the
    registry still knows what its rule evidences."""
    from agent_audit_kit.rules.lookup import lookup

    refs = set(finding.owasp_agentic_references)
    rule = lookup(finding.rule_id)
    if rule is not None:
        refs.update(rule.owasp_agentic_references)
    return refs


def group_findings(findings: Iterable[Finding], framework_key: str) -> dict[str, list[Finding]]:
    """Every control of the framework, in table order, then `UNMAPPED`, each
    with the findings that evidence it (possibly none). A finding that
    evidences several controls is listed under each. An unknown key puts
    every finding under `UNMAPPED`."""
    framework = FRAMEWORKS.get(framework_key)
    controls = framework.controls if framework else {}
    grouped: dict[str, list[Finding]] = {name: [] for name in controls}
    grouped[UNMAPPED] = []
    for finding in findings:
        asi = _finding_asi(finding)
        hits = [
            name for name, spec in controls.items()
            if spec.covers(finding.rule_id, finding.category.value, asi)
        ]
        for name in hits or [UNMAPPED]:
            grouped[name].append(finding)
    return grouped


def rules_for_control(spec: ControlSpec) -> list[str]:
    """Registry rule ids the control covers, sorted. A listed id that is not
    in the registry is left out."""
    from agent_audit_kit.rules.builtin import RULES

    return sorted(
        rule_id for rule_id, rule in RULES.items()
        if spec.covers(rule_id, rule.category.value, rule.owasp_agentic_references)
    )


def category_controls(framework_key: str) -> dict[str, str]:
    """category -> control for the controls a framework maps by category."""
    return {
        category: name
        for name, spec in FRAMEWORKS[framework_key].controls.items()
        for category in spec.categories
    }


def legacy_view() -> dict[str, dict[str, Any]]:
    """The table in the shape `compliance.FRAMEWORKS` had before 0.13.0.

    ``{"name": title, "controls": {control: value}, "source": {...}}``, where a
    control mapped only by ASI tokens is the token list, and any other is a
    dict with ``rule_ids``, ``also_covers_asi``, ``categories`` and
    ``rule_sets`` (each only when set; ``rule_sets`` names `RULE_SETS`
    entries, which the old shape never had). Kept for one release for code
    that read the old table."""
    out: dict[str, dict[str, Any]] = {}
    for key, fw in FRAMEWORKS.items():
        controls: dict[str, Any] = {}
        for name, spec in fw.controls.items():
            if not spec.rule_ids and not spec.categories and not spec.rule_sets:
                controls[name] = list(spec.asi)
                continue
            value: dict[str, list[str]] = {}
            if spec.rule_ids:
                value["rule_ids"] = list(spec.rule_ids)
            if spec.asi:
                value["also_covers_asi"] = list(spec.asi)
            if spec.categories:
                value["categories"] = list(spec.categories)
            if spec.rule_sets:
                value["rule_sets"] = list(spec.rule_sets)
            controls[name] = value
        entry: dict[str, Any] = {"name": fw.title, "kind": fw.kind, "controls": controls}
        if fw.source:
            entry["source"] = dict(fw.source)
        out[key] = entry
    return out

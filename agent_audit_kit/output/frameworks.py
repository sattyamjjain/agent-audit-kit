"""The compliance frameworks: one table, read by every command that names one.

`aak scan --compliance` (the console report, `output/compliance.py`) and
`aak report --framework` (the PDF and its text version, `output/pdf_report.py`)
used to read two tables. The console one keyed eight frameworks to OWASP
Agentic (ASI) tokens and rule ids; the report one keyed fourteen to finding
categories. Seven frameworks were in both, so the same finding sat under one
control in the console and under another in the PDF. Here each framework has
one control set, and both reports group findings with `group_findings`.

A control (`ControlSpec`) covers a finding when the finding's ASI references
meet ``asi``, its rule id is in ``rule_ids``, or its category is in
``categories``; one finding can evidence several controls. A finding no
control covers goes under `UNMAPPED`, which both reports print. A framework's
``unmapped_categories`` names the categories no control covers on purpose, and
`tests/test_frameworks.py` holds that list to the registry.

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
from typing import TYPE_CHECKING, Any, Iterable

from agent_audit_kit.output.auditor_index import (
    APPROVAL_GATE_RULES,
    CHANGE_CONTROL_RULES,
    INVENTORY_RULES,
    LEAST_PRIVILEGE_RULES,
    TOOL_CALL_LOG_RULES,
)

if TYPE_CHECKING:
    from agent_audit_kit.models import Finding

#: The control every report lists findings under when no control covers them.
UNMAPPED = "Unmapped"

#: What a framework is. Only `conformance` stays out of `FRAMEWORK_COUNT`.
KINDS = ("regulation", "standard", "conformance")


@dataclass(frozen=True)
class ControlSpec:
    """What evidences one control: ASI tokens, rule ids, finding categories."""

    asi: tuple[str, ...] = ()
    rule_ids: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()

    def covers(self, rule_id: str, category: str, asi_refs: Iterable[str]) -> bool:
        return (
            rule_id in self.rule_ids
            or category in self.categories
            or not set(self.asi).isdisjoint(asi_refs)
        )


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
    #: never as PASS and never in "Controls met", because no rule judged them.
    not_evidenced: tuple[tuple[str, str], ...] = ()


def _asi(*tokens: str) -> ControlSpec:
    return ControlSpec(asi=tokens)


def _by_category(rows: dict[str, str]) -> dict[str, ControlSpec]:
    """Controls from a category -> control table, in first-appearance order.

    The regional and EU Art. 50/55 packs were written one row per category,
    with the legal reasoning on each row; they stay that way, and this turns
    them into controls."""
    grouped: dict[str, list[str]] = {}
    for category, control in rows.items():
        grouped.setdefault(control, []).append(category)
    return {control: ControlSpec(categories=tuple(cats)) for control, cats in grouped.items()}


#: The three categories added after the per-category packs were written. No
#: clause of those packs was read against them, so they map to nothing rather
#: than to a guessed clause.
_LATER_CATEGORIES = ("mcp-server-card", "composition", "agentic-skill")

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

_FRAMEWORK_LIST: tuple[Framework, ...] = (
    Framework(
        key="eu-ai-act",
        title="EU AI Act — High-risk system requirements (Art. 9, 10, 13, 14, 15)",
        kind="regulation",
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
        controls=_by_category({
            "mcp-config": "Art. 55(1)(a) Model evaluation obligation",
            "hook-injection": "Art. 55(1)(b) Systemic-risk mitigation",
            "trust-boundary": "Art. 55(1)(c) Adversarial testing",
            "secret-exposure": "Art. 55(1)(d) Serious incident reporting",
            "supply-chain": "Art. 55(1)(b) Systemic-risk mitigation (supply chain)",
            "agent-config": "Art. 55(1)(a) Model evaluation obligation",
            "tool-poisoning": "Art. 55(1)(b) Systemic-risk mitigation",
            "taint-analysis": "Art. 55(1)(c) Adversarial testing",
            "transport-security": "Art. 55(1)(d) Cybersecurity protection",
            "a2a-protocol": "Art. 55(1)(d) Cybersecurity protection",
            "legal-compliance": "Art. 55(1)(d) Documentation obligation",
        }),
        unmapped_categories=_LATER_CATEGORIES,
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
            "A.8.12 - Data Classification": _asi("ASI06"),
        },
        unmapped_categories=_LEGAL_ONLY,
    ),
    Framework(
        key="iso42001",
        title="ISO/IEC 42001:2023 — AI Management System",
        kind="standard",
        # Annex A (normative) controls and clauses 6 and 8 of the body.
        controls={
            "Clause 6.1.2 — AI risk assessment": _asi("ASI01", "ASI02", "ASI05", "ASI08"),
            "Clause 6.1.3 — AI risk treatment": _asi("ASI04", "ASI10"),
            "Clause 8.2 — AI system risk assessment": _asi("ASI02", "ASI05", "ASI08"),
            "Clause 8.3 — AI system impact assessment": _asi("ASI05", "ASI09"),
            "A.5.1 — Leadership & governance": _asi("ASI01", "ASI09"),
            "A.6.2.3 — AI system operational controls": _asi("ASI02", "ASI05"),
            "A.6.2.4 — AI system boundaries": _asi("ASI02", "ASI05"),
            "A.6.2.6 — AI verification": _asi("ASI04", "ASI05"),
            "A.7.4 — Data handling": _asi("ASI06"),
            "A.8.2 — Data for AI": _asi("ASI02", "ASI06"),
            "A.8.3 — Data quality & integrity": _asi("ASI04", "ASI06"),
            "A.10.1 — Supplier AI agreements": _asi("ASI03", "ASI04"),
        },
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
            "GOVERN 1.1 - AI Policies": _asi("ASI01", "ASI09"),
            "MAP 1.5 - Risk Identification": _asi("ASI02", "ASI05", "ASI08"),
            "MEASURE 2.6 - Safety Metrics": _asi("ASI05", "ASI08"),
            "MANAGE 2.2 - Risk Treatment": _asi("ASI04", "ASI10"),
            "MANAGE 4.1 - Incident Response": _asi("ASI08", "ASI10"),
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
        title="Singapore Agentic AI Governance Framework (Jan 2026)",
        kind="standard",
        controls=_by_category({
            "mcp-config": "Pillar 3 — Safe & Secure Deployment",
            "hook-injection": "Pillar 3 — Safe & Secure Deployment",
            "trust-boundary": "Pillar 2 — Trustworthy AI Development",
            "secret-exposure": "Pillar 3 — Safe & Secure Deployment",
            "supply-chain": "Pillar 4 — Third-Party Ecosystem",
            "agent-config": "Pillar 1 — Internal Governance",
            "tool-poisoning": "Pillar 3 — Safe & Secure Deployment",
            "taint-analysis": "Pillar 2 — Trustworthy AI Development",
            "transport-security": "Pillar 3 — Safe & Secure Deployment",
            "a2a-protocol": "Pillar 4 — Third-Party Ecosystem",
            "legal-compliance": "Pillar 1 — Internal Governance",
        }),
        unmapped_categories=_LATER_CATEGORIES,
    ),
    Framework(
        key="india-dpdp",
        title="India Digital Personal Data Protection Act 2023",
        kind="regulation",
        controls=_by_category({
            "mcp-config": "s.8(4) Reasonable security safeguards",
            "hook-injection": "s.8(5) Data breach notification",
            "trust-boundary": "s.8(4) Reasonable security safeguards",
            "secret-exposure": "s.8(5) Data breach notification",
            "supply-chain": "s.8(7) Processor obligations",
            "agent-config": "s.6 Notice & consent",
            "tool-poisoning": "s.8(4) Reasonable security safeguards",
            "taint-analysis": "s.8(3) Accuracy of processing",
            "transport-security": "s.8(4) Reasonable security safeguards",
            "a2a-protocol": "s.8(7) Processor obligations",
            "legal-compliance": "s.5 DPDP Rules 2023 alignment",
        }),
        unmapped_categories=_LATER_CATEGORIES,
    ),
    Framework(
        key="alabama-dppa",
        title="Alabama Personal Data Protection Act (HB 351, 2026)",
        kind="regulation",
        # HB 351 sections. Alabama's structure follows the VCDPA/CCPA lineage.
        controls=_by_category({
            "mcp-config": "§3(b) Reasonable data-security practices",
            "hook-injection": "§5 Security incident response",
            "trust-boundary": "§3(b) Reasonable data-security practices",
            "secret-exposure": "§4 Sensitive data additional protections",
            "supply-chain": "§6 Processor contracts",
            "agent-config": "§3(a) Controller obligations",
            "tool-poisoning": "§3(b) Reasonable data-security practices",
            "taint-analysis": "§3(b) Reasonable data-security practices",
            "transport-security": "§3(b) Reasonable data-security practices",
            "a2a-protocol": "§6 Processor contracts",
            "legal-compliance": "§2 Privacy-notice content; §10 45-day cure",
        }),
        unmapped_categories=_LATER_CATEGORIES,
    ),
    Framework(
        key="tennessee-sb1580",
        title="Tennessee SB 1580 — Health Care AI (PRA)",
        kind="regulation",
        # Very narrow law; mapping reflects that the whole control set folds
        # into "don't represent AI as a mental-health professional".
        controls=_by_category({
            "mcp-config": "Prohibition §1 — no mental-health-professional representation",
            "hook-injection": "Prohibition §1 — no mental-health-professional representation",
            "trust-boundary": "Prohibition §1 — no mental-health-professional representation",
            "secret-exposure": "TCPA §47-18-104 unfair-or-deceptive practice",
            "supply-chain": "Prohibition §1 applied to 3rd-party agents",
            "agent-config": "Prohibition §1 — no mental-health-professional representation",
            "tool-poisoning": "Prohibition §1 — no mental-health-professional representation",
            "taint-analysis": "Prohibition §1 — no mental-health-professional representation",
            "transport-security": "TCPA §47-18-104 unfair-or-deceptive practice",
            "a2a-protocol": "Prohibition §1 — no mental-health-professional representation",
            "legal-compliance": "TCPA §47-18-109 private right of action ($5,000/violation)",
        }),
        unmapped_categories=_LATER_CATEGORIES,
    ),
    Framework(
        key="colorado-admt",
        title="Colorado SB 26-189 — Automated Decision-Making Technology (eff. 2027-01-01)",
        kind="regulation",
        # Colorado SB 26-189, C.R.S. part 17 of article 1 of title 6. Section
        # numbers read from the signed act on 2026-09-12:
        # https://leg.colorado.gov/bill_files/116489/download
        # Every row below is EVIDENCE TOWARD a duty. None of them is a
        # determination that the duty attaches: 6-1-1702 binds the developer of
        # a "covered ADMT", which 6-1-1701(5) defines as an ADMT "USED TO
        # MATERIALLY INFLUENCE A CONSEQUENTIAL DECISION", and an MCP
        # configuration scan does not establish that a project is one. Rows that
        # the scanner cannot evidence at all say so rather than printing a
        # control number.
        controls=_by_category({
            "mcp-config": "6-1-1702(1)(d) Instructions for appropriate use and monitoring",
            "hook-injection": "6-1-1702(2)(a) Notice of material updates and substantial modifications",
            "trust-boundary": "6-1-1702(1)(c) Known limitations, risks, and circumstances of non-use",
            "secret-exposure": "6-1-1702(1)(b) Categories of data, including personal data, used to train",
            "supply-chain": "6-1-1702(4) Three-year retention: system version identifiers and changelogs",
            "agent-config": "6-1-1702(1)(a) Intended uses and known harmful or inappropriate uses",
            "tool-poisoning": "6-1-1702(2)(a) Notice of changes to intended use, limitations, or risk mitigation",
            "taint-analysis": "6-1-1702(1)(c) Known limitations, risks, and circumstances of non-use",
            "transport-security": "6-1-1702(1)(e) Information the deployer needs to satisfy 6-1-1704",
            # No subsection cited on purpose. 6-1-1703 is the deployer's
            # retention duty and 6-1-1705 the consumer's human-review right;
            # neither binds the developer, and nothing in 6-1-1702 maps onto
            # agent-to-agent transport. A number here would be a citation to a
            # duty this row does not evidence.
            "a2a-protocol": "Developer-to-deployer handoff (no developer subsection in 6-1-1702 governs this)",
            "legal-compliance": "6-1-1702(1)(a)-(d) Developer documentation; 6-1-1702(4) three-year record retention",
        }),
        unmapped_categories=_LATER_CATEGORIES,
    ),
    Framework(
        key="eu-ai-act-art50",
        title="EU AI Act — Article 50 Transparency Obligations (in force 2026-08-02)",
        kind="regulation",
        # Paragraph numbers read from the consolidated article on 2026-09-12:
        # https://artificialintelligenceact.eu/article/50/
        # In force since 2026-08-02, unlike Article 15, which the AI Omnibus
        # deferred to 2027-12-02 (Annex III) and 2028-08-02 (Annex I). Every row
        # is evidence toward a duty. Art. 50(1) exempts what is "obvious from
        # context to a reasonably informed person", and 50(2) and 50(4) exempt
        # assistive editing and artistic or editorially-reviewed work; none of
        # those can be settled by reading a repository.
        controls=_by_category({
            "mcp-config": "Art. 50(5) Clear and distinguishable, at first interaction",
            "hook-injection": "Art. 50(1) Disclosure integrity: the notice a hook must not suppress",
            "trust-boundary": "Art. 50(1) Informing the natural person interacting with the system",
            "secret-exposure": "Art. 50(2) Provenance marking integrity (a marking signed with a leaked key proves nothing)",
            "supply-chain": "Art. 50(2) Machine-readable marking across generation dependencies",
            "agent-config": "Art. 50(1) System designed so the person is informed",
            "tool-poisoning": "Art. 50(4) Disclosure that content is artificially generated or manipulated",
            "taint-analysis": "Art. 50(2) Marking survives the transformation path to the output",
            # No paragraph cited. Article 50 governs what is disclosed to a
            # person, not how bytes move; the transport-security findings under
            # it are supporting evidence for the integrity of a disclosure, not
            # evidence of a transparency duty in their own right.
            "transport-security": "Supporting evidence only (no Art. 50 paragraph governs transport)",
            "a2a-protocol": "Art. 50(1) Disclosure obligation is not discharged by an upstream agent",
            "legal-compliance": "Art. 50(1)-(2), (4)-(5) Transparency; 50(3) emotion recognition is not evidenced by this scanner",
        }),
        unmapped_categories=_LATER_CATEGORIES,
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
    dict with ``rule_ids``, ``also_covers_asi`` and ``categories`` (each only
    when set). Kept for one release for code that read the old table."""
    out: dict[str, dict[str, Any]] = {}
    for key, fw in FRAMEWORKS.items():
        controls: dict[str, Any] = {}
        for name, spec in fw.controls.items():
            if not spec.rule_ids and not spec.categories:
                controls[name] = list(spec.asi)
                continue
            value: dict[str, list[str]] = {}
            if spec.rule_ids:
                value["rule_ids"] = list(spec.rule_ids)
            if spec.asi:
                value["also_covers_asi"] = list(spec.asi)
            if spec.categories:
                value["categories"] = list(spec.categories)
            controls[name] = value
        entry: dict[str, Any] = {"name": fw.title, "kind": fw.kind, "controls": controls}
        if fw.source:
            entry["source"] = dict(fw.source)
        out[key] = entry
    return out

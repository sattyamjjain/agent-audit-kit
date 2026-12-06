"""The other taxonomies AAK maps rules to: MITRE ATLAS, OWASP LLM Top 10 2025,
CoSAI's MCP threats, NIST AI 600-1 and CSA MAESTRO, plus the CSA AI Controls
Matrix (AICM) totals the AICM coverage page counts against.

The OWASP MCP, Agentic and Agentic Skills tables live in ``owasp_report.py``.
These five follow the same pattern: one id -> title table per taxonomy, in the
official order, with the version and the source it was read from, pinned by
``tests/test_taxonomy_pins.py``. A renumbering or retitling upstream fails that
test, so a change here is a deliberate edit, never a silent drift.

Which rule carries which id is not decided here. ``rules/taxonomy_map.py`` does
that, and says for every reference whether a person reviewed it or it was
derived from the rule's category and OWASP references.

Sources, as read on 2026-12-06:

* MITRE ATLAS 2026.11 (data format 6.2.0, released 2026-11-27):
  ``dist/v6/ATLAS-2026.11.yaml`` in https://github.com/mitre-atlas/atlas-data at
  commit 1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e (SHA-256 of the file
  e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce). The YAML is
  not committed. ``MITRE_ATLAS`` holds only the techniques AAK references; a
  sub-technique's title is written ``Parent: Sub``, the way the ATLAS site
  shows it.
* OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
* CoSAI, "Model Context Protocol (MCP) Security", version 2.0, last updated
  2026-08-12 (Workstream 4), ``whitepapers/model-context-protocol-security.md``
  in https://github.com/cosai-oasis/ws4-secure-design-agentic-systems at commit
  62e75fd45c45c473db3b00b8d71615e04bb28cab. The document carries a "Status:
  Draft" heading.
* NIST AI 600-1, "Artificial Intelligence Risk Management Framework: Generative
  Artificial Intelligence Profile", July 2024, https://doi.org/10.6028/NIST.AI.600-1,
  section 2. NIST numbers the twelve risks 2.1 to 2.12 but gives them no ids;
  ``NIST-600-1-01`` to ``-12`` are AAK's labels for those positions, not NIST's.
* CSA MAESTRO (Multi-Agent Environment, Security, Threat, Risk, and Outcome),
  https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro
  (2025-02-06). The layer numbers are CSA's; ``MAESTRO-L1`` to ``-L7`` are AAK's
  labels for them.
* CSA AI Controls Matrix v1.1 (released 2026-06-22), from CSA's machine-readable
  bundle ``AICMv1.1.1+AI_CAIQv1.1.0`` generated 2026-07-22
  (https://cloudsecurityalliance.org/artifacts/aicm-machine-readable-bundle-json-yaml-oscal,
  ``primary-dataset.json``): 247 controls in 18 domains.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# MITRE ATLAS
# ---------------------------------------------------------------------------

MITRE_ATLAS_VERSION = "2026.11"
MITRE_ATLAS_RELEASED = "2026-11-27"
MITRE_ATLAS_DATA_FORMAT = "6.2.0"
MITRE_ATLAS_SOURCE_COMMIT = "1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e"
MITRE_ATLAS_SOURCE = (
    "https://github.com/mitre-atlas/atlas-data/blob/"
    f"{MITRE_ATLAS_SOURCE_COMMIT}/dist/v6/ATLAS-2026.11.yaml"
)
MITRE_ATLAS_URL = "https://atlas.mitre.org/"
#: Techniques and sub-techniques in the 2026.11 release, of which AAK references
#: the few below.
MITRE_ATLAS_TECHNIQUES_IN_RELEASE = 235

#: The ATLAS techniques and sub-techniques AAK references, in ATLAS id order.
MITRE_ATLAS: dict[str, str] = {
    "AML.T0010": "Supply Chain Compromise",
    "AML.T0011.000": "User Execution: Unsafe AI Artifacts",
    "AML.T0011.001": "User Execution: Malicious Package",
    "AML.T0029": "Denial of AI Service",
    "AML.T0050": "Command and Scripting Interpreter",
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0055": "Unsecured Credentials",
    "AML.T0068": "LLM Prompt Obfuscation",
    "AML.T0073": "Impersonation",
    "AML.T0074": "Masquerading",
    "AML.T0080": "AI Agent Context Poisoning",
    "AML.T0081": "Modify AI Agent Configuration",
    "AML.T0083": "Credentials from AI Agent Configuration",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    "AML.T0105": "Escape to Host",
    "AML.T0109": "AI Supply Chain Rug Pull",
    "AML.T0110": "AI Agent Tool Poisoning",
    "AML.T0110.000": "AI Agent Tool Poisoning: Definition and Instructions",
    "AML.T0132": "Misconfigured or Publicly Exposed AI Services",
    "AML.T0142": "Event Triggered Execution",
    "AML.T0148": "Embed Malicious Code in AI Artifacts",
}

# ---------------------------------------------------------------------------
# OWASP Top 10 for LLM Applications 2025
# ---------------------------------------------------------------------------

OWASP_LLM_VERSION = "2025"
OWASP_LLM_URL = "https://genai.owasp.org/llm-top-10/"

OWASP_LLM_2025: dict[str, str] = {
    "LLM01:2025": "Prompt Injection",
    "LLM02:2025": "Sensitive Information Disclosure",
    "LLM03:2025": "Supply Chain",
    "LLM04:2025": "Data and Model Poisoning",
    "LLM05:2025": "Improper Output Handling",
    "LLM06:2025": "Excessive Agency",
    "LLM07:2025": "System Prompt Leakage",
    "LLM08:2025": "Vector and Embedding Weaknesses",
    "LLM09:2025": "Misinformation",
    "LLM10:2025": "Unbounded Consumption",
}

# ---------------------------------------------------------------------------
# CoSAI MCP threat categories
# ---------------------------------------------------------------------------

COSAI_MCP_VERSION = "2.0 (updated 2026-08-12)"
COSAI_MCP_STATUS = "Draft"
COSAI_MCP_SOURCE_COMMIT = "62e75fd45c45c473db3b00b8d71615e04bb28cab"
COSAI_MCP_SOURCE = (
    "https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/blob/"
    f"{COSAI_MCP_SOURCE_COMMIT}/whitepapers/model-context-protocol-security.md"
)

COSAI_MCP: dict[str, str] = {
    "MCP-T1": "Improper Authentication and Identity Management",
    "MCP-T2": "Missing or Improper Access Control",
    "MCP-T3": "Input Validation/Sanitization Failures",
    "MCP-T4": "Data/Control Boundary Distinction Failure",
    "MCP-T5": "Inadequate Data Protection and Confidentiality Controls",
    "MCP-T6": "Missing Integrity/Verification Controls",
    "MCP-T7": "Session and Transport Security Failures",
    "MCP-T8": "Network Binding/Isolation Failures",
    "MCP-T9": "Trust Boundary and Privilege Design Failures",
    "MCP-T10": "Resource Management/Rate Limiting Absence",
    "MCP-T11": "Supply Chain and Lifecycle Security Failures",
    "MCP-T12": "Insufficient Logging, Monitoring, and Auditability",
}

# ---------------------------------------------------------------------------
# NIST AI 600-1
# ---------------------------------------------------------------------------

NIST_AI_600_1_VERSION = "July 2024"
NIST_AI_600_1_URL = "https://doi.org/10.6028/NIST.AI.600-1"

#: Section 2's twelve risks in document order, titled as the section headings
#: (2.1 to 2.12) write them. The ids are AAK's labels for those positions.
NIST_AI_600_1: dict[str, str] = {
    "NIST-600-1-01": "CBRN Information or Capabilities",
    "NIST-600-1-02": "Confabulation",
    "NIST-600-1-03": "Dangerous, Violent, or Hateful Content",
    "NIST-600-1-04": "Data Privacy",
    "NIST-600-1-05": "Environmental Impacts",
    "NIST-600-1-06": "Harmful Bias and Homogenization",
    "NIST-600-1-07": "Human-AI Configuration",
    "NIST-600-1-08": "Information Integrity",
    "NIST-600-1-09": "Information Security",
    "NIST-600-1-10": "Intellectual Property",
    "NIST-600-1-11": "Obscene, Degrading, and/or Abusive Content",
    "NIST-600-1-12": "Value Chain and Component Integration",
}

# ---------------------------------------------------------------------------
# CSA MAESTRO
# ---------------------------------------------------------------------------

MAESTRO_VERSION = "2025-02-06"
MAESTRO_URL = (
    "https://cloudsecurityalliance.org/blog/2025/02/06/"
    "agentic-ai-threat-modeling-framework-maestro"
)

MAESTRO: dict[str, str] = {
    "MAESTRO-L1": "Foundation Models",
    "MAESTRO-L2": "Data Operations",
    "MAESTRO-L3": "Agent Frameworks",
    "MAESTRO-L4": "Deployment and Infrastructure",
    "MAESTRO-L5": "Evaluation and Observability",
    "MAESTRO-L6": "Security and Compliance (Vertical Layer)",
    "MAESTRO-L7": "Agent Ecosystem",
}

# ---------------------------------------------------------------------------
# CSA AI Controls Matrix
# ---------------------------------------------------------------------------

CSA_AICM_VERSION = "1.1"
CSA_AICM_RELEASED = "2026-06-22"
CSA_AICM_BUNDLE = "AICMv1.1.1+AI_CAIQv1.1.0, generated 2026-07-22"
CSA_AICM_URL = "https://cloudsecurityalliance.org/artifacts/ai-controls-matrix-v1-1"
CSA_AICM_TOTAL = 247

#: Every AICM v1.1 domain in the matrix's order: id prefix -> (title, controls).
CSA_AICM_DOMAINS: dict[str, tuple[str, int]] = {
    "A&A": ("Audit & Assurance", 6),
    "AIS": ("Application & Interface Security", 15),
    "BCR": ("Business Continuity Management and Operational Resilience", 11),
    "CCC": ("Change Control and Configuration Management", 9),
    "CEK": ("Cryptography, Encryption & Key Management", 21),
    "DCS": ("Datacenter Security", 18),
    "DSP": ("Data Security and Privacy Lifecycle Management", 24),
    "GRC": ("Governance, Risk and Compliance", 15),
    "HRS": ("Human Resources", 15),
    "IAM": ("Identity & Access Management", 18),
    "IPY": ("Interoperability & Portability", 4),
    "I&S": ("Infrastructure Security", 9),
    "LOG": ("Logging and Monitoring", 16),
    "MDS": ("Model Security", 13),
    "SEF": ("Security Incident Management, E-Discovery, & Cloud Forensics", 10),
    "STA": ("Supply Chain Management, Transparency, and Accountability", 16),
    "TVM": ("Threat & Vulnerability Management", 13),
    "UEM": ("Universal Endpoint Management", 14),
}

#: The v1.1 title of every control a rule carries, copied from the bundle.
CSA_AICM_TITLES: dict[str, str] = {
    "AIS-04": "Secure Application Development Lifecycle",
    "AIS-07": "Application Vulnerability Remediation",
    "AIS-08": "API Security",
    "AIS-09": "Input Validation",
    "AIS-11": "Agents Security Boundaries",
    "AIS-12": "Source Code Management",
    "AIS-13": "AI Sandboxing",
    "BCR-01": "Business Continuity Management Policy and Procedures",
    "BCR-04": "Business Continuity Planning",
    "CCC-04": "Unauthorized Change Protection",
    "CEK-03": "Data Protection",
    "DSP-04": "Data Classification",
    "DSP-07": "Data Protection by Design and Default",
    "DSP-10": "Sensitive Data Transfer",
    "DSP-17": "Sensitive Data Protection",
    "IAM-01": "Identity and Access Management Policy and Procedures",
    "IAM-02": "Credentials Management Policy and Procedures",
    "IAM-04": "Separation of Duties",
    "IAM-05": "Least Privilege",
    "IAM-16": "Knowledge Access Control - Need to Know",
    "I&S-02": "Capacity and Resource Planning",
    "I&S-04": "OS Hardening and Base Controls",
    "I&S-09": "Network Defense",
    "LOG-02": "Audit Logs Protection",
    "LOG-08": "Audit Logs Sanitization",
    "STA-08": "Supply Chain Inventory",
    "STA-10": "Supply Chain Risk Management",
}

#: AICM ids the registry carried before it was checked against v1.1, and why each
#: was re-tagged. ``IVS`` is not an AICM v1.1 domain (the controls with those
#: titles sit under ``I&S``); the others exist in v1.1 with a meaning the rules
#: carrying them did not have. ``tests/test_taxonomy_pins.py`` keeps them out.
AICM_RETAGGED_FOR_V1_1: dict[str, str] = {
    "IVS-04": "I&S-04: v1.1 files OS Hardening and Base Controls under Infrastructure Security",
    "IVS-09": "I&S-09: v1.1 files Network Defense under Infrastructure Security",
    "CEK-08": (
        "CEK-03: CEK-08 is a provider's key management for its customers; the TLS "
        "and transport rules carrying it are about protecting data in transit"
    ),
    "LOG-13": "I&S-02: LOG-13 logs physical access; the two rules are request-body DoS pins",
    "LOG-06": (
        "LOG-02 (log integrity) or LOG-08 (secrets kept out of logs): LOG-06 is "
        "clock synchronisation"
    ),
    "CCC-08": (
        "AIS-13 for hook commands, CCC-04 for settings and Action pins an outsider "
        "can change, AIS-09 or AIS-11 for the rest: CCC-08 is exception management"
    ),
    "STA-02": (
        "STA-10 for pinning and install-script rules, AIS-07 for vulnerable-version "
        "pins, STA-08 for provenance: STA-02 is the shared-responsibility policy"
    ),
}


def aicm_domain(control_id: str) -> str:
    """The domain prefix of an AICM control id: ``I&S`` for ``I&S-04``."""
    return control_id.rsplit("-", 1)[0]


__all__ = [
    "AICM_RETAGGED_FOR_V1_1",
    "COSAI_MCP",
    "COSAI_MCP_SOURCE",
    "COSAI_MCP_SOURCE_COMMIT",
    "COSAI_MCP_STATUS",
    "COSAI_MCP_VERSION",
    "CSA_AICM_BUNDLE",
    "CSA_AICM_DOMAINS",
    "CSA_AICM_RELEASED",
    "CSA_AICM_TITLES",
    "CSA_AICM_TOTAL",
    "CSA_AICM_URL",
    "CSA_AICM_VERSION",
    "MAESTRO",
    "MAESTRO_URL",
    "MAESTRO_VERSION",
    "MITRE_ATLAS",
    "MITRE_ATLAS_DATA_FORMAT",
    "MITRE_ATLAS_RELEASED",
    "MITRE_ATLAS_SOURCE",
    "MITRE_ATLAS_SOURCE_COMMIT",
    "MITRE_ATLAS_TECHNIQUES_IN_RELEASE",
    "MITRE_ATLAS_URL",
    "MITRE_ATLAS_VERSION",
    "NIST_AI_600_1",
    "NIST_AI_600_1_URL",
    "NIST_AI_600_1_VERSION",
    "OWASP_LLM_2025",
    "OWASP_LLM_URL",
    "OWASP_LLM_VERSION",
    "aicm_domain",
]

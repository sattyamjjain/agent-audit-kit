"""Which rules are per-CVE version pins, so the rule total can be shown with its split.

A rule counts as a **version pin** when at least one of its arms reports a declared,
locked or installed release of a named product (or a reference that states none, so it
cannot be ruled out) against the affected range of the CVE records the rule cites, and
needs nothing else from the project to fire. Every other rule is a **detection rule**:
it fires on code, configuration or a file layout, and a version, where it reads one,
only narrows or grades that.

A rule with a version arm and a code arm counts as a pin. That keeps the detection
number free of any rule that can fire on a version alone; the pins number is the one
that leans high. The set is:

1. every rule a row of a pin table emits: `scanners.mcp_cve_pins_2026_07._PINS` and
   `_REPO_PINS`, `scanners.container_image_pins._PINS` and
   `scanners.jvm_mcp_sdk_pins._PINS`, read from the tables themselves;
2. `HAND_CODED_PINS`: the version checks written outside those tables, each with the
   arm that makes it one.

`DETECTION_DESPITE_VERSION_WORDS` lists the rules outside both whose text speaks of
versions but whose findings need more than a version. `tests/test_rule_split.py` fails
on a rule that cites a CVE, sits outside the tables, and whose text reads like a version
check unless it is in exactly one of the two lists, so a new hand-coded pin cannot
count as a detection rule by default.

The registry cannot import the scanners (they import it), so the tables are read
inside `table_pin_rule_ids()`, at call time, never at import.
"""

from __future__ import annotations

from typing import Any

#: Version checks outside the pin tables: rule id -> the arm that reads a version.
HAND_CODED_PINS: dict[str, str] = {
    "AAK-AGENT-ZERO-CVE-2026-30624-PIN-001": "supply_chain: a git reference or image tag to Agent Zero below 1.0",
    "AAK-ASTROMCP-SQLI-CVE-2026-7591-001": "supply_chain: astro-mcp-server 1.1.1 or earlier in package.json or a lockfile",
    "AAK-CHATGPT-MCP-CVE-2026-7061-PIN-001": "supply_chain: chatgpt-mcp-server 0.1.0 or earlier",
    "AAK-CLAUDECODE-CVE-2026-40068-PIN-001": "supply_chain: @anthropic-ai/claude-code below 2.1.251",
    "AAK-DNS-REBIND-002": "dns_rebind: the mcp, @modelcontextprotocol/sdk or @apollo/mcp-server release below its fix",
    "AAK-DOCSGPT-MCP-STDIO-MITM-001": "supply_chain: DocsGPT below 0.6.4 or any arc53/DocsGPT git reference",
    "AAK-DORIS-001": "supply_chain: apache-doris-mcp-server below 0.6.1",
    "AAK-EXCEL-MCP-001": "supply_chain: excel-mcp-server 0.1.7 or earlier",
    "AAK-FLOWISE-001": "supply_chain: flowise or flowise-components below 3.1.2 in package.json",
    "AAK-GPTRESEARCHER-MCP-STDIO-MITM-001": "supply_chain: any gpt-researcher or gpt-researcher-mcp version (no fix exists)",
    "AAK-LANGCHAIN-001": "langchain_vuln: langchain-core below 1.2.22",
    "AAK-LANGCHAIN-003": "langchain_vuln: langchain-core below 0.3.14 (beside a deserialization call check)",
    "AAK-LANGCHAIN-SSRF-REDIR-001": "ssrf_redirect: langchain-text-splitters below its fix (beside a code check)",
    "AAK-LITELLM-CVE-2026-30623-PIN-001": "supply_chain: litellm below 1.83.7",
    "AAK-LMSTUDIO-CVE-2026-119979-001": "host_versions: LM Studio below 0.4.22+1 installed on the machine",
    "AAK-LMSTUDIO-CVE-2026-133995-001": "host_versions: LM Studio below 0.4.16 installed on the machine",
    "AAK-MCP-AIDB-CVE-2026-141488-001": "mcp_db_login_auth: AIDB 7.7.0 or 7.8.0 in a migration or install script",
    "AAK-MCP-GATEWAY-DEPLOY-001": "mcp_gateway_deploy: Docker's MCP Gateway image below 0.43.1 (beside deployment checks)",
    "AAK-MCP-GATEWAY-REGISTRY-CVE-2026-14471-001": "supply_chain: mcp-gateway-registry below 1.0.13",
    "AAK-MCP-SERENA-CVE-2026-49471-001": "supply_chain: serena-agent or serena-mcp-server below 1.5.2",
    "AAK-MCP-UFO-CVE-2026-73296-001": "ufo_mobile_mcp: a microsoft/UFO reference unpinned or below 3.0.8 (beside code checks)",
    "AAK-MCPCALC-CVE-2026-44717-PIN-001": "supply_chain: mcp-calculate-server below 0.1.1",
    "AAK-MCPFRAME-001": "transport_limits: mcp-framework below 0.2.22 (beside a body-size code check)",
    "AAK-NEO4J-001": "neo4j_cve: mcp-neo4j-cypher below 0.6.0",
    "AAK-NEXT-AI-DRAW-001": "transport_limits: next-ai-draw-io below 0.4.15",
    "AAK-RUNTIME-ADV-001": "runtime_advisories: a declared Node.js, PHP or Python release below the fix on its line",
    "AAK-RUNTIME-ADV-002": "runtime_advisories: a runtime named by a floating tag on a line an advisory fixed",
    "AAK-RUNTIME-ADV-003": "runtime_advisories: a locked or pinned library bundling an affected codec below its fix",
    "AAK-RUNTIME-ADV-004": "runtime_advisories: a declared uv or pnpm release below its fix",
    "AAK-SK-INMEMORY-VECTORSTORE-FILTER-CVE-2026-26030-PIN-001": "supply_chain: semantic-kernel below 1.39.4",
    "AAK-SSRF-TOCTOU-001": "ssrf_toctou: langchain-openai below its fix (beside a code check)",
}

#: Rules outside the tables that cite a CVE and speak of versions, but need more than one.
DETECTION_DESPITE_VERSION_WORDS: dict[str, str] = {
    "AAK-AGENT-SERVER-NOAUTH-001": "the OpenHands release only sets the severity; the finding needs a server started without a key",
    "AAK-CLAUDE-WIN-001": "reads where managed-settings.json sits and whether setup grants ACLs, not a version",
    "AAK-MCP-004": "the VS Code version names which file a client reads, not an affected range",
    "AAK-MCP-CODEEXEC-SANDBOX-001": "the prefab-ui range gates a GenerativeUI registration in code",
    "AAK-MCP-STDIO-LAUNCHER-INJECT-001": "the VS Code version names which file a client reads, not an affected range",
    "AAK-TRANSPORT-001": "the VS Code version names which file a client reads, not an affected range",
}


def table_pin_rule_ids() -> frozenset[str]:
    """Every rule id a pin-table row emits, read from the four tables."""
    from agent_audit_kit.scanners import container_image_pins, jvm_mcp_sdk_pins, mcp_cve_pins_2026_07

    # The four tables hold different row types; each has a `rule_id`.
    rows: tuple[Any, ...] = (
        *mcp_cve_pins_2026_07._PINS,
        *mcp_cve_pins_2026_07._REPO_PINS,
        *container_image_pins._PINS,
        *jvm_mcp_sdk_pins._PINS,
    )
    return frozenset(row.rule_id for row in rows)


def pin_rule_ids() -> frozenset[str]:
    """The version pins: the tables' rules and `HAND_CODED_PINS`."""
    return table_pin_rule_ids() | frozenset(HAND_CODED_PINS)


def rule_split() -> tuple[int, int]:
    """(detection rules, version pins) over the live registry; they sum to its size."""
    from agent_audit_kit.rules.builtin import RULES

    pins = pin_rule_ids() & frozenset(RULES)
    return len(RULES) - len(pins), len(pins)


__all__ = [
    "DETECTION_DESPITE_VERSION_WORDS",
    "HAND_CODED_PINS",
    "pin_rule_ids",
    "rule_split",
    "table_pin_rule_ids",
]

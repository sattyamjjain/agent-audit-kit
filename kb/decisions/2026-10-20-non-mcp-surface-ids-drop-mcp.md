---
date: 2026-10-20
decided_by: Claude (session lead), under Sattyam's daily work order
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: Langchain-Chatchat CVE-2026-75128 disposition, 20 Oct 2026; followed for AgentScope (12 Nov) and Langflow/AutoGPT (3 Dec)
---
A rule id carries an `MCP` segment only when the flaw is on the MCP surface. A flaw in a product's own
agent tool or endpoint gets `AAK-<PRODUCT>-...`: `AAK-CHATCHAT-CVE-2026-75128-001`,
`AAK-AGENTSCOPE-...` for its Bash tool, `AAK-LANGFLOW-CVE-2026-127066-001` for its agent-to-agent
endpoint.

Known exception: on 2 Dec the aiui pin was renamed to `AAK-MCP-AIUI-...` because pin-table rows carry
that prefix even for products with no MCP server (litellm, praisonai). Which convention wins for such
pins is an open question.

Why: the id is read as a claim about the surface. An `MCP` id on a non-MCP flaw tells a user the MCP
server is the way in, and inflates MCP coverage counts.

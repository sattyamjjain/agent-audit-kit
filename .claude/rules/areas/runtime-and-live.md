---
paths:
  - "agent_audit_kit/proxy/**"
  - "agent_audit_kit/live/**"
  - "agent_audit_kit/mcp_wire/**"
  - "agent_audit_kit/llm_scan.py"
  - "agent_audit_kit/pq_probe.py"
  - "agent_audit_kit/sessions/**"
  - "agent_audit_kit/commands/proxy.py"
  - "agent_audit_kit/vet.py"
---
# Runtime and live checks: read before changing
- Every network use is opt-in, has a row in `scripts/network_surfaces.py`, and is set from the command line or environment only, never from a scanned repo's `.agent-audit-kit.yml`.
- `--live` asks before each stdio server, default No. `--yes` works only with `--live` and prints each command line before it starts; with no terminal and no `--yes`, nothing starts.
- `--live` sends only `ALLOWED_METHODS` (discovery, handshake, the three list calls). Never `tools/call`, `resources/read` or `prompts/get`, and never the config's literal headers.
- `--live` keeps refusing: feed-listed launches, shells and metacharacters, sudo-style launchers, disabled servers, publisher manifests, metadata, link-local, multicast and unspecified addresses, private ranges without `--live-allow-private`, and TLS below 1.2.
- `aak proxy` forwards bytes unchanged and never blocks or rewrites. SSE streams as it arrives. The stdio proxy writes no pid file and opens no port.
- A tool the model did not analyze is AAK-LLM-002 and a server not listed is AAK-LIVE-002; neither may read as clean. The default `--llm-scan` model stays local.
- `aak vet` never runs the command, reads the network, imports `agent_audit_kit.live`, or applies suppressions.
- `mcp_wire/` stays standard-library only. A change to the shared poisoning check or to proxy inspection moves MCPTox: re-measure.
Full context: kb/areas/runtime-and-live.md

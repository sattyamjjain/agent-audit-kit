---
paths:
  - "benchmarks/**"
  - "research/**"
  - "agent_audit_kit/corpus/**"
  - "scripts/index_*.py"
---
# Benchmarks and research: read before changing
- Any change to a published State of MCP figure bumps the report version with a "What changed" table. Otherwise leave `results.json` alone.
- Never regenerate a published figure to make a check pass. A worker that sees a figure move stops and reports it.
- `report-check`, `fp-check` and `fp-instruction-check` need local data CI lacks: run them when a change can move them. NOT CHECKED and NOT COMPARED are not passes.
- Decision rules are written before any verdict and locked by hash. Never edit Sattyam's verdict files or an existing History row.
- Quote "declare no credential or recognised auth header for a remote server", never "no authentication". Quote precision with its interval. Never quote "424 of 424".
- Public studies name no server. Taint verdict samples commit counts and checksums only. Never commit the crawled configs or MCPTox data.
- The harnesses read `benchmarks/feed_snapshot/`, never the live bundled feeds.
Full context: kb/areas/benchmarks-and-research.md

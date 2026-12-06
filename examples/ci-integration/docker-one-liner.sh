#!/usr/bin/env bash
# AgentAuditKit — Docker One-Liner
#
# Scan any directory without installing Python or pip.
# The container runs as non-root for security.
#
# A scan exits 1 when it reports a CRITICAL finding (the default --fail-on
# critical). The report-only lines below pass --fail-on none, so no finding fails them.

# Basic scan (console output); exits 1 on a CRITICAL finding
docker run --rm -v "$(pwd)":/project ghcr.io/sattyamjjain/agent-audit-kit scan /project

# JSON output, report only
docker run --rm -v "$(pwd)":/project ghcr.io/sattyamjjain/agent-audit-kit scan /project --format json --fail-on none

# SARIF output (save to file), report only
docker run --rm -v "$(pwd)":/project ghcr.io/sattyamjjain/agent-audit-kit scan /project --format sarif --fail-on none > results.sarif

# With severity filter
docker run --rm -v "$(pwd)":/project ghcr.io/sattyamjjain/agent-audit-kit scan /project --severity medium --fail-on high

# Security score
docker run --rm -v "$(pwd)":/project ghcr.io/sattyamjjain/agent-audit-kit score /project

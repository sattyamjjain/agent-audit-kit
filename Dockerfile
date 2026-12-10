# Pin to specific digest for supply chain security
# Multi-arch index digest of python:3.13-slim (Python 3.13.18 on Debian trixie,
# images built 2026-11-24), read with `docker buildx imagetools inspect` and
# `crane digest`, which agree; `crane manifest python@<digest>` lists its platforms.
# The minor version is one the CI test matrix runs the full suite on, so the
# interpreter every Action user runs is a tested one (tests/test_python_versions.py
# holds the two together). From 0.6.33 to 0.6.39 the image ran Python 3.15, which
# no CI leg tested; .github/dependabot.yml now proposes only new 3.13 digests.
# .dockerignore keeps the build context to what `pip install .` and the Action
# bridge read, so `COPY . /app` no longer puts the tests and their fixtures in
# the image.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS base

LABEL maintainer="AgentAuditKit"
LABEL org.opencontainers.image.source="https://github.com/sattyamjjain/agent-audit-kit"
LABEL org.opencontainers.image.description="Security scanner for MCP-connected AI agent pipelines"
# The MCP Registry entry (integrations/mcp-registry/server.json) names this image; the
# registry checks the label to prove the image is the entry's.
LABEL io.modelcontextprotocol.server.name="io.github.sattyamjjain/agent-audit-kit"

# Debian security updates the pinned base predates. On 2026-12-08 the digest above
# was still the newest python:3.13-slim and carried OpenSSL 3.5.9-1~deb13u1 and
# zstd 1.5.7+dfsg-1, which Trivy reports for CVE-2026-124709 and CVE-2026-107494
# (fixed in 3.5.10-1~deb13u1) and CVE-2026-124851 (fixed in 1.5.7+dfsg-1+deb13u1).
# On 2026-12-09 it also carried glibc 2.41-12+deb13u5, which Trivy reports for
# CVE-2026-136270 (fixed in 2.41-12+deb13u6) on libc6 and libc-bin.
# `--only-upgrade` installs nothing new; drop this step once Dependabot moves the
# digest to an image that already carries all three.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade \
       libssl3t64 openssl openssl-provider-legacy libzstd1 libc6 libc-bin \
    && rm -rf /var/lib/apt/lists/*

COPY . /app
WORKDIR /app
# The image runs the CLI and installs nothing afterwards, so the build tools the
# base image ships (pip, setuptools, wheel, and the packages pip and setuptools
# vendor) leave once the package is in: Trivy reported CVE-2026-24049 (wheel)
# and CVE-2026-23949 (setuptools' jaraco.context) on them after the Debian CVEs
# were cleared, and upgrading pip instead brought its vendored msgpack and
# urllib3 into the report.
# The `taint` extra (tree-sitter and its TypeScript, Java, Kotlin, C#, Go,
# Rust, Ruby and PHP grammars, all prebuilt wheels) is installed so the image,
# and the Action built from it, trace data flow in those languages' tool
# handlers instead of pattern-matching their sinks. The TypeScript grammar
# added 6.6 MB to the 248.6 MB image; the Java, Kotlin and C# grammars add
# 12.0 MB installed (C# 7.5, Kotlin 3.9, Java 0.6), and the image measured
# 270.8 MB with them (2026-12-06). The Go and Rust grammars add 1.9 MB
# installed (Rust 1.4, Go 0.5): the image measured 274.2 MB against 271.8 MB
# without them, both built the same day (2026-12-06). The Ruby and PHP
# grammars add 5.1 MB installed (PHP 2.7, Ruby 2.4): the image measured
# 281.1 MB against 274.7 MB without them, both built the same day (2026-12-06,
# arm64).
# Every file pip fetches here is one requirements/image.txt names by hash (the
# runtime dependencies and the taint extra); the package goes in as the wheel
# built from /app, with --no-deps. The one download no hash names is hatchling,
# which pip fetches to build that wheel and which the image does not keep.
RUN pip install --no-cache-dir --require-hashes -r requirements/image.txt \
    && pip wheel --no-cache-dir --no-deps --wheel-dir /tmp/aak-wheel . \
    && pip install --no-cache-dir --no-deps /tmp/aak-wheel/*.whl \
    && rm -r -f /tmp/aak-wheel \
    && pip uninstall -y pip setuptools wheel

# The GitHub Action bridge. action.yml selects it with `runs.entrypoint`; it
# reads its positional arguments as the Action's inputs ($1 path, $2 severity).
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# NOTE: We deliberately run the container as root. Docker GitHub
# Actions mount /github/workspace (the runner's checkout) into the
# container, owned by the runner's UID; a non-root container user
# cannot write the SARIF output back. v0.3.6 shipped with
# `USER scanner` and was unwriteable in CI for any consumer — see
# self-scan workflow logs from PR #71. Container isolation, not
# in-container UID, is the load-bearing security boundary here.

# Everyone except the Action gets the CLI: `docker run IMAGE scan /project`.
# Through 0.6.9 this was the bridge, which read `scan` as the path and
# `/project` as the severity, so every documented one-liner exited 2.
ENTRYPOINT ["agent-audit-kit"]

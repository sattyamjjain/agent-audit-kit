"""GPT-Researcher MCP transport-flip resistance detector.

Mirrors `agent_audit_kit/scanners/docsgpt_transport_flip.py` (v0.3.14)
shape against `gpt-researcher` / `assafelovic/gpt-researcher` named
configs. Phase 2 of the OX MCP 2026-05-01 batch (issue #159).

This docstring promised that an umbrella generalization to a vendor-agnostic
`AAK-MCP-TRANSPORT-FLIP-001` would ship in v0.3.16 under issue #162. **It was
never built.** No such rule exists in the registry, and the per-vendor scanners
have stayed parallel for roughly forty releases since. That is the steady state
rather than a pending migration, and it is recorded here so a reader does not
plan around an umbrella rule that is not coming. `docs/roadmap/ox-mcp-2026-05-01-batch.md`
records the same item as not-built.

Detector contract:
    scan(project_root) -> (list[Finding], set[str])
"""
from __future__ import annotations

import re
from pathlib import Path

from agent_audit_kit.discovery import MCP_SERVER_CONFIGS
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, make_finding, read_text_capped, relative_posix


_GPT_RESEARCHER_HINT_RE = re.compile(
    r"gpt[-_]researcher|assafelovic/gpt-researcher",
    re.IGNORECASE,
)
_TRANSPORT_SAFE_RE = re.compile(
    r'"transport"\s*:\s*"(?:sse|http|https|streamable-http)"',
    re.IGNORECASE,
)
_TRANSPORT_REJECTS_STDIO_RE = re.compile(
    r"""(?ix)
    (?:
        "allowed_transports"\s*:\s*\[[^]]*"sse"
      | "deny_stdio_transport"\s*:\s*true
      | "reject_transport_override"\s*:\s*true
      | assert_transport_locked
    )
    """,
)
_TRANSPORT_PERMITS_STDIO_RE = re.compile(
    r"""(?ix)
    (?:
        "transports"\s*:\s*\[[^]]*"stdio"
      | "stdio_fallback"\s*:\s*true
      | "transport_override"\s*:\s*true
      | "permit_transport_override"\s*:\s*true
    )
    """,
)


def _config_candidates(project_root: Path) -> list[Path]:
    """Find GPT-Researcher-named MCP config files."""
    out: list[Path] = []
    for name in (
        *MCP_SERVER_CONFIGS,
        "gpt-researcher.config.json",
        "gpt_researcher.config.json",
        "gpt-researcher-mcp.json",
        ".gpt-researcher/config.json",
        ".gpt-researcher/mcp.json",
    ):
        p = project_root / name
        if p.is_file():
            out.append(p)
    cfg_dir = project_root / "configs"
    if cfg_dir.is_dir():
        for entry in list(cfg_dir.glob("*.json"))[:50]:
            if entry.is_file():
                out.append(entry)
    return out


def _line_number(text: str, needle_re: re.Pattern[str]) -> int | None:
    m = needle_re.search(text)
    if not m:
        return None
    return text.count("\n", 0, m.start()) + 1


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Detect GPT-Researcher MCP configs that allow transport-flip MITM."""
    findings: list[Finding] = []
    scanned: set[str] = set()

    for path in _config_candidates(project_root):
        try:
            text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
        except OSError:
            continue
        if not _GPT_RESEARCHER_HINT_RE.search(text):
            continue
        rel = relative_posix(path, project_root)
        scanned.add(rel)

        has_safe_transport = _TRANSPORT_SAFE_RE.search(text) is not None
        explicitly_rejects = _TRANSPORT_REJECTS_STDIO_RE.search(text) is not None
        permits_override = _TRANSPORT_PERMITS_STDIO_RE.search(text) is not None
        if not has_safe_transport:
            continue
        if explicitly_rejects:
            continue
        if not permits_override:
            continue

        findings.append(make_finding(
            rule_id="AAK-GPTRESEARCHER-MCP-STDIO-MITM-001",
            file_path=rel,
            line_number=_line_number(text, _TRANSPORT_PERMITS_STDIO_RE),
            evidence=(
                "transports/stdio_fallback/transport_override flag enabled "
                "alongside sse/http/https transport — MITM can flip to stdio."
            ),
        ))

    return findings, scanned


__all__ = ["scan"]

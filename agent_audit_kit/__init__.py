"""AgentAuditKit — Security scanner for MCP-connected AI agent pipelines.

The public Python API is the names in ``__all__`` (docs/reference/python-api.md
states what stays stable). ``run_scan`` and the formatters are imported on first
use, so ``from agent_audit_kit import __version__``, which dozens of modules run,
does not load the engine and every scanner.
"""
from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

__version__ = "0.7.14"
RULE_COUNT = 843
# RULE_COUNT split as agent_audit_kit/rules/pins.py defines it: rules that fire on
# code, configuration or layout, and per-CVE version pins. Both written by
# scripts/sync_rule_count.py; tests/test_rule_split.py holds them to the registry.
DETECTION_RULE_COUNT = 427
PIN_RULE_COUNT = 416
SCANNER_COUNT = 156
# Distinct public MCP server configs in the State-of-MCP-2026 corpus, measured from
# research/state-of-mcp-2026/results.json (distinct_configs_scanned), fetched
# 2026-07-26. Published in REPORT.md/PREVALENCE.md/etc.; guarded by
# tests/test_corpus_n_single_source.py so a corpus refresh can't leave a stale
# number behind (as RULE_COUNT once did on the GitHub repo description).
CORPUS_N = 2303

__all__ = [
    "__version__",
    "RULE_COUNT",
    "SCANNER_COUNT",
    "CORPUS_N",
    "run_scan",
    "ScanResult",
    "Finding",
    "Severity",
    "Category",
    "format_json",
    "format_sarif",
]

if TYPE_CHECKING:
    from agent_audit_kit.engine import run_scan
    from agent_audit_kit.models import Category, Finding, ScanResult, Severity
    from agent_audit_kit.output.json_report import format_results as format_json
    from agent_audit_kit.output.sarif import format_results as format_sarif

# Name -> (module, attribute) for the names PEP 562's `__getattr__` imports on
# first access. tests/test_public_api.py checks that every one resolves and
# that importing the package loads none of these modules.
_LAZY: dict[str, tuple[str, str]] = {
    "run_scan": ("agent_audit_kit.engine", "run_scan"),
    "ScanResult": ("agent_audit_kit.models", "ScanResult"),
    "Finding": ("agent_audit_kit.models", "Finding"),
    "Severity": ("agent_audit_kit.models", "Severity"),
    "Category": ("agent_audit_kit.models", "Category"),
    "format_json": ("agent_audit_kit.output.json_report", "format_results"),
    "format_sarif": ("agent_audit_kit.output.sarif", "format_results"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(target[0]), target[1])
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY))

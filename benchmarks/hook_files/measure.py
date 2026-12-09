#!/usr/bin/env python3
"""Find each client's hook files under some directories and count what the hook rules report.

Offline: it reads only the directories it is given. Every directory below a root,
the root included, is taken as a project root, so a client's hook file is found
wherever a checked-out project would hold it, and so is a Codex plugin's or Gemini
CLI extension's `hooks/hooks.json`. It prints JSON: per dialect, the files found,
their handlers and the HIGH and CRITICAL findings by rule, and with `--findings`
each such finding's file, rule, line, dialect, severity and a SHA-256 of its evidence,
which `sample.py` turns into the blind sheet. It never prints a file's contents.

Usage:
    PYTHONPATH=. python benchmarks/hook_files/measure.py ROOT [ROOT ...] [--findings]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from pathlib import Path

from agent_audit_kit.models import Severity
from agent_audit_kit.scanners import _hook_dialects, hook_injection
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    iter_hook_handlers,
    kept_dirs,
    loads_json,
    read_text_capped,
)

GATING = (Severity.CRITICAL, Severity.HIGH)


def _plugin_hooks(directory: Path, root: Path) -> list[tuple[str, str, object]]:
    """`(path, text, hooks)` for a `hooks/hooks.json` at a Codex or Gemini CLI plugin root."""
    hooks_file = directory / "hooks" / "hooks.json"
    if not hooks_file.is_file() or not hook_injection._plugin_clients(directory, root) - {"claude-code"}:
        return []
    try:
        text = read_text_capped(hooks_file, CONFIG_MAX_BYTES, errors="replace")
        data = loads_json(text, hooks_file)
    except (OSError, ValueError):
        return []
    hooks = data.get("hooks") if isinstance(data, dict) else None
    return [(hooks_file.relative_to(root).as_posix(), text, hooks)] if hooks else []


def measure(roots: list[Path]) -> dict[str, object]:
    files: Counter[str] = Counter()
    handlers: Counter[str] = Counter()
    gating: dict[str, Counter[str]] = {}
    hits: list[dict[str, object]] = []
    directories = 0
    for root in roots:
        for dirpath, dirnames, _filenames in os.walk(root):
            dirnames[:] = kept_dirs(dirpath, dirnames, root)
            directory = Path(dirpath)
            directories += 1
            found = [
                (hook_file.dialect, hook_file.display, hook_injection._script_findings(hook_file)
                 if hook_file.dialect == "cline-hook-script" else hook_injection._handler_findings(
                     hook_file.display, hook_file.text, hook_file.handlers, hook_file.dialect),
                 len(hook_file.handlers))
                for hook_file in _hook_dialects.project_files(directory)
            ]
            for rel, text, hooks in _plugin_hooks(directory, root):
                found.append(("plugin-hooks (Codex, Gemini CLI)", rel,
                              hook_injection._scan_hooks(rel, text, hooks, "claude-plugin-hooks"),
                              sum(1 for _ in iter_hook_handlers(hooks))))
            for dialect, display, findings, count in found:
                files[dialect] += 1
                handlers[dialect] += count
                for finding in findings:
                    if finding.severity in GATING:
                        gating.setdefault(dialect, Counter())[finding.rule_id] += 1
                        hits.append({"file": (directory / display).relative_to(root).as_posix(),
                                     "root": str(root), "rule": finding.rule_id, "line": finding.line_number,
                                     "dialect": dialect, "severity": finding.severity.value,
                                     "evidence_sha256": hashlib.sha256(
                                         (finding.evidence or "").strip().encode("utf-8")).hexdigest()})
    return {
        "roots": [str(r) for r in roots],
        "directories": directories,
        "files": dict(sorted(files.items())),
        "handlers": dict(sorted(handlers.items())),
        "high_critical": {d: dict(sorted(c.items())) for d, c in sorted(gating.items())},
        "findings": hits,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("roots", nargs="+", type=Path)
    parser.add_argument("--findings", action="store_true", help="list each HIGH or CRITICAL finding")
    args = parser.parse_args(argv)
    result = measure([root.resolve() for root in args.roots])
    if not args.findings:
        result.pop("findings")
    json.dump(result, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

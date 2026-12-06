#!/usr/bin/env python3
"""Count what the settings-helper and auto-approve rules report on settings files on disk.

Offline: it reads only what it is given. Every directory below each ROOT, the root
included, is scanned as a project root by `settings_helpers` and `agent_permissions`
(each reads its files at fixed places, so a directory costs no walk of its own).
A `--flat-claude DIR` holds settings files saved one per repository under any name
(`owner__repo.json`, as a code-search fetch saves them); each is scanned as that
repository's `.claude/settings.json`, and `--flat-vscode DIR` as its
`.vscode/settings.json`. It prints JSON: the files read, how many carry each key the
rules read, and the findings by rule and severity; with `--findings`, each HIGH or
CRITICAL finding's file, rule and line for a blind adjudication sheet. It never
prints a file's contents.

Usage:
    PYTHONPATH=. python benchmarks/settings_helpers/measure.py [ROOT ...] \
        [--flat-claude DIR] [--flat-vscode DIR] [--findings]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path

from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners import agent_permissions, settings_helpers
from agent_audit_kit.scanners._helpers import kept_dirs

GATING = (Severity.CRITICAL, Severity.HIGH)
#: The keys whose presence is counted (as a quoted JSON key anywhere in a file read).
KEYS = (
    "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper",
    "statusLine", "fileSuggestion", "processWrapper", "sshHostCommands", "extraKnownMarketplaces",
    "additionalMarketplaces", "enabledPlugins", "chat.tools.global.autoApprove", "chat.tools.autoApprove",
    "chat.defaultConfiguration", "chat.permissions.default", "chat.tools.terminal.autoApprove",
    "chat.tools.edits.autoApprove", "chat.tools.urls.autoApprove",
)


def _scan(directory: Path) -> tuple[set[str], list[Finding]]:
    files: set[str] = set()
    findings: list[Finding] = []
    for module in (settings_helpers, agent_permissions):
        found, read = module.scan(directory)
        files |= read
        findings.extend(found)
    return files, findings


def _keys(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [key for key in KEYS if f'"{key}"' in text]


class _Tally:
    def __init__(self) -> None:
        self.files = 0
        self.keys: Counter[str] = Counter()
        self.rules: Counter[str] = Counter()
        self.hits: list[dict[str, object]] = []

    def add(self, label: str, directory: Path, files: set[str], findings: list[Finding]) -> None:
        self.files += len(files)
        for rel in sorted(files):
            self.keys.update(_keys(directory / rel))
        for finding in findings:
            self.rules[f"{finding.rule_id} {finding.severity.value}"] += 1
            if finding.severity in GATING:
                self.hits.append({"file": label or finding.file_path, "rule": finding.rule_id,
                                  "line": finding.line_number})


def measure(roots: list[Path], flat_claude: list[Path], flat_vscode: list[Path]) -> dict[str, object]:
    tally = _Tally()
    directories = 0
    for root in roots:
        for dirpath, dirnames, _filenames in os.walk(root):
            dirnames[:] = kept_dirs(dirpath, dirnames, root)
            directories += 1
            files, findings = _scan(Path(dirpath))
            if files:
                tally.add((Path(dirpath).relative_to(root)).as_posix(), Path(dirpath), files, findings)
    scratch = Path(tempfile.mkdtemp(prefix="aak-settings-measure-"))
    try:
        for where, sources in ((".claude/settings.json", flat_claude), (".vscode/settings.json", flat_vscode)):
            for source in sources:
                for path in sorted(source.glob("*.json")):
                    project = scratch / path.stem
                    (project / where).parent.mkdir(parents=True)
                    shutil.copyfile(path, project / where)
                    files, findings = _scan(project)
                    tally.add(f"{path.name} as {where}", project, files, findings)
                    shutil.rmtree(project)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return {
        "roots": [str(r) for r in roots],
        "flat_claude": [str(p) for p in flat_claude],
        "flat_vscode": [str(p) for p in flat_vscode],
        "directories": directories,
        "files_read": tally.files,
        "files_with_key": dict(sorted(tally.keys.items())),
        "findings": dict(sorted(tally.rules.items())),
        "high_critical": tally.hits,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("roots", nargs="*", type=Path)
    parser.add_argument("--flat-claude", action="append", type=Path, default=[])
    parser.add_argument("--flat-vscode", action="append", type=Path, default=[])
    parser.add_argument("--findings", action="store_true", help="list each HIGH or CRITICAL finding")
    args = parser.parse_args(argv)
    result = measure([r.resolve() for r in args.roots], args.flat_claude, args.flat_vscode)
    if not args.findings:
        result.pop("high_critical")
    json.dump(result, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""The held data-flow arms: the code-search sample, its pins and the blind sheet.

The method on this directory's RESULTS.md: tool-handler files in each language whose
rules `rules/gating.HELD` holds as `UNMEASURED_CODE_FLOW` (Go, Java, Kotlin, C#,
Ruby, PHP, Swift), found by GitHub code search for the handler shapes the arms read,
frozen by repository, commit and SHA-256, and every finding of a held rule a row of
the blind sheet, up to `SHEET_CAP` per language and a seeded uniform sample beyond.
The search, selection, pins, cache, sheet and import are
`benchmarks/code_search_sample.py`; this file says what is searched for, which files
are kept and how a repository is scanned (`engine.run_scan` with only the language's
scanner module, against the pinned feeds, so the findings are the ones `aak scan`
reports, stand-down passes included).

Code nobody wrote for a test: a file under a test, spec or fixture folder, a file
named as a test, a file under a folder the scanner skips (`vendor/`, `bin/`,
`Pods/`, ...) and any copy of this repository are left out (`keep`).

A finding here may be a vulnerability in someone else's server, so the sample is
private (`private_entries`): `sample.json` and `verdicts.json` name no repository, path
or line, only counts, a digest of the entries and opaque finding ids, and the entries
and notes stay in the user cache beside the pinned files, as the disclosure ledger
(`benchmarks/disclosure_ledger.json`) requires.

    python benchmarks/taint_polyglot/sample.py draw            # network: search, select, pin
    python benchmarks/taint_polyglot/sample.py fetch           # network: fill the cache from manifest.json
    python benchmarks/taint_polyglot/sample.py scan --write    # offline: sample.json, entries to the cache
    python benchmarks/taint_polyglot/sample.py blind-sheet /outside/taint-arms-blind-sheet.csv
    python benchmarks/taint_polyglot/sample.py import-verdicts /outside/sheet.csv --rater NAME
    python benchmarks/taint_polyglot/sample.py tally
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent_audit_kit.rules.gating import HELD, UNMEASURED_CODE_FLOW  # noqa: E402
from agent_audit_kit.scanners._helpers import SKIP_DIRS  # noqa: E402

from benchmarks import code_search_sample as css  # noqa: E402

#: Each held arm: its file suffixes and the scanner module that reads them.
ARMS: dict[str, tuple[tuple[str, ...], str]] = {
    "go": ((".go",), "go_taint"),
    "java": ((".java",), "jvm_taint"),
    "kotlin": ((".kt", ".kts"), "jvm_taint"),
    "csharp": ((".cs",), "csharp_taint"),
    "ruby": ((".rb",), "ruby_php_swift_sinks"),
    "php": ((".php",), "ruby_php_swift_sinks"),
    "swift": ((".swift",), "ruby_php_swift_sinks"),
}
GROUPS: tuple[str, ...] = tuple(ARMS)
#: The rules this sample measures: every rule held until this page publishes its number.
HELD_RULES = frozenset(r for r, hold in HELD.items() if hold is UNMEASURED_CODE_FLOW)
SEED = "aak-taint-polyglot/2026-12-09"
PER_ARM = 2000
PER_REPO = 5
SHEET_CAP = 200
#: Folders the language scanners skip besides `SKIP_DIRS` (what dotnet, SwiftPM, CocoaPods,
#: Carthage, Xcode and Bundler write).
_TOOL_DIRS = frozenset({"bin", "obj", ".build", "Pods", "Carthage", "DerivedData", ".bundle"})
_TEST_DIRS = frozenset({"test", "tests", "testing", "spec", "specs", "__tests__", "testdata", "fixtures",
                        "fixture", "mocks", "androidtest", "unittests", "integrationtests"})
_TEST_NAME = re.compile(
    r"(?:Tests?|IT|Spec)\.(?:java|kt|kts|cs|php|swift)$|_test\.go$|_(?:spec|test)\.rb$|^test_.*\.rb$"
)

QUERIES: list[tuple[str, str, int]] = [
    ("go", '"github.com/mark3labs/mcp-go/server" AddTool language:Go', 5),
    ("go", '"github.com/modelcontextprotocol/go-sdk/mcp" AddTool language:Go', 5),
    ("java", '"org.springframework.ai.tool.annotation.Tool" language:Java', 4),
    ("java", '"dev.langchain4j.agent.tool.Tool" language:Java', 3),
    ("java", "McpTool language:Java", 3),
    ("java", "SyncToolSpecification language:Java", 2),
    ("kotlin", 'addTool "io.modelcontextprotocol.kotlin.sdk" language:Kotlin', 3),
    ("kotlin", '"org.springframework.ai.tool.annotation.Tool" language:Kotlin', 2),
    ("kotlin", '"dev.langchain4j.agent.tool.Tool" language:Kotlin', 2),
    ("csharp", "McpServerTool language:C#", 5),
    ("csharp", "KernelFunction language:C#", 3),
    ("csharp", "WithCallToolHandler language:C#", 1),
    ("ruby", '"MCP::Tool" language:Ruby', 3),
    ("ruby", '"FastMcp::Tool" language:Ruby', 2),
    ("ruby", "define_tool language:Ruby", 2),
    ("ruby", '"ActionTool::Base" language:Ruby', 1),
    ("php", "McpTool language:PHP", 3),
    ("php", "addTool mcp language:PHP", 3),
    ("php", '"Laravel\\Mcp" language:PHP', 3),
    ("swift", "withMethodHandler CallTool language:Swift", 3),
]
METHOD = (
    "GitHub code search (REST, best match, forks excluded) for each handler shape in `queries`, "
    "the first `pages` pages of 100. A hit is kept when its suffix is its arm's, and it is not "
    "under a test, spec or fixture folder, not named as a test, not under a folder the scanner "
    "skips and not in a copy of agent-audit-kit; then deduplicated by blob SHA, at most per_repo "
    "files of a repository in an arm, each cut in seed order; each file fetched at the hit's "
    "commit and refused unless its git blob SHA is the hit's. Each file is scanned in its "
    "repository's place, alone with the other sampled files of that repository and arm."
)


def keep(hit: css.Hit) -> bool:
    """A handler-language file of the hit's arm, in code nobody wrote for a test."""
    parts = PurePosixPath(hit.path).parts
    folders = parts[:-1]
    if hit.repo.split("/")[-1].lower() == "agent-audit-kit":
        return False
    if not parts[-1].endswith(ARMS[hit.group][0]):
        return False
    if any(p in SKIP_DIRS or p in _TOOL_DIRS for p in folders):
        return False
    if any(p.lower() in _TEST_DIRS or p.lower().endswith((".tests", ".test", ".specs")) for p in folders):
        return False
    return _TEST_NAME.search(parts[-1]) is None


def scan(project: Path, group: str) -> list[dict[str, Any]]:
    """Every finding of the arm's scanner on one repository's staged files, as `aak scan` reports it."""
    from agent_audit_kit.engine import run_scan

    result = run_scan(project, only_modules=frozenset({ARMS[group][1]}))
    return [{"path": f.file_path, "line": f.line_number, "rule_id": f.rule_id, "severity": f.severity.value,
             "evidence_sha256": hashlib.sha256((f.evidence or "").strip().encode("utf-8")).hexdigest()}
            for f in result.findings]


SPEC = css.Sample(
    name="taint-polyglot", here=_HERE, groups=GROUPS, queries=QUERIES, keep=keep, scan=scan,
    on_sheet=lambda f: f["rule_id"] in HELD_RULES,
    decision_heading=re.compile(r"^## Decision rule \(pre-registered\)"),
    method=METHOD, seed=SEED, per_group={}, default_cap=PER_ARM, per_repo=PER_REPO, sheet_cap=SHEET_CAP,
    byte_cap=1_000_000, private_entries=True,
)


if __name__ == "__main__":
    raise SystemExit(css.main(SPEC))

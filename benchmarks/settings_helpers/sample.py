#!/usr/bin/env python3
"""AAK-SETTINGS-HELPER-002: the code-search sample, its pins and the blind sheet.

The plan on this directory's RESULTS.md: up to 200 `.claude/settings.json` files
that set a helper key the rule reads, and up to 100 `.vscode/settings.json` files
that set a `chat.tools` key, every AAK-SETTINGS-HELPER-002 finding a row of the
blind sheet, and every AAK-PERM-AUTOAPPROVE-001 finding beside it (the decision
rule reports it next to the number). The search, selection, pins, cache, sheet and
import are `benchmarks/code_search_sample.py`; this file says what is searched for,
which files are kept and how a repository is scanned (`measure._scan`:
`settings_helpers` and `agent_permissions`, as `aak scan` runs them on a project).

Code search matches a key loosely (`chat.tools` is searched as two words), so each
fetched file is kept only when it holds a key the sample means (`content_keep`), and
the cap is taken over the files that do.

No Copilot or Codex settings file is sampled: in a repository's
`.github/copilot/settings.json` Copilot does not load `statusLine`, and in its
`.codex/config.toml` Codex ignores `notify`, `model_providers.*.auth` and
`otel.headers_helper` (`surfaces.KEY_LOADED`, loaded `no`), so a project scan reports
none of them and such a file cannot carry an AAK-SETTINGS-HELPER-002 finding.

    python benchmarks/settings_helpers/sample.py draw            # network: search, select, pin
    python benchmarks/settings_helpers/sample.py fetch           # network: fill the cache from manifest.json
    python benchmarks/settings_helpers/sample.py scan --write    # offline: sample.json
    python benchmarks/settings_helpers/sample.py blind-sheet /outside/helper-002-blind-sheet.csv
    python benchmarks/settings_helpers/sample.py import-verdicts /outside/sheet.csv --rater NAME
    python benchmarks/settings_helpers/sample.py tally
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks import code_search_sample as css  # noqa: E402
from benchmarks.settings_helpers import measure  # noqa: E402

GROUPS: tuple[str, ...] = ("claude-settings", "vscode-settings")
#: The one file each group means, at the repository root.
PATHS = {"claude-settings": ".claude/settings.json", "vscode-settings": ".vscode/settings.json"}
CAPS = {"claude-settings": 200, "vscode-settings": 100}
SEED = "aak-settings-helpers/2026-12-09"
#: The Claude Code keys whose command AAK-SETTINGS-HELPER-002 judges in a project's settings.
HELPER_KEYS = ("statusLine", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh",
               "otelHeadersHelper", "fileSuggestion")
#: The rules whose findings go to the sheet: the held rule, and the one reported beside it.
SHEET_RULES = frozenset({"AAK-SETTINGS-HELPER-002", "AAK-PERM-AUTOAPPROVE-001"})

QUERIES: list[tuple[str, str, int]] = [
    *[("claude-settings", f"{key} filename:settings.json path:.claude", 2 if key == "statusLine" else 1)
      for key in HELPER_KEYS],
    ("vscode-settings", "chat.tools filename:settings.json path:.vscode", 3),
]
METHOD = (
    "GitHub code search (REST, best match, forks excluded) for each query in `queries`, the "
    "first `pages` pages of 100. A hit is kept when its path is the group's file at the "
    "repository root, deduplicated by blob SHA, one file a repository; every kept file is "
    "fetched at the hit's commit (refused unless its git blob SHA is the hit's), kept only "
    "when it holds a key the group means (a quoted helper key in a Claude Code file, a "
    "quoted `chat.tools.` key in a VS Code one), and the cap is then taken in seed order."
)


def keep(hit: css.Hit) -> bool:
    return hit.path == PATHS.get(hit.group)


def content_keep(group: str, text: str) -> bool:
    if group == "claude-settings":
        return any(f'"{key}"' in text for key in HELPER_KEYS)
    return '"chat.tools.' in text


def scan(project: Path, group: str) -> list[dict[str, Any]]:
    """Every finding `settings_helpers` and `agent_permissions` raise on one repository's file."""
    _files, findings = measure._scan(project)
    return [{"path": f.file_path, "line": f.line_number, "rule_id": f.rule_id, "severity": f.severity.value,
             "evidence_sha256": hashlib.sha256((f.evidence or "").strip().encode("utf-8")).hexdigest()}
            for f in findings]


SPEC = css.Sample(
    name="settings-helpers", here=_HERE, groups=GROUPS, queries=QUERIES, keep=keep, scan=scan,
    on_sheet=lambda f: f["rule_id"] in SHEET_RULES,
    decision_heading=re.compile(r"^## Decision rule \(pre-registered\)"),
    method=METHOD, seed=SEED, per_group=CAPS, default_cap=0, per_repo=1, content_keep=content_keep,
)


if __name__ == "__main__":
    raise SystemExit(css.main(SPEC))

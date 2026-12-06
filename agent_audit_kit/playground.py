"""Scan one pasted file and return the json-v1 report: the browser playground's entry point.

`docs/playground/` runs AgentAuditKit in the reader's browser, inside Pyodide, on
a file pasted into the page, and `playground.js` calls `run_snippet` with the
file name picked and the text pasted. Nothing leaves the browser: the page loads
Pyodide and this wheel, then scans in memory.

`run_snippet(filename, text)` returns what `aak scan DIR --format json-v1` prints
for a directory holding that one file and nothing else, as a dict:

- The text is written to `filename` inside a new temporary directory, which is
  scanned with every registered scanner and then deleted. The scan loads the
  registry strictly (`run_scan(strict_loading=True)`): a scanner that cannot be
  imported where this runs fails the call with `ScannerLoadError` instead of
  leaving its rules out of a report that looks complete.
- It reads only the feeds bundled with the package. For the call, the home
  directory (`HOME`, and `USERPROFILE` on Windows) points at an empty directory
  and `vuln_db`'s cache path with it, so a copy `aak update` wrote under
  `~/.agent-audit-kit/` is never read, and the report's `dataFeeds` names the
  bundled copy for each feed. Pyodide's home has none to begin with.
- It opens no connection: `AAK_FETCH_SERVER_CARD_URL`, the one environment
  variable that makes a scanner fetch (`scripts/network_surfaces.py`), is unset
  for the call.
- Suppressions run as in `aak scan` with no config file, so there is no waiver
  or baseline. None of the offered files has a comment syntax `aak-ignore` is
  read in (JSON, Markdown), so a directive in the text suppresses nothing and
  gets the CLI's notice saying so. Findings are listed from LOW up, the CLI's
  default floor, and INFO ones are counted in `summary`.

The environment is changed for the duration of the call and put back after it,
under a lock, so two threads calling it at once take turns. That is the
playground's single-threaded case; a long-running host that scans many projects
in threads should call `run_scan` itself.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any

from agent_audit_kit import vuln_db
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.output.json_report import format_results
from agent_audit_kit.sarif.fingerprints import LineCache
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, loads_json, loads_jsonc
from agent_audit_kit.suppression import apply_suppressions, load_suppression_settings

__all__ = ["MAX_SNIPPET_BYTES", "PLAYGROUND_FILENAMES", "parse_problem", "run_snippet"]

#: The file names the playground offers, in the order its picker lists them, and
#: the only ones `run_snippet` takes. Each is a file AAK reads at that path:
#: `tests/test_playground.py` scans the page's example for each one and expects a
#: finding, and checks the page's picker lists exactly these.
PLAYGROUND_FILENAMES: tuple[str, ...] = (
    ".mcp.json",
    ".vscode/mcp.json",
    ".claude/settings.json",
    ".cursor/hooks.json",
    "SKILL.md",
    "AGENTS.md",
)

#: The most text `run_snippet` takes, in UTF-8 bytes: the cap the scanners' config
#: readers apply (`_helpers.CONFIG_MAX_BYTES`), so a pasted file is never larger
#: than one the CLI would read.
MAX_SNIPPET_BYTES = CONFIG_MAX_BYTES

#: The JSON files the playground offers, each with the reader AAK's scanners parse it
#: with: Claude Code's settings strictly (`trust_boundary`, `hook_injection`), MCP
#: configs and Cursor's hooks as JSON with comments (`_mcp_dialects`, `_hook_dialects`).
_JSON_READERS: dict[str, Any] = {
    ".mcp.json": loads_jsonc,
    ".vscode/mcp.json": loads_jsonc,
    ".claude/settings.json": loads_json,
    ".cursor/hooks.json": loads_jsonc,
}

#: Variables unset for the call: each makes a scan open a connection.
_NETWORK_ENV: tuple[str, ...] = ("AAK_FETCH_SERVER_CARD_URL",)
#: Variables pointed at an empty directory for the call: where the feeds' caches live.
_HOME_ENV: tuple[str, ...] = ("HOME", "USERPROFILE")

_LOCK = threading.Lock()


@contextmanager
def _bundled_feeds_offline(home: Path) -> Iterator[None]:
    """Point the home directory at `home` and unset the network variables, then put both back."""
    saved = {name: os.environ.get(name) for name in (*_HOME_ENV, *_NETWORK_ENV)}
    cache_dir, cached_db = vuln_db.CACHE_DIR, vuln_db.CACHED_DB
    try:
        for name in _HOME_ENV:
            os.environ[name] = str(home)
        for name in _NETWORK_ENV:
            os.environ.pop(name, None)
        # Computed from the home directory when vuln_db was imported, so moved by hand.
        vuln_db.CACHE_DIR = home / ".agent-audit-kit"
        vuln_db.CACHED_DB = vuln_db.CACHE_DIR / cached_db.name
        yield
    finally:
        vuln_db.CACHE_DIR, vuln_db.CACHED_DB = cache_dir, cached_db
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def parse_problem(filename: str, text: str) -> dict[str, Any] | None:
    """Why the scanners could not parse `text` as `filename`, or None when they can.

    A JSON file that does not parse is skipped by every reader with no finding and
    no notice, so its report reads like a clean file. The page says so instead,
    from this answer: the line and column where parsing stopped and the parser's
    message. Markdown files always parse.

    Returns:
        ``{"line": int, "column": int, "message": str}``, or None.
    """
    reader = _JSON_READERS.get(filename)
    if reader is None:
        return None
    try:
        reader(text, None)
    except json.JSONDecodeError as exc:
        return {"line": exc.lineno, "column": exc.colno, "message": f"not valid JSON ({exc.msg})"}
    except RecursionError:
        return {"line": 1, "column": 1, "message": "nested too deep to parse"}
    return None


def run_snippet(filename: str, text: str) -> dict[str, Any]:
    """Scan `text` as the file `filename` and return the json-v1 report.

    Args:
        filename: One of `PLAYGROUND_FILENAMES`, a path relative to the project
            root written with forward slashes.
        text: The file's contents, at most `MAX_SNIPPET_BYTES` in UTF-8. Written
            as given, line endings included.

    Returns:
        The json-v1 report (`schema/scan-report-v1.schema.json`) as a dict; each
        finding's `filePath` is `filename`.

    Raises:
        ValueError: `filename` is not one the playground offers, or `text` is
            larger than `MAX_SNIPPET_BYTES`.
        ScannerLoadError: a registered scanner cannot be imported here.
    """
    if filename not in PLAYGROUND_FILENAMES:
        raise ValueError(f"the playground scans one of {', '.join(PLAYGROUND_FILENAMES)}, not {filename!r}")
    size = len(text.encode("utf-8"))
    if size > MAX_SNIPPET_BYTES:
        raise ValueError(f"the text is {size:,} bytes; the playground takes at most {MAX_SNIPPET_BYTES:,}")
    with _LOCK, tempfile.TemporaryDirectory(prefix="aak-playground-") as scratch:
        project = Path(scratch) / "project"
        home = Path(scratch) / "home"
        target = project.joinpath(*PurePosixPath(filename).parts)
        target.parent.mkdir(parents=True)
        home.mkdir()
        with open(target, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        with _bundled_feeds_offline(home):
            result = run_scan(project, strict_loading=True)
            settings = load_suppression_settings({}, project)
            lines = LineCache(project)
            apply_suppressions(result, project, settings, line_cache=lines)
            report = format_results(result, Severity.LOW, project_root=project, line_cache=lines)
    loaded: dict[str, Any] = json.loads(report)
    return loaded

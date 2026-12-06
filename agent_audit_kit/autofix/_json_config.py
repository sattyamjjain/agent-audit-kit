"""Reading and writing one value of a plain-JSON MCP config, for the launch-pin and
cleartext-URL recipes.

The config is read whole as the recipes read (a regular file inside the project,
never through a link), never through a capped reader: a read cut at a cap and
written back would drop the file's tail. A JSONC file (comments, trailing commas)
does not parse here and is left alone, since writing it back through `json.dumps`
would delete its comments.

A change is written as a swap of the one JSON string it replaces when that string
occurs once in the file, so the diff is the one line that changed; otherwise the
config is written back whole, indented by two, as the AAK-SECRET-007 recipe writes it.
"""

from __future__ import annotations

import json
import re
from typing import Any

from agent_audit_kit.autofix._recipe import FixRequest
from agent_audit_kit.fix import FixAction, _read_bytes, _write_fix, _write_json, _write_refusal

# The server an AAK-TRANSPORT-001, AAK-SUPPLY-001 or AAK-MCP-007 finding names, as its
# evidence opens: `Server '<name>' URL: ...` or `Server '<name>' arg: <spec> (...)`.
SERVER_RE = re.compile(r"Server '(?P<server>.*?)' (?P<kind>URL|arg): ")


def named_server(request: FixRequest) -> str | None:
    """The server the finding's evidence names, or None (no finding, or another shape)."""
    if request.finding is None:
        return None
    m = SERVER_RE.match(request.finding.evidence)
    return m.group("server") if m else None


def read_config(request: FixRequest) -> tuple[bytes, Any] | FixAction:
    """The config's bytes and parsed JSON, or the action that says why it was not read."""
    path, rule_id = request.path, request.rule_id
    refused = _write_refusal(path, request.project_root)
    if refused is not None:
        return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)
    try:
        raw = _read_bytes(path)
        return raw, json.loads(raw.decode("utf-8"))
    except OSError:
        return FixAction(rule_id, str(path), "Unable to read file", False)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return FixAction(
            rule_id, str(path),
            f"Left {path.name} as it is: it is not plain JSON (comments or another dialect), "
            "which this recipe does not rewrite; make the change by hand",
            False,
        )


def _tokens(value: str) -> list[bytes]:
    return list(dict.fromkeys(json.dumps(value, ensure_ascii=ascii).encode("utf-8") for ascii in (False, True)))


def write_config(request: FixRequest, raw: bytes, data: Any, swaps: list[tuple[str, str]]) -> str | None:
    """Write `data` (already changed by `swaps`, each (old string, new string)) back to
    the config: string swaps in the bytes when each old string occurs once and the
    result parses to `data`, else the whole config re-serialised. Returns None, or why
    the write was refused."""
    swapped = raw
    for old, new in swaps:
        hits = [token for token in _tokens(old) if swapped.count(token) == 1]
        if len(hits) != 1 or sum(swapped.count(token) for token in _tokens(old)) != 1:
            swapped = b""
            break
        swapped = swapped.replace(hits[0], json.dumps(new, ensure_ascii=False).encode("utf-8"))
    if swapped:
        try:
            if json.loads(swapped.decode("utf-8")) == data:
                return _write_fix(request.path, swapped, request.project_root, request.dry_run)
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
    return _write_json(request.path, data, request.project_root, dry_run=request.dry_run)

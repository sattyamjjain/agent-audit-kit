#!/usr/bin/env python3
"""Capture the JSON an assistant hands its hooks, for `tests/fixtures/gate_payloads/`.

Two modes:

- `capture_hook_payload.py --out DIR` is a hook command. Point a host's pre-tool or
  session-start hook at it; it writes each payload it gets on stdin to
  `DIR/<n>-<event>-<tool>.json`, prints nothing and exits 0 (no decision), so the
  host goes on as if no hook ran.
- `capture_hook_payload.py --anonymise FILE --host HOST --case CASE --project PATH`
  turns one captured payload into a fixture: the project directory becomes
  `/work/project`, the home directory `/home/user`, and session, turn and tool-use
  ids are zeroed. It writes `tests/fixtures/gate_payloads/HOST/CASE.json` and
  records the fixture as captured, with the client version given by
  `--client-version`, in `provenance.json` beside it. A host leaves
  `gate.hosts.UNVERIFIED` only once a captured fixture backs it.

Read the anonymised file before committing it: a payload carries whatever the
agent was editing.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures" / "gate_payloads"
_ZERO = "00000000-0000-0000-0000-000000000000"
_IDS = frozenset({"session_id", "sessionId", "turn_id", "turnId", "tool_use_id", "toolUseId", "generation_id",
                  "conversation_id", "prompt_id"})
_MAX_BYTES = 8 * 1024 * 1024


def capture(out: Path) -> int:
    raw = sys.stdin.buffer.read(_MAX_BYTES + 1)
    out.mkdir(parents=True, exist_ok=True)
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = {}
    event = str(doc.get("hook_event_name") or doc.get("hookEventName") or "event") if isinstance(doc, dict) else "event"
    tool = str(doc.get("tool_name") or doc.get("toolName") or "") if isinstance(doc, dict) else ""
    name = f"{time.time_ns()}-{event}-{tool or 'none'}.json".replace("/", "_")
    (out / name).write_bytes(raw[:_MAX_BYTES])
    return 0


def _scrub(value: Any, project: str, home: str) -> Any:
    if isinstance(value, dict):
        return {k: (_ZERO if k in _IDS and isinstance(v, str) else _scrub(v, project, home)) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v, project, home) for v in value]
    if isinstance(value, str):
        return value.replace(project, "/work/project").replace(home, "/home/user")
    return value


def anonymise(source: Path, host: str, case: str, project: Path, client_version: str) -> Path:
    doc = json.loads(source.read_text(encoding="utf-8"))
    real_project = str(project.resolve())
    home = str(Path.home())
    clean = _scrub(_scrub(doc, real_project, home), str(project), home)
    if isinstance(clean, dict) and isinstance(clean.get("transcript_path"), str):
        clean["transcript_path"] = "/home/user/.transcripts/" + _ZERO + ".jsonl"
    target = FIXTURES / host / f"{case}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(clean, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    ledger = FIXTURES / "provenance.json"
    entries = json.loads(ledger.read_text(encoding="utf-8")) if ledger.is_file() else {}
    entries[f"{host}/{case}"] = {"source": "captured", "client": client_version}
    ledger.write_text(json.dumps(dict(sorted(entries.items())), indent=2) + "\n", encoding="utf-8")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, help="capture mode: the directory each payload is written to")
    parser.add_argument("--anonymise", type=Path, help="a captured payload to turn into a fixture")
    parser.add_argument("--host")
    parser.add_argument("--case")
    parser.add_argument("--project", type=Path, help="the project directory the payload was captured in")
    parser.add_argument("--client-version", default="", help="the client and version that sent it")
    args = parser.parse_args(argv)
    if args.out:
        return capture(args.out)
    if not (args.anonymise and args.host and args.case and args.project):
        parser.error("--anonymise needs --host, --case and --project")
    print(anonymise(args.anonymise, args.host, args.case, args.project, args.client_version))
    return 0


if __name__ == "__main__":
    sys.exit(main())

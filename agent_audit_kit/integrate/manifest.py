"""`.agent-audit-kit/integrations.json`: what `aak integrate` wrote, so `--uninstall`
removes that and nothing else.

```json
{"schemaVersion": "integrations-v1",
 "entries": [{"host": "claude", "component": "mcp", "path": ".mcp.json", "kind": "json-key",
              "pointer": "/mcpServers/agent-audit-kit", "sha256": "..."}],
 "createdFiles": [".mcp.json"], "createdDirs": [".agent-audit-kit"]}
```

One entry per host, component and place written; two hosts that write the same
thing (the skills under `.agents/skills/`, the `AGENTS.md` pointer) each hold an
entry, and the content goes only when the last of them is removed. A block entry
also records `lead`, the separator written before it, and a JSON entry `made`, the
objects its insertion created above it (`/mcpServers` in a file that had none),
which go with it once nothing else is in them. `createdFiles` and
`createdDirs` name what did not exist before `aak integrate` wrote it: such a file
is deleted once nothing of AAK's is left in it, and such a directory once it is empty.

The file is read like any other the command edits, and a manifest that does not
parse, or names a path outside the project, is refused rather than guessed at.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import PurePosixPath
from typing import Any

__all__ = ["KINDS", "MANIFEST_PATH", "SCHEMA", "Entry", "Manifest", "ManifestError"]

MANIFEST_PATH = ".agent-audit-kit/integrations.json"
SCHEMA = "integrations-v1"
KINDS: tuple[str, ...] = ("json-key", "hook-handler", "toml-block", "md-block", "file")
_FIELDS = ("host", "component", "path", "kind", "pointer", "sha256")


class ManifestError(ValueError):
    """The manifest cannot be read as one `aak integrate` wrote."""


@dataclass(frozen=True)
class Entry:
    """One thing `aak integrate` wrote (see the module docstring)."""

    host: str
    component: str
    path: str
    kind: str
    pointer: str
    sha256: str
    lead: str = ""
    made: tuple[str, ...] = ()

    @property
    def target(self) -> tuple[str, str, str, str]:
        """What two hosts' entries share when they wrote the same thing."""
        return self.path, self.kind, self.pointer, self.sha256


@dataclass
class Manifest:
    """The manifest's content."""

    entries: list[Entry] = field(default_factory=list)
    created_files: list[str] = field(default_factory=list)
    created_dirs: list[str] = field(default_factory=list)

    def to_text(self) -> str:
        entries = []
        for entry in self.entries:
            row: dict[str, Any] = asdict(entry)
            row["made"] = list(entry.made)
            entries.append({key: value for key, value in row.items() if value or key in _FIELDS})
        doc = {
            "schemaVersion": SCHEMA,
            "entries": entries,
            "createdFiles": sorted(set(self.created_files)),
            "createdDirs": sorted(set(self.created_dirs)),
        }
        return json.dumps(doc, indent=2) + "\n"

    @classmethod
    def from_text(cls, text: str) -> Manifest:
        """Raises:
            ManifestError: not JSON, another schema, a field of the wrong type, an
                unknown kind, or a path that is absolute or climbs out of the project.
        """
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise ManifestError(f"does not parse as JSON ({exc})") from exc
        if not isinstance(doc, dict) or doc.get("schemaVersion") != SCHEMA:
            raise ManifestError(f"is not an {SCHEMA} document")
        entries = [_entry(row) for row in _list(doc, "entries", dict)]
        files = _list(doc, "createdFiles", str)
        dirs = _list(doc, "createdDirs", str)
        for name in (*files, *dirs):
            _check_path(name)
        return cls(entries, files, dirs)


def _list(doc: dict[str, Any], key: str, item_type: type) -> list[Any]:
    value = doc.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, item_type) for item in value):
        raise ManifestError(f"{key} is not a list of {item_type.__name__}s")
    return value


def _entry(row: dict[str, Any]) -> Entry:
    if not all(isinstance(row.get(name), str) for name in _FIELDS) or not isinstance(row.get("lead", ""), str):
        raise ManifestError("an entry lacks one of " + ", ".join(_FIELDS))
    made = row.get("made", [])
    if not isinstance(made, list) or not all(isinstance(p, str) and p.startswith("/") for p in made):
        raise ManifestError("an entry's made is not a list of JSON Pointers")
    if row["kind"] not in KINDS:
        raise ManifestError(f"an entry has the unknown kind {row['kind']!r}")
    _check_path(row["path"])
    return Entry(row["host"], row["component"], row["path"], row["kind"], row["pointer"], row["sha256"],
                 row.get("lead", ""), tuple(made))


def _check_path(name: str) -> None:
    parts = PurePosixPath(name).parts
    if not name or "\\" in name or name.startswith("/") or ".." in parts or ":" in name:
        raise ManifestError(f"names the path {name!r}, which is not inside the project")

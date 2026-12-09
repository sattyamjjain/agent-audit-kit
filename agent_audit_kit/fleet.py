"""`aak inventory merge`: many machines' `discover` inventories as one fleet table.

Each input is an inventory `aak discover --format json` wrote for one user on one
machine, or a directory holding one as `inventory.json` and, optionally, the
`aak scan --machine --format json` report of the same user as `scan.json`: the
layout the MDM scripts under deploy/mdm/ write. The merge:

* checks every input before it writes anything. An inventory must be
  `discover-v2`, or the `discover-v1` that releases before 0.9.0 wrote, with every
  key the schema requires of the parts the merge reads (v1's `count` and `agents`,
  which v2 dropped, aside), and a scan report must be json-v1 with
  `scope: machine`, since a project scan judges other files. Any other input
  stops the merge with exit 2, naming the file and the key;
* keeps one inventory per host and user, the newest by `generatedAt`;
* writes one row per (host, user, client, file, MCP server), one for each file
  that declares no server, and one for each file the scan reported findings in
  that no client row names (a launcher cache, say), so every finding is in a row;
* gives a machine-wide (`system`) file no user, and lists it once per host
  however many users' inventories name it;
* counts the scan's CRITICAL, HIGH, MEDIUM and LOW findings per file. A server's
  counts are its file's: the scan report ties a finding to a file, not to one
  server in it. INFO findings are not in the report's `findings`, so not counted.

The output is `fleet-v1` (schema/fleet-v1.schema.json). The inputs stay
discover inventories: the merge reads that shape and writes a different one, many
machines' rows, which an inventory has no place for.

`--redact-identity` hashes host and user names with the salt `aak discover
--redact-identity` uses, so an inventory redacted on the machine and one redacted
here carry the same value, and writes paths under each user's home as `~/...`.
An inventory redacted on the machine cannot be paired with its scan report, whose
paths are absolute, so that pairing is refused rather than left uncounted.

Nothing is fetched and nothing an input names is run. Each file is read once
through the capped reader, and the work is linear in the inputs' size.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_audit_kit.discovery import INVENTORY_SCHEMAS, _redacted_name, _under_home

__all__ = [
    "FLEET_SCHEMA", "INPUT_MAX_BYTES", "INVENTORY_FILE", "SCAN_FILE", "SEVERITIES", "FleetInput",
    "FleetInputError", "dumps", "load_input", "merge",
]

#: The `schemaVersion` of the merged document (`schema/fleet-v1.schema.json`).
FLEET_SCHEMA = "fleet-v1"

#: The names a directory input holds its inventory and scan report under.
INVENTORY_FILE = "inventory.json"
SCAN_FILE = "scan.json"

#: The largest input file read, in bytes; a larger one stops the merge.
INPUT_MAX_BYTES = 32 * 1024 * 1024

#: The severities counted per file, worst first. INFO is not in a report's `findings`.
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low")

_SCAN_SCHEMA = "json-v1"
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_OSES = ("darwin", "linux", "win32")
_SCOPES = ("project", "user", "system")

# The keys discover-v2 and discover-v1 both require of each object the merge reads,
# by kind (`tests/test_inventory_merge.py` holds them to both schemas).
_REQUIRED: dict[str, dict[str, type]] = {
    "inventory": {"schemaVersion": str, "tool": dict, "generatedAt": str, "host": dict, "user": dict,
                  "scope": str, "summary": dict, "clients": list},
    "host": {"name": str, "os": str, "osVersion": str, "arch": str},
    "user": {"name": str, "home": str},
    "client": {"id": str, "name": str, "status": str, "surfaces": list},
    "surface": {"kind": str, "kinds": list, "scope": str, "pattern": str, "path": str, "sizeBytes": int,
                "modified": str, "parse": str, "scanned": bool, "mcpServers": list, "hookCount": int,
                "hookEvents": list},
    "server": {"name": str, "transport": str, "launcher": str, "package": str, "host": str, "disabled": bool},
}


class FleetInputError(ValueError):
    """An input the merge refuses; the message names the file and the key."""


@dataclass
class FleetInput:
    """One user's inventory on one machine, and the machine scan beside it.

    Attributes:
        source: The inventory's path as given, for messages.
        inventory: The discover-v2 or discover-v1 document.
        scan: The json-v1 `--machine` report from `scan.json`, or None.
    """

    source: str
    inventory: dict[str, Any]
    scan: dict[str, Any] | None = None


def _read(path: Path) -> Any:
    """`path` parsed as JSON, read through the capped reader."""
    from agent_audit_kit.scanners._helpers import loads_json, read_bytes_capped

    try:
        raw = read_bytes_capped(path, INPUT_MAX_BYTES)
    except OSError as exc:
        raise FleetInputError(f"{path}: cannot be read ({exc.strerror or exc})") from None
    try:
        return loads_json(raw, path)
    except (ValueError, RecursionError) as exc:
        raise FleetInputError(f"{path}: not JSON ({exc})") from None


def _check(obj: object, kind: str, where: str) -> dict[str, Any]:
    """`obj` as an object of `kind`, or `FleetInputError` naming the first key that is wrong."""
    if not isinstance(obj, dict):
        raise FleetInputError(f"{where}: not an object")
    for key, typ in _REQUIRED[kind].items():
        value = obj.get(key)
        # bool is an int to isinstance; a count that is true or false is still wrong.
        if not isinstance(value, typ) or (typ is int and isinstance(value, bool)):
            raise FleetInputError(f"{where}.{key}: missing or not a {typ.__name__}")
    return obj


def _check_inventory(doc: object, source: str) -> dict[str, Any]:
    inv = _check(doc, "inventory", source)
    if inv["schemaVersion"] not in INVENTORY_SCHEMAS:
        accepted = " or ".join(repr(version) for version in INVENTORY_SCHEMAS)
        raise FleetInputError(f"{source}.schemaVersion: {inv['schemaVersion']!r} is not {accepted}")
    if "projectRoot" not in inv or not (inv["projectRoot"] is None or isinstance(inv["projectRoot"], str)):
        raise FleetInputError(f"{source}.projectRoot: missing or not a str or null")
    if _check(inv["host"], "host", f"{source}.host")["os"] not in _OSES:
        raise FleetInputError(f"{source}.host.os: not one of {', '.join(_OSES)}")
    _check(inv["user"], "user", f"{source}.user")
    for i, client in enumerate(inv["clients"]):
        where = f"{source}.clients[{i}]"
        for j, surface in enumerate(_check(client, "client", where)["surfaces"]):
            found = _check(surface, "surface", f"{where}.surfaces[{j}]")
            if found["scope"] not in _SCOPES:
                raise FleetInputError(f"{where}.surfaces[{j}].scope: not one of {', '.join(_SCOPES)}")
            for k, server in enumerate(found["mcpServers"]):
                _check(server, "server", f"{where}.surfaces[{j}].mcpServers[{k}]")
    return inv


def _check_scan(doc: object, source: str) -> dict[str, Any]:
    if not isinstance(doc, dict) or doc.get("schemaVersion") != _SCAN_SCHEMA:
        raise FleetInputError(f"{source}: not an `aak scan --format json` report ({_SCAN_SCHEMA})")
    if doc.get("scope") != "machine":
        raise FleetInputError(f"{source}: a project scan, not `aak scan --machine`")
    summary, findings = doc.get("summary"), doc.get("findings")
    if not isinstance(summary, dict) or not isinstance(summary.get("complete"), bool):
        raise FleetInputError(f"{source}.summary.complete: missing or not a bool")
    if summary.get("minSeverity", "low") not in _SEVERITY_RANK:
        raise FleetInputError(f"{source}.summary.minSeverity: not a severity")
    if not isinstance(findings, list):
        raise FleetInputError(f"{source}.findings: missing or not a list")
    for i, finding in enumerate(findings):
        if (not isinstance(finding, dict) or not isinstance(finding.get("filePath"), str)
                or finding.get("severity") not in _SEVERITY_RANK):
            raise FleetInputError(f"{source}.findings[{i}]: needs a filePath and a severity")
    return doc


def load_input(path: Path) -> FleetInput:
    """One input: an inventory file, or a directory with `inventory.json` and maybe `scan.json`.

    Raises:
        FleetInputError: The input is missing, unreadable, or not the shape the
            merge reads; or an inventory redacted on the machine sits beside a
            scan report, whose absolute paths it cannot be matched with.
    """
    if not path.is_dir():
        return FleetInput(str(path), _check_inventory(_read(path), str(path)))
    inv_path, scan_path = path / INVENTORY_FILE, path / SCAN_FILE
    if not inv_path.is_file():
        raise FleetInputError(f"{path}: holds no {INVENTORY_FILE}")
    inventory = _check_inventory(_read(inv_path), str(inv_path))
    if not scan_path.exists():
        return FleetInput(str(inv_path), inventory)
    scan = _check_scan(_read(scan_path), str(scan_path))
    if inventory["user"]["home"] == "~":
        raise FleetInputError(
            f"{inv_path}: written with --redact-identity, so its paths cannot be matched with {SCAN_FILE}'s; "
            "write it without, and pass --redact-identity to `aak inventory merge` instead"
        )
    return FleetInput(str(inv_path), inventory, scan)


# ---- the merge ------------------------------------------------------------------------

def _empty(scan: dict[str, Any]) -> dict[str, int | None]:
    """The counts of a file the scan reported nothing in."""
    floor = _SEVERITY_RANK[scan["summary"].get("minSeverity", "low")]
    return {s: (0 if _SEVERITY_RANK[s] >= floor else None) for s in SEVERITIES}


def _file_counts(scan: dict[str, Any], fold: bool) -> tuple[dict[str, dict[str, int | None]], dict[str, str]]:
    """Per file key, the scan's counts by severity, and each key's path as the scan spelt it."""
    counts: dict[str, dict[str, int | None]] = {}
    spelled: dict[str, str] = {}
    for finding in scan["findings"]:
        path = finding["filePath"].replace("\\", "/")
        key = path.casefold() if fold else path
        if key not in counts:
            counts[key], spelled[key] = _empty(scan), path
        current = counts[key].get(finding["severity"])
        if current is not None:
            counts[key][finding["severity"]] = current + 1
    return counts, spelled


@dataclass
class _Host:
    """What the merge gathers about one host, keyed by its name as the inventories give it."""

    name: str
    facts: dict[str, Any]
    latest: str = ""
    users: set[str] = field(default_factory=set)
    inventories: int = 0
    versions: set[str] = field(default_factory=set)
    scans: list[str] = field(default_factory=list)
    servers: int = 0
    counts: dict[str, int] = field(default_factory=lambda: dict.fromkeys(SEVERITIES, 0))

    def add(self, counts: dict[str, int | None] | None) -> None:
        for sev in SEVERITIES:
            value = counts.get(sev) if counts is not None else None
            if value:
                self.counts[sev] += value

    def payload(self) -> dict[str, Any]:
        if "incomplete" in self.scans:
            state = "incomplete"
        elif all(s == "none" for s in self.scans):
            state = "none"
        else:
            state = "partial" if "none" in self.scans else "complete"
        return {
            "name": self.name, "os": self.facts["os"], "osVersion": self.facts["osVersion"],
            "arch": self.facts["arch"], "users": sorted(self.users), "inventories": self.inventories,
            "aakVersions": sorted(self.versions), "scan": state, "servers": self.servers, **self.counts,
        }


@dataclass
class _Input:
    """One kept input as its rows see it."""

    item: FleetInput
    host: str
    user: str
    fold: bool
    redact: bool
    rows: list[dict[str, Any]] = field(default_factory=list)

    @property
    def inv(self) -> dict[str, Any]:
        return self.item.inventory

    def key(self, path: str) -> str:
        return path.casefold() if self.fold else path

    def row(self, owner: str, client: tuple[str, str], surface: dict[str, Any] | None, path: str,
            server: dict[str, Any] | None, counts: dict[str, int | None] | None) -> None:
        """Add one fleet-v1 row."""
        row: dict[str, Any] = {
            "host": self.host, "os": self.inv["host"]["os"], "user": owner,
            "client": client[0], "clientName": client[1],
            "scope": surface["scope"] if surface else "", "kind": surface["kind"] if surface else "",
            "path": _under_home(path, self.inv["user"]["home"]) if self.redact else path,
            "parse": surface["parse"] if surface else "",
            "server": "", "transport": "", "launcher": "", "package": "", "remoteHost": "", "disabled": None,
            "scan": _scan_state(self.item.scan), "inventoryAt": self.inv["generatedAt"],
        }
        if server is not None:
            row.update(server=server["name"], transport=server["transport"], launcher=server["launcher"],
                       package=server["package"], remoteHost=server["host"], disabled=server["disabled"])
        for sev in SEVERITIES:
            row[sev] = counts[sev] if counts is not None else None
        self.rows.append(row)


def _name(name: str, redact: bool) -> str:
    """`name`, hashed as `aak discover --redact-identity` hashes it when redacting."""
    if not redact or not name or name.startswith("sha256:"):
        return name
    return _redacted_name(name)


def _scan_state(scan: dict[str, Any] | None) -> str:
    if scan is None:
        return "none"
    return "complete" if scan["summary"]["complete"] else "incomplete"


def _newest(inputs: list[FleetInput]) -> list[FleetInput]:
    """One input per (host, user), the newest by `generatedAt`; a later input wins a tie.

    Ordered by host, then those with a scan report first, then user, so a
    machine-wide file several users' inventories name takes its counts from a scan.
    """
    kept: dict[tuple[str, str], FleetInput] = {}
    for item in inputs:
        key = (item.inventory["host"]["name"], item.inventory["user"]["name"])
        old = kept.get(key)
        if old is None or item.inventory["generatedAt"] >= old.inventory["generatedAt"]:
            kept[key] = item
    return [kept[key] for key in sorted(kept, key=lambda k: (k[0], kept[k].scan is None, k[1]))]


class _Seen:
    """What earlier inputs of the same host already gave: rows by client and file, counts by file."""

    def __init__(self) -> None:
        self.rows: set[tuple[str, str, str, str]] = set()
        self.files: set[tuple[str, str, str]] = set()

    def first_row(self, host: str, owner: str, client: str, key: str) -> bool:
        if (host, owner, client, key) in self.rows:
            return False
        self.rows.add((host, owner, client, key))
        return True

    def first_file(self, host: str, owner: str, key: str) -> bool:
        if (host, owner, key) in self.files:
            return False
        self.files.add((host, owner, key))
        return True


def _surface_rows(each: _Input, host: _Host, seen: _Seen, counts: dict[str, dict[str, int | None]]) -> set[str]:
    """Add a row per server, or one per file with none, of every surface; returns the file keys named."""
    raw_host, scan = each.inv["host"]["name"], each.item.scan
    named: set[str] = set()
    for client in each.inv["clients"]:
        for surface in client["surfaces"]:
            key = each.key(surface["path"])
            named.add(key)
            owner = "" if surface["scope"] == "system" else each.user
            if not seen.first_row(raw_host, owner, client["id"], key):
                continue
            file_counts = (counts.get(key) or _empty(scan)) if scan is not None else None
            if seen.first_file(raw_host, owner, key):
                host.add(file_counts)
            for server in surface["mcpServers"] or [None]:
                each.row(owner, (client["id"], client["name"]), surface, surface["path"], server, file_counts)
    return named


def _scan_only_rows(each: _Input, host: _Host, seen: _Seen, counts: dict[str, dict[str, int | None]],
                    spelled: dict[str, str], named: set[str]) -> None:
    """Add a row for each file the scan reported findings in that no client row of the inventory names."""
    raw_host = each.inv["host"]["name"]
    home = each.key(each.inv["user"]["home"].rstrip("/"))
    for key in sorted(k for k in counts if k not in named):
        owner = each.user if home and (key == home or key.startswith(home + "/")) else ""
        if seen.first_file(raw_host, owner, key):
            host.add(counts[key])
            each.row(owner, ("", ""), None, spelled[key], None, counts[key])


def _gather(item: FleetInput, hosts: dict[str, _Host], seen: _Seen, redact: bool) -> list[dict[str, Any]]:
    """`item`'s rows, its host's facts and counts updated."""
    inv = item.inventory
    raw_host = inv["host"]["name"]
    each = _Input(item, _name(raw_host, redact), _name(inv["user"]["name"], redact),
                  inv["host"]["os"] == "win32", redact)
    host = hosts.setdefault(raw_host, _Host(each.host, inv["host"]))
    counts, spelled = _file_counts(item.scan, each.fold) if item.scan is not None else ({}, {})
    named = _surface_rows(each, host, seen, counts)
    _scan_only_rows(each, host, seen, counts, spelled, named)
    if inv["generatedAt"] >= host.latest:
        host.facts, host.latest = inv["host"], inv["generatedAt"]
    host.inventories += 1
    if each.user:
        host.users.add(each.user)
    if isinstance(inv["tool"].get("version"), str):
        host.versions.add(inv["tool"]["version"])
    host.scans.append(_scan_state(item.scan))
    host.servers += sum(1 for r in each.rows if r["server"])
    return each.rows


def merge(inputs: list[FleetInput], *, version: str, generated_at: str, redact: bool = False) -> dict[str, Any]:
    """The fleet-v1 document for `inputs`.

    Args:
        inputs: The checked inputs (`load_input`), in the order given.
        version: The AgentAuditKit release writing the document.
        generated_at: When, ISO 8601 UTC.
        redact: Hash host and user names and write paths under each home as `~/...`.
    """
    kept = _newest(inputs)
    hosts: dict[str, _Host] = {}
    seen = _Seen()
    rows: list[dict[str, Any]] = []
    for item in kept:
        rows.extend(_gather(item, hosts, seen, redact))
    rows.sort(key=lambda r: (r["host"], r["user"], r["client"], r["path"], r["server"]))
    host_list = sorted((h.payload() for h in hosts.values()), key=lambda h: h["name"])
    summary: dict[str, Any] = {
        "hosts": len(host_list), "inventories": len(kept), "duplicatesDropped": len(inputs) - len(kept),
        "scanned": sum(1 for i in kept if i.scan is not None),
        "incompleteScans": sum(1 for i in kept if _scan_state(i.scan) == "incomplete"),
        "rows": len(rows), "servers": sum(1 for r in rows if r["server"]),
    }
    summary.update({sev: sum(h[sev] for h in host_list) for sev in SEVERITIES})
    return {
        "schemaVersion": FLEET_SCHEMA,
        "tool": {"name": "agent-audit-kit", "version": version},
        "generatedAt": generated_at,
        "redacted": redact,
        "summary": summary,
        "hosts": host_list,
        "rows": rows,
    }


def dumps(doc: dict[str, Any]) -> str:
    """The document as `--format json` writes it."""
    return json.dumps(doc, indent=2) + "\n"

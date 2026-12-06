from __future__ import annotations

import json
import urllib.request
from pathlib import Path

from agent_audit_kit.paths import aak_home

BUNDLED_DB: Path = Path(__file__).parent / "data" / "vuln_db.json"
CACHED_DB_NAME = "vuln_db.json"
UPDATE_URL: str = (
    "https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/main/"
    "agent_audit_kit/data/vuln_db.json"
)


def cached_db_path() -> Path:
    """Where `update_database` caches the database: `vuln_db.json` in `paths.aak_home()`.

    Read at call time. Through 0.6.39 this was a module constant computed from
    HOME at import, so `AAK_HOME` never moved it and a test or a playground run
    had to patch it by hand.
    """
    return aak_home() / CACHED_DB_NAME


def load_database() -> dict:
    """Load the vulnerability database, preferring cached over bundled.

    Attempts to load the cached database first (downloaded via
    ``update_database``), falling back to the bundled copy shipped
    with the package.

    Returns:
        A dictionary keyed by ecosystem (npm, python, rust, etc.)
        mapping package names to vulnerability details. Returns a
        default empty structure if no database can be loaded.
    """
    for path in [cached_db_path(), BUNDLED_DB]:
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
    return {"npm": {}, "python": {}, "rust": {}}


def update_database() -> int:
    """Fetch the latest vulnerability database from the remote URL.

    Downloads the JSON database and caches it locally at
    ``cached_db_path()`` (``~/.agent-audit-kit/vuln_db.json`` by default).

    Returns:
        The total number of vulnerability entries across all ecosystems
        on success, or -1 on failure.
    """
    try:
        req = urllib.request.Request(
            UPDATE_URL,
            headers={"User-Agent": "AgentAuditKit/0.2.0"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            data = json.loads(resp.read().decode())
        target = cached_db_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(data, indent=2), encoding="utf-8")
        total = sum(len(v) for v in data.values() if isinstance(v, dict))
        return total
    except Exception:  # noqa: BLE001
        return -1

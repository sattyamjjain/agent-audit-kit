"""A small frozen feed of real Maven and NuGet OSV records, for the tests of the
Maven and NuGet readers.

The bundled advisory feed the tests read (`tests/fixtures/feeds/advisories-frozen.json`)
predates the Maven and NuGet registries, and the malicious-release feed bundles
none of their entries, so the tests install these records as the cached copies
under the test's empty home (`conftest._isolated_home`), through the same
conversion `aak update` runs (`advisory_feed.advisory_entries`,
`malicious_feed.osv_entries`). Nothing here reads the network. The records were
saved from api.osv.dev and OSV's Maven and NuGet exports on 2026-12-06, unedited:

* GHSA-hv2w-8mjj-jw22 (CVE-2026-34237): `io.modelcontextprotocol.sdk:mcp-core`
  from 1.0.0 below 1.0.1, from 1.1.0 below 1.1.1, and below 0.18.3;
* GHSA-jfh8-c2jp-5v3q (CVE-2021-44228, Log4Shell): `log4j-core` from 2.0-beta9
  below 2.3.1, from 2.4 below 2.12.2 and from 2.13.0 below 2.15.0;
* GHSA-2ww3-72rp-wpp4 (CVE-2026-25592): NuGet `Microsoft.SemanticKernel.Core`
  below 1.71.0, and PyPI `semantic-kernel` below 1.39.3;
* GHSA-5crp-9r3c-p9vr (CVE-2024-21907): NuGet `Newtonsoft.Json` below 13.0.1;
* MAL-2025-2552: every release of Maven `io.github.leetcrunch:scribejava-core`;
* MAL-2024-11509: NuGet `Modernial.UI.WinForm` 3.8.0.7, a four-part version.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent_audit_kit import advisory_feed, malicious_feed

OSV = Path(__file__).parent / "fixtures" / "ecosystems" / "osv"
FIXTURES = Path(__file__).parent / "fixtures" / "ecosystems"
GENERATED_AT = "2026-12-06T00:00:00Z"


def records() -> list[dict[str, Any]]:
    """Every vendored OSV record, in file-name order."""
    return [json.loads(path.read_text(encoding="utf-8")) for path in sorted(OSV.glob("*.json"))]


def advisory_document() -> dict[str, Any]:
    """The advisory feed, in the cached form `aak update` writes."""
    entries = [entry for record in records() for ecosystem in advisory_feed.ADVISORY_ECOSYSTEMS
               for entry in advisory_feed.advisory_entries(record, ecosystem)]
    return {"generated_at": GENERATED_AT, "source": "tests/fixtures/ecosystems/osv", "severity_floor": "",
            "entries": entries, "nvd": [], "launch": [], "nvd_window": None}


def malicious_document() -> dict[str, Any]:
    """The malicious-release feed, in the cached form `aak update` writes."""
    entries = [entry for record in records() for ecosystem in malicious_feed.ECOSYSTEMS
               for entry in malicious_feed.osv_entries(record, ecosystem)]
    return {"generated_at": GENERATED_AT, "source": "tests/fixtures/ecosystems/osv", "entries": entries,
            "oci": [], "extensions": []}


def install() -> None:
    """Write both feeds as the cached copies a scan reads first, unless they are there."""
    for path, document in ((advisory_feed.cache_path(), advisory_document),
                           (malicious_feed.cache_path(), malicious_document)):
        if not path.is_file():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(document()), encoding="utf-8")

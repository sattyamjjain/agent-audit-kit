"""The credits the bundled data needs, and what the docs site says about itself.

The advisory feeds hold CC BY 4.0 records, so NOTICE has to credit each source, link
its licence and say the data was changed, and it has to reach the wheel. The privacy
page says the docs site loads no font from Google, so the theme must not be allowed to.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DATA = REPO / "agent_audit_kit" / "data"

#: The prefix of a bundled advisory id, and the source NOTICE credits for it.
SOURCES = {
    "GHSA": "https://github.com/advisories",
    "PYSEC": "https://github.com/pypa/advisory-database",
    "GO": "https://go.dev/doc/security/vuln/database",
    "MAL": "https://github.com/ossf/malicious-packages",
    "DRUPAL": "https://github.com/DrupalSecurityTeam/drupal-advisory-database",
    "RUSTSEC": "https://github.com/rustsec/advisory-db",
}


def _read(name: str) -> str:
    return (REPO / name).read_text(encoding="utf-8")


def _osv_prefixes() -> set[str]:
    entries = json.loads((DATA / "advisories.json").read_text(encoding="utf-8"))["entries"]
    entries += json.loads((DATA / "malicious_releases.json").read_text(encoding="utf-8"))["entries"]
    return {entry["id"].split("-")[0] for entry in entries}


def test_notice_credits_every_source_the_feeds_hold() -> None:
    prefixes = _osv_prefixes()
    assert {"GHSA", "PYSEC", "GO", "MAL"} <= prefixes
    assert prefixes <= set(SOURCES), "a new advisory source: check its licence and credit it in NOTICE"
    notice = _read("NOTICE")
    for prefix, url in SOURCES.items():
        assert url in notice, prefix
        assert f"with {prefix}-)" in re.sub(r"\s+", " ", notice), prefix


def test_notice_links_the_licence_and_says_the_data_was_changed() -> None:
    notice = _read("NOTICE")
    assert "https://creativecommons.org/licenses/by/4.0/" in notice
    assert "Every record below was changed" in notice
    assert "This product uses the NVD API but is not endorsed or certified by the NVD." in notice


def test_notice_ships_in_the_wheel() -> None:
    assert 'license-files = ["LICENSE", "NOTICE"]' in _read("pyproject.toml")


def test_hand_made_lists_do_not_claim_an_outside_source() -> None:
    ox = json.loads((DATA / "ox-cve-manifest.json").read_text(encoding="utf-8"))
    airs = json.loads((DATA / "prisma-airs-catalog.json").read_text(encoding="utf-8"))
    ipi = json.loads((DATA / "ipi_wild_payloads_2026_04.json").read_text(encoding="utf-8"))
    assert ox["source"].startswith("AgentAuditKit") and "did not publish" in ox["note"]
    assert airs["source"].startswith("Unverified") and "source_url" not in airs
    assert "AgentAuditKit's own" in ipi["note"]
    assert "not taken from the paper" in (DATA / "fhi_universal_suffixes.txt").read_text(encoding="utf-8")


def test_docs_site_loads_no_google_font_and_links_its_privacy_page() -> None:
    config = _read("mkdocs.yml")
    assert re.search(r"^  font: false$", config, re.M)
    assert "docs/trust/privacy/" in config
    pages = [*(REPO / "docs").rglob("*.css"), *(REPO / "docs").rglob("*.html")]
    assert pages
    assert not [p for p in pages if re.search(r"fonts\.(googleapis|gstatic)", p.read_text(encoding="utf-8"))]

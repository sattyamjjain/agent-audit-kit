"""The 2026-12-07 ledger notes on Maven: what the advisory feed now reports for records two
earlier dispositions called unreadable.

Item 63 of the completeness build gave the feed Maven: `aak update` reads OSV's Maven export,
`nvd_feed` maps a `pkg:maven` packageURL, and AAK-KNOWN-VULN-001 reads pom.xml, Gradle build
files and version catalogs. Two dispositions said a Maven coordinate was not read:

* CVE-2026-145153 (#1340, LangChain4j's embedding-store filter injection), out of scope on
  2026-12-06. NVD's record names six `dev.langchain4j` modules by packageURL; OSV has no Maven
  record of GHSA-6wgf-c23j-fj2v (queried 2026-12-07), so the feed's entry comes from NVD.
* ArcadeDB. The four records of 2026-11-21 (CVE-2026-134324, -134327, -134329, -134337), which
  the image pins cover, name `com.arcadedb` modules by packageURL; the three earlier ones
  (CVE-2026-67357, -68578, -75845) name only a vendor and product, so nothing maps them.

Every figure here is measured on the feed `aak update` would write from NVD's records saved
unedited under tests/fixtures/nvd_cna (HOME is per test). No rule changes.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = HERE.parent / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)

LC4J = "CVE-2026-145153"
ARCADE_NEW = ("CVE-2026-134324", "CVE-2026-134327", "CVE-2026-134329", "CVE-2026-134337")
ARCADE_OLD = ("CVE-2026-67357", "CVE-2026-68578", "CVE-2026-75845")


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> None:
    """The feed `aak update` writes after reading these NVD records, and no OSV record of them."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in (LC4J, *ARCADE_NEW, *ARCADE_OLD) for e in _entries(cve)], None)
    collector.write(now=NOW)


def _pom(*deps: tuple[str, str, str | None], extra: str = "") -> str:
    body = "".join(
        f"    <dependency>\n      <groupId>{g}</groupId>\n      <artifactId>{a}</artifactId>\n"
        + (f"      <version>{v}</version>\n" if v else "") + "    </dependency>\n"
        for g, a, v in deps)
    return f"<project>\n  <dependencies>\n{body}  </dependencies>\n{extra}</project>\n"


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _feed(root: Path) -> list[tuple[int | None, str, str]]:
    return sorted((f.line_number, cve, f.severity.value)
                  for f in run_scan(project_root=root, rules=[KNOWN]).findings if f.rule_id == KNOWN
                  for cve in evidence_cves(f.evidence))


# ---- what the saved records name ------------------------------------------------------------

def test_the_langchain4j_record_names_six_maven_modules() -> None:
    assert sorted(e["name"] for e in _entries(LC4J)) == sorted(
        f"dev.langchain4j:langchain4j-{m}" for m in ("chroma", "mariadb", "milvus", "milvus-v2", "mongodb-atlas",
                                                      "pgvector"))
    assert {e["ecosystem"] for e in _entries(LC4J)} == {"Maven"}


@pytest.mark.parametrize(("cve", "names"), [
    ("CVE-2026-134324", ["com.arcadedb:arcadedb-gremlin", "com.arcadedb:arcadedb-mcp"]),
    ("CVE-2026-134327", ["com.arcadedb:arcadedb-engine", "com.arcadedb:arcadedb-grpcw",
                         "com.arcadedb:arcadedb-ha-raft", "com.arcadedb:arcadedb-postgresw"]),
    ("CVE-2026-134329", ["com.arcadedb:arcadedb-mcp"]),
    ("CVE-2026-134337", ["com.arcadedb:arcadedb-native"]),
])
def test_the_newer_arcadedb_records_name_maven_modules(cve: str, names: list[str]) -> None:
    entries = _entries(cve)
    assert sorted(e["name"] for e in entries) == names and {e["ecosystem"] for e in entries} == {"Maven"}


@pytest.mark.parametrize("cve", ARCADE_OLD)
def test_the_earlier_arcadedb_records_map_to_nothing(cve: str) -> None:
    """A vendor and product with no packageURL, and no package-map row for them."""
    (affected,) = _nvd(cve)["cve"]["affected"]
    assert all("packageURL" not in d for d in affected["affectedData"])
    assert {(d["vendor"], d["product"]) for d in affected["affectedData"]} == {("ArcadeData", "arcadedb")}
    assert _entries(cve) == []


# ---- what the feed reports after `aak update` -----------------------------------------------

LC = "dev.langchain4j"


def test_langchain4j_affected_modules_are_reported_at_high(tmp_path: Path) -> None:
    _update()
    root = _write(tmp_path, "pom.xml", _pom((LC, "langchain4j-pgvector", "1.5.3-beta10"),
                                           (LC, "langchain4j-chroma", "1.23.0-beta32"),
                                           (LC, "langchain4j", "1.5.0")))
    assert _feed(root) == [(5, LC4J, "high"), (10, LC4J, "high")]


def test_langchain4j_fixed_releases_are_silent(tmp_path: Path) -> None:
    _update()
    root = _write(tmp_path, "pom.xml", _pom((LC, "langchain4j-pgvector", "1.5.4-beta11"),
                                           (LC, "langchain4j-chroma", "1.23.0-beta33"),
                                           (LC, "langchain4j-milvus", "1.11.12-beta19")))
    assert _feed(root) == []


def test_a_gradle_declaration_is_read(tmp_path: Path) -> None:
    _update()
    root = _write(tmp_path, "build.gradle",
                  "dependencies {\n    implementation 'dev.langchain4j:langchain4j-pgvector:1.11.11-beta19'\n}\n")
    assert _feed(root) == [(2, LC4J, "high")]


def test_a_version_the_langchain4j_bom_sets_is_not_judged(tmp_path: Path) -> None:
    bom = ("  <dependencyManagement>\n    <dependencies>\n      <dependency>\n"
           "        <groupId>dev.langchain4j</groupId>\n        <artifactId>langchain4j-bom</artifactId>\n"
           "        <version>1.5.0</version>\n        <type>pom</type>\n        <scope>import</scope>\n"
           "      </dependency>\n    </dependencies>\n  </dependencyManagement>\n")
    _update()
    assert _feed(_write(tmp_path, "pom.xml", _pom((LC, "langchain4j-pgvector", None), extra=bom))) == []


def test_arcadedb_modules_are_reported_at_the_record_s_levels(tmp_path: Path) -> None:
    _update()
    root = _write(tmp_path, "pom.xml", _pom(("com.arcadedb", "arcadedb-mcp", "26.10.2"),
                                           ("com.arcadedb", "arcadedb-engine", "26.10.2"),
                                           ("com.arcadedb", "arcadedb-native", "26.10.2"),
                                           ("com.arcadedb", "arcadedb-server", "26.7.2")))
    assert _feed(root) == [(5, "CVE-2026-134324", "medium"), (5, "CVE-2026-134329", "medium"),
                           (10, "CVE-2026-134327", "medium"), (15, "CVE-2026-134337", "high")]


def test_arcadedb_26_11_1_is_silent(tmp_path: Path) -> None:
    _update()
    root = _write(tmp_path, "pom.xml", _pom(("com.arcadedb", "arcadedb-mcp", "26.11.1"),
                                           ("com.arcadedb", "arcadedb-engine", "26.11.1"),
                                           ("com.arcadedb", "arcadedb-native", "26.11.1")))
    assert _feed(root) == []


def test_without_aak_update_the_bundled_feed_reports_none(tmp_path: Path) -> None:
    root = _write(tmp_path, "pom.xml", _pom((LC, "langchain4j-pgvector", "1.5.3-beta10"),
                                           ("com.arcadedb", "arcadedb-mcp", "26.10.2")))
    assert _feed(root) == []


def test_no_rule_names_these_records() -> None:
    assert not [rid for rid, rule in RULES.items() if LC4J in rule.cve_references]


def test_the_three_earlier_arcadedb_records_reach_image_rules_alone() -> None:
    """Re-judged on 2026-12-09 (tests/test_cve_batch_2026_12_09_b.py): the image rules read
    them from the tags; still no Maven coordinate reports them, as above."""
    carriers = {cve: sorted(rid for rid, rule in RULES.items() if cve in rule.cve_references)
                for cve in ARCADE_OLD}
    assert carriers == {"CVE-2026-67357": ["AAK-MCP-ARCADEDB-CVE-2026-68578-001"],
                        "CVE-2026-68578": ["AAK-MCP-ARCADEDB-CVE-2026-68578-001"],
                        "CVE-2026-75845": ["AAK-MCP-ARCADEDB-CVE-2026-134327-001"]}


# ---- the ledger -----------------------------------------------------------------------------

_HEADING = re.compile(r"\n## 2026-12-07 \((?:unreleased|v\d+\.\d+\.\d+)\): Maven in the advisory feed, ")


def _section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-07 Maven section is missing"
    return text[match.start():text.index("\n## ", match.start() + 1)]


def test_the_section_has_one_row_the_langchain4j_record() -> None:
    rows = [line for line in _section().splitlines() if line.startswith("| CVE-")]
    assert len(rows) == 1 and rows[0].startswith(f"| {LC4J} | 8.1 |")
    assert "**Advisory feed, after `aak update`**" in rows[0] and "No pin" in rows[0]
    assert "out of scope" not in rows[0].lower() and rows[0].rstrip().endswith("| #1340 |")


def test_the_earlier_rows_are_left_as_written() -> None:
    """The 2026-12-06 row still says what was true when it was written."""
    text = LEDGER.read_text(encoding="utf-8")
    assert re.search(rf"^\| {LC4J} \| 8\.1 \|.*\*\*Out of scope\*\*, non-pinnable: Maven coordinates outside the "
                     r"MCP SDKs are not read\.", text, re.M)
    for cve in (*ARCADE_NEW, *ARCADE_OLD):
        assert cve in _section()
    assert not [line for line in _section().splitlines() if line.startswith(("| CVE-2026-1343", "| CVE-2026-6",
                                                                               "| CVE-2026-75845"))]

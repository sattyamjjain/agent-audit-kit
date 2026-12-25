"""AAK-SPRINGAI-CVE-2026-22738-001 — CVE-2026-22738 (not filed; the #89 follow-up).

Spring AI's `SimpleVectorStore` turns a search's filter expression into a SpEL string
and evaluates it, so an application that passes user input as a filter expression key
lets that user run code. NVD's record (saved unedited under tests/fixtures/nvd_cna) gives
1.0.0 before 1.0.5 and 1.1.0 before 1.1.4; GitHub's GHSA-fvh3-672c-7p6c (OSV's record,
saved under the fixture's osv/) names one package, `org.springframework.ai:
spring-ai-vector-store`, from 1.0.0 and from 1.1.0-M1.

The boundaries were read in the source at the tags on 2026-12-07, not inferred:
`SimpleVectorStore` parses the converted filter with `SpelExpressionParser` at v1.0.0-M7,
v1.0.0-M8, v1.0.0-RC1, v1.0.0, v1.0.4, v1.1.0-M1, v1.1.0-RC1, v1.1.0, v1.1.3, v2.0.0-M1,
v2.0.0-M2 and v2.0.0-M3, and through `SimpleVectorStoreFilterExpressionEvaluator`, with
no SpEL, at v1.0.5, v1.1.4, v2.0.0-M4 and v2.0.0. Maven Central's first
`spring-ai-vector-store` is 1.0.0-M7. The 1.0.0 milestones read as 1.0.0 here and are
reported; the 2.0.0 milestones read as 2.0.0 and are not, which the rule states.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import jvm_mcp_sdk_pins as jvm
from agent_audit_kit.scanners.known_vulns import evidence_cves
from _feed_parts import advisories

RULE = "AAK-SPRINGAI-CVE-2026-22738-001"
CODE_RULE = "AAK-SPRING-AI-FILTER-EXPR-001"
KNOWN = "AAK-KNOWN-VULN-001"
CVE = "CVE-2026-22738"
HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures" / "cves" / "cve-2026-22738-spring-ai"
OSV = FIXTURES / "osv"
NVD = HERE / "fixtures" / "nvd_cna" / f"{CVE}.json"
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)


def _ids(root: Path) -> list[str]:
    return [f.rule_id for f in jvm.scan(root)[0]]


def _write(root: Path, name: str, body: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(body, encoding="utf-8")
    return root


def _osv(ident: str) -> dict[str, Any]:
    return json.loads((OSV / f"{ident}.json").read_text(encoding="utf-8"))


def _pom(version: str, artifact: str = "spring-ai-vector-store") -> str:
    return ("<project>\n  <properties>\n    <spring-ai.version>" + version + "</spring-ai.version>\n"
            "  </properties>\n  <dependencies>\n    <dependency>\n"
            "      <groupId>org.springframework.ai</groupId>\n"
            f"      <artifactId>{artifact}</artifactId>\n"
            "      <version>${spring-ai.version}</version>\n"
            "    </dependency>\n  </dependencies>\n</project>\n")


# ---- the saved records ----------------------------------------------------------------------

def test_nvd_record_gives_the_two_ranges_and_the_precondition() -> None:
    (vuln,) = json.loads(NVD.read_text(encoding="utf-8"))["vulnerabilities"]
    cve = vuln["cve"]
    assert cve["id"] == CVE and cve["published"].startswith("2026-03-27")
    (raw,) = [d["value"] for d in cve["descriptions"] if d["lang"] == "en"]
    text = " ".join(raw.split())   # the record writes some spaces as U+00A0
    assert "from 1.0.0 before 1.0.5, from 1.1.0 before 1.1.4" in text
    assert "Only applications that use SimpleVectorStore and pass user-supplied input" in text
    (metric,) = cve["metrics"]["cvssMetricV31"]
    assert metric["cvssData"]["baseScore"] == 9.8
    assert {w["description"][0]["value"] for w in cve["weaknesses"]} >= {"CWE-917"}


def test_the_advisory_names_the_vector_store_module_alone() -> None:
    record = _osv("GHSA-fvh3-672c-7p6c")
    assert CVE in record["aliases"]
    assert {a["package"]["name"] for a in record["affected"]} == {"org.springframework.ai:spring-ai-vector-store"}
    events = sorted(tuple(e.items())[0] for a in record["affected"] for r in a["ranges"] for e in r["events"])
    assert events == sorted([("introduced", "1.0.0"), ("fixed", "1.0.5"), ("introduced", "1.1.0-M1"),
                             ("fixed", "1.1.4")])


def test_the_remediation_s_second_advisory_is_fixed_one_release_later() -> None:
    record = _osv("GHSA-qc4j-qjqx-vr58")
    fixed = sorted(e["fixed"] for a in record["affected"] for r in a["ranges"] for e in r["events"] if "fixed" in e)
    assert fixed == ["1.0.6", "1.1.5"]
    assert "GHSA-qc4j-qjqx-vr58" in RULES[RULE].remediation


# ---- the rule -------------------------------------------------------------------------------

def test_rule_metadata() -> None:
    r = RULES[RULE]
    assert r.severity.value == "critical"        # NVD 9.8, GHSA critical
    assert r.category.value == "supply-chain"
    assert r.cve_references == [CVE]
    assert r.owasp_mcp_references == []          # SimpleVectorStore is no MCP surface
    assert r.aicm_references
    assert CODE_RULE in r.description and CVE in RULES[CODE_RULE].cve_references


def test_the_fixtures_fire_through_the_bom_on_maven_and_gradle() -> None:
    findings = [f for f in jvm.scan(FIXTURES / "vulnerable")[0] if f.rule_id == RULE]
    assert {(f.file_path, f.line_number) for f in findings} == {("pom.xml", 18), ("build.gradle", 4)}
    versions = {f.file_path: f.evidence for f in findings}
    assert "resolves to 1.0.3 through `spring-ai-bom`" in versions["pom.xml"]
    assert "resolves to 1.1.2 through `spring-ai-bom`" in versions["build.gradle"]
    assert all(CVE in f.evidence for f in findings)


def test_the_fixed_boms_are_silent() -> None:
    assert _ids(FIXTURES / "negative") == []


@pytest.mark.parametrize(("version", "fires"), [
    ("1.0.0-M7", True),     # the module's first release; reads as 1.0.0, and its source runs SpEL
    ("1.0.0-RC1", True),
    ("1.0.0", True),
    ("1.0.4", True),
    ("1.0.5", False),       # the 1.0.x fix
    ("1.0.9", False),
    ("1.1.0-M1", True),     # the advisory's start on 1.1.x
    ("1.1.3", True),
    ("1.1.4", False),       # the 1.1.x fix
    ("1.1.8", False),
    ("2.0.0-M3", False),    # runs SpEL too, but no record names it and it reads as 2.0.0
    ("2.0.0", False),
    ("2.1.0", False),       # the newest on 2026-12-07
])
def test_version_boundaries(tmp_path: Path, version: str, fires: bool) -> None:
    root = _write(tmp_path, "build.gradle",
                  f'dependencies {{\n    implementation "org.springframework.ai:spring-ai-vector-store:{version}"\n}}\n')
    assert (RULE in _ids(root)) is fires


@pytest.mark.parametrize(("artifact", "fires"), [
    ("spring-ai-vector-store", True),
    ("spring-ai-advisors-vector-store", False),   # depends on it; transitive versions are not read
    ("spring-ai-pgvector-store", False),
    ("spring-ai-rag", False),
    ("spring-ai-starter-model-openai", False),
])
def test_artifacts(tmp_path: Path, artifact: str, fires: bool) -> None:
    assert (RULE in _ids(_write(tmp_path, "pom.xml", _pom("1.0.3", artifact)))) is fires


def test_a_version_catalog_resolves(tmp_path: Path) -> None:
    root = _write(tmp_path, "gradle/libs.versions.toml",
                  '[versions]\nspringAi = "1.1.1"\n\n[libraries]\n'
                  'spring-ai-bom = { module = "org.springframework.ai:spring-ai-bom", version.ref = "springAi" }\n'
                  'spring-ai-vector-store = { module = "org.springframework.ai:spring-ai-vector-store" }\n')
    [finding] = [f for f in jvm.scan(root)[0] if f.rule_id == RULE]
    assert finding.line_number == 6 and "through `spring-ai-bom`" in finding.evidence


def test_an_explicit_version_overrides_the_bom(tmp_path: Path) -> None:
    root = _write(tmp_path, "build.gradle",
                  'dependencies {\n'
                  '    implementation platform("org.springframework.ai:spring-ai-bom:1.0.3")\n'
                  '    implementation "org.springframework.ai:spring-ai-vector-store:1.0.5"\n'
                  '}\n')
    assert RULE not in _ids(root)


def test_the_pins_read_only_their_own_bom(tmp_path: Path) -> None:
    """Spring AI's BOM sets the MCP Java SDK's version too, and the SDK pins do not read it;
    the MCP SDK's BOM sets no Spring AI version."""
    root = _write(tmp_path, "build.gradle",
                  'dependencies {\n'
                  '    implementation platform("org.springframework.ai:spring-ai-bom:1.0.3")\n'
                  '    implementation platform("io.modelcontextprotocol.sdk:mcp-bom:1.1.5")\n'
                  '    implementation "io.modelcontextprotocol.sdk:mcp"\n'
                  '}\n')
    assert _ids(root) == []


# ---- beside the advisory feed ---------------------------------------------------------------

def _update() -> None:
    """The feed `aak update` writes (HOME is per test) after reading OSV's Maven export with
    today's two Spring AI vector-store advisories in it."""
    collector = advisory_feed.Collector()
    for ident in ("GHSA-fvh3-672c-7p6c", "GHSA-qc4j-qjqx-vr58"):
        collector.add("Maven", _osv(ident))
    collector.write(now=NOW)


def _feed_cves(root: Path, rules: list[str] | None = None) -> dict[str, str]:
    findings = run_scan(project_root=root, rules=rules).findings
    return {cve: level.value for f in findings if f.rule_id == KNOWN
            for text, level in advisories(f) for cve in evidence_cves(text)}


def test_the_feed_stands_down_on_the_line_the_pin_reports(tmp_path: Path) -> None:
    _update()
    root = _write(tmp_path, "pom.xml", _pom("1.0.3"))
    findings = run_scan(project_root=root).findings
    [pin] = [f for f in findings if f.rule_id == RULE]
    assert (pin.file_path, pin.line_number) == ("pom.xml", 8)
    # The other advisory of the module is not this rule's, so the feed still reports it.
    assert _feed_cves(root) == {"CVE-2026-40967": "high"}


def test_with_the_pin_off_the_feed_reports_the_record(tmp_path: Path) -> None:
    _update()
    root = _write(tmp_path, "pom.xml", _pom("1.0.3"))
    assert _feed_cves(root, rules=[KNOWN]) == {CVE: "critical", "CVE-2026-40967": "high"}


def test_a_bom_managed_version_reaches_the_pin_alone(tmp_path: Path) -> None:
    """The feed does not judge a versionless Maven dependency, so a project that takes the
    version from `spring-ai-bom`, as Spring AI's docs show, is reported by the pin only."""
    _update()
    assert _feed_cves(FIXTURES / "vulnerable", rules=[KNOWN]) == {}
    assert RULE in {f.rule_id for f in run_scan(FIXTURES / "vulnerable").findings}


def test_without_aak_update_the_bundled_feed_holds_neither_record(tmp_path: Path) -> None:
    root = _write(tmp_path, "pom.xml", _pom("1.0.3"))
    assert _feed_cves(root, rules=[KNOWN]) == {}


# ---- the ledger -----------------------------------------------------------------------------

_HEADING = re.compile(r"\n## 2026-12-07 \((?:unreleased|v\d+\.\d+\.\d+)\): CVE-2026-22738, ")


def _ledger_section() -> str:
    text = (HERE.parent / "CHANGELOG.cves.md").read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-07 section for CVE-2026-22738 is missing"
    return text[match.start():text.index("\n## ", match.start() + 1)]


def test_the_ledger_row_names_the_pin_and_no_issue() -> None:
    rows = [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]
    assert len(rows) == 1 and rows[0].startswith(f"| {CVE} | 9.8 |")
    assert f"**New pin** `{RULE}` (CRITICAL)" in rows[0] and rows[0].rstrip().endswith("| not filed |")
    assert "out of scope" not in rows[0].lower()

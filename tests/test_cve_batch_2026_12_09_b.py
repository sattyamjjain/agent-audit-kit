"""2026-12-09, group b: six flyto-core records the CVE watcher had not filed, and four filed ones
re-judged now that AAK reads the images that ship them.

* Flyto2 Core (PyPI `flyto-core`): CVE-2026-67424, CVE-2026-67427, CVE-2026-67428 and
  CVE-2026-55787, all HIGH, join AAK-MCP-FLYTO-CVE-2026-67425-001, whose floor moves from 2.26.6,
  a git tag PyPI never had, to 2.26.7. CVE-2026-67429 and CVE-2026-67426, CRITICAL, join
  AAK-MCP-FLYTO-CVE-2026-77312-001 (below 2.26.8). The bundled feed reported them and now stands
  down on the rules' line.
* ArcadeDB: CVE-2026-68578 (#528) and CVE-2026-67357 (#527), HIGH, ruled out of scope on
  2026-08-03, get the image rule AAK-MCP-ARCADEDB-CVE-2026-68578-001 (26.3.1 below 26.7.3).
  CVE-2026-75845 (#614), MEDIUM, ruled out of scope on 2026-08-19, joins
  AAK-MCP-ARCADEDB-CVE-2026-134327-001 for tags from 26.3.2 below 26.8.1.
* SurrealDB: CVE-2026-121419 (#1184), left to the advisory feed on 2026-11-07, joins
  AAK-MCP-SURREALDB-CVE-2026-134293-001 for tags below v3.3.0.

NVD's API records are saved unedited under tests/fixtures/nvd_cna. `CHANGELOG.cves.md` holds the
reasoning. Nothing here touches the network.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import container_image_pins
from agent_audit_kit.scanners import mcp_cve_pins_2026_07 as pins
from agent_audit_kit.scanners.known_vulns import evidence_cves
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
IMAGE_ENDING = "Mirrors under another registry are not matched, and commented-out lines are skipped."

# flyto-core
REDIRECT, ENV_VARS, NO_GUARD, MAPPED = "CVE-2026-67424", "CVE-2026-67427", "CVE-2026-67428", "CVE-2026-55787"
DOWNLOAD, VERIFIER = "CVE-2026-67429", "CVE-2026-67426"
FLYTO_HIGH_RULE = "AAK-MCP-FLYTO-CVE-2026-67425-001"
FLYTO_CRITICAL_RULE = "AAK-MCP-FLYTO-CVE-2026-77312-001"
FLYTO_HIGH_OLD = ["CVE-2026-67425", "CVE-2026-55786"]
FLYTO_CRITICAL_OLD = ["CVE-2026-77312", "CVE-2026-77313", "CVE-2026-77314", "CVE-2026-77315", "CVE-2026-77316"]
FLYTO = (REDIRECT, ENV_VARS, NO_GUARD, MAPPED, DOWNLOAD, VERIFIER)
# ArcadeDB and SurrealDB
UNBOUND, SETTINGS_LEAK, SET_SETTING, SESSION = "CVE-2026-68578", "CVE-2026-67357", "CVE-2026-75845", "CVE-2026-121419"
ARCADE_HIGH_RULE = "AAK-MCP-ARCADEDB-CVE-2026-68578-001"
ARCADE_MEDIUM_RULE = "AAK-MCP-ARCADEDB-CVE-2026-134327-001"
SURREAL_RULE = "AAK-MCP-SURREALDB-CVE-2026-134293-001"
ARCADE_MEDIUM_OLD = ["CVE-2026-134327", "CVE-2026-134324", "CVE-2026-134329"]
SURREAL_OLD = "CVE-2026-134293"
IMAGES = ("arcadedata/arcadedb", "arcadedata/arcadedb-headless", "arcadedata/arcadedb-minimal")

GHSAS = {
    REDIRECT: "GHSA-c9hr-64h3-gxpc", ENV_VARS: "GHSA-hr7p-wg7r-hg9m", NO_GUARD: "GHSA-pgwh-4jj4-qm8v",
    MAPPED: "GHSA-794r-5rp2-fpg8", DOWNLOAD: "GHSA-2956-977x-2w3r", VERIFIER: "GHSA-jx74-cqjv-2c67",
    UNBOUND: "GHSA-6x73-v3rc-f57c", SETTINGS_LEAK: "GHSA-p9wc-4fhr-78wm", SET_SETTING: "GHSA-pff6-hp53-pj54",
    SESSION: "GHSA-pgh9-49q4-hqcx",
}
# record -> the issue the watcher filed it under.
ISSUES: dict[str, str] = {
    **{cve: "not filed" for cve in FLYTO},
    UNBOUND: "#528", SETTINGS_LEAK: "#527", SET_SETTING: "#614", SESSION: "#1184",
}
# record -> the rule that carries it now.
CARRIER = {
    REDIRECT: FLYTO_HIGH_RULE, ENV_VARS: FLYTO_HIGH_RULE, NO_GUARD: FLYTO_HIGH_RULE, MAPPED: FLYTO_HIGH_RULE,
    DOWNLOAD: FLYTO_CRITICAL_RULE, VERIFIER: FLYTO_CRITICAL_RULE,
    UNBOUND: ARCADE_HIGH_RULE, SETTINGS_LEAK: ARCADE_HIGH_RULE, SET_SETTING: ARCADE_MEDIUM_RULE,
    SESSION: SURREAL_RULE,
}


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _image(root: Path, ref: str) -> list[Finding]:
    _write(root, "docker-compose.yml", f"services:\n  app:\n    image: {ref}\n")
    return container_image_pins.scan(root)[0]


def _named(findings: list[Finding], rule_id: str) -> list[list[str]]:
    """The records each finding of the rule names in its evidence, in order."""
    return [re.findall(r"CVE-\d{4}-\d+", f.evidence) for f in findings if f.rule_id == rule_id]


def _flyto(root: Path, version: str) -> list[Finding]:
    return run_scan(_write(root, "requirements.txt", f"flyto-core=={version}\n")).findings


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: level for f in findings if f.rule_id == KNOWN
            for text, level in advisories(f) for cve in evidence_cves(text)}


def _osv(ident: str, alias: str, introduced: str, fixed: str, severity: str, score: float) -> dict[str, Any]:
    return {"id": ident, "aliases": [alias], "ecosystem": "PyPI", "name": "flyto-core",
            "ranges": [{"introduced": introduced, "fixed": fixed}], "versions": [], "fixed": [fixed],
            "severity": severity, "score": score, "scored_by": "cvss3",
            "url": f"https://osv.dev/vulnerability/{ident}"}


# The flyto-core entries of the advisory feed bundled with 0.7.2 (built 2026-12-09), from OSV's
# GHSA records; its PYSEC twins all start at 0. The tests read them from this copy, as the
# shipped file changes at every release (tests/conftest.py).
SHIPPED_0_7_2 = [
    _osv("GHSA-qq9q-xgm3-xv9g", "CVE-2026-67425", "0", "2.26.7", "HIGH", 8.6),
    _osv("GHSA-c9hr-64h3-gxpc", REDIRECT, "0", "2.26.7", "HIGH", 8.5),
    _osv("GHSA-hr7p-wg7r-hg9m", ENV_VARS, "0", "2.26.7", "HIGH", 8.6),
    _osv("GHSA-pgwh-4jj4-qm8v", NO_GUARD, "0", "2.26.7", "HIGH", 8.5),
    _osv("GHSA-794r-5rp2-fpg8", MAPPED, "0", "2.26.3", "HIGH", 7.1),
    _osv("GHSA-2956-977x-2w3r", DOWNLOAD, "0", "2.26.7", "CRITICAL", 10.0),
    _osv("GHSA-jx74-cqjv-2c67", VERIFIER, "2.26.6", "2.26.7", "CRITICAL", 9.3),
]


@pytest.fixture
def shipped_flyto(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    feed = tmp_path_factory.mktemp("feed") / "advisories.json"
    feed.write_text(json.dumps({"generated_at": "2026-12-09T10:07:52Z", "source": "0.7.2's flyto-core entries",
                                "entries": SHIPPED_0_7_2, "nvd": [], "launch": []}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", feed)


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "opening"), [
    (REDIRECT, "security-advisories@github.com", "Flyto2 Core is an execution kernel for automation and "
     "AI-agent workflows. Prior to 2.26.7, the HTTP modules http.get, http.request, and http.batch"),
    (ENV_VARS, "security-advisories@github.com", "Flyto2 Core is an execution kernel for automation and "
     "AI-agent workflows. Prior to 2.26.6, the workflow engine variable resolver expands ${env.VAR}"),
    (NO_GUARD, "security-advisories@github.com", "Flyto2 Core is an execution kernel for automation and "
     "AI-agent workflows. Prior to 2.26.7, HTTP-emitting modules"),
    (MAPPED, "security-advisories@github.com", "Flyto2 Core is an execution kernel for automation and "
     "AI-agent workflows. Prior to 2.26.3, validate_url_ssrf and is_private_ip"),
    (DOWNLOAD, "security-advisories@github.com", "Flyto2 Core is an execution kernel for automation and "
     "AI-agent workflows. Prior to 2.26.6, image.download and related file-writing modules"),
    (VERIFIER, "security-advisories@github.com", "Flyto2 Core is an execution kernel for automation and "
     "AI-agent workflows. Prior to 2.26.7, the standalone flyto-verification service"),
    (UNBOUND, "disclosure@vulncheck.com", "ArcadeDB versions before 26.7.3 fail to bind the authenticated "
     "principal in the MCP HTTP transport"),
    (SETTINGS_LEAK, "disclosure@vulncheck.com", "ArcadeDB versions before 26.7.3 contain an information "
     "disclosure vulnerability in the MCP get_server_settings tool"),
    (SET_SETTING, "disclosure@vulncheck.com", "ArcadeDB versions 26.4.2 through 26.7.3 contain an "
     "authorization bypass vulnerability in the set_server_setting MCP server-level tool"),
    (SESSION, "disclosure@vulncheck.com", "SurrealDB from 3.1.0 before 3.3.0 contains an improper "
     "authentication vulnerability where the MCP BoundSubject fingerprint uses the access method name"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    assert _text(cve).startswith(opening)


@pytest.mark.parametrize(("cve", "score", "band", "cwes"), [
    (REDIRECT, 8.5, "HIGH", ["CWE-918"]),
    (ENV_VARS, 8.6, "HIGH", ["CWE-522", "CWE-668", "CWE-693"]),
    (NO_GUARD, 8.5, "HIGH", ["CWE-918"]),
    (MAPPED, 7.1, "HIGH", ["CWE-918"]),
    (DOWNLOAD, 10.0, "CRITICAL", ["CWE-22", "CWE-73"]),
    (VERIFIER, 9.3, "CRITICAL", ["CWE-306", "CWE-522", "CWE-918"]),
    (UNBOUND, 7.5, "HIGH", ["CWE-306"]),
    (SETTINGS_LEAK, 7.5, "HIGH", ["CWE-200"]),
    (SET_SETTING, 6.3, "MEDIUM", ["CWE-269"]),
    (SESSION, 8.1, "HIGH", ["CWE-269"]),
])
def test_the_score_the_ledger_states(cve: str, score: float, band: str, cwes: list[str]) -> None:
    (scored,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (scored["cvssData"]["baseScore"], scored["cvssData"]["baseSeverity"]) == (score, band)
    assert [d["value"] for w in _nvd(cve)["cve"]["weaknesses"] for d in w["description"]] == cwes


@pytest.mark.parametrize("cve", sorted(GHSAS))
def test_records_cite_the_vendor_advisory(cve: str) -> None:
    owner = {**{c: "flytohub/flyto-core" for c in FLYTO}, UNBOUND: "ArcadeData/arcadedb",
             SETTINGS_LEAK: "ArcadeData/arcadedb", SET_SETTING: "ArcadeData/arcadedb",
             SESSION: "surrealdb/surrealdb"}[cve]
    url = f"https://github.com/{owner}/security/advisories/{GHSAS[cve]}"
    assert url in [r["url"] for r in _nvd(cve)["cve"]["references"]]


def test_which_package_each_record_names() -> None:
    """Flyto's and ArcadeDB's records name a vendor and product alone; SurrealDB's the crate."""
    package_map = nvd_feed.load_package_map()
    for cve in (*FLYTO, UNBOUND, SETTINGS_LEAK, SET_SETTING):
        assert nvd_feed.record_packages(_nvd(cve), package_map) == []
        assert nvd_feed.record_entries(_nvd(cve), package_map, nvd_feed.Tally(), nvd_feed.load_launch_map()) == []
        (data,) = _nvd(cve)["cve"]["affected"][0]["affectedData"]
        assert "packageURL" not in data and "collectionURL" not in data
    assert nvd_feed.record_packages(_nvd(SESSION), package_map) == [("crates.io", "surrealdb", "packageURL")]


# ---- flyto-core -----------------------------------------------------------------------------


def test_the_high_flyto_rule() -> None:
    rule = RULES[FLYTO_HIGH_RULE]
    assert rule.severity is Severity.HIGH
    assert rule.cve_references == [*FLYTO_HIGH_OLD, ENV_VARS, REDIRECT, NO_GUARD, MAPPED]
    assert rule.owasp_mcp_references == ["MCP01:2025", "MCP04:2025", "MCP05:2025", "MCP07:2025"]
    assert rule.owasp_agentic_references == ["ASI02", "ASI03", "ASI04", "ASI05"]
    assert "below 2.26.7" in rule.title
    for text in (ENV_VARS, REDIRECT, NO_GUARD, MAPPED,
                 *(GHSAS[c] for c in (ENV_VARS, REDIRECT, NO_GUARD, MAPPED)), "`graphql/query.py`",
                 "`monitor/http_check.py`", "`enforce_outbound_url`", "the v2.26.6 git tag, which PyPI never had"):
        assert text in rule.description
    assert rule.remediation.startswith("Upgrade `flyto-core` to 2.26.7 or later and pin it; PyPI has no 2.26.6.")
    assert rule.limitations.endswith("and `aak fix` now writes 2.26.7, a release that exists.")
    assert "The rule names all six records for every version it reports" in rule.limitations


def test_the_critical_flyto_rule() -> None:
    rule = RULES[FLYTO_CRITICAL_RULE]
    assert rule.severity is Severity.CRITICAL
    assert rule.cve_references == [*FLYTO_CRITICAL_OLD, DOWNLOAD, VERIFIER]
    assert rule.owasp_mcp_references == ["MCP05:2025", "MCP02:2025", "MCP04:2025", "MCP07:2025", "MCP01:2025"]
    assert rule.owasp_agentic_references == ["ASI02", "ASI03", "ASI04", "ASI05"]
    for text in (DOWNLOAD, VERIFIER, GHSAS[DOWNLOAD], GHSAS[VERIFIER], "CVSS 3.1 10.0", "9.3, CWE-306",
                 "`validate_path_with_env_config` in 2.26.7", "absent from 2.26.4 and ships in 2.26.5"):
        assert text in rule.description
    assert "keep `flyto-verification` from any caller you do not trust" in rule.remediation
    for text in ("PyPI has no 2.26.6, so 2.26.7 is the one release this rule reports and that rule does not",
                 "though CVE-2026-67426 reaches 2.26.5 alone", "(2026-12-09)"):
        assert text in rule.limitations


def test_one_row_each_and_the_floor_that_moved() -> None:
    high = [(p.floor, p.fix_label, p.introduced) for p in pins._PINS if p.rule_id == FLYTO_HIGH_RULE]
    critical = [(p.floor, p.fix_label) for p in pins._PINS if p.rule_id == FLYTO_CRITICAL_RULE]
    assert high == [((2, 26, 7), "2.26.7", None)]
    assert critical == [((2, 26, 8), "2.26.8")]
    assert FLYTO_HIGH_RULE in PIN_TABLE_FIXABLE and FLYTO_CRITICAL_RULE in PIN_TABLE_FIXABLE


# What each version gets: (the HIGH rule, the CRITICAL rule), as read in the wheels.
@pytest.mark.parametrize(("version", "high", "critical"), [
    ("1.0.0", True, True),
    ("2.26.2", True, True),    # CVE-2026-55787: no transition-address unwrapping
    ("2.26.3", True, True),
    ("2.26.4", True, True),    # no verification service yet
    ("2.26.5", True, True),    # the service ships; redirects unchecked; ${env.*} expanded
    ("2.26.6", True, True),    # a git tag alone: reported since 2026-12-09
    ("2.26.7", False, True),   # the HIGH rule's floor; CVE-2026-77312 and the rest remain
    ("2.26.8", False, False),
    ("2.41.0", False, False),
])
def test_flyto_versions(tmp_path: Path, version: str, high: bool, critical: bool) -> None:
    ids = {f.rule_id for f in _flyto(tmp_path, version)}
    assert (FLYTO_HIGH_RULE in ids) is high and (FLYTO_CRITICAL_RULE in ids) is critical


@pytest.mark.usefixtures("shipped_flyto")
@pytest.mark.parametrize("version", ["1.0.0", "2.26.2", "2.26.5", "2.26.6", "2.26.7", "2.26.8"])
def test_the_bundled_feed_stands_down_on_the_rules_line(tmp_path: Path, version: str) -> None:
    """0.7.2's bundled feed holds all six from OSV; with the rules naming them, none is reported
    beside a rule on the same line."""
    assert not set(_feed(_flyto(tmp_path, version))) & set(FLYTO)


@pytest.mark.parametrize(("version", "expected"), [
    ("2.26.2", {DOWNLOAD: Severity.CRITICAL, REDIRECT: Severity.HIGH, ENV_VARS: Severity.HIGH,
                NO_GUARD: Severity.HIGH, MAPPED: Severity.HIGH}),
    ("2.26.5", {DOWNLOAD: Severity.CRITICAL, REDIRECT: Severity.HIGH, ENV_VARS: Severity.HIGH,
                NO_GUARD: Severity.HIGH}),
    ("2.26.6", {DOWNLOAD: Severity.CRITICAL, VERIFIER: Severity.CRITICAL, REDIRECT: Severity.HIGH,
                ENV_VARS: Severity.HIGH, NO_GUARD: Severity.HIGH}),
    ("2.26.7", {}),
])
@pytest.mark.usefixtures("shipped_flyto")
def test_the_feed_alone_would_report_them(tmp_path: Path, version: str, expected: dict[str, Severity]) -> None:
    """Not vacuous: with the rules filtered out before the stand-down pass, the feed reports
    these records on the same line. OSV's GHSA entry for CVE-2026-67426 starts at 2.26.6."""
    root = _write(tmp_path, "requirements.txt", f"flyto-core=={version}\n")
    found = _feed(run_scan(root, rules=[KNOWN]).findings)
    assert {cve: band for cve, band in found.items() if cve in FLYTO} == expected


@pytest.mark.usefixtures("shipped_flyto")
def test_the_flyto_fixtures() -> None:
    root = CVES / "cve-2026-67424-flyto-core"
    vulnerable = run_scan(root / "vulnerable").findings
    assert {f.rule_id: f.severity for f in vulnerable if f.rule_id.startswith("AAK-MCP-FLYTO-")} == {
        FLYTO_HIGH_RULE: Severity.HIGH, FLYTO_CRITICAL_RULE: Severity.CRITICAL}
    assert not set(_feed(vulnerable)) & set(FLYTO)
    assert not [f for f in run_scan(root / "negative").findings if f.rule_id.startswith("AAK-MCP-FLYTO-")]
    # The stated limitation: 2.26.6, which PyPI never had, is reported.
    (limited,) = [f for f in run_scan(root / "limitations").findings if f.rule_id == FLYTO_HIGH_RULE]
    assert "'flyto-core==2.26.6'" in limited.evidence and "fixed in 2.26.7" in limited.evidence


def test_aak_fix_writes_a_release_pypi_has(tmp_path: Path) -> None:
    requirements = _write(tmp_path, "requirements.txt", "flyto-core==2.26.6\n") / "requirements.txt"
    result = CliRunner().invoke(cli, ["fix", str(tmp_path), "--rule", FLYTO_HIGH_RULE])
    assert result.exit_code == 0, result.output
    assert f"{FLYTO_HIGH_RULE}: Raised 1 flyto-core declaration(s) to 2.26.7" in result.output
    assert requirements.read_text(encoding="utf-8") == "flyto-core==2.26.7\n"


# ---- ArcadeDB: the new HIGH rule ------------------------------------------------------------


def test_the_new_arcadedb_rule() -> None:
    rule = RULES[ARCADE_HIGH_RULE]
    assert rule.severity is Severity.HIGH and rule.category.value == "supply-chain"
    assert rule.cve_references == [UNBOUND, SETTINGS_LEAK]
    assert rule.owasp_mcp_references == ["MCP07:2025", "MCP01:2025", "MCP02:2025", "MCP04:2025"]
    assert rule.owasp_agentic_references == ["ASI03", "ASI04"]
    assert rule.aicm_references == ["IAM-01", "IAM-05", "DSP-17", "STA-08"]
    assert "from 26.3.1 below 26.7.3" in rule.title and "<" not in rule.title
    for text in (UNBOUND, SETTINGS_LEAK, GHSAS[UNBOUND], GHSAS[SETTINGS_LEAK], "CVSS 3.1 7.5, CWE-306",
                 "7.5, CWE-200", "`arcadedb.ha.clusterToken`", "`MCPToolUtils.resolveDatabase`",
                 "`GlobalConfiguration.isHidden()`", "26.7.2 has neither change"):
        assert text in rule.description
    assert "`arcadedb-headless`" in rule.remediation and "`arcadedb.ha.clusterToken`" in rule.remediation


def test_the_new_rules_limitations() -> None:
    limitations = RULES[ARCADE_HIGH_RULE].limitations
    assert limitations.startswith("Reads image references only") and limitations.endswith(
        "this rule reads the images since 2026-12-09. `docker.io/arcadedata/...` is not matched.")
    for text in ("CVE-2026-67357 from 26.4.2", "(26.12.1-SNAPSHOT, then 27.1.1-SNAPSHOT)", "a 26.11.1-SNAPSHOT of 2026-10-05",
                 "MCP is off by default and lists `root` alone", "`com.arcadedb` coordinate",
                 "`arcadedb-embedded` is not read", "ledgered on 2026-08-03 with no pin"):
        assert text in limitations
    assert "out of scope" not in limitations


def test_the_new_rules_rows() -> None:
    rows = [(p.image, p.introduced, p.floor, p.cves, p.floating_affected, p.suffix)
            for p in container_image_pins._PINS if p.rule_id == ARCADE_HIGH_RULE]
    assert rows == [row for image in IMAGES for row in (
        (image, (26, 3, 1), (26, 4, 2), (UNBOUND,), False, None),
        (image, (26, 4, 2), (26, 7, 3), (UNBOUND, SETTINGS_LEAK), False, None))]
    assert ARCADE_HIGH_RULE not in PIN_TABLE_FIXABLE


# Every Docker Hub tag shape around the bounds; each three-part tag exists for all three images.
@pytest.mark.parametrize(("tag", "named"), [
    ("26.2.2", None),                      # no MCP classes
    ("26.3.1", [UNBOUND]),                 # MCP ships with no user bound
    ("26.3", [UNBOUND]),
    ("26.3.2", [UNBOUND]),                 # get_server_settings, but no cluster token yet
    ("26.4.2", [UNBOUND, SETTINGS_LEAK]),  # the token and the headers that take it
    ("26.4", [UNBOUND, SETTINGS_LEAK]),
    ("26.7.2", [UNBOUND, SETTINGS_LEAK]),  # the last release before both fixes
    ("26.7", None),                        # the line's newest patch is fixed
    ("26.7.3", None),
    ("26.8.1", None),
    ("latest", None),                      # builds after 26.8.1 on 2026-12-09
])
@pytest.mark.parametrize("image", IMAGES)
def test_arcadedb_tags(tmp_path: Path, image: str, tag: str, named: list[str] | None) -> None:
    found = _named(_image(tmp_path, f"{image}:{tag}"), ARCADE_HIGH_RULE)
    assert found == ([] if named is None else [named])


def test_untagged_and_the_full_registry_name_are_quiet(tmp_path: Path) -> None:
    assert not _named(_image(tmp_path / "a", "arcadedata/arcadedb-minimal"), ARCADE_HIGH_RULE)
    assert not _named(_image(tmp_path / "b", "docker.io/arcadedata/arcadedb:26.7.2"), ARCADE_HIGH_RULE)


def test_the_new_rules_fixtures() -> None:
    root = CVES / "cve-2026-68578-arcadedb"
    (vulnerable,) = [f for f in run_scan(root / "vulnerable").findings if f.rule_id == ARCADE_HIGH_RULE]
    assert vulnerable.severity is Severity.HIGH and vulnerable.line_number == 5
    assert vulnerable.cve_references == [UNBOUND, SETTINGS_LEAK]
    assert vulnerable.evidence == (
        "`arcadedata/arcadedb-headless:26.7.2` in docker-compose.yml: ArcadeDB from 26.4.2 below 26.7.3 "
        f"({UNBOUND}, {SETTINGS_LEAK}). Fixed in 26.7.3.")
    # 26.7.3: this rule is quiet, the 26.11.1 rule still reports it.
    negative = {f.rule_id for f in run_scan(root / "negative").findings}
    assert ARCADE_HIGH_RULE not in negative and ARCADE_MEDIUM_RULE in negative
    assert not {f.rule_id for f in run_scan(root / "before-mcp").findings} & {ARCADE_HIGH_RULE, ARCADE_MEDIUM_RULE}


def test_the_limitation_pair() -> None:
    pair = HERE / "fixtures" / "limitations" / ARCADE_HIGH_RULE
    assert [f.rule_id for f in run_scan(pair / "positive", rules=[ARCADE_HIGH_RULE]).findings] == [ARCADE_HIGH_RULE]
    blind = run_scan(pair / "blind_spot").findings
    assert not [f for f in blind if f.rule_id.startswith("AAK-MCP-ARCADEDB-") or f.rule_id == KNOWN]
    pom = (pair / "blind_spot" / "pom.xml").read_text(encoding="utf-8")
    assert "<groupId>com.arcadedb</groupId>" in pom and "<version>26.7.2</version>" in pom


def _override_modules() -> set[str]:
    tree = ast.parse((HERE / "test_findings_match_registry.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "SEVERITY_OVERRIDE_MODULES" for t in node.targets):
            return set(ast.literal_eval(node.value))
    raise AssertionError("SEVERITY_OVERRIDE_MODULES not found")


def test_why_the_two_high_records_have_their_own_rule() -> None:
    """The 26.11.1 rule is MEDIUM, and the image module may not change a finding's severity."""
    assert "container_image_pins.py" not in _override_modules()
    assert RULES[ARCADE_MEDIUM_RULE].severity is Severity.MEDIUM
    assert not {UNBOUND, SETTINGS_LEAK} & set(RULES[ARCADE_MEDIUM_RULE].cve_references)


# ---- ArcadeDB: CVE-2026-75845 joins the MEDIUM rule -----------------------------------------


def test_the_medium_rule_names_it() -> None:
    rule = RULES[ARCADE_MEDIUM_RULE]
    assert rule.severity is Severity.MEDIUM
    assert rule.cve_references == [*ARCADE_MEDIUM_OLD, SET_SETTING]
    assert "or the caller's role" in rule.title
    for text in (SET_SETTING, GHSAS[SET_SETTING], "6.3, CWE-269", "`SetServerSettingTool` ships in 26.3.2",
                 "earlier than NVD's 26.4.2", "26.8.1 adds `checkServerAdmin`"):
        assert text in rule.description
    assert "`allowAdmin` off below 26.8.1" in rule.remediation
    assert rule.limitations.endswith(
        "CVE-2026-75845 needs `allowAdmin` on and an allowed account other than `root`, and joined on "
        "2026-12-09; the two HIGH records fixed in 26.7.3 (CVE-2026-68578, CVE-2026-67357) are "
        "AAK-MCP-ARCADEDB-CVE-2026-68578-001's.")


def test_the_medium_rules_rows() -> None:
    rows = [(p.image, p.introduced, p.floor, p.cves, p.floating_affected)
            for p in container_image_pins._PINS if p.rule_id == ARCADE_MEDIUM_RULE]
    schema, gremlin, exists = ARCADE_MEDIUM_OLD
    assert rows == [
        (IMAGES[0], (26, 3, 1), (26, 3, 2), (schema, gremlin), False),
        (IMAGES[0], (26, 3, 2), (26, 4, 2), (schema, gremlin, SET_SETTING), False),
        (IMAGES[0], (26, 4, 2), (26, 8, 1), (schema, gremlin, exists, SET_SETTING), False),
        (IMAGES[0], (26, 8, 1), (26, 11, 1), (schema, gremlin, exists), False),
        *(row for image in IMAGES[1:] for row in (
            (image, (26, 3, 1), (26, 3, 2), (schema,), False),
            (image, (26, 3, 2), (26, 4, 2), (schema, SET_SETTING), False),
            (image, (26, 4, 2), (26, 8, 1), (schema, exists, SET_SETTING), False),
            (image, (26, 8, 1), (26, 11, 1), (schema, exists, gremlin), True))),
    ]


@pytest.mark.parametrize(("tag", "names_it"), [
    ("26.3.1", False),   # the tool is not there yet
    ("26.3.2", True),    # set_server_setting checks allowAdmin alone
    ("26.3", True),      # the line's newest patch is 26.3.2
    ("26.4.2", True),
    ("26.7.3", True),    # NVD's last affected release
    ("26.7", True),
    ("26.8.1", False),   # checkServerAdmin
    ("26.10.1", False),
])
@pytest.mark.parametrize("image", IMAGES)
def test_where_the_evidence_names_it(tmp_path: Path, image: str, tag: str, names_it: bool) -> None:
    (named,) = _named(_image(tmp_path, f"{image}:{tag}"), ARCADE_MEDIUM_RULE)
    assert (SET_SETTING in named) is names_it


def test_the_set_setting_fixtures() -> None:
    root = CVES / "cve-2026-75845-arcadedb"
    (vulnerable,) = [f for f in run_scan(root / "vulnerable").findings if f.rule_id == ARCADE_MEDIUM_RULE]
    assert vulnerable.evidence == (
        "`arcadedata/arcadedb-minimal:26.3.2` in docker-compose.yml: ArcadeDB from 26.3.2 below 26.11.1 "
        f"(CVE-2026-134327, {SET_SETTING}). Fixed in 26.11.1, which this image does not have; use arcadedata/arcadedb.")
    assert vulnerable.cve_references == RULES[ARCADE_MEDIUM_RULE].cve_references
    (negative,) = [f for f in run_scan(root / "negative").findings if f.rule_id == ARCADE_MEDIUM_RULE]
    assert SET_SETTING not in negative.evidence and "from 26.8.1 below 26.11.1" in negative.evidence


# ---- SurrealDB: CVE-2026-121419 joins the image rule ----------------------------------------


def test_the_surrealdb_rule_names_it() -> None:
    rule = RULES[SURREAL_RULE]
    assert rule.severity is Severity.HIGH
    assert rule.cve_references == [SURREAL_OLD, SESSION]
    assert rule.owasp_mcp_references == ["MCP05:2025", "MCP04:2025", "MCP07:2025"]
    assert rule.owasp_agentic_references == ["ASI02", "ASI03", "ASI04", "ASI05"]
    assert "below v3.3.0 another user's token takes over an MCP session" in rule.title
    for text in (SESSION, GHSAS[SESSION], "CVSS 3.1 8.1, CWE-269", "`BoundSubject` takes `session.au.id()`",
                 "from v3.1.0-beta.1 to v3.3.0-beta.3", "crates.io's 3.2.7 (8 Dec)", "v3.3.0-beta.4 and v3.3.0"):
        assert text in rule.description
    assert "below v3.3.0 do not let users of a JWT or bearer access method reach the HTTP MCP route" in (
        rule.remediation)
    assert rule.limitations.endswith(
        "The session flaw needs a JWT or bearer access method and the HTTP route, which the rule does not "
        "read (2026-12-09).")
    assert "but read as v3.3.0, so their evidence names CVE-2026-134293 alone" in rule.limitations


def test_the_surrealdb_rows() -> None:
    rows = [(p.image, p.introduced, p.floor, p.range_label, p.cves)
            for p in container_image_pins._PINS if p.rule_id == SURREAL_RULE]
    assert rows == [
        ("surrealdb/surrealdb", (3, 1, 0), (3, 3, 0), "from v3.1.0 below v4.0.0", (SURREAL_OLD, SESSION)),
        ("surrealdb/surrealdb", (3, 3, 0), (4, 0, 0), "from v3.3.0 below v4.0.0", (SURREAL_OLD,)),
    ]


@pytest.mark.parametrize(("tag", "named"), [
    ("v3.0.5", None),
    ("v3.1.0-beta.1", [SURREAL_OLD, SESSION]),
    ("v3.1", [SURREAL_OLD, SESSION]),
    ("v3.2.6", [SURREAL_OLD, SESSION]),
    ("v3.2", [SURREAL_OLD, SESSION]),       # the v3.2.7 image on 2026-12-09
    ("v3.2.7", [SURREAL_OLD, SESSION]),
    ("v3.3.0-beta.3", [SURREAL_OLD]),       # has the flaw, reads as v3.3.0: the limitation
    ("v3.3.0", [SURREAL_OLD]),
    ("v3.3", [SURREAL_OLD]),
    ("v3.3.5", [SURREAL_OLD]),
    ("v4.0.0", None),
    ("latest", None),
])
def test_surrealdb_tags(tmp_path: Path, tag: str, named: list[str] | None) -> None:
    found = _named(_image(tmp_path, f"surrealdb/surrealdb:{tag}"), SURREAL_RULE)
    assert found == ([] if named is None else [named])


def test_the_surrealdb_fixtures() -> None:
    root = CVES / "cve-2026-121419-surrealdb"
    assert _named(run_scan(root / "vulnerable").findings, SURREAL_RULE) == [[SURREAL_OLD, SESSION]]
    assert _named(run_scan(root / "negative").findings, SURREAL_RULE) == [[SURREAL_OLD]]
    assert _named(run_scan(root / "limitations").findings, SURREAL_RULE) == [[SURREAL_OLD]]
    assert "v3.3.0-beta.3" in (root / "limitations" / "docker-compose.yml").read_text(encoding="utf-8")


def test_the_crate_is_still_reported_by_the_bundled_feed(tmp_path: Path) -> None:
    lock = ('version = 4\n\n[[package]]\nname = "surrealdb"\nversion = "3.2.6"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
    assert _feed(run_scan(_write(tmp_path, "Cargo.lock", lock)).findings) == {SESSION: Severity.HIGH}


# ---- the registry ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "rule_id"), sorted(CARRIER.items()))
def test_one_rule_carries_each_record(cve: str, rule_id: str) -> None:
    assert [r for r, rule in RULES.items() if cve in rule.cve_references] == [rule_id]


def test_image_rules_say_where_they_stop() -> None:
    for rule_id in (ARCADE_HIGH_RULE, ARCADE_MEDIUM_RULE, SURREAL_RULE):
        assert RULES[rule_id].limitations.startswith("Reads image references only")


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1209_b", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in sorted(ISSUES)]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


def test_the_watcher_files_none_of_the_ten(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ISSUES) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_the_six_flyto_records(tmp_path: Path) -> None:
    """Not vacuous: on the ledger with this section cut out, the dry run files each flyto record;
    the four filed ones keep their earlier rows."""
    text = LEDGER.read_text(encoding="utf-8")
    start = _HEADING.search(text)
    assert start
    end = text.index("\n## ", start.start() + 1)
    (tmp_path / "ledger.md").write_text(text[:start.start()] + text[end:], encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(FLYTO)


# ---- the ledger -----------------------------------------------------------------------------

_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-09 \((?:unreleased|v\d+\.\d+\.\d+)\): 6 records the watcher has not filed "
                      r"and 4 re-judged, flyto-core's joined to its two rules")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-09 group b section is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(cve: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    assert f"`{CARRIER[cve]}`" in rows[0]
    assert "out of scope" not in rows[0].lower()
    assert rows[0].startswith(f"| {cve} | ") and ("**Correction**" in rows[0]) is (issue != "not filed")


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


def test_the_headings() -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {REDIRECT}, {ENV_VARS}, {NO_GUARD} and {MAPPED} (not filed): joined to the HIGH Flyto2 Core rule",
        f"### {DOWNLOAD} and {VERIFIER} (not filed): joined to the CRITICAL Flyto2 Core rule",
        f"### {UNBOUND} (#528) and {SETTINGS_LEAK} (#527): new image pin 2026-12-09",
        f"### {SET_SETTING} (#614): joined to the MEDIUM ArcadeDB image rule",
        f"### {SESSION} (#1184): joined to the SurrealDB image rule",
    ]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue.
    The others are the ids inside the rules' names and the records those rules carried already,
    all ledgered before."""
    already = {"CVE-2026-67425", "CVE-2026-55786", "CVE-2026-77312", "CVE-2026-134293", "CVE-2026-134327"}
    assert set(_IDS.findall(_ledger_section())) == {*ISSUES, *GHSAS.values(), *already}
    tracked = _watcher()
    tracked.CHANGELOG_PATH = LEDGER
    assert already <= tracked._already_tracked()


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-09 (LABEL): 6 records the watcher has not filed and 4 re-judged, flyto-core's joined to "
        "its two rules, ArcadeDB and SurrealDB pinned by image, 1 new rule")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == set(CARRIER.values())
    # The one new rule; the others predate the section.
    assert [line for line in _ledger_section_rows() if "new image pin" in line] == [
        line for line in _ledger_section_rows() if line.startswith(f"| {UNBOUND} ")]


def test_the_section_sits_above_every_older_one() -> None:
    """Sections of the same day may sit above it (group a's lands beside it); every older
    section is below."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    above = re.findall(r"\n## (\d{4}-\d{2}-\d{2}) ", text[:match.start()])
    assert all(day >= "2026-12-09" for day in above)
    assert text.index("\n## 2026-12-09 (v0.7.2): 1 record the watcher has not filed") > match.start()


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1209_b", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_ten_shipped() -> None:
    """The ArcadeDB records leave the out-of-scope list and ship today; SurrealDB's keeps the
    date its feed entry shipped."""
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in (*FLYTO, UNBOUND, SETTINGS_LEAK, SET_SETTING):
        assert shipped[cve][0].isoformat() == "2026-12-09" and cve not in out_of_scope
    assert shipped[SESSION][0].isoformat() == "2026-11-07" and SESSION not in out_of_scope


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in ISSUES:
        assert published[cve] == _nvd(cve)["cve"]["published"]


def test_the_changelog_lines_sit_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.2]")
    for line in (f"- {FLYTO_HIGH_RULE} (HIGH) now carries four more Flyto2 Core records",
                 f"- New image rule {ARCADE_HIGH_RULE} (HIGH) for two ArcadeDB records"):
        assert unreleased < text.index(line) < released

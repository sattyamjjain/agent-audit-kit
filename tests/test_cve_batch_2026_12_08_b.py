"""2026-12-08, group b: seven records the CVE watcher had not filed.

* CVE-2026-145359 (MCPJungle, images): POST /init initialises an enterprise-mode server for an
  unauthenticated caller. AAK-MCP-MCPJUNGLE-CVE-2026-145359-001, HIGH, from v0.1.11, no fix.
* CVE-2026-145600 (SiYuan, image): the MCP client's OAuth callback took a response with no
  `iss`. AAK-MCP-SIYUAN-CVE-2026-145600-001, HIGH, from 3.7.3 below 3.8.12.
* CVE-2026-145566 (SiYuan, image): the MCP `unzip` tool extracted a zip bomb.
  AAK-MCP-SIYUAN-CVE-2026-145566-001, MEDIUM, from 3.7.0 below 3.9.0 (fixed in pre-releases).
* CVE-2026-145651 (Obot, image): cookie-authenticated POSTs from a sibling subdomain.
  AAK-MCP-OBOT-CVE-2026-145651-001, HIGH, below v0.28.2.
* CVE-2026-145588 (Crawl4AI, image): markdown generator options exhaust a worker's memory, the
  MCP `crawl` tool included. AAK-MCP-CRAWL4AI-CVE-2026-145588-001, MEDIUM, 0.6.0 below 0.9.6.
* CVE-2026-146595 (Repowise, PyPI): provider keys sent to a caller's base URL. Not on an MCP
  path, so left to the advisory feed.
* CVE-2026-137045 (BetterLinks, WordPress plugin): out of scope.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-08. `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
IMAGE_ENDING = "Mirrors under another registry are not matched, and commented-out lines are skipped."
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

JUNGLE, SIYUAN_OAUTH, SIYUAN_ZIP, OBOT, CRAWL, REPOWISE, BETTERLINKS = (
    "CVE-2026-145359", "CVE-2026-145600", "CVE-2026-145566", "CVE-2026-145651", "CVE-2026-145588",
    "CVE-2026-146595", "CVE-2026-137045")

JUNGLE_PIN = "AAK-MCP-MCPJUNGLE-CVE-2026-145359-001"
SIYUAN_OAUTH_PIN = "AAK-MCP-SIYUAN-CVE-2026-145600-001"
SIYUAN_ZIP_PIN = "AAK-MCP-SIYUAN-CVE-2026-145566-001"
OBOT_PIN = "AAK-MCP-OBOT-CVE-2026-145651-001"
CRAWL_PIN = "AAK-MCP-CRAWL4AI-CVE-2026-145588-001"

JUNGLE_HUB, JUNGLE_GHCR = "mcpjungle/mcpjungle", "ghcr.io/mcpjungle/mcpjungle"
SIYUAN_IMAGE, OBOT_IMAGE, CRAWL_IMAGE = "b3log/siyuan", "ghcr.io/obot-platform/obot", "unclecode/crawl4ai"

# rule -> (CVE, severity, fixture, OWASP MCP ids, OWASP Agentic ids, Adversa id)
NEW: dict[str, tuple[str, Severity, str, list[str], list[str], str]] = {
    JUNGLE_PIN: (JUNGLE, Severity.HIGH, "cve-2026-145359-mcpjungle",
                 ["MCP07:2025", "MCP05:2025", "MCP04:2025"], ["ASI03", "ASI04", "ASI05"], "ADV-AUTH-01"),
    # ASI08 since the 2026-12-10 section joined CVE-2026-147633, a kernel crash, to the rule.
    SIYUAN_OAUTH_PIN: (SIYUAN_OAUTH, Severity.HIGH, "cve-2026-145600-siyuan",
                       ["MCP01:2025", "MCP07:2025", "MCP04:2025"], ["ASI03", "ASI04", "ASI08"], "ADV-TOKEN-06"),
    SIYUAN_ZIP_PIN: (SIYUAN_ZIP, Severity.MEDIUM, "cve-2026-145566-siyuan",
                     ["MCP04:2025"], ["ASI02", "ASI04", "ASI08"], "ADV-DOS-01"),
    # MCP01 since the 2026-12-08 group e section joined two records to the rule, one of them a
    # static header value sent to another host.
    OBOT_PIN: (OBOT, Severity.HIGH, "cve-2026-145651-obot",
               ["MCP07:2025", "MCP01:2025", "MCP04:2025"], ["ASI03", "ASI04"], "ADV-SUPPLY-08"),
    CRAWL_PIN: (CRAWL, Severity.MEDIUM, "cve-2026-145588-crawl4ai",
                ["MCP04:2025"], ["ASI02", "ASI04", "ASI08"], "ADV-DOS-01"),
}

# Records a later section joined to a rule of this group: the 2026-12-08 group e section
# (tests/test_cve_batch_2026_12_08_e.py) adds two Obot records fixed in the same v0.28.2.
# CVE-2026-147633 joined the SiYuan OAuth rule in the 2026-12-10 section (the same 3.8.12 fix),
# and CVE-2026-147635 in the 2026-12-10 (b) section (the same fix again).
JOINED: dict[str, list[str]] = {OBOT_PIN: ["CVE-2026-145653", "CVE-2026-145652"],
                                SIYUAN_OAUTH_PIN: ["CVE-2026-147633", "CVE-2026-147635"]}

# record -> the issue the watcher filed it under; every record here was disposed before filing.
ISSUES: dict[str, str] = {cve: "not filed" for cve in (JUNGLE, SIYUAN_OAUTH, SIYUAN_ZIP, OBOT, CRAWL,
                                                       REPOWISE, BETTERLINKS)}
OUT_OF_SCOPE = (BETTERLINKS,)
# The records that name a registry package, whose entries `aak update` adds to the feed.
FEED = (JUNGLE, SIYUAN_ZIP, OBOT, CRAWL, REPOWISE)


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


def _image_ids(root: Path) -> list[str]:
    return [f.rule_id for f in container_image_pins.scan(root)[0]]


def _compose(root: Path, image: str) -> Path:
    return _write(root, "docker-compose.yml", f"services:\n  app:\n    image: {image}\n")


def _tag_ids(root: Path, image: str) -> set[str]:
    return set(_image_ids(_compose(root, image)))


def _gomod(root: Path, module: str, version: str) -> Path:
    return _write(root, "go.mod", f"module example.com/x\n\ngo 1.22\n\nrequire {module} {version}\n")


def _requirements(root: Path, line: str) -> Path:
    return _write(root, "requirements.txt", line + "\n")


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> advisory_feed.Written:
    """The feed `aak update` writes (HOME is per test) after reading NVD's records of the five
    records that name a registry package; OSV holds none of them under that package."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in FEED for e in _entries(cve)], None)
    return collector.write(now=NOW)


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: f.severity for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)}


def _rule_ids(root: Path) -> set[str]:
    return {f.rule_id for f in run_scan(root).findings}


def _names_cve(cve: str) -> list[str]:
    return [rule_id for rule_id, rule in RULES.items() if cve in rule.cve_references]


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "opening"), [
    (JUNGLE, "disclosure@vulncheck.com", "MCPJungle 0.1.11 through 0.4.7 contains a missing authentication"),
    (SIYUAN_OAUTH, "disclosure@vulncheck.com", "SiYuan before 3.8.12 contains an OAuth mix-up vulnerability in the MCP"),
    (SIYUAN_ZIP, "disclosure@vulncheck.com", "SiYuan before 3.9.0-alpha.14 contains a denial of service"),
    (OBOT, "disclosure@vulncheck.com", "Obot before 0.28.2 contains a cross-site request forgery"),
    (CRAWL, "disclosure@vulncheck.com", "Crawl4AI Docker server before 0.9.6 contains a memory exhaustion"),
    (REPOWISE, "disclosure@vulncheck.com", "Repowise 0.57.0 through 0.63.0 contains a credential disclosure"),
    (BETTERLINKS, "security@wordfence.com", "The BetterLinks"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    assert _text(cve).startswith(opening)


@pytest.mark.parametrize(("cve", "score", "band"), [
    (JUNGLE, 8.1, "HIGH"), (SIYUAN_OAUTH, 8.0, "HIGH"), (SIYUAN_ZIP, 5.5, "MEDIUM"), (OBOT, 7.1, "HIGH"),
    (CRAWL, 6.5, "MEDIUM"), (REPOWISE, 6.5, "MEDIUM"), (BETTERLINKS, 6.4, "MEDIUM"),
])
def test_scores_decide_each_band(cve: str, score: float, band: str) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (score, band)


@pytest.mark.parametrize(("cve", "reference"), [
    (JUNGLE, "https://github.com/mcpjungle/MCPJungle/blob/0.4.7/internal/api/server.go#L196"),
    (SIYUAN_OAUTH, "https://github.com/siyuan-note/siyuan/security/advisories/GHSA-gh54-3mj7-84w5"),
    (SIYUAN_ZIP, "https://github.com/siyuan-note/siyuan/security/advisories/GHSA-8q96-3944-pwp2"),
    (SIYUAN_ZIP, "https://github.com/siyuan-note/siyuan/commit/299c7672eceeb1926e639c89715085912ae9900c"),
    (OBOT, "https://github.com/obot-platform/obot/security/advisories/GHSA-jwgp-hqmv-m4p6"),
    (CRAWL, "https://github.com/unclecode/crawl4ai/security/advisories/GHSA-jfhw-vrxg-wpcw"),
    (REPOWISE, "https://github.com/repowise-dev/repowise/issues/7029"),
    (BETTERLINKS, "https://plugins.trac.wordpress.org/browser/betterlinks/tags/3.1.7/includes/Admin/Ajax.php#L258"),
])
def test_records_cite_the_vendor_source(cve: str, reference: str) -> None:
    assert reference in [r["url"] for r in _nvd(cve)["cve"]["references"]]


def test_the_siyuan_oauth_record_cites_the_july_commit_not_the_fix() -> None:
    """3083e410 added the mismatch check in v3.8.0; the fix is 38b8aa2e, in v3.8.12-alpha.1."""
    urls = [r["url"] for r in _nvd(SIYUAN_OAUTH)["cve"]["references"]]
    assert "https://github.com/siyuan-note/siyuan/commit/3083e41061f7260ce286a90cb3f83b83defd7c74" in urls
    assert not any("38b8aa2e" in url for url in urls)
    assert "the July commit that added the mismatch check" in RULES[SIYUAN_OAUTH_PIN].description


@pytest.mark.parametrize(("cve", "packages"), [
    (JUNGLE, [("Go", "github.com/mcpjungle/mcpjungle", "packageURL")]),
    (SIYUAN_ZIP, [("Go", "github.com/siyuan-note/siyuan/kernel", "packageURL")]),
    (OBOT, [("Go", "github.com/obot-platform/obot", "packageURL")]),
    (CRAWL, [("PyPI", "crawl4ai", "packageURL")]),
    (REPOWISE, [("PyPI", "repowise", "packageURL")]),
    (SIYUAN_OAUTH, []),   # a bare product name
    (BETTERLINKS, []),    # a WordPress plugin, no coordinate
])
def test_which_registry_package_each_record_names(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


def test_the_record_ranges() -> None:
    assert [(e["name"], e["ranges"]) for e in _entries(JUNGLE)] == [
        ("github.com/mcpjungle/mcpjungle", [{"introduced": "0.1.11", "last_affected": "0.4.7"}])]
    assert [(e["name"], e["ranges"]) for e in _entries(SIYUAN_ZIP)] == [
        ("github.com/siyuan-note/siyuan/kernel", [{"introduced": "0", "fixed": "3.9.0-alpha.14"}])]
    assert [(e["name"], e["ranges"]) for e in _entries(OBOT)] == [
        ("github.com/obot-platform/obot", [{"introduced": "0", "fixed": "0.28.2"}])]
    assert [(e["name"], e["ranges"]) for e in _entries(CRAWL)] == [
        ("crawl4ai", [{"introduced": "0", "fixed": "0.9.6"}])]
    assert [(e["name"], e["ranges"]) for e in _entries(REPOWISE)] == [
        ("repowise", [{"introduced": "0.57.0", "last_affected": "0.63.0"}])]
    assert _entries(SIYUAN_OAUTH) == [] and _entries(BETTERLINKS) == []


# ---- the rules, rows and fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_rule_metadata(rule_id: str) -> None:
    cve, severity, _fixture, mcp, agentic, adversa = NEW[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve, *JOINED.get(rule_id, [])]
    assert rule.severity is severity
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == [adversa]
    assert "STA-08" in rule.aicm_references
    assert "2026-12-08" in rule.limitations
    assert "<" not in rule.title and ">" not in rule.title


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_image_pins_end_with_the_image_caps(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.endswith(IMAGE_ENDING) and "Reads image references only" in limitations


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_fixture_pairs(rule_id: str) -> None:
    _cve, severity, fixture, *_ = NEW[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert vulnerable[0].severity is severity
    assert rule_id not in _rule_ids(CVES / fixture / "negative")


def test_image_rows() -> None:
    rows = [(p.rule_id, p.image, p.floor, p.introduced, p.cves, p.floating_affected, p.suffix)
            for p in container_image_pins._PINS if p.rule_id in NEW]
    assert rows == [
        (JUNGLE_PIN, JUNGLE_HUB, (0, 4, 8), (0, 1, 11), (JUNGLE,), True, None),
        (JUNGLE_PIN, JUNGLE_GHCR, (0, 4, 8), (0, 1, 11), (JUNGLE,), True, None),
        # One row per stretch since the 2026-12-10 sections joined CVE-2026-147635 (from v3.8.6)
        # and CVE-2026-147633 (from v3.8.9).
        (SIYUAN_OAUTH_PIN, SIYUAN_IMAGE, (3, 8, 6), (3, 7, 3), (SIYUAN_OAUTH,), False, None),
        (SIYUAN_OAUTH_PIN, SIYUAN_IMAGE, (3, 8, 9), (3, 8, 6), (SIYUAN_OAUTH, "CVE-2026-147635"), False, None),
        (SIYUAN_OAUTH_PIN, SIYUAN_IMAGE, (3, 8, 12), (3, 8, 9),
         (SIYUAN_OAUTH, "CVE-2026-147633", "CVE-2026-147635"), False, None),
        (SIYUAN_ZIP_PIN, SIYUAN_IMAGE, (3, 9, 0), (3, 7, 0), (SIYUAN_ZIP,), True, None),
        # One row per stretch since the group e section joined CVE-2026-145653 (from v0.8.0) and
        # CVE-2026-145652 (from v0.12.0); CVE-2026-145651 is on every tag below v0.28.2.
        (OBOT_PIN, OBOT_IMAGE, (0, 8, 0), None, (OBOT,), False, None),
        (OBOT_PIN, OBOT_IMAGE, (0, 12, 0), (0, 8, 0), (OBOT, *JOINED[OBOT_PIN][:1]), False, None),
        (OBOT_PIN, OBOT_IMAGE, (0, 28, 2), (0, 12, 0), (OBOT, *JOINED[OBOT_PIN]), False, None),
        (CRAWL_PIN, CRAWL_IMAGE, (0, 9, 6), (0, 6, 0), (CRAWL,), False, None),
    ]
    assert not [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id in NEW]


@pytest.mark.parametrize("cve", [JUNGLE, SIYUAN_OAUTH, SIYUAN_ZIP, OBOT, CRAWL])
def test_each_record_is_named_by_one_rule(cve: str) -> None:
    (rule_id,) = [r for r, spec in NEW.items() if spec[0] == cve]
    assert _names_cve(cve) == [rule_id]


@pytest.mark.parametrize("cve", [REPOWISE, BETTERLINKS])
def test_no_rule_names_the_feed_or_out_of_scope_record(cve: str) -> None:
    assert _names_cve(cve) == []


def test_no_pin_names_repowise_or_a_betterlinks_spelling() -> None:
    names = {n for p in mcp_cve_pins_2026_07._PINS for n in p.names}
    assert not names & {"repowise", "betterlinks", "crawl4ai", "mcpjungle"}
    assert not [p for p in container_image_pins._PINS if "repowise" in p.image or "betterlinks" in p.image]


# ---- MCPJungle, CVE-2026-145359 -------------------------------------------------------------


@pytest.mark.parametrize("image", [JUNGLE_HUB, JUNGLE_GHCR])
@pytest.mark.parametrize(("tag", "fires"), [
    ("v0.1.10", False),          # no /init
    ("v0.1.11", True),           # /init arrives outside every auth check
    ("v0.1.14", True),
    ("0.2", True),               # a release of its own, read as a two-part tag whose line is affected
    ("0.2-stdio", True),
    ("0.3.2", True),             # GHCR's oldest tag
    ("0.4.7", True),             # the newest release, unfixed
    ("0.4.7-stdio", True),
    ("0.4.7-stdio-arm64", True),
    ("0.4.7-amd64", True),
    ("0.4.8", False),            # the floor, the next patch: not a claim that it is fixed
    ("latest", True),            # the 0.4.7 digest on 2026-12-08
    ("latest-stdio", False),     # states no version: a stated limitation
    ("latest-amd64", False),
])
def test_mcpjungle_tags(tmp_path: Path, image: str, tag: str, fires: bool) -> None:
    assert (JUNGLE_PIN in _tag_ids(tmp_path, f"{image}:{tag}")) is fires


def test_mcpjungle_other_references(tmp_path: Path) -> None:
    assert JUNGLE_PIN in _image_ids(_compose(tmp_path / "a", JUNGLE_GHCR))            # untagged is latest
    assert JUNGLE_PIN in _image_ids(_write(tmp_path / "b", "Dockerfile", f"FROM {JUNGLE_HUB}:0.3.7\n"))
    run = {"mcpServers": {"j": {"command": "docker", "args": ["run", "-i", f"{JUNGLE_HUB}:0.4.6-stdio"]}}}
    assert JUNGLE_PIN in _image_ids(_write(tmp_path / "c", ".mcp.json", json.dumps(run)))
    interpolated = f"services:\n  m:\n    image: {JUNGLE_GHCR}:${{MCPJUNGLE_IMAGE_TAG:-latest}}\n"
    assert JUNGLE_PIN not in _image_ids(_write(tmp_path / "d", "docker-compose.yml", interpolated))
    assert JUNGLE_PIN not in _image_ids(_compose(tmp_path / "e", f"docker.io/{JUNGLE_HUB}:0.4.7"))
    assert JUNGLE_PIN not in _image_ids(_compose(tmp_path / "f", f"# image: {JUNGLE_HUB}:0.4.7"))


def test_the_mcpjungle_limitation_fixture() -> None:
    """`latest-stdio` is the 0.4.7 STDIO build, affected, and states no version AAK reads."""
    assert JUNGLE_PIN not in _rule_ids(CVES / "cve-2026-145359-mcpjungle" / "limitation-latest-stdio")
    assert "`latest-stdio` (the same release with STDIO tooling)" in RULES[JUNGLE_PIN].limitations


def test_the_mcpjungle_rule_says_there_is_no_fix() -> None:
    rule = RULES[JUNGLE_PIN]
    assert rule.title.endswith("(no fixed release)")
    assert rule.remediation.startswith("There is no fixed release.")
    assert "The floor is 0.4.8, the next patch" in rule.limitations


def test_mcpjungle_evidence_names_the_range() -> None:
    (finding,) = [f for f in run_scan(CVES / "cve-2026-145359-mcpjungle" / "vulnerable").findings
                  if f.rule_id == JUNGLE_PIN]
    assert "from v0.1.11 through 0.4.7" in finding.evidence and JUNGLE in finding.evidence
    assert "No fixed release yet" in finding.evidence


# ---- SiYuan, CVE-2026-145600 and CVE-2026-145566 --------------------------------------------


@pytest.mark.parametrize(("tag", "oauth", "zip_bomb"), [
    ("v3.6.5", False, False),            # no kernel/mcp
    ("v3.7.0-rc.1", False, True),        # the MCP unzip tool arrives; reads as 3.7.0
    ("v3.7.0", False, True),
    ("v3.7.2", False, True),             # no OAuth sign-in yet
    ("v3.7.3", True, True),              # oauth.go arrives with no issuer check
    ("v3.8.0", True, True),              # a mismatching iss is refused, a missing one is not
    ("v3.8.11", True, True),
    ("v3.8.11-rc.3", True, True),        # reads as 3.8.11
    ("v3.8.12-alpha.1", False, True),    # 38b8aa2e; reads as 3.8.12
    ("v3.8.12", False, True),            # the newest stable release, unfixed for the zip bomb
    ("v3.9.0-alpha.13", False, False),   # lacks the zip fix, reads as 3.9.0: a stated limitation
    ("v3.9.0-alpha.14", False, False),   # 299c7672
    ("v3.9.0-beta.13", False, False),
    ("latest", False, True),             # the v3.8.12 digest on 2026-12-08
])
def test_siyuan_tags(tmp_path: Path, tag: str, oauth: bool, zip_bomb: bool) -> None:
    found = _tag_ids(tmp_path, f"{SIYUAN_IMAGE}:{tag}")
    assert (SIYUAN_OAUTH_PIN in found, SIYUAN_ZIP_PIN in found) == (oauth, zip_bomb)


def test_an_untagged_siyuan_reference_is_latest(tmp_path: Path) -> None:
    found = set(_image_ids(_compose(tmp_path, SIYUAN_IMAGE)))
    assert SIYUAN_ZIP_PIN in found and SIYUAN_OAUTH_PIN not in found


def test_the_siyuan_pre_release_limitation_fixture() -> None:
    assert SIYUAN_ZIP_PIN not in _rule_ids(CVES / "cve-2026-145566-siyuan" / "limitation-alpha")
    assert "v3.9.0-alpha.1 to v3.9.0-alpha.13, which lack the fix" in RULES[SIYUAN_ZIP_PIN].limitations


def test_the_siyuan_rules_are_rules_of_their_own() -> None:
    """Different flaws with different fixes from the four older SiYuan image rules."""
    siyuan = sorted({p.rule_id for p in container_image_pins._PINS if p.image == SIYUAN_IMAGE})
    assert SIYUAN_OAUTH_PIN in siyuan and SIYUAN_ZIP_PIN in siyuan and len(siyuan) == 6
    floors = {p.rule_id: p.floor for p in container_image_pins._PINS if p.image == SIYUAN_IMAGE}
    assert sorted(floors.values()).count((3, 8, 12)) == 1 and sorted(floors.values()).count((3, 9, 0)) == 1


# ---- Obot, CVE-2026-145651 ------------------------------------------------------------------


@pytest.mark.parametrize(("tag", "fires"), [
    ("v0.4.0", True),          # the oldest release on GHCR: cookie auth, any body read as JSON
    ("v0.16-4-rc1", True),     # an odd tag that reads as the 0.16 line
    ("v0.27.0", True),
    ("v0.28.1", True),         # the last release before the fix
    ("v0.28.1-rc2", True),
    ("v0.28.2-rc1", False),    # carries 7068cae0
    ("v0.28.2", False),
    ("v0.29.0", False),
    ("latest", False),         # the v0.29.0 digest on 2026-12-08
    ("main", False),
])
def test_obot_tags(tmp_path: Path, tag: str, fires: bool) -> None:
    assert (OBOT_PIN in _tag_ids(tmp_path, f"{OBOT_IMAGE}:{tag}")) is fires


def test_obot_enterprise_and_untagged_references_are_quiet(tmp_path: Path) -> None:
    assert OBOT_PIN not in _image_ids(_compose(tmp_path / "a", OBOT_IMAGE))
    assert OBOT_PIN not in _image_ids(_compose(tmp_path / "b", "ghcr.io/obot-platform/obot-enterprise:v0.28.1"))


# The group f section's CRITICAL Obot rule, for a record fixed in the same v0.28.2: a CRITICAL
# record cannot join this HIGH rule (tests/test_cve_batch_2026_12_08_f.py).
OBOT_CRITICAL_SAME_FIX = "AAK-MCP-OBOT-CVE-2026-145654-001"


def test_the_obot_rule_is_its_own() -> None:
    """The three older Obot rules are fixed in v0.25.0, v0.26.2 and v0.27.0, other flaws."""
    floors = {p.rule_id: p.floor for p in container_image_pins._PINS if p.image == OBOT_IMAGE}
    assert floors[OBOT_PIN] == (0, 28, 2) and floors[OBOT_CRITICAL_SAME_FIX] == (0, 28, 2)
    assert all(floor < (0, 28, 2) for rule_id, floor in floors.items()
               if rule_id not in (OBOT_PIN, OBOT_CRITICAL_SAME_FIX))


# ---- Crawl4AI, CVE-2026-145588 --------------------------------------------------------------


@pytest.mark.parametrize(("tag", "fires"), [
    ("0.6.0rc1-r1", True),     # the MCP crawl tool arrives in v0.6.0rc1; reads as 0.6.0
    ("0.6.0-r1", True),
    ("0.7.0-r1", True),
    ("0.7", True),             # floats over a line wholly below the fix
    ("0.8", True),
    ("0.9.5", True),           # the last release before the fix
    ("0.9.6", False),
    ("0.9", False),            # floats to 0.9.6
    ("0", False),              # states no version AAK reads; the 0.9.6 digest
    ("latest", False),         # the 0.9.6 digest on 2026-12-08
    ("basic", False),          # 2024, no version
    ("test-0.7.1", False),
])
def test_crawl4ai_tags(tmp_path: Path, tag: str, fires: bool) -> None:
    assert (CRAWL_PIN in _tag_ids(tmp_path, f"{CRAWL_IMAGE}:{tag}")) is fires


def test_the_crawl4ai_library_is_not_read_by_the_rule() -> None:
    """The wheel ships no server, and the vendor says the library used directly is not affected."""
    library = CVES / "cve-2026-145588-crawl4ai" / "library"
    assert CRAWL_PIN not in _rule_ids(library)
    assert "its wheel ships no server" in RULES[CRAWL_PIN].limitations


# ---- the advisory feed ----------------------------------------------------------------------


def test_aak_update_keeps_nvd_s_entries() -> None:
    written = _update()
    assert written.nvd == 5 and written.nvd_twins == 0
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    assert sorted(e["id"] for e in cached["nvd"]) == sorted(FEED)


@pytest.mark.parametrize(("make", "cve", "severity"), [
    (lambda root: _gomod(root, "github.com/mcpjungle/mcpjungle", "v0.1.11"), JUNGLE, Severity.HIGH),
    (lambda root: _gomod(root, "github.com/mcpjungle/mcpjungle", "v0.1.14"), JUNGLE, Severity.HIGH),
    (lambda root: _gomod(root, "github.com/obot-platform/obot", "v0.28.1"), OBOT, Severity.HIGH),
    (lambda root: _gomod(root, "github.com/siyuan-note/siyuan/kernel", "v0.0.0-20261124050747-c901a60323f3"),
     SIYUAN_ZIP, Severity.MEDIUM),
    # a pseudo-version reads as v0.0.0, so one after the fix is reported too: stated
    (lambda root: _gomod(root, "github.com/siyuan-note/siyuan/kernel", "v0.0.0-20261207120000-abcdefabcdef"),
     SIYUAN_ZIP, Severity.MEDIUM),
    (lambda root: _requirements(root, "crawl4ai==0.9.5"), CRAWL, Severity.MEDIUM),
    (lambda root: _requirements(root, "repowise==0.57.0"), REPOWISE, Severity.MEDIUM),
    (lambda root: _requirements(root, "repowise==0.63.0"), REPOWISE, Severity.MEDIUM),
    (lambda root: _write(root, ".mcp.json", json.dumps(
        {"mcpServers": {"r": {"command": "uvx", "args": ["repowise==0.60.0", "mcp"]}}})), REPOWISE, Severity.MEDIUM),
])
def test_the_feed_reports_after_aak_update(tmp_path: Path, make: Any, cve: str, severity: Severity) -> None:
    _update()
    assert _feed(run_scan(make(tmp_path)).findings).get(cve) is severity


@pytest.mark.parametrize(("make", "cve"), [
    (lambda root: _gomod(root, "github.com/mcpjungle/mcpjungle", "v0.1.10"), JUNGLE),
    (lambda root: _gomod(root, "github.com/obot-platform/obot", "v0.28.2"), OBOT),
    (lambda root: _gomod(root, "github.com/siyuan-note/siyuan/kernel", "v3.9.0-alpha.14"), SIYUAN_ZIP),
    (lambda root: _requirements(root, "crawl4ai==0.9.6"), CRAWL),
    (lambda root: _requirements(root, "repowise==0.56.0"), REPOWISE),
    (lambda root: _requirements(root, "repowise"), REPOWISE),
])
def test_the_feed_is_silent_outside_the_record(tmp_path: Path, make: Any, cve: str) -> None:
    _update()
    assert cve not in _feed(run_scan(make(tmp_path)).findings)


@pytest.mark.parametrize(("fixture", "fires"), [("vulnerable", True), ("negative", False)])
def test_the_repowise_fixtures(fixture: str, fires: bool) -> None:
    _update()
    found = _feed(run_scan(CVES / "cve-2026-146595-repowise" / fixture).findings)
    assert (found.get(REPOWISE) is Severity.MEDIUM) is fires


def test_the_crawl4ai_library_fixture_is_reported_by_the_feed_only() -> None:
    _update()
    findings = run_scan(CVES / "cve-2026-145588-crawl4ai" / "library").findings
    assert _feed(findings).get(CRAWL) is Severity.MEDIUM
    assert CRAWL_PIN not in {f.rule_id for f in findings}


def test_the_image_pins_and_the_feed_do_not_report_one_line_twice() -> None:
    """The feed reads no image tag, so the pins' lines carry the pins alone."""
    _update()
    for rule_id, (cve, _severity, fixture, *_rest) in NEW.items():
        findings = run_scan(CVES / fixture / "vulnerable").findings
        assert rule_id in {f.rule_id for f in findings}
        assert cve not in _feed(findings)


# ---- out of scope ---------------------------------------------------------------------------


def test_betterlinks_names_no_package_and_points_outside_its_mcp_server() -> None:
    (block,) = _nvd(BETTERLINKS)["cve"]["affected"]
    (data,) = block["affectedData"]
    assert "packageURL" not in data and data["vendor"] == "wpdevteam"
    urls = [r["url"] for r in _nvd(BETTERLINKS)["cve"]["references"]]
    assert not any("/Mcp/" in url for url in urls)
    assert "MCP plugin for WordPress" in _text(BETTERLINKS)


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1208_b", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # the cap would hold back all but five; this measures the dedup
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


def test_the_watcher_files_none_of_the_seven(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ISSUES) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def _cut(text: str, heading: re.Pattern[str]) -> str:
    start = heading.search(text)
    assert start
    end = text.index("\n## ", start.start() + 1)
    return text[:start.start()] + text[end:]


# The 2026-12-08 group e and group f sections name the Obot rule, whose id carries CVE-2026-145651.
_GROUP_E = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): 2 records the watcher has not filed, "
                      r"two Obot records joined")
_GROUP_F = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records the watcher has not filed, "
                      r"an Obot record pinned by a CRITICAL rule")
# The 2026-12-10 section names the SiYuan OAuth rule, whose id carries CVE-2026-145600, since it
# joined CVE-2026-147633 to it.
_LATER_1210 = re.compile(r"\n## 2026-12-10 \((?:unreleased|v\d+\.\d+\.\d+)\): 5 records filed as #1389 "
                         r"to #1393 and 17 the watcher has not filed")
# So does the 2026-12-10 (b) section, which joined CVE-2026-147635 to the same rule.
_LATER_1210_B = re.compile(r"\n## 2026-12-10 \(b, (?:unreleased|v\d+\.\d+\.\d+)\): 19 records the watcher has "
                           r"not filed")


def test_without_this_section_the_watcher_would_file_all_seven(tmp_path: Path) -> None:
    """Not vacuous: the dry run, on the ledger with this section cut out, files each record.

    The group e and f sections are cut too: they name the Obot rule, whose id carries
    CVE-2026-145651; and the two 2026-12-10 sections, which name the SiYuan OAuth rule.
    """
    text = _cut(_cut(LEDGER.read_text(encoding="utf-8"), _HEADING), _GROUP_E)
    text = _cut(_cut(text, _LATER_1210), _LATER_1210_B)
    (tmp_path / "ledger.md").write_text(_cut(text, _GROUP_F), encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


# ---- the ledger -----------------------------------------------------------------------------

# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): 7 records the watcher has not filed, "
                      r"MCPJungle, ")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-08 group b section is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(cve: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    if cve in OUT_OF_SCOPE:
        assert "**Out of scope**" in rows[0]
        return
    assert "out of scope" not in rows[0].lower()
    if cve == REPOWISE:
        assert f"**Advisory feed, after `aak update`**: `{KNOWN}` reports 0.57.0 through 0.63.0 at MEDIUM" in rows[0]
        return
    (rule_id,) = [r for r, spec in NEW.items() if spec[0] == cve]
    assert f"**New image pin** `{rule_id}` ({NEW[rule_id][1].name})" in rows[0]


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


@pytest.mark.parametrize("cve", sorted(ISSUES))
def test_every_record_is_saved_and_has_its_heading(cve: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    shown = f"{cve} ({ISSUES[cve]})" if ISSUES[cve] != "not filed" else f"{cve} (not filed)"
    assert [h for h in headings if h.startswith(f"### {shown}")]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue."""
    named = set(_IDS.findall(_ledger_section()))
    assert named == {
        *ISSUES, "GHSA-gh54-3mj7-84w5", "GHSA-8q96-3944-pwp2", "GHSA-jwgp-hqmv-m4p6", "GHSA-jfhw-vrxg-wpcw",
    }


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-08 (LABEL): 7 records the watcher has not filed, MCPJungle, two SiYuan records, Obot and "
        "Crawl4AI pinned by image, Repowise left to the advisory feed and a WordPress plugin out of scope, "
        "5 new rules")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {*NEW, KNOWN}


def test_the_latency_page_reads_six_shipped_and_one_out_of_scope() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1208_b", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in (JUNGLE, SIYUAN_OAUTH, SIYUAN_ZIP, OBOT, CRAWL, REPOWISE):
        assert shipped[cve][0].isoformat() == "2026-12-08"
    for cve in OUT_OF_SCOPE:
        assert cve in out_of_scope and cve not in shipped


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in (JUNGLE, SIYUAN_OAUTH, SIYUAN_ZIP, OBOT, CRAWL, REPOWISE):
        assert published[cve] == _nvd(cve)["cve"]["published"]


def test_the_section_sits_above_the_2026_12_07_sections() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    first_1207 = re.search(r"\n## 2026-12-07 \(", text)
    assert match and first_1207 and match.start() < first_1207.start()

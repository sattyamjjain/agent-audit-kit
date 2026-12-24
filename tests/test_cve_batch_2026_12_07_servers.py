"""2026-12-07 held wave, servers: twelve records the CVE watcher held and had not filed.

* CVE-2026-144950 (mcp-proxy, PyPI): the HTTP client logged request headers and the full URL
  at INFO. AAK-MCP-PROXY-CVE-2026-144950-001, MEDIUM, 0.10.0 below 0.13.3.
* CVE-2026-142224 (DBHub, npm and image): `explain_sql` ran the statement behind PostgreSQL's
  ANALYSE spelling. AAK-MCP-DBHUB-CVE-2026-142224-001, MEDIUM, 1.1.0 below 1.6.1.
* CVE-2026-142227 (DeepTutor, PyPI): a partner turn's MCP tools judged by the partner's saved
  list alone. AAK-MCP-DEEPTUTOR-CVE-2026-142227-001, MEDIUM, from 1.4.10, no fixed release
  (floor 1.7.6 until 2026-12-24, 1.7.8 since: 1.7.6 and 1.7.7 carry the same authorize.py).
* CVE-2026-142158 (Mission MCP, npm): compound tool names classed as reads skipped the hold.
  AAK-MCP-MISSION-CVE-2026-142158-001, MEDIUM, 0.2.0 below 0.2.2.
* CVE-2026-144962 (Nginx UI, image): the directive denylist's lexer stopped a word at `#`.
  AAK-MCP-NGINXUI-CVE-2026-144962-001, HIGH, 2.4.1 below 2.9.2.
* CVE-2026-141287 (Postiz, image): the Discord channel in a post's settings went unchecked.
  Fixed in the same release as CVE-2026-141281, so it joins AAK-MCP-POSTIZ-CVE-2026-141281-001.
* CVE-2026-139902 (jpmorgan-payments/ai Documentation-Search MCP server): a git range with no
  versioned release. Out of scope.
* CVE-2026-100019, CVE-2026-99842, CVE-2026-139111, CVE-2026-142838 and CVE-2026-143155: Linux
  kernel records that matched on a credit line. Out of scope.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-07. `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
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
CAP_ENDING = "a lockfile entry keeps its line at any depth."
IMAGE_ENDING = "Mirrors under another registry are not matched, and commented-out lines are skipped."
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)

PROXY, DBHUB, DEEPTUTOR, MISSION, NGINXUI, POSTIZ, JPM = (
    "CVE-2026-144950", "CVE-2026-142224", "CVE-2026-142227", "CVE-2026-142158", "CVE-2026-144962",
    "CVE-2026-141287", "CVE-2026-139902")
KERNEL = ("CVE-2026-100019", "CVE-2026-99842", "CVE-2026-139111", "CVE-2026-142838", "CVE-2026-143155")
POSTIZ_WP = "CVE-2026-141281"

PROXY_PIN = "AAK-MCP-PROXY-CVE-2026-144950-001"
DBHUB_PIN = "AAK-MCP-DBHUB-CVE-2026-142224-001"
DEEPTUTOR_PIN = "AAK-MCP-DEEPTUTOR-CVE-2026-142227-001"
MISSION_PIN = "AAK-MCP-MISSION-CVE-2026-142158-001"
NGINXUI_PIN = "AAK-MCP-NGINXUI-CVE-2026-144962-001"
POSTIZ_PIN = "AAK-MCP-POSTIZ-CVE-2026-141281-001"
DBHUB_HIGH, DBHUB_REDOS, DBHUB_ZDI = (
    "AAK-MCP-DBHUB-CVE-2026-134803-001", "AAK-MCP-DBHUB-CVE-2026-142225-001",
    "AAK-MCP-DBHUB-CVE-2026-136441-001")
NGINXUI_OLD = "AAK-MCP-NGINXUI-CVE-2026-84317-001"

DBHUB_IMAGE, NGINXUI_IMAGE, POSTIZ_IMAGE = "bytebase/dbhub", "uozi/nginx-ui", "ghcr.io/gitroomhq/postiz-app"

# rule -> (CVE, severity, fixture, OWASP MCP ids, OWASP Agentic ids, Adversa id)
NEW: dict[str, tuple[str, Severity, str, list[str], list[str], str]] = {
    PROXY_PIN: (PROXY, Severity.MEDIUM, "cve-2026-144950-mcp-proxy",
                ["MCP01:2025", "MCP08:2025", "MCP04:2025"], ["ASI03", "ASI04"], "ADV-TOKEN-06"),
    DBHUB_PIN: (DBHUB, Severity.MEDIUM, "cve-2026-142224-dbhub",
                ["MCP02:2025", "MCP04:2025"], ["ASI02", "ASI04"], "ADV-INJECT-07"),
    DEEPTUTOR_PIN: (DEEPTUTOR, Severity.MEDIUM, "cve-2026-142227-deeptutor",
                    ["MCP02:2025", "MCP07:2025", "MCP04:2025"], ["ASI03", "ASI04"], "ADV-SUPPLY-08"),
    MISSION_PIN: (MISSION, Severity.MEDIUM, "cve-2026-142158-mission-mcp",
                  ["MCP02:2025", "MCP07:2025", "MCP04:2025"], ["ASI02", "ASI03", "ASI04"], "ADV-SUPPLY-08"),
    NGINXUI_PIN: (NGINXUI, Severity.HIGH, "cve-2026-144962-nginx-ui",
                  ["MCP05:2025", "MCP04:2025"], ["ASI04", "ASI05"], "ADV-INJECT-05"),
}
PACKAGE_PINS = (PROXY_PIN, DBHUB_PIN, DEEPTUTOR_PIN, MISSION_PIN)

# record -> the issue the watcher filed it under; every record here was disposed before filing.
ISSUES: dict[str, str] = {cve: "not filed" for cve in (PROXY, DBHUB, DEEPTUTOR, MISSION, NGINXUI, POSTIZ, JPM,
                                                       *KERNEL)}
ISSUES[NGINXUI] = "#1355"  # filed on 2026-12-07, before the section reached main
OUT_OF_SCOPE = (JPM, *KERNEL)
FEED = (PROXY, DBHUB, DEEPTUTOR, MISSION, NGINXUI)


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


def _pin_ids(root: Path) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]]


def _image_ids(root: Path) -> list[str]:
    return [f.rule_id for f in container_image_pins.scan(root)[0]]


def _requirements(root: Path, line: str) -> Path:
    return _write(root, "requirements.txt", line + "\n")


def _package_json(root: Path, name: str, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"dependencies": {name: version}}, indent=2))


def _mcp(root: Path, command: str, *args: str) -> Path:
    return _write(root, ".mcp.json", json.dumps({"mcpServers": {"s": {"command": command, "args": list(args)}}}, indent=2))


def _npm_lock(root: Path, name: str, version: str) -> Path:
    return _write(root, "package-lock.json", json.dumps({
        "name": "x", "lockfileVersion": 3,
        "packages": {"": {"dependencies": {name: version}}, f"node_modules/{name}": {"version": version}}}, indent=2))


def _uv_lock(root: Path, name: str, version: str) -> Path:
    return _write(root, "uv.lock", f'version = 1\n\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
                  'source = { registry = "https://pypi.org/simple" }\n')


def _compose(root: Path, image: str) -> Path:
    return _write(root, "docker-compose.yml", f"services:\n  app:\n    image: {image}\n")


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> advisory_feed.Written:
    """The feed `aak update` writes (HOME is per test) after reading NVD's records of the five
    records that name a registry package; OSV holds none of them."""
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
    (PROXY, "disclosure@vulncheck.com", "mcp-proxy from 0.10.0 before 0.13.3 contains an information exposure"),
    (DBHUB, "disclosure@vulncheck.com", "DBHub 1.1.0 before 1.6.1 contains a validation bypass in the explain_sql"),
    (DEEPTUTOR, "disclosure@vulncheck.com", "HKUDS DeepTutor through 1.7.4 contains an authorization bypass"),
    (MISSION, "disclosure@vulncheck.com", "Mission MCP (@gomission/mcp) 0.2.0 before 0.2.2 and 0.3.0-beta.1"),
    (NGINXUI, "disclosure@vulncheck.com", "Nginx UI from 2.4.1 before 2.9.2 contains a directive denylist bypass"),
    (POSTIZ, "4cdc9741-f887-419a-a2fd-acbbd2729276", "A Discord channel in Postiz is a Discord server"),
    (JPM, "disclosure@vulncheck.com", "The jpmorgan-payments/ai Documentation-Search MCP server before commit cc72482"),
    *[(cve, "416baaa9-dc9f-4396-8d5f-8c081fb06d67", "In the Linux kernel, the following vulnerability has been "
       "resolved:") for cve in KERNEL],
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    assert _text(cve).startswith(opening)


@pytest.mark.parametrize(("cve", "score", "band"), [
    (PROXY, 5.5, "MEDIUM"), (DBHUB, 4.3, "MEDIUM"), (DEEPTUTOR, 4.2, "MEDIUM"), (MISSION, 4.2, "MEDIUM"),
    (NGINXUI, 7.2, "HIGH"), (POSTIZ, 5.0, "MEDIUM"), (JPM, 3.1, "LOW"),
])
def test_scores_decide_each_band(cve: str, score: float, band: str) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (score, band)


@pytest.mark.parametrize("cve", KERNEL)
def test_the_kernel_records_carry_no_score(cve: str) -> None:
    assert _nvd(cve)["cve"].get("metrics", {}) == {}


@pytest.mark.parametrize(("cve", "reference"), [
    (PROXY, "https://github.com/sparfenyuk/mcp-proxy/security/advisories/GHSA-4h57-262x-9x24"),
    (DBHUB, "https://github.com/bytebase/dbhub/commit/87c6fc565a1ab17906bea8314862f871206e9c8c"),
    (DEEPTUTOR, "https://github.com/HKUDS/DeepTutor/blob/v1.7.4/deeptutor/runtime/providers/authorize.py#L44-L56"),
    (MISSION, "https://github.com/gomission/mcp/security/advisories/GHSA-32mv-32p6-9rqh"),
    (NGINXUI, "https://github.com/0xJacky/nginx-ui/security/advisories/GHSA-xwxf-xc5j-p7hx"),
    (POSTIZ, "https://gadvisory.org/advisories/PSA-2026-XG31KA"),
    (POSTIZ, "https://github.com/gitroomhq/postiz-app/commit/b0a24988c1ae316fff487e6cdcc866596bacbe37"),
    (JPM, "https://github.com/jpmorgan-payments/ai/commit/cc72482c957151b74ce9d012ba6b3072b88e3afb"),
])
def test_records_cite_the_vendor_source(cve: str, reference: str) -> None:
    assert reference in [r["url"] for r in _nvd(cve)["cve"]["references"]]


@pytest.mark.parametrize(("cve", "packages"), [
    (PROXY, [("PyPI", "mcp-proxy", "packageURL")]),
    (DBHUB, [("npm", "@bytebase/dbhub", "packageURL")]),
    (DEEPTUTOR, [("PyPI", "deeptutor", "packageURL")]),
    (MISSION, [("npm", "@gomission/mcp", "packageURL")]),
    (NGINXUI, [("Go", "github.com/0xJacky/Nginx-UI", "packageURL")]),
    (POSTIZ, []),    # a bare product name
    (JPM, []),       # pkg:github and a git commit range
    *[(cve, []) for cve in KERNEL],
])
def test_which_registry_package_each_record_names(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


def test_the_record_ranges() -> None:
    assert [(e["name"], e["ranges"]) for e in _entries(PROXY)] == [
        ("mcp-proxy", [{"introduced": "0.10.0", "fixed": "0.13.3"}])]
    assert [(e["name"], e["ranges"]) for e in _entries(DBHUB)] == [
        ("@bytebase/dbhub", [{"introduced": "1.1.0", "fixed": "1.6.1"}])]
    assert [(e["name"], e["ranges"]) for e in _entries(DEEPTUTOR)] == [
        ("deeptutor", [{"introduced": "0", "last_affected": "1.7.4"}])]
    (mission,) = _entries(MISSION)
    assert mission["ranges"] == [{"introduced": "0.2.0", "fixed": "0.2.2"}]
    assert mission["versions"] == ["0.3.0-beta.1"]


# ---- the rules, rows and fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_rule_metadata(rule_id: str) -> None:
    cve, severity, _fixture, mcp, agentic, adversa = NEW[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve]
    assert rule.severity is severity
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == [adversa]
    assert "STA-08" in rule.aicm_references
    # DeepTutor's floor was re-read on 2026-12-24 (1.7.6 and 1.7.7 still affected).
    assert ("2026-12-24" if rule_id == DEEPTUTOR_PIN else "2026-12-07") in rule.limitations
    assert "<" not in rule.title and ">" not in rule.title


@pytest.mark.parametrize("rule_id", PACKAGE_PINS)
def test_package_pins_end_with_the_manifest_caps(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations


def test_the_image_pin_ends_with_the_image_caps() -> None:
    limitations = RULES[NGINXUI_PIN].limitations
    assert limitations.endswith(IMAGE_ENDING) and "Reads image references only" in limitations


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_fixture_pairs(rule_id: str) -> None:
    _cve, severity, fixture, *_ = NEW[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert vulnerable[0].severity is severity
    assert rule_id not in _rule_ids(CVES / fixture / "negative")


def test_pin_rows() -> None:
    rows = {p.rule_id: (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id in NEW}
    assert rows == {
        PROXY_PIN: (("mcp-proxy",), (0, 13, 3), (0, 10, 0), (), True, "py", None),
        DBHUB_PIN: (("@bytebase/dbhub",), (1, 6, 1), (1, 1, 0), (), True, "js", None),
        DEEPTUTOR_PIN: (("deeptutor",), (1, 7, 8), (1, 4, 10), (), False, "py", None),
        MISSION_PIN: (("@gomission/mcp",), (0, 2, 2), (0, 2, 0), (), True, "js", None),
    }
    assert len([p for p in mcp_cve_pins_2026_07._PINS if p.rule_id in NEW]) == 4
    images = [(p.rule_id, p.image, p.floor, p.introduced, p.cves, p.floating_affected, p.suffix)
              for p in container_image_pins._PINS if p.rule_id in NEW]
    assert images == [
        (NGINXUI_PIN, NGINXUI_IMAGE, (2, 9, 2), (2, 4, 1), (NGINXUI,), False, None),
        (DBHUB_PIN, DBHUB_IMAGE, (1, 6, 1), (1, 1, 0), (DBHUB,), False, None),
    ]


@pytest.mark.parametrize("cve", [PROXY, DBHUB, DEEPTUTOR, MISSION, NGINXUI, POSTIZ])
def test_each_record_is_named_by_one_rule(cve: str) -> None:
    expected = {PROXY: PROXY_PIN, DBHUB: DBHUB_PIN, DEEPTUTOR: DEEPTUTOR_PIN, MISSION: MISSION_PIN,
                NGINXUI: NGINXUI_PIN, POSTIZ: POSTIZ_PIN}[cve]
    assert _names_cve(cve) == [expected]


@pytest.mark.parametrize("cve", OUT_OF_SCOPE)
def test_no_rule_names_an_out_of_scope_record(cve: str) -> None:
    assert _names_cve(cve) == [] and _entries(cve) == []


# ---- mcp-proxy, CVE-2026-144950 -------------------------------------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("0.9.0", False),    # no httpx_client.py
    ("0.10.0", True),    # the header dump arrives
    ("0.12.0", True),
    ("0.13.2", True),    # the last release before the fix
    ("0.13.3", False),   # 954b4617
    ("0.15.2", False),   # `latest` on 2026-12-07
])
def test_proxy_requirements(tmp_path: Path, version: str, fires: bool) -> None:
    assert (PROXY_PIN in _pin_ids(_requirements(tmp_path, f"mcp-proxy=={version}"))) is fires


def test_proxy_other_declarations(tmp_path: Path) -> None:
    assert PROXY_PIN in _pin_ids(_uv_lock(tmp_path / "a", "mcp-proxy", "0.13.2"))
    assert PROXY_PIN in _pin_ids(_mcp(tmp_path / "b", "uvx", "mcp-proxy==0.11.0", "http://localhost:8080/sse"))
    assert PROXY_PIN not in _pin_ids(_mcp(tmp_path / "c", "uvx", "mcp-proxy", "http://localhost:8080/sse"))
    assert PROXY_PIN not in _pin_ids(_requirements(tmp_path / "d", "mcp-proxy"))
    assert PROXY_PIN in _pin_ids(_requirements(tmp_path / "e", "mcp-proxy>=0.10,<0.14"))


def test_proxy_npm_twin_is_not_read(tmp_path: Path) -> None:
    """npm's `mcp-proxy` is punkpeye's TypeScript proxy on a 6.x line."""
    assert PROXY_PIN not in _pin_ids(_package_json(tmp_path / "a", "mcp-proxy", "0.12.0"))
    assert PROXY_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "mcp-proxy@0.12.0"))
    assert PROXY_PIN not in _image_ids(_compose(tmp_path / "c", "ghcr.io/sparfenyuk/mcp-proxy:v0.13.2"))


# ---- DBHub, CVE-2026-142224 -----------------------------------------------------------------


@pytest.mark.parametrize(("version", "new", "high", "redos"), [
    ("1.0.0", False, True, True),    # no explain_sql
    ("1.1.0", True, True, True),     # explain_sql arrives with the bare-word check
    ("1.6.0", True, True, True),     # the last release before the fix
    ("1.6.1", False, True, True),    # 87c6fc56
    ("1.7.0", False, False, True),   # the HIGH row's fix
    ("2.1.0", False, False, True),   # `latest` on 2026-12-07; no release fixes the ReDoS row
    ("^1.5.0", True, True, True),
    ("*", False, False, True),       # the new row needs a version; the presence-only row does not
])
def test_dbhub_package_json(tmp_path: Path, version: str, new: bool, high: bool, redos: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, "@bytebase/dbhub", version))
    assert (DBHUB_PIN in found, DBHUB_HIGH in found, DBHUB_REDOS in found) == (new, high, redos)


def test_dbhub_launches_and_lockfile(tmp_path: Path) -> None:
    assert DBHUB_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "@bytebase/dbhub@1.5.1", "--transport", "stdio"))
    assert DBHUB_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "@bytebase/dbhub"))
    assert DBHUB_PIN in _pin_ids(_npm_lock(tmp_path / "c", "@bytebase/dbhub", "1.2.5"))
    assert DBHUB_PIN not in _pin_ids(_npm_lock(tmp_path / "d", "@bytebase/dbhub", "1.7.1"))
    assert DBHUB_PIN not in _pin_ids(_package_json(tmp_path / "e", "dbhub", "1.5.0"))      # unscoped: another project
    assert DBHUB_PIN not in _pin_ids(_requirements(tmp_path / "f", "dbhub==1.5.0"))         # PyPI: another project


@pytest.mark.parametrize(("tag", "fires"), [
    ("1.0.0", False),
    ("1.1.0", True),
    ("1.6.0", True),     # the last image before the fix
    ("1.5", True),       # a two-part tag whose whole line is below the floor
    ("1.6", False),      # a two-part tag floats over its line, which holds the fix
    ("1.7.1", False),    # the first fixed image (no 1.6.1 or 1.7.0 image)
    ("2.1.0", False),
    ("latest", False),   # pushed 2026-12-02 from main
])
def test_dbhub_image_tags(tmp_path: Path, tag: str, fires: bool) -> None:
    assert (DBHUB_PIN in _image_ids(_compose(tmp_path, f"{DBHUB_IMAGE}:{tag}"))) is fires


def test_dbhub_image_other_references(tmp_path: Path) -> None:
    assert DBHUB_PIN not in _image_ids(_compose(tmp_path / "a", DBHUB_IMAGE))
    assert DBHUB_PIN not in _image_ids(_compose(tmp_path / "b", f"docker.io/{DBHUB_IMAGE}:1.6.0"))
    assert DBHUB_PIN in _image_ids(_write(tmp_path / "c", "Dockerfile", f"FROM {DBHUB_IMAGE}:1.3.1\n"))


# ---- DeepTutor, CVE-2026-142227 -------------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("deeptutor==1.4.0", False),   # no partners
    ("deeptutor==1.4.9", False),   # the partner's list meets the turn user's grant
    ("deeptutor==1.4.10", True),   # the pipeline skips the grant on a partner turn
    ("deeptutor==1.5.6", True),    # the last release with the rule in the pipeline
    ("deeptutor==1.5.7", True),    # the rule moves into authorize_mcp_tools
    ("deeptutor==1.7.4", True),    # the record's upper bound
    ("deeptutor==1.7.5", True),    # the newest on 2026-12-07, read: unchanged
    ("deeptutor==1.7.6", True),    # read 2026-12-24: authorize.py byte for byte as in 1.7.5
    ("deeptutor==1.7.7", True),    # the newest on 2026-12-24, read: unchanged
    ("deeptutor==1.7.8", False),   # the floor, the next patch: not a claim that it is fixed
    ("deeptutor", True),           # no fixed release, so an unversioned reference is reported
    ("deeptutor[full]==1.7.4", True),
])
def test_deeptutor_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (DEEPTUTOR_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


def test_deeptutor_floor_names_no_release_so_aak_fix_leaves_it() -> None:
    """1.7.8 is not on PyPI (1.7.7 was the newest on 2026-12-24): `aak fix` would write a
    floor pip cannot resolve, and 1.7.6, the floor until then, is not fixed either."""
    from agent_audit_kit.autofix.dependency_pins import TABLE_RULES
    from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE

    [row] = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == DEEPTUTOR_PIN]
    assert row.no_release is True
    assert DEEPTUTOR_PIN not in TABLE_RULES and DEEPTUTOR_PIN not in PIN_TABLE_FIXABLE


def test_deeptutor_other_declarations(tmp_path: Path) -> None:
    assert DEEPTUTOR_PIN in _pin_ids(_uv_lock(tmp_path / "a", "deeptutor", "1.6.15"))
    assert DEEPTUTOR_PIN in _pin_ids(_mcp(tmp_path / "b", "uvx", "deeptutor"))
    assert DEEPTUTOR_PIN not in _pin_ids(_requirements(tmp_path / "c", "deeptutor-partners==1.7.4"))
    assert DEEPTUTOR_PIN not in _pin_ids(_package_json(tmp_path / "d", "deeptutor", "1.7.4"))
    assert DEEPTUTOR_PIN not in _image_ids(_compose(tmp_path / "e", "ghcr.io/hkuds/deeptutor:1.7.4"))


# ---- Mission MCP, CVE-2026-142158 -----------------------------------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("0.1.7", False),          # no proxy-classify.mjs
    ("0.2.0", True),
    ("0.2.1", True),
    ("0.2.2", False),          # matches ranked by risk
    ("0.2.3", False),          # `latest` on 2026-12-07
    ("0.3.0-beta.1", False),   # affected, but reads as 0.3.0: a stated limitation
    ("0.3.0-beta.2", False),
    ("~0.2.0", True),
    ("*", False),              # a stated version required
])
def test_mission_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (MISSION_PIN in _pin_ids(_package_json(tmp_path, "@gomission/mcp", version))) is fires


def test_mission_launches_and_lockfile(tmp_path: Path) -> None:
    assert MISSION_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "@gomission/mcp@0.2.1"))
    assert MISSION_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "@gomission/mcp"))
    assert MISSION_PIN in _pin_ids(_npm_lock(tmp_path / "c", "@gomission/mcp", "0.2.0"))
    assert MISSION_PIN not in _pin_ids(_npm_lock(tmp_path / "d", "@gomission/mcp", "0.2.3"))


def test_the_mission_rule_states_the_beta_it_cannot_read() -> None:
    limitations = RULES[MISSION_PIN].limitations
    assert "0.3.0-beta.1, which the record names, reads as 0.3.0" in limitations


# ---- Nginx UI, CVE-2026-144962 --------------------------------------------------------------


@pytest.mark.parametrize(("tag", "new", "old"), [
    ("2.3.9", False, True),
    ("2.4.0", False, True),     # no lexer; the MCP add tool wrote with no check
    ("2.4.1", True, False),     # the lexer arrives
    ("v2.4.1", True, False),
    ("2.9.1", True, False),     # the last release before the fix
    ("v2.9.1", True, False),
    ("2.8", True, False),       # a two-part tag whose whole line is below the floor
    ("2.9", False, False),      # floats to 2.9.5
    ("2.9.2", False, False),    # d1359aa7
    ("v3.0.9", False, False),
    ("latest", False, False),   # the v3.0.9 digest on 2026-12-07
    ("dev", False, False),
    ("sha-e5b8cb7", False, False),
])
def test_nginxui_image_tags(tmp_path: Path, tag: str, new: bool, old: bool) -> None:
    found = _image_ids(_compose(tmp_path, f"{NGINXUI_IMAGE}:{tag}"))
    assert (NGINXUI_PIN in found, NGINXUI_OLD in found) == (new, old)


def test_nginxui_other_references(tmp_path: Path) -> None:
    assert NGINXUI_PIN not in _image_ids(_compose(tmp_path / "a", NGINXUI_IMAGE))
    assert NGINXUI_PIN not in _image_ids(_compose(tmp_path / "b", f"docker.io/{NGINXUI_IMAGE}:2.9.1"))
    assert NGINXUI_PIN not in _image_ids(_compose(tmp_path / "c", f"# image: {NGINXUI_IMAGE}:2.9.1"))
    assert NGINXUI_PIN in _image_ids(_write(tmp_path / "d", "Dockerfile", f"FROM {NGINXUI_IMAGE}:2.5.0\n"))
    run = {"mcpServers": {"n": {"command": "docker", "args": ["run", "-i", f"{NGINXUI_IMAGE}:2.6.0"]}}}
    assert NGINXUI_PIN in _image_ids(_write(tmp_path / "e", ".mcp.json", json.dumps(run)))


def test_nginxui_evidence_names_the_range() -> None:
    (finding,) = [f for f in run_scan(CVES / "cve-2026-144962-nginx-ui" / "vulnerable").findings
                  if f.rule_id == NGINXUI_PIN]
    assert "from 2.4.1 below 2.9.2" in finding.evidence and NGINXUI in finding.evidence


# ---- Postiz, CVE-2026-141287 joins the CVE-2026-141281 rule ----------------------------------


def test_the_discord_record_joins_the_postiz_rule() -> None:
    rule = RULES[POSTIZ_PIN]
    assert rule.cve_references == [POSTIZ_WP, POSTIZ]
    assert rule.severity is Severity.HIGH
    assert "v2.26.1 (b0a24988) refuses a channel the connected server does not list" in rule.description
    assert "CVE-2026-141287 is MEDIUM and is reported at this rule's HIGH" in rule.limitations
    assert "the tags from v1.26.1 below v1.65.1 carry the Discord flaw and are not reported" in rule.limitations
    assert "Neither record names a package coordinate" in rule.limitations


def test_the_postiz_row_keeps_its_range_and_names_both_records() -> None:
    images = [(p.image, p.floor, p.introduced, p.cves) for p in container_image_pins._PINS if p.rule_id == POSTIZ_PIN]
    assert images == [(POSTIZ_IMAGE, (2, 26, 1), (1, 65, 1), (POSTIZ_WP, POSTIZ))]


@pytest.mark.parametrize(("tag", "fires"), [
    ("v1.26.1", False),   # the oldest version tag on GHCR: carries the Discord flaw, a stated limitation
    ("v1.65.0", False),
    ("v1.65.1", True),
    ("v2.8.0", True),     # the MCP tools pass a post's provider settings from here
    ("v2.26.0", True),    # b0a24988 is not in it
    ("v2.26.1", False),
])
def test_postiz_tags(tmp_path: Path, tag: str, fires: bool) -> None:
    assert (POSTIZ_PIN in _image_ids(_compose(tmp_path, f"{POSTIZ_IMAGE}:{tag}"))) is fires


def test_the_postiz_evidence_names_both_records() -> None:
    (finding,) = [f for f in run_scan(CVES / "cve-2026-141281-postiz" / "vulnerable").findings
                  if f.rule_id == POSTIZ_PIN]
    assert f"({POSTIZ_WP}, {POSTIZ})" in finding.evidence
    assert POSTIZ in finding.cve_references and finding.severity is Severity.HIGH


# ---- the advisory feed ----------------------------------------------------------------------


def test_aak_update_keeps_nvd_s_entries() -> None:
    written = _update()
    assert written.nvd == 5 and written.nvd_twins == 0
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    assert sorted(e["id"] for e in cached["nvd"]) == sorted(FEED)


@pytest.mark.parametrize("version", ["v1.9.9", "v1.2.0-rc.2"])
def test_no_go_mod_can_name_an_affected_nginx_ui(tmp_path: Path, version: str) -> None:
    """The module path has no /v2 suffix, so a go.mod can require only its v1 releases,
    which the module proxy lists up to v1.9.9; none of them is in the record's range."""
    _update()
    gomod = f"module example.com/x\n\ngo 1.22\n\nrequire github.com/0xJacky/Nginx-UI {version}\n"
    assert NGINXUI not in _feed(run_scan(_write(tmp_path, "go.mod", gomod)).findings)


def test_the_go_entry_is_read_when_a_go_mod_names_a_2_x_tag(tmp_path: Path) -> None:
    """Not vacuous: the reader matches the module, and only the version keeps it quiet. Go
    itself refuses this require, so no build states it."""
    _update()
    gomod = "module example.com/x\n\ngo 1.22\n\nrequire github.com/0xJacky/Nginx-UI v2.9.1\n"
    assert _feed(run_scan(_write(tmp_path, "go.mod", gomod)).findings).get(NGINXUI) is Severity.HIGH


@pytest.mark.parametrize(("make", "cve", "pin"), [
    (lambda root: _uv_lock(root, "mcp-proxy", "0.13.2"), PROXY, PROXY_PIN),
    (lambda root: _npm_lock(root, "@bytebase/dbhub", "1.6.0"), DBHUB, DBHUB_PIN),
    (lambda root: _uv_lock(root, "deeptutor", "1.7.4"), DEEPTUTOR, DEEPTUTOR_PIN),
    (lambda root: _npm_lock(root, "@gomission/mcp", "0.2.1"), MISSION, MISSION_PIN),
])
def test_the_feed_stands_down_where_the_pin_reports(tmp_path: Path, make: Any, cve: str, pin: str) -> None:
    """After `aak update` the feed reports the record too; on the pin's line it stands down."""
    _update()
    findings = run_scan(make(tmp_path)).findings
    assert pin in {f.rule_id for f in findings}
    assert cve not in _feed(findings)


@pytest.mark.parametrize(("make", "cve"), [
    (lambda root: _uv_lock(root, "deeptutor", "1.4.9"), DEEPTUTOR),        # the record has no lower bound
    (lambda root: _npm_lock(root, "@gomission/mcp", "0.3.0-beta.1"), MISSION),   # the pre-release the pin cannot read
])
def test_the_feed_reports_what_the_pin_leaves(tmp_path: Path, make: Any, cve: str) -> None:
    _update()
    found = _feed(run_scan(make(tmp_path)).findings)
    assert found.get(cve) is Severity.MEDIUM


@pytest.mark.parametrize(("make", "cve"), [
    (lambda root: _uv_lock(root, "deeptutor", "1.7.5"), DEEPTUTOR),        # the record stops at 1.7.4
    (lambda root: _npm_lock(root, "@gomission/mcp", "0.3.0-beta.2"), MISSION),
    (lambda root: _uv_lock(root, "mcp-proxy", "0.9.0"), PROXY),
    (lambda root: _npm_lock(root, "@bytebase/dbhub", "1.0.0"), DBHUB),
])
def test_the_feed_is_silent_outside_the_record(tmp_path: Path, make: Any, cve: str) -> None:
    _update()
    assert cve not in _feed(run_scan(make(tmp_path)).findings)


# ---- out of scope ---------------------------------------------------------------------------


def test_the_documentation_server_names_only_git_commits() -> None:
    (block,) = _nvd(JPM)["cve"]["affected"]
    (data,) = block["affectedData"]
    assert data["packageURL"] == "pkg:github/jpmorgan-payments/ai"
    assert [v["versionType"] for v in data["versions"]] == ["git"]


@pytest.mark.parametrize("cve", KERNEL)
def test_each_kernel_record_is_relevant_only_through_its_credit_line(cve: str) -> None:
    w = _watcher()
    text = _text(cve)
    assert w.is_relevant(text)
    scrubbed = re.sub(r"Claude Code|Anthropic", "a vendor", text)
    assert not w.is_relevant(scrubbed)
    (affected,) = [d for b in _nvd(cve)["cve"]["affected"] for d in b["affectedData"]][:1]
    assert (affected["vendor"], affected["product"]) == ("Linux", "Linux")


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1207_servers", REPO / "scripts" / "cve_watcher.py")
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


def test_the_watcher_files_none_of_the_twelve(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ISSUES) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_all_twelve(tmp_path: Path) -> None:
    """Not vacuous: the dry run, on the ledger with this section cut out, files each record."""
    text = LEDGER.read_text(encoding="utf-8")
    start = _HEADING.search(text)
    assert start
    end = text.index("\n## ", start.start() + 1)
    (tmp_path / "ledger.md").write_text(text[:start.start()] + text[end:], encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


# ---- the ledger -----------------------------------------------------------------------------

# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-07 \((?:unreleased|v\d+\.\d+\.\d+)\): 12 records the watcher held back, one since filed as #1355, ")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-07 servers section is missing"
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
    if cve == POSTIZ:
        assert f"The same image pin as {POSTIZ_WP}, `{POSTIZ_PIN}` (HIGH)" in rows[0]
    elif cve == NGINXUI:
        assert f"**New image pin** `{NGINXUI_PIN}` (HIGH)" in rows[0]
    else:
        (rule_id,) = [r for r, spec in NEW.items() if spec[0] == cve]
        assert f"**New pin** `{rule_id}` (MEDIUM)" in rows[0]


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


@pytest.mark.parametrize("cve", sorted(ISSUES))
def test_every_record_is_saved_and_has_its_heading(cve: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    shown = f"{cve} ({ISSUES[cve]})" if ISSUES[cve] != "not filed" else "(not filed)"
    assert [h for h in headings if cve in h and shown in h]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue.
    The ids inside rule ids count too; every one of them is already ledgered."""
    named = set(_IDS.findall(_ledger_section()))
    assert named == {
        *ISSUES, POSTIZ_WP, "CVE-2026-134803", "CVE-2026-142225", "CVE-2026-84317",
        "GHSA-4h57-262x-9x24", "GHSA-32mv-32p6-9rqh", "GHSA-xwxf-xc5j-p7hx",
    }


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-07 (LABEL): 12 records the watcher held back, one since filed as #1355, five MCP "
        "servers and agent tools pinned, a Postiz record joined, a git-only server and five kernel records out of "
        "scope, 5 new rules")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {*NEW, POSTIZ_PIN}


def test_the_latency_page_reads_six_shipped_and_six_out_of_scope() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1207_servers", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in (PROXY, DBHUB, DEEPTUTOR, MISSION, NGINXUI, POSTIZ):
        assert shipped[cve][0].isoformat() == "2026-12-07"
    for cve in OUT_OF_SCOPE:
        assert cve in out_of_scope and cve not in shipped


def test_the_section_sits_above_the_other_2026_12_07_sections() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    batch = re.search(r"\n## 2026-12-07 \([^)]*\): #1348 to #1352, ", text)
    assert match and batch and match.start() < batch.start()

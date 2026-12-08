"""2026-12-08, group d: #1362 and #1363, and two follow-ups of the group c and group a work.

* CVE-2026-129298 (#1362, mcp-searxng): credentials embedded in `SEARXNG_URL` went to stderr,
  to MCP log notifications and into JSON-RPC errors. Basic auth from the URL arrives in 1.11.0;
  1.12.0 redacts. AAK-MCP-SEARXNG-CVE-2026-129298-001, MEDIUM, from 1.11.0 below 1.12.0.
* CVE-2026-62970 (#1363, Nextcloud MCP Server): the user-management routes compared the
  Basic-auth user name with the path and never checked the password. The routes arrive in
  v0.65.0; 0.126.4 validates. AAK-MCP-NEXTCLOUD-CVE-2026-62970-001, HIGH, PyPI and the GHCR
  image, from 0.65.0 below 0.126.4.
* AAK-MCP-FRONTMCP-CVE-2026-67531-001 named `frontmcp` and `@frontmcp/adapters` for the
  CodeCall sandbox escape, which ships in neither; FrontMCP's advisory names
  `@frontmcp/plugin-codecall` up to 1.5.6. The rule now reads that package from 0.7.0.
* AAK-MCP-MCPHUB-CVE-2026-79748-001 (CRITICAL, npm below 1.1.8) had no image row, so an image
  tag got at most the MEDIUM CVE-2026-145884 finding. It now reads `samanhappy/mcphub` too.
* AAK-MCP-NEXTCLOUD-CVE-2026-55640-001 (CRITICAL) reported every release below 0.117.2 on either
  registry. Its webhook receiver first ships in 0.75.2, so it now reads PyPI alone from 0.75.2,
  and the GHCR image over the same range.

NVD's API records are saved unedited under tests/fixtures/nvd_cna and OSV's records under
tests/fixtures/osv, as the APIs returned them on 2026-12-08. `CHANGELOG.cves.md` holds the
reasoning. Nothing here touches the network.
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
from agent_audit_kit.autofix.dependency_pins import TABLE_RULES
from agent_audit_kit.engine import run_scan
from agent_audit_kit.fix import _apply_fix
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
# The advisory feed bundled with 0.7.0 was built at this instant.
FEED_0_7_0_BUILT = "2026-12-07T06:43:26Z"

SEARX, NEXT, CODECALL_CVE = "CVE-2026-129298", "CVE-2026-62970", "CVE-2026-67531"
SEARX_GHSA, NEXT_GHSA, CODECALL_GHSA = "GHSA-hjwh-xvfw-qrwj", "GHSA-x88r-fhx7-52h6", "GHSA-mp29-fxh8-92px"

SEARX_PIN = "AAK-MCP-SEARXNG-CVE-2026-129298-001"
SEARX_HIGH = "AAK-MCP-SEARXNG-CVE-2026-58483-001"
NEXT_PIN = "AAK-MCP-NEXTCLOUD-CVE-2026-62970-001"
NEXT_CRITICAL = "AAK-MCP-NEXTCLOUD-CVE-2026-55640-001"
FRONTMCP_PIN = "AAK-MCP-FRONTMCP-CVE-2026-67531-001"
HUB_CRITICAL = "AAK-MCP-MCPHUB-CVE-2026-79748-001"
HUB_MEDIUM = "AAK-MCP-MCPHUB-CVE-2026-145884-001"

SEARX_PACKAGE, NEXT_PACKAGE = "mcp-searxng", "nextcloud-mcp-server"
CODECALL, PLUGINS = "@frontmcp/plugin-codecall", "@frontmcp/plugins"
NEXT_IMAGE, HUB_IMAGE = "ghcr.io/cbcoutinho/nextcloud-mcp-server", "samanhappy/mcphub"

# record -> the issue the watcher filed it under.
ISSUES: dict[str, str] = {SEARX: "#1362", NEXT: "#1363"}

# rule -> (CVE, severity, fixtures, OWASP MCP ids, OWASP Agentic ids, Adversa ids)
NEW: dict[str, tuple[str, Severity, tuple[str, ...], list[str], list[str], list[str]]] = {
    SEARX_PIN: (SEARX, Severity.MEDIUM, ("cve-2026-129298-searxng",), ["MCP01:2025", "MCP04:2025"],
                ["ASI03", "ASI04"], ["ADV-TOKEN-12"]),
    NEXT_PIN: (NEXT, Severity.HIGH, ("cve-2026-62970-nextcloud", "cve-2026-62970-nextcloud-image"),
               ["MCP07:2025", "MCP04:2025"], ["ASI03", "ASI04"], ["ADV-AUTH-01"]),
}


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


def _osv(ident: str) -> dict[str, Any]:
    return json.loads((OSV / f"{ident}.json").read_text(encoding="utf-8"))


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _pin_ids(root: Path) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]]


def _image_ids(root: Path) -> list[str]:
    return [f.rule_id for f in container_image_pins.scan(root)[0]]


def _rule_ids(root: Path) -> set[str]:
    return {f.rule_id for f in run_scan(root).findings}


def _package_json(root: Path, name: str, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"dependencies": {name: version}}, indent=2))


def _requirements(root: Path, line: str) -> Path:
    return _write(root, "requirements.txt", line + "\n")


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
    """The feed `aak update` writes (HOME is per test): OSV's npm and PyPI exports, holding
    their current records of the two advisories, and NVD's records of the two CVEs, which
    name the GitHub product alone."""
    collector = advisory_feed.Collector()
    collector.add("npm", _osv(SEARX_GHSA))
    collector.add("PyPI", _osv(NEXT_GHSA))
    collector.add_nvd([e for cve in ISSUES for e in _entries(cve)], None)
    return collector.write(now=NOW)


def _update_with_the_searxng_record_as_0_7_0_saw_it() -> None:
    """The bundled 0.7.0 feed's entry, modelled: OSV's record with its alias taken off (the
    tests read a frozen bundled feed, not the shipped one; conftest.py)."""
    collector = advisory_feed.Collector()
    collector.add("npm", dict(_osv(SEARX_GHSA), aliases=[]))
    collector.write(now=NOW)


def _known(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.rule_id == KNOWN]


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: f.severity for f in _known(findings) for cve in evidence_cves(f.evidence)}


def _names_cve(cve: str) -> list[str]:
    return [rule_id for rule_id, rule in RULES.items() if cve in rule.cve_references]


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (SEARX, "mcp-searxng is a Model Context Protocol server that gives AI assistants web search and "
            "URL-reading capabilities through SearXNG. Prior to 1.12.0, credentials embedded in SEARXNG_URL"),
    (NEXT, "Nextcloud MCP Server is a production-ready MCP server that connects AI assistants to a "
           "Nextcloud instance. Prior to 0.126.4, the management endpoints"),
])
def test_saved_records(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == "security-advisories@github.com"
    assert _text(cve).startswith(opening)


@pytest.mark.parametrize(("cve", "score", "band", "cwe"), [
    (SEARX, 5.5, "MEDIUM", "CWE-209"), (NEXT, 8.6, "HIGH", "CWE-306"),
])
def test_scores_decide_each_band(cve: str, score: float, band: str, cwe: str) -> None:
    (data,) = [m["cvssData"] for m in _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]]
    assert (data["baseScore"], data["baseSeverity"]) == (score, band)
    assert [w["description"][0]["value"] for w in _nvd(cve)["cve"]["weaknesses"]] == [cwe]


@pytest.mark.parametrize(("cve", "reference"), [
    (SEARX, "https://github.com/ihor-sokoliuk/mcp-searxng/security/advisories/GHSA-hjwh-xvfw-qrwj"),
    (SEARX, "https://github.com/ihor-sokoliuk/mcp-searxng/releases/tag/v1.12.0"),
    (NEXT, "https://github.com/cbcoutinho/nextcloud-mcp-server/security/advisories/GHSA-x88r-fhx7-52h6"),
    (NEXT, "https://github.com/cbcoutinho/nextcloud-mcp-server/releases/tag/v0.126.4"),
])
def test_records_cite_the_vendor_source(cve: str, reference: str) -> None:
    assert reference in [r["url"] for r in _nvd(cve)["cve"]["references"]]


@pytest.mark.parametrize("cve", sorted(ISSUES))
def test_nvd_names_the_github_product_alone(cve: str) -> None:
    """What the limitations state: no packageURL, no collectionURL, no reviewed map row."""
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == []
    assert _entries(cve) == []


@pytest.mark.parametrize(("ghsa", "cve", "ecosystem", "name", "fixed"), [
    (SEARX_GHSA, SEARX, "npm", SEARX_PACKAGE, "1.12.0"),
    (NEXT_GHSA, NEXT, "PyPI", NEXT_PACKAGE, "0.126.4"),
])
def test_osv_records(ghsa: str, cve: str, ecosystem: str, name: str, fixed: str) -> None:
    record = _osv(ghsa)
    assert record["id"] == ghsa and record["aliases"] == [cve]
    (affected,) = record["affected"]
    assert (affected["package"]["ecosystem"], affected["package"]["name"]) == (ecosystem, name)
    assert [r["events"] for r in affected["ranges"]] == [[{"introduced": "0"}, {"fixed": fixed}]]


def test_the_0_7_0_feed_saw_neither_record_with_its_cve() -> None:
    """The searxng advisory was published in August and named the CVE only after the 0.7.0
    feed was built; the Nextcloud advisory was published after it."""
    searx, nextcloud = _osv(SEARX_GHSA), _osv(NEXT_GHSA)
    assert searx["published"] < FEED_0_7_0_BUILT < searx["modified"]
    assert FEED_0_7_0_BUILT < nextcloud["published"]


# ---- the new rules, rows and fixtures -------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_rule_metadata(rule_id: str) -> None:
    cve, severity, _fixtures, mcp, agentic, adversa = NEW[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve]
    assert rule.severity is severity
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == adversa
    assert "STA-08" in rule.aicm_references
    assert "2026-12-08" in rule.limitations
    assert "<" not in rule.title and ">" not in rule.title
    assert rule_id in PIN_TABLE_FIXABLE and rule_id in TABLE_RULES
    assert rule.limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in rule.limitations


def test_pin_rows() -> None:
    rows = {p.rule_id: (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id in NEW}
    assert rows == {
        SEARX_PIN: ((SEARX_PACKAGE,), (1, 12, 0), (1, 11, 0), (), True, "js", None),
        NEXT_PIN: ((NEXT_PACKAGE,), (0, 126, 4), (0, 65, 0), (), True, "py", None),
    }
    assert len([p for p in mcp_cve_pins_2026_07._PINS if p.rule_id in NEW]) == 2
    images = [(p.rule_id, p.image, p.floor, p.introduced, p.cves, p.floating_affected, p.suffix)
              for p in container_image_pins._PINS if p.rule_id in NEW]
    assert images == [(NEXT_PIN, NEXT_IMAGE, (0, 126, 4), (0, 65, 0), (NEXT,), False, None)]


@pytest.mark.parametrize("cve", sorted(ISSUES))
def test_each_record_is_named_by_one_rule(cve: str) -> None:
    assert _names_cve(cve) == [{SEARX: SEARX_PIN, NEXT: NEXT_PIN}[cve]]


@pytest.mark.parametrize(("rule_id", "fixture"), [(r, f) for r, v in sorted(NEW.items()) for f in v[2]])
def test_fixture_pairs(rule_id: str, fixture: str) -> None:
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert vulnerable[0].severity is NEW[rule_id][1]
    assert rule_id not in _rule_ids(CVES / fixture / "negative")


# ---- mcp-searxng, CVE-2026-129298 -----------------------------------------------------------


@pytest.mark.parametrize(("version", "new", "high"), [
    ("0.7.0", False, True),     # logs SEARXNG_URL, credentials only from AUTH_USERNAME / AUTH_PASSWORD
    ("1.7.0", False, True),     # the HIGH rule's unbounded read
    ("1.10.1", False, False),   # multi-instance URLs, still no Basic auth from the URL
    ("1.11.0", True, False),    # Basic auth from the URL's userinfo, raw entries logged
    ("1.11.1", True, False),
    ("1.12.0", False, False),   # every logged entry redacted
    ("2.12.0", False, False),   # `latest` on 2026-12-08
    ("^1.11.0", True, False),
    ("*", False, True),         # the new row needs a version; the HIGH row does not
])
def test_searxng_package_json(tmp_path: Path, version: str, new: bool, high: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, SEARX_PACKAGE, version))
    assert (SEARX_PIN in found, SEARX_HIGH in found) == (new, high)


def test_searxng_launches_lockfile_and_the_pypi_namesake(tmp_path: Path) -> None:
    assert SEARX_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "mcp-searxng@1.11.1"))
    assert SEARX_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "mcp-searxng"))
    assert SEARX_PIN in _pin_ids(_npm_lock(tmp_path / "c", SEARX_PACKAGE, "1.11.0"))
    assert SEARX_PIN not in _pin_ids(_npm_lock(tmp_path / "d", SEARX_PACKAGE, "1.12.0"))
    assert SEARX_PIN not in _pin_ids(_requirements(tmp_path / "e", "mcp-searxng==1.11.0"))   # PyPI: another project


def test_searxng_rule_says_where_it_starts() -> None:
    rule = RULES[SEARX_PIN]
    for text in (SEARX_GHSA, "`stripSearxngInstanceUrlUserinfo`", "`redactSearxngInstanceUrl`", "CWE-209",
                 "`AUTH_USERNAME`", "`fetch()`"):
        assert text in rule.description
    assert ("releases before 1.11.0 log `SEARXNG_URL` too but take Basic auth only from `AUTH_USERNAME` "
            "and `AUTH_PASSWORD`, and are not reported") in rule.limitations
    assert "PyPI's `mcp-searxng` (0.1.0) is another project" in rule.limitations


def test_aak_fix_raises_searxng_to_the_fix(tmp_path: Path) -> None:
    root = _package_json(tmp_path, SEARX_PACKAGE, "1.11.1")
    (found,) = [f for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id == SEARX_PIN]
    action = _apply_fix(root, SEARX_PIN, found.file_path, False, finding=found)
    assert action is not None and action.writes
    assert json.loads((root / "package.json").read_text(encoding="utf-8"))["dependencies"] == {SEARX_PACKAGE: "1.12.0"}
    assert SEARX_PIN not in _pin_ids(root)


# ---- Nextcloud MCP Server, CVE-2026-62970 ---------------------------------------------------


@pytest.mark.parametrize(("version", "new", "critical"), [
    ("0.17.1", False, False),   # no user-management API (PyPI's only release before 0.65.3)
    ("0.64.5", False, False),   # absent at the tag
    ("0.65.0", True, False),    # api/access.py and the two routes arrive
    ("0.65.3", True, False),    # PyPI's first release with them
    ("0.75.1", True, False),    # /webhooks/nextcloud still only logs the payload
    ("0.75.2", True, True),     # the webhook receiver and WEBHOOK_SECRET arrive
    ("0.117.1", True, True),
    ("0.117.2", True, False),   # the webhook fix
    ("0.126.3", True, False),   # the advisory's last affected release
    ("0.126.4", False, False),  # `_authenticate_request`
    ("0.250.1", False, False),  # `latest` on 2026-12-08
])
def test_nextcloud_requirements(tmp_path: Path, version: str, new: bool, critical: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, f"nextcloud-mcp-server=={version}"))
    assert (NEXT_PIN in found, NEXT_CRITICAL in found) == (new, critical)


def test_nextcloud_other_declarations(tmp_path: Path) -> None:
    assert NEXT_PIN not in _pin_ids(_requirements(tmp_path / "a", "nextcloud-mcp-server"))   # states no version
    assert NEXT_CRITICAL in _pin_ids(tmp_path / "a")   # the webhook rule reports a reference with no version
    assert NEXT_PIN in _pin_ids(_uv_lock(tmp_path / "b", NEXT_PACKAGE, "0.100.0"))
    assert NEXT_PIN in _pin_ids(_mcp(tmp_path / "c", "uvx", "nextcloud-mcp-server==0.100.0"))
    assert NEXT_PIN not in _pin_ids(_mcp(tmp_path / "d", "uvx", "nextcloud-mcp-server"))
    npm = _pin_ids(_package_json(tmp_path / "e", NEXT_PACKAGE, "0.100.0"))   # npm: another project
    assert NEXT_PIN not in npm and NEXT_CRITICAL not in npm


@pytest.mark.parametrize(("tag", "fires"), [
    ("0.64.5", False),
    ("0.64", False),            # a line below the routes
    ("0.65.0", True),           # an image tag only; PyPI has no 0.65.0
    ("0.65", True),             # a two-part tag whose whole line is inside the range
    ("0.100.0", True),
    ("0.125", True),
    ("0.126.3", True),
    ("0.126", False),           # floats over a line that holds the fix
    ("0.126.4", False),
    ("0.250.1", False),
    ("0", False),               # states no version; the 0.250.1 digest on 2026-12-08
    ("latest", False),          # the 0.250.1 digest on 2026-12-08
    ("master", False),
    ("sha-3768083", False),     # the 0.126.3 digest, but a commit tag states no version
])
def test_nextcloud_image_tags(tmp_path: Path, tag: str, fires: bool) -> None:
    assert (NEXT_PIN in _image_ids(_compose(tmp_path, f"{NEXT_IMAGE}:{tag}"))) is fires


def test_nextcloud_image_other_references(tmp_path: Path) -> None:
    assert NEXT_PIN not in _image_ids(_compose(tmp_path / "a", NEXT_IMAGE))
    assert NEXT_PIN in _image_ids(_write(tmp_path / "b", "Dockerfile", f"FROM {NEXT_IMAGE}:0.120.0\n"))
    run = {"mcpServers": {"n": {"command": "docker", "args": ["run", "-i", f"{NEXT_IMAGE}:0.110.2"]}}}
    assert NEXT_PIN in _image_ids(_write(tmp_path / "c", ".mcp.json", json.dumps(run)))
    values = f"image:\n  repository: {NEXT_IMAGE}\n  tag: \"0.90.0\"\n"
    assert NEXT_PIN in _image_ids(_write(tmp_path / "d", "values.yaml", values))
    # The CRITICAL webhook rule reads the image too since this batch.
    assert NEXT_CRITICAL in _rule_ids(_compose(tmp_path / "e", f"{NEXT_IMAGE}:0.100.0"))


def test_the_nextcloud_commit_tag_limitation() -> None:
    root = CVES / "cve-2026-62970-nextcloud-image" / "limitation-commit-tag"
    assert "sha-3768083" in (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert NEXT_PIN not in _rule_ids(root)
    assert "`0`, `master` and the commit tags state no version and are not read" in RULES[NEXT_PIN].limitations


def test_nextcloud_rule_says_what_it_reads() -> None:
    rule = RULES[NEXT_PIN]
    for text in (NEXT_GHSA, "`_extract_basic_auth`", "`_authenticate_request`", "v0.65.0", "v0.64.5",
                 "`BasicAuthMiddleware`", "CWE-306"):
        assert text in rule.description
    limitations = rule.limitations
    assert "PyPI's releases go from 0.17.1 to 0.65.3, so 0.65.0 to 0.65.2 exist only as image tags" in limitations
    assert "npm's `nextcloud-mcp-server` is another project" in limitations
    assert f"{NEXT_CRITICAL}, the CRITICAL rule for the webhook flaw" in limitations


def test_aak_fix_raises_nextcloud_to_the_fix(tmp_path: Path) -> None:
    root = _requirements(tmp_path, "nextcloud-mcp-server==0.126.3")
    (found,) = [f for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id == NEXT_PIN]
    action = _apply_fix(root, NEXT_PIN, found.file_path, False, finding=found)
    assert action is not None and action.writes
    assert (root / "requirements.txt").read_text(encoding="utf-8") == "nextcloud-mcp-server==0.126.4\n"
    assert NEXT_PIN not in _pin_ids(root)


# ---- Nextcloud MCP Server: the CVE-2026-55640 webhook rule's bounds and image ----------------


def test_the_webhook_rule_rows() -> None:
    rows = [(p.names, p.floor, p.introduced, p.requires_version, p.ecosystem)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id == NEXT_CRITICAL]
    assert rows == [((NEXT_PACKAGE,), (0, 117, 2), (0, 75, 2), False, "py")]
    images = [(p.image, p.floor, p.introduced, p.cves, p.floating_affected, p.suffix)
              for p in container_image_pins._PINS if p.rule_id == NEXT_CRITICAL]
    assert images == [(NEXT_IMAGE, (0, 117, 2), (0, 75, 2), ("CVE-2026-55640",), False, None)]
    assert RULES[NEXT_CRITICAL].severity is Severity.CRITICAL


@pytest.mark.parametrize(("tag", "fires"), [
    ("0.74", False),            # the line before the receiver
    ("0.75.1", False),          # /webhooks/nextcloud only logs the payload
    ("0.75.2", True),           # the receiver and WEBHOOK_SECRET arrive
    ("0.75", True),             # the 0.75.2 digest on 2026-12-08
    ("0.100.0", True),
    ("0.117.1", True),
    ("0.117", False),           # the 0.117.2 digest on 2026-12-08
    ("0.117.2", False),
    ("0", False),
    ("latest", False),
    ("master", False),
])
def test_the_webhook_rule_image_tags(tmp_path: Path, tag: str, fires: bool) -> None:
    assert (NEXT_CRITICAL in _image_ids(_compose(tmp_path, f"{NEXT_IMAGE}:{tag}"))) is fires


@pytest.mark.parametrize(("fixture", "fires"), [
    ("cve-2026-55640-nextcloud/vulnerable", True),            # 0.75.2, the lower bound
    ("cve-2026-55640-nextcloud/below-introduced", False),     # 0.75.1, just below it
    ("cve-2026-55640-nextcloud/negative", False),             # 0.117.2, the fix
    ("cve-2026-55640-nextcloud/npm-namesake", False),         # npm's unrelated package
    ("cve-2026-55640-nextcloud-image/vulnerable", True),
    ("cve-2026-55640-nextcloud-image/below-introduced", False),
    ("cve-2026-55640-nextcloud-image/negative", False),
])
def test_the_webhook_rule_fixtures(fixture: str, fires: bool) -> None:
    found = [f for f in run_scan(CVES / fixture).findings if f.rule_id == NEXT_CRITICAL]
    assert bool(found) is fires
    if fires:
        (finding,) = found
        assert finding.severity is Severity.CRITICAL and finding.line_number is not None


def test_the_webhook_rule_states_its_bounds() -> None:
    rule = RULES[NEXT_CRITICAL]
    assert rule.title.endswith("(from 0.75.2 below 0.117.2)")
    for text in ("first ship in 0.75.2 (absent from 0.75.1)", "only logged the payload", "`user.uid`",
                 "`ghcr.io/cbcoutinho/nextcloud-mcp-server`"):
        assert text in rule.description
    limitations = rule.limitations
    assert "Reports PyPI `nextcloud-mcp-server` from 0.75.2 below 0.117.2" in limitations
    assert "npm's `nextcloud-mcp-server` is another project and is not read" in limitations
    assert "`ghcr.io/cbcoutinho/nextcloud-mcp-server` tags from 0.75.2 below 0.117.2" in limitations
    assert "package.json" not in limitations.split(" A declaration nested")[0]
    assert limitations.endswith(CAP_ENDING)


# ---- FrontMCP: the CVE-2026-67531 rule reads the package its record names -------------------


def test_the_frontmcp_rule_names_the_plugin() -> None:
    rule = RULES[FRONTMCP_PIN]
    assert rule.cve_references[0] == CODECALL_CVE
    assert rule.severity is Severity.HIGH
    assert "@frontmcp/plugin-codecall from 0.7.0 below 1.5.7" in rule.title
    assert "three frontmcp and @frontmcp/adapters records below 1.5.7" in rule.title
    assert rule.description.startswith("FrontMCP's CodeCall plugin, `@frontmcp/plugin-codecall` before 1.5.7,")
    for text in (CODECALL_GHSA, "0.0.1 is a placeholder holding no code", "`toPlainJson`", "CVE-2026-59973",
                 "Neither `frontmcp`, the CLI, nor `@frontmcp/adapters` ships the plugin"):
        assert text in rule.description
    assert "`@frontmcp/plugin-codecall` to 1.5.7 or later" in rule.remediation
    limitations = rule.limitations
    assert "`@frontmcp/plugin-codecall` 0.0.1, a placeholder with no code, is not reported" in limitations
    assert "`@frontmcp/plugins`, which the advisory does not name, is not read" in limitations
    assert f"OSV holds no npm record of {CODECALL_GHSA}" in limitations
    assert limitations.endswith(CAP_ENDING)


def test_the_frontmcp_rule_has_a_row_for_the_plugin() -> None:
    rows = [(p.names, p.floor, p.introduced, p.requires_version, p.ecosystem)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id == FRONTMCP_PIN]
    assert rows == [
        (("frontmcp", "@frontmcp/adapters"), (1, 5, 7), None, False, "js"),
        ((CODECALL,), (1, 5, 7), (0, 7, 0), False, "js"),
    ]


@pytest.mark.parametrize(("name", "version", "fires"), [
    (CODECALL, "0.0.1", False),   # a placeholder: README, LICENSE and package.json only
    (CODECALL, "0.7.0", True),    # `getTool()` returns the live schemas
    (CODECALL, "1.5.6", True),    # the advisory's last affected release
    (CODECALL, "1.5.7", False),   # `toPlainJson` copies
    (CODECALL, "1.15.2", False),  # `latest` on 2026-12-08
    (CODECALL, "*", True),        # a reference that states no version, as the rule's other row
    ("frontmcp", "1.5.6", True),  # its other records; the row does not move
    ("frontmcp", "1.5.7", False),
    ("@frontmcp/adapters", "1.5.6", True),
    (PLUGINS, "1.5.6", False),    # not named by the advisory; the limitation
])
def test_frontmcp_rows(tmp_path: Path, name: str, version: str, fires: bool) -> None:
    assert (FRONTMCP_PIN in _pin_ids(_package_json(tmp_path, name, version))) is fires


def test_the_plugin_fixture_pair() -> None:
    root = CVES / "cve-2026-67531-plugin-codecall"
    (finding,) = [f for f in run_scan(root / "vulnerable").findings if f.rule_id == FRONTMCP_PIN]
    assert finding.severity is Severity.HIGH and finding.line_number is not None
    assert CODECALL in finding.evidence and CODECALL_CVE in finding.cve_references
    assert FRONTMCP_PIN not in _rule_ids(root / "negative")


def test_the_plugins_meta_package_is_read_only_through_a_lockfile(tmp_path: Path) -> None:
    """The limitation, both halves: package.json naming `@frontmcp/plugins` alone is not
    reported; its lockfile, which lists the plugin it installs at the same version, is."""
    root = CVES / "cve-2026-67531-plugin-codecall" / "limitation-plugins"
    assert FRONTMCP_PIN not in _rule_ids(root)
    _write(tmp_path, "package.json", (root / "package.json").read_text(encoding="utf-8"))
    _write(tmp_path, "package-lock.json", json.dumps({
        "name": "fixture", "lockfileVersion": 3,
        "packages": {"": {"dependencies": {PLUGINS: "1.5.6"}},
                     f"node_modules/{PLUGINS}": {"version": "1.5.6", "dependencies": {CODECALL: "1.5.6"}},
                     f"node_modules/{CODECALL}": {"version": "1.5.6"}}}, indent=2))
    assert FRONTMCP_PIN in _pin_ids(tmp_path)


def test_aak_fix_raises_the_plugin_to_the_fix(tmp_path: Path) -> None:
    root = _package_json(tmp_path, CODECALL, "1.5.6")
    (found,) = [f for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id == FRONTMCP_PIN]
    action = _apply_fix(root, FRONTMCP_PIN, found.file_path, False, finding=found)
    assert action is not None and action.writes
    assert json.loads((root / "package.json").read_text(encoding="utf-8"))["dependencies"] == {CODECALL: "1.5.7"}
    assert FRONTMCP_PIN not in _pin_ids(root)


# ---- MCPHub: the CRITICAL rule reads the image ----------------------------------------------


def test_the_mcphub_image_row() -> None:
    rows = [(p.image, p.floor, p.introduced, p.cves, p.floating_affected, p.suffix)
            for p in container_image_pins._PINS if p.rule_id == HUB_CRITICAL]
    assert rows == [(HUB_IMAGE, (1, 1, 8), None, tuple(RULES[HUB_CRITICAL].cve_references), False, None)]
    npm = [(p.names, p.floor, p.introduced) for p in mcp_cve_pins_2026_07._PINS if p.rule_id == HUB_CRITICAL]
    assert npm == [(("@samanhappy/mcphub",), (1, 1, 8), None)]   # the same range as the npm row


@pytest.mark.parametrize(("tag", "critical", "medium"), [
    ("0.1.0", True, False),       # the oldest tag, before npm's first release
    ("0.8.7", True, False),
    ("0.9.0", True, True),
    ("0.9.0-full", True, True),
    ("1.0.45", True, True),
    ("1.0.46", True, False),
    ("1.1.7", True, False),       # the last image before 1.1.8
    ("1.1.7-full", True, False),
    ("1.0", True, False),         # a two-part tag whose whole line is below 1.1.8
    ("1.1", False, False),        # floats over a line that holds the fix
    ("1.1.8", False, False),
    ("1.1.8-full", False, False),
    ("1.3.8", False, False),
    ("latest", False, False),     # the 1.3.8 build on 2026-12-08
    ("latest-full", False, False),
    ("edge", False, False),
    ("edge-full", False, False),  # last pushed on 2025-04-15, but states no version
])
def test_mcphub_image_tags(tmp_path: Path, tag: str, critical: bool, medium: bool) -> None:
    found = _image_ids(_compose(tmp_path, f"{HUB_IMAGE}:{tag}"))
    assert (HUB_CRITICAL in found, HUB_MEDIUM in found) == (critical, medium)


def test_mcphub_image_fixtures_and_other_references(tmp_path: Path) -> None:
    root = CVES / "cve-2026-79748-mcphub-image"
    (finding,) = [f for f in run_scan(root / "vulnerable").findings if f.rule_id == HUB_CRITICAL]
    assert finding.severity is Severity.CRITICAL and finding.line_number is not None
    assert HUB_CRITICAL not in _rule_ids(root / "negative")
    assert HUB_CRITICAL not in _rule_ids(root / "limitation-edge-full")
    assert HUB_CRITICAL not in _image_ids(_compose(tmp_path / "a", HUB_IMAGE))
    assert HUB_CRITICAL not in _image_ids(_compose(tmp_path / "b", f"docker.io/{HUB_IMAGE}:1.1.7"))
    assert HUB_CRITICAL in _image_ids(_write(tmp_path / "c", "Dockerfile", f"FROM {HUB_IMAGE}:1.1.0\n"))


def test_the_mcphub_rules_say_so() -> None:
    critical = RULES[HUB_CRITICAL]
    assert "and so is a deployment of the `samanhappy/mcphub` image at a tag below 1.1.8" in critical.description
    assert "It also reports `samanhappy/mcphub` tags below 1.1.8, the `-full` builds included" in critical.limitations
    assert "`edge-full` was last pushed on 2025-04-15, before 0.2.0" in critical.limitations
    assert critical.limitations.endswith(CAP_ENDING)
    assert "which reads no image" not in RULES[HUB_MEDIUM].limitations


# ---- the advisory feed ----------------------------------------------------------------------


def test_with_the_0_7_0_feed_the_searxng_advisory_reports_beside_the_rule(tmp_path: Path) -> None:
    """The stand-down reads CVE ids, and 0.7.0 lists the advisory by its GHSA id alone."""
    _update_with_the_searxng_record_as_0_7_0_saw_it()
    findings = run_scan(_npm_lock(tmp_path / "a", SEARX_PACKAGE, "1.11.1")).findings
    (pin,) = [f for f in findings if f.rule_id == SEARX_PIN]
    (known,) = [f for f in _known(findings) if SEARX_GHSA in f.evidence]
    assert known.severity is Severity.MEDIUM and evidence_cves(known.evidence) == frozenset()
    assert known.line_number == pin.line_number
    earlier = run_scan(_npm_lock(tmp_path / "b", SEARX_PACKAGE, "1.10.1")).findings
    assert SEARX_PIN not in {f.rule_id for f in earlier}
    assert [f.severity for f in _known(earlier) if SEARX_GHSA in f.evidence] == [Severity.MEDIUM]


def test_aak_update_writes_the_two_osv_entries_and_nothing_from_nvd() -> None:
    written = _update()
    assert written.nvd == 0
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    by_id = {e["id"]: e for e in cached["entries"] if e["id"] in (SEARX_GHSA, NEXT_GHSA)}
    assert by_id[SEARX_GHSA]["aliases"] == [SEARX] and by_id[NEXT_GHSA]["aliases"] == [NEXT]


@pytest.mark.parametrize(("make", "cve", "pin"), [
    (lambda root: _npm_lock(root, SEARX_PACKAGE, "1.11.1"), SEARX, SEARX_PIN),
    (lambda root: _uv_lock(root, NEXT_PACKAGE, "0.126.3"), NEXT, NEXT_PIN),
])
def test_after_aak_update_the_feed_stands_down_where_the_pin_reports(
        tmp_path: Path, make: Any, cve: str, pin: str) -> None:
    _update()
    findings = run_scan(make(tmp_path)).findings
    assert pin in {f.rule_id for f in findings}
    assert cve not in _feed(findings)


@pytest.mark.parametrize(("make", "cve", "pin", "band"), [
    (lambda root: _npm_lock(root, SEARX_PACKAGE, "1.11.1"), SEARX, SEARX_PIN, Severity.MEDIUM),
    (lambda root: _uv_lock(root, NEXT_PACKAGE, "0.126.3"), NEXT, NEXT_PIN, Severity.HIGH),
])
def test_after_aak_update_the_feed_reports_a_record_when_its_pin_is_left_out(
        tmp_path: Path, make: Any, cve: str, pin: str, band: Severity) -> None:
    """Not vacuous: with the pin excluded, the feed reports the record."""
    _update()
    assert _feed(run_scan(make(tmp_path), exclude_rules=[pin]).findings).get(cve) is band


@pytest.mark.parametrize(("make", "cve", "band"), [
    (lambda root: _npm_lock(root, SEARX_PACKAGE, "1.10.1"), SEARX, Severity.MEDIUM),
    (lambda root: _uv_lock(root, NEXT_PACKAGE, "0.17.1"), NEXT, Severity.HIGH),
])
def test_after_aak_update_the_feed_reports_the_advisory_s_earlier_releases_alone(
        tmp_path: Path, make: Any, cve: str, band: Severity) -> None:
    _update()
    findings = run_scan(make(tmp_path)).findings
    assert _feed(findings).get(cve) is band
    assert not {SEARX_PIN, NEXT_PIN} & {f.rule_id for f in findings}


@pytest.mark.parametrize(("make", "cve"), [
    (lambda root: _npm_lock(root, SEARX_PACKAGE, "1.12.0"), SEARX),
    (lambda root: _uv_lock(root, NEXT_PACKAGE, "0.126.4"), NEXT),
])
def test_after_aak_update_the_feed_is_silent_on_the_fix(tmp_path: Path, make: Any, cve: str) -> None:
    _update()
    assert cve not in _feed(run_scan(make(tmp_path)).findings)


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1208_d", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # the cap would hold records back; this measures the dedup
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    """NVD's keyword feed serves both records; OSV serves the two advisories, and the watcher's
    own `osv_records` applies its 168-hour window, so the August searxng advisory comes from NVD
    alone, as on 2026-12-08, and the Nextcloud advisory from both."""
    records = [_nvd(cve) for cve in sorted(ISSUES)]
    osv = {SEARX_GHSA: (_osv(SEARX_GHSA), ("npm", SEARX_PACKAGE)), NEXT_GHSA: (_osv(NEXT_GHSA), ("PyPI", NEXT_PACKAGE))}

    def http(url: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        if url == w.OSV_QUERYBATCH:
            assert payload is not None
            return {"results": [{"vulns": [{"id": ghsa, "modified": record["modified"]}
                                           for ghsa, (record, package) in osv.items()
                                           if package == (q["package"]["ecosystem"], q["package"]["name"])]}
                                for q in payload["queries"]]}
        return osv[url.rsplit("/", 1)[1]][0]

    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        osv_source=lambda suppressed: w.osv_records(
            suppressed, packages=[package for _record, package in osv.values()], http=http,
            scorer=lambda _cve: None, ghsa_scorer=lambda _ghsa: None, now=NOW),
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}], now=NOW),
    )
    return sorted(entry["id"] for entry in found)


def test_the_watcher_files_neither(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert {*ISSUES, SEARX_GHSA, NEXT_GHSA} <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_both(tmp_path: Path) -> None:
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
_HEADING = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): #1362 and #1363, ")
_OTHER_1208 = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): \d+ records the watcher has not filed")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-08 section for #1362 and #1363 is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(cve: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    assert "out of scope" not in rows[0].lower()
    rule_id = {SEARX: SEARX_PIN, NEXT: NEXT_PIN}[cve]
    severity = NEW[rule_id][1].value.upper()
    assert f"**New pin** `{rule_id}` ({severity})" in rows[0]


@pytest.mark.parametrize(("cve", "rule_id", "band", "ledgered", "issue"), [
    (CODECALL_CVE, FRONTMCP_PIN, "HIGH", "2026-08-06", "#544"),
    ("CVE-2026-55640", NEXT_CRITICAL, "CRITICAL", "2026-08-26", "#643"),
])
def test_the_correction_rows(cve: str, rule_id: str, band: str, ledgered: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    assert f"**Correction** to `{rule_id}` ({band}), ledgered {ledgered}" in rows[0]
    assert "out of scope" not in rows[0].lower()


def test_the_section_rows_are_these_records_and_the_correction() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(
        [*ISSUES, CODECALL_CVE, "CVE-2026-55640"])


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_is_saved_and_has_its_heading(cve: str, issue: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert [h for h in headings if h.startswith(f"### {cve} ({issue}): ")]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling named here would lose its issue,
    and a record another 2026-12-08 section disposes would stop proving that section's dry run
    (the FrontMCP and MCPHub records of groups a and c are referred to, never named). The
    other ids are the corrected record, ledgered since 2026-08-06, its advisory, and the CVEs
    inside three older rules' ids, ledgered long before."""
    named = set(_IDS.findall(_ledger_section()))
    assert named == {
        *ISSUES, SEARX_GHSA, NEXT_GHSA, CODECALL_CVE, CODECALL_GHSA,
        "CVE-2026-58483", "CVE-2026-55640", "CVE-2026-79748",
    }
    rest = LEDGER.read_text(encoding="utf-8").replace(_ledger_section(), "")
    for cve in (CODECALL_CVE, "CVE-2026-58483", "CVE-2026-55640", "CVE-2026-79748"):
        assert cve in rest


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-08 (LABEL): #1362 and #1363, mcp-searxng and Nextcloud MCP Server pinned, the FrontMCP "
        "and Nextcloud webhook rules corrected and MCPHub's image read by its CRITICAL rule, 2 new rules")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {SEARX_PIN, NEXT_PIN, FRONTMCP_PIN, NEXT_CRITICAL}


def test_the_latency_page_reads_two_shipped_and_re_dates_nothing() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1208_d", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in ISSUES:
        assert shipped[cve][0].isoformat() == "2026-12-08"
        assert cve not in out_of_scope
    assert shipped[CODECALL_CVE][0].isoformat() == "2026-08-06"   # the corrections keep the records' dates
    assert shipped["CVE-2026-55640"][0].isoformat() == "2026-08-26"
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in ISSUES:
        assert published[cve] == _nvd(cve)["cve"]["published"]


# The 2026-12-08 group e section, two Obot records joined to one rule, and the group f section,
# an Obot record with a CRITICAL rule of its own, came later and sit above this one; this one sits
# above the sections of groups a to c.
_GROUP_E = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): 2 records the watcher has not filed, "
                      r"two Obot records joined")
_GROUP_F = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records the watcher has not filed, "
                      r"an Obot record pinned by a CRITICAL rule")


def test_the_section_sits_above_the_other_2026_12_08_sections() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    others = [m.start() for m in _OTHER_1208.finditer(text)
              if not (_GROUP_E.match(text, m.start()) or _GROUP_F.match(text, m.start()))]
    assert match and others and match.start() < min(others)


def test_the_changelog_lines_sit_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.0]")
    for name in (SEARX_PIN, NEXT_PIN, SEARX, NEXT, CODECALL):
        assert unreleased < text.index(name) < released
    assert unreleased < text.index(f"{FRONTMCP_PIN} now reads `{CODECALL}`") < released
    assert unreleased < text.index(f"{HUB_CRITICAL} (CRITICAL) now reads the `{HUB_IMAGE}` image") < released
    assert unreleased < text.index(f"{NEXT_CRITICAL} (CRITICAL) now reads PyPI `{NEXT_PACKAGE}` alone, from 0.75.2") < released

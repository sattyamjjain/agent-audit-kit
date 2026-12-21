"""2026-12-07 held wave, group `floors`: nine records the watcher held back (two filed on 7 Dec).

* CVE-2026-76895, CVE-2026-76896, CVE-2026-76897 (CKAN MCP Server): portal text in tool output,
  source-portal probes and no Origin or Host check on `/mcp`. The vendor fixed all three in
  0.4.109, which npm never got, so they join AAK-MCP-CKAN-CVE-2026-73846-001 (MEDIUM, below
  0.4.112), whose floor is the first published release carrying the fixes.
* CVE-2026-144960 (n8n-MCP, filed as a stale floor): prototype pollution through the workflow
  tools. Its own MEDIUM rule, npm and both GHCR images below 2.98.1; the CRITICAL CVE-2026-54052
  rule keeps 2.57.4.
* CVE-2026-145065 (Trigger.dev CLI, filed as a stale floor): the access token saved in a file
  other local users can read, written by `login` and, from 4.0.1, by the MCP server's sign-in.
  Its own MEDIUM rule below 4.8.2; the HIGH CVE-2026-114090 range stays.
* CVE-2026-145041 (Trigger.dev, filed as a stale floor): out of scope. The fix is in the
  self-hosted server; the npm package the record names is the CLI.
* CVE-2026-141323 (Better Auth), CVE-2026-145674 and CVE-2026-145675 (LiteLLM): no MCP path, no
  pin, no floor moves; AAK-KNOWN-VULN-001 reports them after `aak update`.

NVD's API records are saved unedited under tests/fixtures/nvd_cna and OSV's record of
GHSA-hhww-mrg2-969h under tests/fixtures/cves/cve-2026-145674-litellm/osv, as the APIs returned
them on 2026-12-07. `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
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
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)

PORTAL_TEXT, SOURCE_PROBE, NO_ORIGIN = "CVE-2026-76895", "CVE-2026-76896", "CVE-2026-76897"
POLLUTION, TOKEN_FILE, PLATFORM = "CVE-2026-144960", "CVE-2026-145065", "CVE-2026-145041"
PHONE_KEYS, SSO_XSS, KEY_INFO = "CVE-2026-141323", "CVE-2026-145674", "CVE-2026-145675"
CKAN_CVES = (PORTAL_TEXT, SOURCE_PROBE, NO_ORIGIN)
FEED = (PHONE_KEYS, SSO_XSS, KEY_INFO)
GHSA_SSO = "GHSA-hhww-mrg2-969h"
OSV_SSO = CVES / "cve-2026-145674-litellm" / "osv" / f"{GHSA_SSO}.json"

#: Each record's ledger row ends with this. "not filed" until the watcher files one; a record
#: it files before this batch merges is named here by its issue number.
ISSUES = {cve: "not filed" for cve in (*CKAN_CVES, POLLUTION, TOKEN_FILE, PLATFORM, *FEED)}
ISSUES.update({"CVE-2026-76895": "#1356", "CVE-2026-145674": "#1357"})  # filed on 2026-12-07

CKAN = "@aborruso/ckan-mcp-server"
CKAN_RULE = "AAK-MCP-CKAN-CVE-2026-73846-001"
CKAN_OTHERS = ("AAK-MCP-CKAN-CVE-2026-76812-001", "AAK-MCP-CKAN-CVE-2026-76813-001",
               "AAK-MCP-CKAN-CVE-2026-92146-001")
N8NMCP, N8NMCP_OLD = "AAK-MCP-N8NMCP-CVE-2026-144960-001", "AAK-MCP-N8NMCP-CVE-2026-54052-001"
TRIGGER, TRIGGER_OLD = "AAK-MCP-TRIGGERDEV-CVE-2026-145065-001", "AAK-MCP-TRIGGERDEV-CVE-2026-114090-001"
BETTER_AUTH = "AAK-MCP-BETTERAUTH-CVE-2026-53512-001"
LL_STDIO = "AAK-MCP-LITELLM-CVE-2026-136535-001"
#: LiteLLM's proxy advisories of 16 and 18 December 2026, pinned on 2026-12-21
#: (tests/test_cve_batch_2026_12_21.py) from below 1.108.33 with no lower bound: it reports
#: every release these tests read, so the checks below leave it out and judge the pins
#: this batch knew.
PROXY_ADVISORIES_RULE = "AAK-MCP-LITELLM-PROXY-ADVISORIES-2026-12-001"
IMAGE, RAILWAY = "ghcr.io/czlonkowski/n8n-mcp", "ghcr.io/czlonkowski/n8n-mcp-railway"


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _package_json(root: Path, name: str, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"dependencies": {name: version}}, indent=2))


def _mcp(root: Path, *args: str) -> Path:
    return _write(root, ".mcp.json", json.dumps({"mcpServers": {"s": {"command": "npx", "args": list(args)}}}))


def _npm_lock(root: Path, name: str, version: str) -> Path:
    return _write(root, "package-lock.json", json.dumps({
        "name": "x", "lockfileVersion": 3,
        "packages": {"": {"dependencies": {name: version}}, f"node_modules/{name}": {"version": version}}}, indent=2))


def _uv_lock(root: Path, name: str, version: str) -> Path:
    return _write(root, "uv.lock", f'version = 1\n\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
                  'source = { registry = "https://pypi.org/simple" }\n')


def _compose(root: Path, ref: str) -> Path:
    return _write(root, "docker-compose.yml", f"services:\n  mcp:\n    image: {ref}\n")


def _pin_ids(root: Path) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]]


def _image_ids(root: Path) -> list[str]:
    return [f.rule_id for f in container_image_pins.scan(root)[0]]


def _rule_ids(root: Path) -> set[str]:
    return {f.rule_id for f in run_scan(root).findings}


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> advisory_feed.Written:
    """The feed `aak update` writes (HOME is per test) after reading OSV's PyPI export with
    today's GHSA-hhww-mrg2-969h in it and NVD's records of the six records that name a package."""
    collector = advisory_feed.Collector()
    collector.add("PyPI", json.loads(OSV_SSO.read_text(encoding="utf-8")))
    collector.add_nvd([e for cve in (*FEED, POLLUTION, TOKEN_FILE, PLATFORM) for e in _entries(cve)], None)
    return collector.write(now=NOW)


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: f.severity for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)}


def _names_cve(cve: str) -> list[str]:
    return [rule_id for rule_id, rule in RULES.items() if cve in rule.cve_references]


def _rows(rule_id: str) -> list[tuple[Any, ...]]:
    return [(p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg, p.fix_label)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id == rule_id]


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "opening"), [
    (PORTAL_TEXT, "security-advisories@github.com",
     "CKAN MCP Server is a tool for querying CKAN open data portals. Prior to version 0.4.109, tool "
     "output is assembled from portal-controlled fields without any output-encoding step."),
    (SOURCE_PROBE, "security-advisories@github.com",
     "CKAN MCP Server is a tool for querying CKAN open data portals. Prior to version 0.4.109, "
     "ckan_list_resources (with check_source_portal, default on)"),
    (NO_ORIGIN, "security-advisories@github.com",
     "CKAN MCP Server is a tool for querying CKAN open data portals. Prior to version 0.4.109, the "
     "Express-based HTTP transport exposes an MCP endpoint that does not validate the Origin or Host header"),
    (POLLUTION, "disclosure@vulncheck.com", "n8n-mcp before 2.98.1 contains a prototype pollution vulnerability"),
    (TOKEN_FILE, "disclosure@vulncheck.com",
     "Trigger.dev CLI before 4.8.2 contains an insecure file permissions vulnerability"),
    (PLATFORM, "disclosure@vulncheck.com",
     "Trigger.dev before 4.8.2 contains an authorization bypass vulnerability that allows restricted "
     "additional API keys"),
    (PHONE_KEYS, "disclosure@vulncheck.com",
     "better-auth 1.2.6-beta.8 before 1.7.16 contains an authentication bypass vulnerability in the "
     "phone-number plugin"),
    (SSO_XSS, "disclosure@vulncheck.com",
     "BerriAI LiteLLM from 1.65.5 before 1.85.0 contains a reflected cross-site scripting vulnerability"),
    (KEY_INFO, "disclosure@vulncheck.com",
     "BerriAI LiteLLM before 1.106.12, 1.108.x before 1.108.13, 1.109.x before 1.109.3, and 1.110.x "
     "before 1.110.2 contains an authorization flaw in the /key/info endpoint"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "score"), [
    (PORTAL_TEXT, 6.9), (SOURCE_PROBE, 4.0), (NO_ORIGIN, 6.1), (POLLUTION, 5.4), (TOKEN_FILE, 5.5),
    (PLATFORM, 5.3), (PHONE_KEYS, 6.5), (SSO_XSS, 6.8), (KEY_INFO, 4.3),
])
def test_every_record_is_medium(cve: str, score: float) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (score, "MEDIUM")


@pytest.mark.parametrize(("cve", "reference"), [
    (PORTAL_TEXT, "https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-c499-9f77-93m8"),
    (SOURCE_PROBE, "https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-3369-fmrv-vh4j"),
    (NO_ORIGIN, "https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-v3j5-c4v8-4pjr"),
    (POLLUTION, "https://github.com/czlonkowski/n8n-mcp/security/advisories/GHSA-ppgm-m8rg-4wqv"),
    (TOKEN_FILE, "https://github.com/triggerdotdev/trigger.dev/security/advisories/GHSA-38gm-2wgx-78rx"),
    (PLATFORM, "https://github.com/triggerdotdev/trigger.dev/security/advisories/GHSA-99hv-gfpx-m2jj"),
    (PHONE_KEYS, "https://github.com/better-auth/better-auth/security/advisories/GHSA-q747-mqgr-4gh7"),
    (SSO_XSS, f"https://github.com/BerriAI/litellm/security/advisories/{GHSA_SSO}"),
    (KEY_INFO, "https://github.com/BerriAI/litellm/security/advisories/GHSA-4xm2-x5g5-wc8q"),
])
def test_records_cite_the_vendor_advisory(cve: str, reference: str) -> None:
    assert reference in [r["url"] for r in _nvd(cve)["cve"]["references"]]


@pytest.mark.parametrize(("cve", "packages"), [
    (PORTAL_TEXT, []), (SOURCE_PROBE, []), (NO_ORIGIN, []),   # the GitHub project alone
    (POLLUTION, [("npm", "n8n-mcp", "packageURL")]),
    (TOKEN_FILE, [("npm", "trigger.dev", "packageURL")]),
    (PLATFORM, [("npm", "trigger.dev", "packageURL")]),          # the CLI, not the platform it names
    (PHONE_KEYS, [("npm", "better-auth", "packageURL")]),
    (SSO_XSS, [("PyPI", "litellm", "packageURL")]),
    (KEY_INFO, [("PyPI", "litellm", "packageURL")]),
])
def test_which_registry_package_each_record_names(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


@pytest.mark.parametrize("cve", CKAN_CVES)
def test_the_ckan_records_give_no_lower_bound_and_no_package(cve: str) -> None:
    (block,) = _nvd(cve)["cve"]["affected"]
    (data,) = block["affectedData"]
    assert (data["vendor"], data["product"]) == ("ondata", "ckan-mcp-server")
    assert data["versions"] == [{"version": "< 0.4.109", "status": "affected"}]
    assert _entries(cve) == []


# ---- CKAN MCP Server: three records join the CVE-2026-73846 rule -----------------------------


def test_the_three_ckan_records_join_the_73846_rule() -> None:
    rule = RULES[CKAN_RULE]
    assert rule.severity is Severity.MEDIUM
    assert rule.cve_references[-3:] == list(CKAN_CVES)
    assert "portal text in tool output, source-portal probes, no Origin check on /mcp" in rule.title
    for advisory in ("GHSA-c499-9f77-93m8", "GHSA-3369-fmrv-vh4j", "GHSA-v3j5-c4v8-4pjr"):
        assert advisory in rule.description
    assert "source-portal probing first ships in 0.4.105" in rule.description
    assert "npm and the git tags have no 0.4.109 to 0.4.111" in rule.description
    assert "the `json` output mode still returns a dataset's `notes`" in rule.limitations
    assert "so a server run over stdio is reported for CVE-2026-76897 too" in rule.limitations
    assert "The three records name the GitHub project alone" in rule.limitations
    assert rule.limitations.endswith(CAP_ENDING)


@pytest.mark.parametrize("cve", CKAN_CVES)
def test_each_ckan_record_is_named_by_one_rule(cve: str) -> None:
    assert _names_cve(cve) == [CKAN_RULE]


def test_the_73846_row_does_not_move() -> None:
    assert _rows(CKAN_RULE) == [((CKAN,), (0, 4, 112), None, (), False, None, None, "0.4.112")]


def test_ckan_fixtures() -> None:
    """0.4.108, the last release before the fixes, reports the joined records; 0.4.112 is silent.
    0.4.147 is silent too, though its `json` output still returns notes as written (the limit)."""
    fixture = CVES / "cve-2026-76895-ckan-mcp-server"
    (hit,) = [f for f in run_scan(fixture / "vulnerable").findings if f.rule_id == CKAN_RULE]
    assert set(CKAN_CVES) <= set(hit.cve_references) and hit.severity is Severity.MEDIUM
    assert hit.line_number is not None
    assert CKAN_RULE not in _rule_ids(fixture / "negative")
    assert not {CKAN_RULE, *CKAN_OTHERS} & _rule_ids(fixture / "limitation-json-output")


@pytest.mark.parametrize(("version", "reported"), [
    ("0.3.1", True),      # the first release: notes verbatim, no Origin check
    ("0.4.99", True),     # no source-portal probe yet; reported for the other flaws
    ("0.4.105", True),    # the probe arrives, on by default
    ("0.4.108", True),    # the last published release before the fixes
    ("0.4.109", True),    # the vendor's fix, never published
    ("0.4.112", False),   # the first published release with the fixes
    ("0.4.147", False),   # `latest` on 2026-12-07
    ("^0.4.108", True),
    (">=0.4.112", False),
])
def test_ckan_versions(tmp_path: Path, version: str, reported: bool) -> None:
    assert (CKAN_RULE in _pin_ids(_package_json(tmp_path, CKAN, version))) is reported


# ---- n8n-MCP, CVE-2026-144960 ---------------------------------------------------------------


def test_n8n_mcp_rule_metadata() -> None:
    rule = RULES[N8NMCP]
    assert rule.severity is Severity.MEDIUM
    assert rule.cve_references == [POLLUTION]
    assert rule.owasp_mcp_references == ["MCP04:2025"]
    assert rule.owasp_agentic_references == ["ASI02", "ASI04"]
    assert "STA-08" in rule.aicm_references
    assert "below 2.98.1" in rule.title and "<" not in rule.title
    assert "GHSA-ppgm-m8rg-4wqv: 2.98.0 or earlier" in rule.description
    assert "2.7.7, the first release" in rule.description
    assert "`latest` was 2.106.0 on 2026-12-07" in rule.limitations
    assert "so `2.97` is and `2.98` is not" in rule.limitations
    assert "a single-user stdio server is reported too" in rule.limitations
    assert rule.limitations.endswith(CAP_ENDING)
    assert "AAK-MCP-N8NMCP-CVE-2026-144960-001" in RULES[N8NMCP_OLD].limitations


def test_n8n_mcp_rows() -> None:
    assert _rows(N8NMCP) == [(("n8n-mcp",), (2, 98, 1), None, (), True, "js", None, "2.98.1")]
    assert _rows(N8NMCP_OLD) == [(("n8n-mcp",), (2, 57, 4), None, (), False, None, None, "2.57.4")]
    images = sorted((p.image, p.floor, p.introduced, p.floating_affected, p.cves)
                    for p in container_image_pins._PINS if p.rule_id == N8NMCP)
    assert images == [(IMAGE, (2, 98, 1), None, False, (POLLUTION,)),
                      (RAILWAY, (2, 98, 1), None, False, (POLLUTION,))]


def test_n8n_mcp_fixtures() -> None:
    fixture = CVES / "cve-2026-144960-n8n-mcp"
    for vulnerable in ("vulnerable", "vulnerable-image"):
        (hit,) = [f for f in run_scan(fixture / vulnerable).findings if f.rule_id == N8NMCP]
        assert hit.line_number is not None and hit.severity is Severity.MEDIUM
    for negative in ("negative", "negative-image"):
        assert not {N8NMCP, N8NMCP_OLD} & _rule_ids(fixture / negative)
    # The stated limit: a stdio launch, which shares no state between tenants, is reported.
    assert N8NMCP in _rule_ids(fixture / "limitation-stdio")


@pytest.mark.parametrize(("version", "new", "old"), [
    ("2.7.7", True, True),       # the first release: the diff engine with no key check
    ("2.57.3", True, True),
    ("2.57.4", True, False),     # the tenant-backup fix
    ("2.98.0", True, False),     # path keys refused in the diff engine only
    ("2.98.1", False, False),    # every key checked
    ("2.106.0", False, False),   # `latest` on 2026-12-07
    ("*", False, True),          # the new row needs a stated version
    ("^2.98.0", True, False),
    (">=2.98.1", False, False),
])
def test_n8n_mcp_package_json(tmp_path: Path, version: str, new: bool, old: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, "n8n-mcp", version))
    assert (N8NMCP in found, N8NMCP_OLD in found) == (new, old)


def test_n8n_mcp_launches_and_lockfiles(tmp_path: Path) -> None:
    assert N8NMCP in _pin_ids(_mcp(tmp_path / "a", "-y", "n8n-mcp@2.98.0"))
    assert N8NMCP not in _pin_ids(_mcp(tmp_path / "b", "-y", "n8n-mcp"))
    assert N8NMCP not in _pin_ids(_mcp(tmp_path / "c", "-y", "n8n-mcp@2.98.1"))
    assert N8NMCP in _pin_ids(_npm_lock(tmp_path / "d", "n8n-mcp", "2.90.0"))
    assert N8NMCP not in _pin_ids(_npm_lock(tmp_path / "e", "n8n-mcp", "2.106.0"))


@pytest.mark.parametrize(("image", "tag", "reported"), [
    (IMAGE, "2.98.0", True), (IMAGE, "2.97", True), (IMAGE, "2.98", False), (IMAGE, "2.98.1", False),
    (IMAGE, "latest", False), (RAILWAY, "2.98.0", True), (RAILWAY, "2.98.1", False),
])
def test_n8n_mcp_images(tmp_path: Path, image: str, tag: str, reported: bool) -> None:
    assert (N8NMCP in _image_ids(_compose(tmp_path, f"{image}:{tag}"))) is reported


# ---- Trigger.dev CLI, CVE-2026-145065 -------------------------------------------------------


def test_trigger_dev_rule_metadata() -> None:
    rule = RULES[TRIGGER]
    assert rule.severity is Severity.MEDIUM
    assert rule.cve_references == [TOKEN_FILE]
    assert rule.owasp_mcp_references == ["MCP01:2025", "MCP04:2025"]
    assert rule.owasp_agentic_references == ["ASI03", "ASI04"]
    assert "IAM-02" in rule.aicm_references
    assert "below 4.8.2" in rule.title and "<" not in rule.title
    assert "GHSA-38gm-2wgx-78rx" in rule.description
    assert "from 4.0.1, does the sign-in of its stdio MCP server" in rule.description
    assert "`latest` was 4.9.3 on 2026-12-07" in rule.limitations
    assert "though those cut after 4.8.2 carry the fix" in rule.limitations
    assert "2.3.18, an empty placeholder" in rule.limitations
    assert rule.limitations.endswith(CAP_ENDING)
    assert "AAK-MCP-TRIGGERDEV-CVE-2026-145065-001" in RULES[TRIGGER_OLD].limitations


def test_trigger_dev_rows() -> None:
    assert _rows(TRIGGER) == [(("trigger.dev",), (4, 8, 2), None, (), True, "js", None, "4.8.2")]
    assert _rows(TRIGGER_OLD) == [(("trigger.dev",), (4, 5, 4), (4, 0, 0), (), True, "js", None,
                                   "4.5.4 (affected from 4.0.0)")]


def test_trigger_dev_fixtures() -> None:
    fixture = CVES / "cve-2026-145065-trigger-dev"
    (hit,) = [f for f in run_scan(fixture / "vulnerable").findings if f.rule_id == TRIGGER]
    assert hit.line_number is not None and hit.severity is Severity.MEDIUM
    assert TRIGGER not in _rule_ids(fixture / "negative")
    # The stated limit: a snapshot cut after the fix reads as 0.0.0 and is reported.
    assert TRIGGER in _rule_ids(fixture / "limitation-snapshot")


@pytest.mark.parametrize(("version", "new", "old"), [
    ("1.0.1", True, False),                         # the first release with code
    ("2.3.18", True, False),                        # an empty placeholder, inside the range
    ("3.3.17", True, False),
    ("4.0.0", True, True),                          # `--mcp` arrives; the MCP sign-in in 4.0.1
    ("4.5.3", True, True),
    ("4.5.4", True, False),
    ("4.8.0-webhooks.20261020092920", True, False),  # a pre-release reads as its release
    ("4.8.1", True, False),
    ("4.8.2", False, False),                        # 0600 file in a 0700 folder
    ("4.9.3", False, False),                        # `latest` on 2026-12-07
    ("0.0.0-prerelease-20261201135625", True, False),  # a snapshot cut after the fix: the limit
    ("*", False, False),
    ("^4.8.1", True, False),
])
def test_trigger_dev_package_json(tmp_path: Path, version: str, new: bool, old: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, "trigger.dev", version))
    assert (TRIGGER in found, TRIGGER_OLD in found) == (new, old)


def test_trigger_dev_mcp_launches(tmp_path: Path) -> None:
    assert TRIGGER in _pin_ids(_mcp(tmp_path / "a", "-y", "trigger.dev@4.8.1", "mcp"))
    assert TRIGGER not in _pin_ids(_mcp(tmp_path / "b", "-y", "trigger.dev@latest", "mcp"))
    assert TRIGGER not in _pin_ids(_mcp(tmp_path / "c", "-y", "trigger.dev@4.8.2", "mcp"))
    assert TRIGGER in _pin_ids(_npm_lock(tmp_path / "d", "trigger.dev", "4.7.7"))


# ---- the advisory feed, after `aak update` --------------------------------------------------


def test_the_saved_osv_record_is_today_s_ghsa_with_the_cve_alias() -> None:
    record = json.loads(OSV_SSO.read_text(encoding="utf-8"))
    assert record["id"] == GHSA_SSO and record["aliases"] == [SSO_XSS]
    assert record["modified"].startswith("2026-12-06")
    (affected,) = record["affected"]
    assert affected["package"] == {"name": "litellm", "ecosystem": "PyPI", "purl": "pkg:pypi/litellm"}
    assert [r["events"] for r in affected["ranges"]] == [[{"introduced": "1.65.5"}, {"fixed": "1.85.0"}]]


def test_the_feed_records_map_with_their_lines() -> None:
    assert [e["ranges"] for e in _entries(SSO_XSS)] == [[{"introduced": "1.65.5", "fixed": "1.85.0"}]]
    assert [e["ranges"] for e in _entries(KEY_INFO)] == [[
        {"introduced": "0", "fixed": "1.106.12"}, {"introduced": "1.108.0", "fixed": "1.108.13"},
        {"introduced": "1.109.0", "fixed": "1.109.3"}, {"introduced": "1.110.0", "fixed": "1.110.2"}]]
    assert [e["ranges"] for e in _entries(PHONE_KEYS)] == [[
        {"introduced": "1.2.6-beta.8", "fixed": "1.7.16"}, {"introduced": "1.8.0-beta.0", "fixed": "1.8.0-beta.5"}]]
    for cve in (POLLUTION, TOKEN_FILE, PLATFORM):
        assert [e["ranges"] for e in _entries(cve)] == [[{"introduced": "0", "fixed": "2.98.1" if cve == POLLUTION
                                                          else "4.8.2"}]]


def test_aak_update_keeps_osv_s_record_for_the_ghsa_twin() -> None:
    """NVD's entry for CVE-2026-145674 is dropped: OSV's GHSA record names the CVE."""
    written = _update()
    assert written.nvd == 5 and written.nvd_twins == 1
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    assert sorted(e["id"] for e in cached["nvd"]) == sorted([KEY_INFO, PHONE_KEYS, POLLUTION, TOKEN_FILE, PLATFORM])
    assert [(e["id"], e["aliases"]) for e in cached["entries"]] == [(GHSA_SSO, [SSO_XSS])]


@pytest.mark.parametrize(("version", "sso", "key_info"), [
    ("1.65.4", False, True),      # no debug callback at v1.65.4-stable
    ("1.65.5", True, True),       # the callback arrives (v1.65.5-nightly)
    ("1.84.10", True, True),      # json.dumps into the page unescaped
    ("1.85.0rc2", True, True),    # fixed at the tag, but sorts below 1.85.0
    ("1.85.0", False, True),
    ("1.104.0", False, True),     # the stdio floor; the key-info guard is absent
    ("1.106.11", False, True),
    ("1.106.12", False, False),   # guard added at the tag
    ("1.107.0rc4", False, False),  # the guard is absent at the tag, outside the record's lines
    ("1.108.12", False, True),
    ("1.108.13", False, False),
    ("1.109.2", False, True),
    ("1.109.3", False, False),
    ("1.110.0", False, True),
    ("1.110.1", False, True),
    ("1.110.2", False, False),
    ("1.112.2", False, False),    # `latest` on 2026-12-07
])
def test_the_feed_reports_both_litellm_records(tmp_path: Path, version: str, sso: bool, key_info: bool) -> None:
    _update()
    found = _feed(run_scan(_uv_lock(tmp_path, "litellm", version)).findings)
    assert (SSO_XSS in found, KEY_INFO in found) == (sso, key_info)
    assert all(found[cve] is Severity.MEDIUM for cve in (SSO_XSS, KEY_INFO) if cve in found)


def test_the_sso_record_is_reported_as_its_ghsa(tmp_path: Path) -> None:
    _update()
    (hit,) = [f for f in run_scan(_uv_lock(tmp_path, "litellm", "1.84.10")).findings
              if f.rule_id == KNOWN and SSO_XSS in evidence_cves(f.evidence)]
    assert GHSA_SSO in hit.evidence and hit.severity is Severity.MEDIUM


@pytest.mark.parametrize(("version", "reported"), [
    ("1.2.6-beta.7", False),   # below the record's range; npm has no 1.2.6-beta.8
    ("1.2.6-beta.11", True),   # the first release inside it
    ("1.6.13", True),          # the MCP rule's floor: reported by the feed alone
    ("1.6.35", True),          # the newest 1.6 release
    ("1.7.15", True),          # identifier: phoneNumber
    ("1.7.16", False),         # phoneNumberOTPIdentifier
    ("1.7.29", False),         # `latest` on 2026-12-07
    ("1.8.0-beta.0", True),
    ("1.8.0-beta.4", True),
    ("1.8.0-beta.5", False),
    ("1.8.0-beta.12", False),
])
def test_the_feed_reports_better_auth(tmp_path: Path, version: str, reported: bool) -> None:
    _update()
    findings = run_scan(_npm_lock(tmp_path, "better-auth", version)).findings
    found = _feed(findings)
    assert (PHONE_KEYS in found) is reported
    if reported:
        assert found[PHONE_KEYS] is Severity.MEDIUM


@pytest.mark.parametrize(("version", "reported"), [("1.0.1", True), ("4.8.1", True), ("4.8.2", False),
                                                   ("4.9.3", False)])
def test_the_feed_reports_the_platform_record_on_the_cli(tmp_path: Path, version: str, reported: bool) -> None:
    """The record names the CLI's packageURL; the fix is in the self-hosted server."""
    _update()
    found = _feed(run_scan(_npm_lock(tmp_path, "trigger.dev", version)).findings)
    assert (PLATFORM in found) is reported


@pytest.mark.parametrize(("name", "version", "rule", "cve"), [
    ("n8n-mcp", "2.98.0", N8NMCP, POLLUTION),
    ("trigger.dev", "4.8.1", TRIGGER, TOKEN_FILE),
])
def test_the_feed_stands_down_where_a_new_pin_reports_its_cve(tmp_path: Path, name: str, version: str,
                                                              rule: str, cve: str) -> None:
    _update()
    findings = run_scan(_npm_lock(tmp_path, name, version)).findings
    assert rule in {f.rule_id for f in findings}
    assert cve not in _feed(findings)


@pytest.mark.parametrize(("fixture", "cve"), [
    ("cve-2026-145674-litellm", SSO_XSS),
    ("cve-2026-145675-litellm", KEY_INFO),
    ("cve-2026-141323-better-auth", PHONE_KEYS),
    ("cve-2026-145041-trigger-dev", PLATFORM),
])
def test_feed_fixture_pairs(fixture: str, cve: str) -> None:
    _update()
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings
                  if f.rule_id == KNOWN and cve in evidence_cves(f.evidence)]
    assert len(vulnerable) == 1
    assert not [f for f in run_scan(CVES / fixture / "negative").findings
                if f.rule_id == KNOWN and cve in evidence_cves(f.evidence)]


def test_the_key_info_limitation_fixture() -> None:
    """1.107.0rc4 carries the flaw (read at v1.107.0-rc.4) and sits between the record's lines."""
    _update()
    findings = run_scan(CVES / "cve-2026-145675-litellm" / "limitation-rc").findings
    assert KEY_INFO not in _feed(findings)


@pytest.mark.parametrize("cve", [*FEED, PLATFORM])
def test_no_rule_names_a_feed_or_out_of_scope_record(cve: str) -> None:
    assert _names_cve(cve) == []


def test_the_floors_the_watcher_called_stale_stay() -> None:
    rows = {p.rule_id: (p.floor, p.introduced) for p in mcp_cve_pins_2026_07._PINS}
    assert rows[BETTER_AUTH] == ((1, 6, 13), None)
    assert rows[LL_STDIO] == ((1, 104, 0), (1, 74, 3))
    assert rows[N8NMCP_OLD] == ((2, 57, 4), None)
    assert rows[TRIGGER_OLD] == ((4, 5, 4), (4, 0, 0))


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1207_floors", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(("cve", "package", "stale"), [
    (POLLUTION, ("npm", "n8n-mcp"), None),           # the new row covers the range
    (TOKEN_FILE, ("npm", "trigger.dev"), None),       # likewise
    (PLATFORM, ("npm", "trigger.dev"), None),         # the same range, so the same row covers it
    (SSO_XSS, ("PyPI", "litellm"), None),             # never past a floor
    (PHONE_KEYS, ("npm", "better-auth"), BETTER_AUTH),  # no floor moves: the ledger names it
    (KEY_INFO, ("PyPI", "litellm"), LL_STDIO),          # likewise
])
def test_what_the_watcher_calls_stale_now(cve: str, package: tuple[str, str], stale: str | None) -> None:
    w = _watcher()
    (entry,) = _entries(cve)
    found = w.stale_pin(entry, [r for r in w.pin_rows() if r.names_package(*package)
                                and r.rule_id != PROXY_ADVISORIES_RULE])
    assert (found[0].rule_id if found else None) == stale


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in sorted(ISSUES)]
    w.MAX_NEW_PER_RUN = 50   # nine records: lift the per-run cap, as a caps-lifted dry run does
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


def test_the_watcher_files_none_of_the_nine(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ISSUES) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_all_nine(tmp_path: Path) -> None:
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
_HEADING = re.compile(r"\n## 2026-12-07 \((?:unreleased|v\d+\.\d+\.\d+)\): nine records the watcher held back, two since filed as #1356 and #1357, "
                      r"three CKAN MCP Server records")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-07 section of the floors group is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


_DISPOSITIONS = {
    PORTAL_TEXT: f"**Joins** `{CKAN_RULE}` (MEDIUM)",
    SOURCE_PROBE: f"**Joins** `{CKAN_RULE}` (MEDIUM)",
    NO_ORIGIN: f"**Joins** `{CKAN_RULE}` (MEDIUM)",
    POLLUTION: f"**New pin** `{N8NMCP}` (MEDIUM)",
    TOKEN_FILE: f"**New pin** `{TRIGGER}` (MEDIUM)",
    PLATFORM: "**Out of scope**",
    PHONE_KEYS: "**Advisory feed**",
    SSO_XSS: "**Advisory feed**",
    KEY_INFO: "**Advisory feed**",
}


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(cve: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    assert _DISPOSITIONS[cve] in rows[0]
    assert ("out of scope" in rows[0].lower()) is (cve == PLATFORM)
    if _DISPOSITIONS[cve] == "**Advisory feed**":
        assert "No pin" in rows[0] and "at MEDIUM" in rows[0]


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


@pytest.mark.parametrize("cve", sorted(ISSUES))
def test_every_record_is_saved_and_has_its_heading(cve: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    shown = f"{cve} ({ISSUES[cve]})" if ISSUES[cve] != "not filed" else "not filed"
    assert [h for h in headings if cve in h and shown in h]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue.
    The ids inside rule ids count too; every one of them is already ledgered. The #1348 to #1352
    records are named by issue number only, so that section's own dry run without it still files
    all five."""
    named = set(_IDS.findall(_ledger_section()))
    assert named == {
        *ISSUES, "CVE-2026-73846", "CVE-2026-76812", "CVE-2026-54052", "CVE-2026-55608",
        "CVE-2026-114090", "CVE-2026-53512", "CVE-2026-134322", "CVE-2026-136535",
        "GHSA-c499-9f77-93m8", "GHSA-3369-fmrv-vh4j", "GHSA-v3j5-c4v8-4pjr", "GHSA-ppgm-m8rg-4wqv",
        "GHSA-38gm-2wgx-78rx", "GHSA-99hv-gfpx-m2jj", "GHSA-q747-mqgr-4gh7", GHSA_SSO, "GHSA-4xm2-x5g5-wc8q",
    }
    outside = LEDGER.read_text(encoding="utf-8").replace(_ledger_section(), "") + (
        REPO / "docs" / "changelog" / "archive" / "CHANGELOG.cves.md").read_text(encoding="utf-8")
    for cve in named - set(ISSUES) - {cve for cve in named if cve.startswith("GHSA")}:
        assert cve in outside, f"{cve} is ledgered nowhere else"


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-07 (LABEL): nine records the watcher held back, two since filed as #1356 and #1357, three "
        "CKAN MCP Server records joined to one rule, n8n-MCP and Trigger.dev CLI pins, three records left to the advisory feed and one out "
        "of scope, 2 new rules")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {CKAN_RULE, N8NMCP, TRIGGER, KNOWN}


def test_the_latency_page_reads_eight_shipped_and_one_out_of_scope() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1207_floors", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in set(ISSUES) - {PLATFORM}:
        assert shipped[cve][0].isoformat() == "2026-12-07"
    assert PLATFORM in out_of_scope and PLATFORM not in shipped


def test_the_section_sits_above_the_other_2026_12_07_sections() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    batch = re.search(r"\n## 2026-12-07 \([^)]*\): #1348 to #1352, ", text)
    assert match and batch and match.start() < batch.start() < text.index("\n## 2026-12-06 ")

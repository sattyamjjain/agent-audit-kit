"""2026-12-05 dispositions: #1317, #1318, #1325 and #1326, the watcher's issues of 4 and 5 Dec.

Three new rules. PraisonAI's 4.8.0 hardening release (CVE-2026-145055, #1317): one rule with a row
for each of the nine packages the record names, PyPI `praisonai` below 4.8.0, `praisonaiagents`
below 1.8.0, six sub-packages below 0.2.0 and npm `praisonai` below 1.8.0. OpenClaw's `openclaw`
delegate tool applying changes with no approval (CVE-2026-145077, #1325): npm `openclaw` from
2026.9.2 below 2026.10.33 and from 2026.11.1 below 2026.11.4, one row with an `also` span. AIDB's
MCP endpoint (CVE-2026-141488, #1318) has been covered since 0.6.38 and lacked only its ledger row,
which is why the watcher filed it. Postiz's WordPress post-type path (CVE-2026-141281, #1326): the
image `ghcr.io/gitroomhq/postiz-app` from v1.65.1 below v2.26.1, pinned because the record names
the MCP tools as a way in. Ranges were read in the wheels, the npm tarballs and the source at the
release tags; NVD's records are saved unedited under
tests/fixtures/nvd_cna, and `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the
network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
AIDB_FIXTURES = HERE / "fixtures" / "mcp_db_login_auth"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _pin_ids(root: Path) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]]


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


def _uv_lock(root: Path, *packages: tuple[str, str]) -> Path:
    body = "".join(f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
                   'source = { registry = "https://pypi.org/simple" }\n' for name, version in packages)
    return _write(root, "uv.lock", "version = 1\n" + body)


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _cache(*cves: str) -> None:
    """The advisory feed `aak update` would cache after reading these records (HOME is per test)."""
    entries = [e for cve in cves for e in _entries(cve)]
    path = advisory_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "generated_at": "t", "source": "test", "entries": [],
        "nvd": [e for e in entries if e["ecosystem"] != advisory_feed.LAUNCH],
        "launch": [e for e in entries if e["ecosystem"] == advisory_feed.LAUNCH],
    }), encoding="utf-8")


def _known(root: Path, cve: str) -> list[Finding]:
    return [f for f in run_scan(root).findings if f.rule_id == KNOWN and cve in f.evidence]


def _image_ids(root: Path) -> list[str]:
    return [f.rule_id for f in container_image_pins.scan(root)[0]]


def _compose(root: Path, image: str) -> Path:
    return _write(root, "docker-compose.yml", f"services:\n  postiz:\n    image: {image}\n")


def _rule_ids(root: Path) -> set[str]:
    return {f.rule_id for f in run_scan(root).findings}


def _names_cve(cve: str) -> list[str]:
    return [rule_id for rule_id, rule in RULES.items() if cve in rule.cve_references]


PRAISON, OPENCLAW, AIDB, POSTIZ = "CVE-2026-145055", "CVE-2026-145077", "CVE-2026-141488", "CVE-2026-141281"

PRAISON_PIN = "AAK-MCP-PRAISONAI-CVE-2026-145055-001"
OPENCLAW_PIN = "AAK-OPENCLAW-CVE-2026-145077-001"
POSTIZ_PIN = "AAK-MCP-POSTIZ-CVE-2026-141281-001"
POSTIZ_IMAGE = "ghcr.io/gitroomhq/postiz-app"
IMAGE_ENDING = "Mirrors under another registry are not matched, and commented-out lines are skipped."
AIDB_RULE = "AAK-MCP-AIDB-CVE-2026-141488-001"
AIDB_CLASS = ("AAK-MCP-DB-LOGIN-AUTH-001", "AAK-PG-HBA-NOPASS-001")

PRAISON_PY_OLD = "AAK-MCP-PRAISONAI-CVE-2026-61427-001"
PRAISON_SANDBOX = "AAK-PRAISONAI-CVE-2026-61438-001"
PRAISON_TS_OLD = "AAK-MCP-PRAISONAI-TS-CVE-2026-57139-001"
OPENCLAW_OLD, OPENCLAW_APP = "AAK-MCP-OPENCLAW-CVE-2026-62195-001", "AAK-MCP-OPENCLAW-CVE-2026-102807-001"

# rule -> (CVE, severity, fixture, OWASP MCP ids, OWASP Agentic ids)
NEW: dict[str, tuple[str, Severity, str, list[str], list[str]]] = {
    PRAISON_PIN: (PRAISON, Severity.CRITICAL, "cve-2026-145055-praisonai",
                  ["MCP07:2025", "MCP05:2025", "MCP04:2025"], ["ASI02", "ASI03", "ASI04", "ASI05"]),
    OPENCLAW_PIN: (OPENCLAW, Severity.HIGH, "cve-2026-145077-openclaw", [], ["ASI03", "ASI04", "ASI05"]),
    POSTIZ_PIN: (POSTIZ, Severity.HIGH, "cve-2026-141281-postiz", ["MCP02:2025", "MCP04:2025"],
                 ["ASI02", "ASI03", "ASI04"]),
}
PACKAGE_PINS = (PRAISON_PIN, OPENCLAW_PIN)

# issue -> (CVE, the rule its ledger row names)
ISSUES: dict[str, tuple[str, str]] = {
    "#1317": (PRAISON, PRAISON_PIN),
    "#1318": (AIDB, AIDB_RULE),
    "#1325": (OPENCLAW, OPENCLAW_PIN),
    "#1326": (POSTIZ, POSTIZ_PIN),
}

# PyPI name -> (last affected release read, first fixed release)
PRAISON_PYPI = {
    "praisonai": ("4.7.26", "4.8.0"),
    "praisonaiagents": ("1.7.24", "1.8.0"),
    "praisonai-code": ("0.1.23", "0.2.0"),
    "praisonai-bot": ("0.1.23", "0.2.0"),
    "praisonai-mcp": ("0.1.26", "0.2.0"),
    "praisonai-sandbox": ("0.1.23", "0.2.0"),
    "praisonai-browser": ("0.1.23", "0.2.0"),
    "praisonai-deploy": ("0.1.23", "0.2.0"),
}


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (PRAISON, "PraisonAI pip praisonai before 4.8.0, praisonaiagents and npm praisonai before 1.8.0, and "
              "praisonai-bot, praisonai-browser, praisonai-code, praisonai-deploy, praisonai-mcp and "
              "praisonai-sandbox before 0.2.0 have insecure defaults"),
    (OPENCLAW, "OpenClaw 2026.9.2 before 2026.10.33 and 2026.11.1 before 2026.11.4 contains an authorization "
               "bypass in delegation through the openclaw tool"),
    (AIDB, "The AIDB MCP endpoint (edb-endpoints) in AIDB 7.7.0 through 7.8.0 authenticates HTTP Basic "
           "credentials by opening a Postgres connection with them"),
    (POSTIZ, "When publishing to WordPress, Postiz sends the post to the site's REST API with the user name "
             "and application password stored for the channel"),
])
def test_saved_records(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "metric", "score", "severity"), [
    (PRAISON, "cvssMetricV31", 9.8, "CRITICAL"),
    (AIDB, "cvssMetricV40", 9.2, "CRITICAL"),     # the record has no CVSS 3.1 score
    (OPENCLAW, "cvssMetricV31", 8.8, "HIGH"),
    (POSTIZ, "cvssMetricV31", 8.5, "HIGH"),
])
def test_scores_decide_each_band(cve: str, metric: str, score: float, severity: str) -> None:
    data = _nvd(cve)["cve"]["metrics"][metric][0]["cvssData"]
    assert (data["baseScore"], data["baseSeverity"]) == (score, severity)
    rule_id = next(r for c, r in ISSUES.values() if c == cve)
    assert RULES[rule_id].severity.name == severity


def test_the_aidb_record_has_no_cvss_3_score() -> None:
    assert "cvssMetricV31" not in _nvd(AIDB)["cve"]["metrics"]


def test_the_praisonai_record_names_nine_packages_from_their_first_release() -> None:
    (block,) = _nvd(PRAISON)["cve"]["affected"]
    named = {d["packageURL"]: d["versions"] for d in block["affectedData"]}
    fixes = {f"pkg:pypi/{name}": fixed for name, (_last, fixed) in PRAISON_PYPI.items()}
    fixes["pkg:npm/praisonai"] = "1.8.0"
    assert set(named) == set(fixes)
    for purl, versions in named.items():
        assert versions[0] == {"version": "0", "lessThan": fixes[purl], "versionType": "semver", "status": "affected"}


def test_the_openclaw_record_names_two_ranges_of_one_package() -> None:
    (block,) = _nvd(OPENCLAW)["cve"]["affected"]
    ranges = [(d["packageURL"], d["versions"][0]["version"], d["versions"][0]["lessThan"]) for d in block["affectedData"]]
    assert ranges == [("pkg:npm/openclaw", "2026.9.2", "2026.10.33"), ("pkg:npm/openclaw", "2026.11.1", "2026.11.4")]


@pytest.mark.parametrize(("cve", "affected"), [
    (POSTIZ, {"vendor": "GitroomHQ", "product": "postiz-app", "packageName": "postiz-app",
              "repo": "https://github.com/gitroomhq/postiz-app",
              "versions": [{"version": "1.65.1", "lessThan": "2.26.1", "versionType": "semver", "status": "affected"}]}),
    (AIDB, {"vendor": "EnterpriseDB", "product": "AIDB", "modules": ["edb-endpoints"],
            "versions": [{"version": "7.7.0", "lessThan": "7.9.0", "versionType": "semver", "status": "affected"}]}),
])
def test_how_the_other_records_name_their_software(cve: str, affected: dict[str, Any]) -> None:
    (block,) = _nvd(cve)["cve"]["affected"]
    data = block["affectedData"][0]
    assert {k: data[k] for k in affected} == affected
    assert not any("packageURL" in d for d in block["affectedData"])


@pytest.mark.parametrize(("cve", "advisory"), [
    (PRAISON, "https://github.com/MervinPraison/PraisonAI/security/advisories/GHSA-9426-q567-pc36"),
    (OPENCLAW, "https://github.com/openclaw/openclaw/security/advisories/GHSA-pw3x-g8v8-fvj2"),
    (AIDB, "https://www.enterprisedb.com/docs/security/advisories/cve2026141488/"),
    (POSTIZ, "https://gadvisory.org/advisories/PSA-2026-AD91TP"),
])
def test_records_cite_the_vendor_advisory(cve: str, advisory: str) -> None:
    assert advisory in [r["url"] for r in _nvd(cve)["cve"]["references"]]


# ---- the rules, rows and fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_rule_metadata(rule_id: str) -> None:
    """Since 2026-12-07 the Postiz rule also carries CVE-2026-141287, the Discord channel check
    fixed in the same release."""
    cve, severity, _fixture, mcp, agentic = NEW[rule_id]
    rule = RULES[rule_id]
    joined = ["CVE-2026-141287"] if rule_id == POSTIZ_PIN else []
    assert rule.cve_references == [cve, *joined]
    assert rule.severity is severity
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert "STA-08" in rule.aicm_references
    assert "2026-12-05" in rule.limitations
    assert len(rule.adversa_references) == 1
    assert ("Not an MCP surface." in rule.limitations) is (not mcp)
    assert rule_id.startswith("AAK-MCP-") is bool(mcp)


@pytest.mark.parametrize("rule_id", sorted(PACKAGE_PINS))
def test_package_pins_end_with_the_manifest_caps(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations


def test_the_image_pin_ends_with_the_image_caps() -> None:
    limitations = RULES[POSTIZ_PIN].limitations
    assert limitations.endswith(IMAGE_ENDING) and "Reads image references only" in limitations


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_fixture_pairs(rule_id: str) -> None:
    _cve, _severity, fixture, _mcp, _agentic = NEW[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert rule_id not in _rule_ids(CVES / fixture / "negative")


def test_pin_rows() -> None:
    rows: dict[str, list[Any]] = {}
    for p in mcp_cve_pins_2026_07._PINS:
        if p.rule_id in NEW:
            rows.setdefault(p.rule_id, []).append(
                (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg))
    praison = [((name,), tuple(int(x) for x in fixed.split(".")), None, (), True, "py", None)
               for name, (_last, fixed) in PRAISON_PYPI.items()]
    praison.append((("praisonai",), (1, 8, 0), None, (), True, "js", None))
    assert rows == {
        PRAISON_PIN: praison,
        OPENCLAW_PIN: [(("openclaw",), (2026, 10, 33), (2026, 9, 2), (((2026, 11, 1), (2026, 11, 4)),),
                        True, "js", None)],
    }
    images = [(p.image, p.floor, p.introduced, p.cves, p.floating_affected, p.suffix)
              for p in container_image_pins._PINS if p.rule_id in NEW]
    assert images == [(POSTIZ_IMAGE, (2, 26, 1), (1, 65, 1), (POSTIZ, "CVE-2026-141287"), False, None)]
    assert not [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == POSTIZ_PIN]


def test_the_older_rows_stand() -> None:
    rows = {(p.rule_id, p.names, p.ecosystem): (p.floor, p.introduced, p.requires_version)
            for p in mcp_cve_pins_2026_07._PINS}
    assert rows[(PRAISON_PY_OLD, ("praisonai",), "py")] == ((4, 6, 78), None, False)
    assert rows[(PRAISON_SANDBOX, ("praisonai",), "py")] == (None, (4, 6, 78), False)
    assert rows[(PRAISON_TS_OLD, ("praisonai",), "js")] == ((1, 7, 2), None, False)
    assert rows[(OPENCLAW_OLD, ("openclaw",), "js")] == ((2026, 7, 1), None, False)
    assert rows[(OPENCLAW_APP, ("openclaw",), "js")] == ((2026, 9, 4), (2026, 7, 2), False)


@pytest.mark.parametrize(("issue", "cve"), sorted((i, c) for i, (c, _r) in ISSUES.items()))
def test_each_record_is_named_by_its_own_rule_alone(issue: str, cve: str) -> None:
    rule_id = ISSUES[issue][1]
    if cve == AIDB:   # the two class rules of #1309 name it beside the version rule
        assert _names_cve(cve) == [*AIDB_CLASS, AIDB_RULE]
    else:
        assert _names_cve(cve) == [rule_id]


# ---- PraisonAI, CVE-2026-145055 -------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(PRAISON_PYPI))
def test_each_praisonai_package_at_both_ends(tmp_path: Path, name: str) -> None:
    last, fixed = PRAISON_PYPI[name]
    assert PRAISON_PIN in _pin_ids(_requirements(tmp_path / "a", f"{name}=={last}"))
    assert PRAISON_PIN in _pin_ids(_requirements(tmp_path / "b", f"{name}==0.0.1"))   # from the first release
    assert PRAISON_PIN not in _pin_ids(_requirements(tmp_path / "c", f"{name}=={fixed}"))
    assert PRAISON_PIN not in _pin_ids(_requirements(tmp_path / "d", name))           # `latest` is fixed
    assert PRAISON_PIN in _pin_ids(_requirements(tmp_path / "e", f"{name}>=0.0.1"))   # admits affected releases


@pytest.mark.parametrize(("line", "new", "py_old", "sandbox"), [
    ("praisonai==4.6.70", True, True, False),     # below the 61427 floor
    ("praisonai==4.6.81", True, False, True),     # the presence-only 61438 row from 4.6.78
    ("praisonai==4.7.26", True, False, True),     # the last release before the fix
    ("praisonai==4.8.0", False, False, True),     # the fix; job_workflow.py unchanged in praisonai-code 0.2.0
    ("praisonai==4.8.7", False, False, True),     # `latest` on 2026-12-05
    ("praisonai[ui]==4.7.26", True, False, True),
    ("praisonai", False, True, True),             # the new rows need a version
    ("praisonai~=4.8.0", False, False, True),
    ("praisonai_mcp==0.1.26", True, False, False),  # PyPI folds - and _
    ("praisonai-train==0.1.23", False, False, False),  # required by 4.8.0, not named by the record
])
def test_praisonai_pypi_requirements(tmp_path: Path, line: str, new: bool, py_old: bool, sandbox: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert (PRAISON_PIN in found, PRAISON_PY_OLD in found, PRAISON_SANDBOX in found) == (new, py_old, sandbox)
    assert PRAISON_TS_OLD not in found


@pytest.mark.parametrize(("version", "new", "ts_old"), [
    ("1.0.0", True, True),      # npm's first release; the 57139 row has no lower bound
    ("1.6.0", True, True),
    ("1.7.2", True, False),     # 57139's floor
    ("1.7.4", True, False),     # the last release before the fix
    ("1.8.0", False, False),    # the fix and `latest`
    ("^1.7.0", True, True),
    ("*", False, True),         # the new row needs a version
])
def test_praisonai_npm(tmp_path: Path, version: str, new: bool, ts_old: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, "praisonai", version))
    assert (PRAISON_PIN in found, PRAISON_TS_OLD in found) == (new, ts_old)
    assert PRAISON_PY_OLD not in found and PRAISON_SANDBOX not in found


def test_a_program_run_by_name_is_reported_by_neither_praisonai_row(tmp_path: Path) -> None:
    """Both registries' rows match a bare `praisonai` command, and both require a stated
    version, so one launch never gets this rule twice."""
    found = _pin_ids(_mcp(tmp_path, "praisonai", "mcp", "serve"))
    assert PRAISON_PIN not in found and PRAISON_TS_OLD in found


def test_praisonai_npm_twin_of_praisonaiagents_is_not_read(tmp_path: Path) -> None:
    """npm has `praisonaiagents` 1.0.0 from the same maintainer; the record names PyPI's alone."""
    assert PRAISON_PIN not in _pin_ids(_package_json(tmp_path, "praisonaiagents", "1.0.0"))


def test_praisonai_launches_and_lockfiles(tmp_path: Path) -> None:
    assert PRAISON_PIN in _pin_ids(_mcp(tmp_path / "a", "uvx", "praisonai-mcp==0.1.26"))
    assert PRAISON_PIN not in _pin_ids(_mcp(tmp_path / "b", "uvx", "praisonai-mcp"))
    assert PRAISON_PIN in _pin_ids(_mcp(tmp_path / "c", "npx", "-y", "praisonai@1.7.4"))
    assert PRAISON_PIN not in _pin_ids(_mcp(tmp_path / "d", "npx", "-y", "praisonai@1.8.0"))
    assert PRAISON_PIN in _pin_ids(_npm_lock(tmp_path / "e", "praisonai", "1.7.4"))
    assert PRAISON_PIN not in _pin_ids(_npm_lock(tmp_path / "f", "praisonai", "1.8.0"))


def test_a_lockfile_reports_each_affected_package_on_its_own_line(tmp_path: Path) -> None:
    root = _uv_lock(tmp_path, ("praisonai", "4.7.26"), ("praisonai-code", "0.1.23"),
                    ("praisonaiagents", "1.7.24"), ("praisonai-mcp", "0.2.0"))
    found = [f for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id == PRAISON_PIN]
    assert sorted(f.evidence.split(" resolves")[0] for f in found) == ["praisonai", "praisonai-code", "praisonaiagents"]
    assert len({f.line_number for f in found}) == 3


def test_praisonai_record_maps_every_package_by_its_packageurl() -> None:
    expected = sorted([("PyPI", name, "packageURL") for name in PRAISON_PYPI] + [("npm", "praisonai", "packageURL")])
    assert sorted(nvd_feed.record_packages(_nvd(PRAISON), nvd_feed.load_package_map())) == expected


@pytest.mark.parametrize(("lock", "pinned"), [
    ((("praisonai", "4.7.26"), ("praisonaiagents", "1.7.24")), True),
    ((("praisonai", "4.8.0"), ("praisonaiagents", "1.8.0")), False),
])
def test_praisonai_beside_the_advisory_feed(tmp_path: Path, lock: tuple[tuple[str, str], ...], pinned: bool) -> None:
    """After `aak update` the feed holds the record; it stands down on each line the pin reports."""
    _cache(PRAISON)
    root = _uv_lock(tmp_path, *lock)
    assert (PRAISON_PIN in _rule_ids(root)) is pinned
    assert not _known(root, PRAISON)


def test_without_the_pin_the_feed_would_report_it(tmp_path: Path) -> None:
    """Not vacuous: with the pin's rows filtered out, the feed reports the release."""
    _cache(PRAISON)
    root = _uv_lock(tmp_path, ("praisonai", "4.7.26"))
    findings = run_scan(root, exclude_rules=[PRAISON_PIN]).findings
    assert [f for f in findings if f.rule_id == KNOWN and PRAISON in f.evidence]


# ---- OpenClaw, CVE-2026-145077 --------------------------------------------------------------


@pytest.mark.parametrize(("version", "new", "app"), [
    ("2026.8.35", False, True),          # extended-stable 2026.8: the tool always asks
    ("2026.9.1", False, True),           # always asks for approval
    ("2026.9.2", True, True),            # `fullPermission` arrives
    ("2026.9.3", True, True),
    ("2026.9.4", True, False),           # 102807's fix, not this one
    ("2026.9.37", True, False),          # extended-stable 2026.9, no fix
    ("2026.10.10-beta.5", True, False),  # compared on its first three numbers
    ("2026.10.10", True, False),
    ("2026.10.33", False, False),        # the extended-stable fix
    ("2026.10.35", False, False),        # `extended-stable` on 2026-12-05
    ("2026.11.1", True, False),          # the second range
    ("2026.11.3", True, False),
    ("2026.11.4", False, False),         # the stable fix, 3768440300
    ("2026.11.5-beta.1", False, False),  # lacks the fix but reads as 2026.11.5: a stated limitation
    ("2026.12.3", False, False),         # `latest` on 2026-12-05
    ("*", False, True),                  # the new row needs a version
    ("~2026.11.1", True, False),         # admits 2026.11.1 to 2026.11.3
    ("^2026.11.4", False, False),
])
def test_openclaw_package_json(tmp_path: Path, version: str, new: bool, app: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, "openclaw", version))
    assert (OPENCLAW_PIN in found, OPENCLAW_APP in found) == (new, app)


def test_openclaw_launches_lockfile_and_pypi_twin(tmp_path: Path) -> None:
    assert OPENCLAW_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "openclaw@2026.11.3"))
    assert OPENCLAW_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "openclaw"))
    assert OPENCLAW_PIN in _pin_ids(_npm_lock(tmp_path / "c", "openclaw", "2026.10.10"))
    assert OPENCLAW_PIN not in _pin_ids(_npm_lock(tmp_path / "d", "openclaw", "2026.11.4"))
    assert OPENCLAW_PIN not in _pin_ids(_requirements(tmp_path / "e", "openclaw==2.0.2"))  # the cmdop installer


def test_openclaw_record_maps_to_npm_with_both_ranges() -> None:
    assert nvd_feed.record_packages(_nvd(OPENCLAW), nvd_feed.load_package_map()) == [("npm", "openclaw", "packageURL")]
    (entry,) = _entries(OPENCLAW)
    assert entry["ranges"] == [{"introduced": "2026.9.2", "fixed": "2026.10.33"},
                               {"introduced": "2026.11.1", "fixed": "2026.11.4"}]


@pytest.mark.parametrize(("version", "pinned"), [("2026.11.3", True), ("2026.11.4", False), ("2026.9.37", True)])
def test_openclaw_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool) -> None:
    _cache(OPENCLAW)
    root = _npm_lock(tmp_path, "openclaw", version)
    assert (OPENCLAW_PIN in _rule_ids(root)) is pinned
    assert not _known(root, OPENCLAW)


# ---- AIDB, CVE-2026-141488: covered since 0.6.38 -------------------------------------------


def test_the_aidb_rule_covers_the_record() -> None:
    rule = RULES[AIDB_RULE]
    assert rule.cve_references == [AIDB] and rule.severity is Severity.CRITICAL
    assert "7.7.0 below 7.9.0" in rule.title
    assert "Agent Factory ships as an AWS Marketplace AMI" in rule.limitations
    assert AIDB_RULE in _rule_ids(AIDB_FIXTURES / "aidb_780")
    assert AIDB_RULE not in _rule_ids(AIDB_FIXTURES / "aidb_790")


def test_the_aidb_record_maps_to_no_package() -> None:
    assert nvd_feed.record_packages(_nvd(AIDB), nvd_feed.load_package_map()) == []
    assert _entries(AIDB) == []


# ---- Postiz, CVE-2026-141281: the image -----------------------------------------------------


@pytest.mark.parametrize(("tag", "fires"), [
    ("v1.64.1", False),        # no WordPress provider
    ("v1.65.0", False),        # the provider posts to a fixed cms.postiz.com host
    ("v1.65.1", True),         # the path is built from the setting: the record's lower bound
    ("v1.65.1-amd64", True),   # a per-architecture build reads as its release
    ("v2.7.0", True),          # MCP's schedule tool sets no post settings yet: the record's range
    ("v2.8.0", True),          # the MCP tools pass provider settings from here
    ("v2.26.0-arm64", True),
    ("v2.26.0", True),         # the last release before the fix
    ("v2.25", True),           # a two-part tag whose whole line is below the floor
    ("v2.26", False),          # floats to v2.26.1
    ("v2.26.1", False),        # 12e34e52
    ("v2.26.1-amd64", False),
    ("v2.27.0", False),
    ("latest", False),         # the v2.26.1 digest on 2026-12-05
    ("main", False),           # built 2025-04-14, before v1.65.1
    ("main-arm64", False),
    ("1727180744", False),     # timestamp tags, 2024-09-10 to 2025-01-06
    ("amd64-1727180744", False),
    ("ALPHA-0.1.0", False),    # built 2025-07-27, inside the range: a stated limitation
    ("${POSTIZ_TAG}", False),
])
def test_postiz_image_tags(tmp_path: Path, tag: str, fires: bool) -> None:
    assert (POSTIZ_PIN in _image_ids(_compose(tmp_path, f"{POSTIZ_IMAGE}:{tag}"))) is fires


def test_postiz_other_references(tmp_path: Path) -> None:
    assert POSTIZ_PIN not in _image_ids(_compose(tmp_path / "a", POSTIZ_IMAGE))      # untagged, `latest`
    assert POSTIZ_PIN in _image_ids(_write(tmp_path / "b", "Dockerfile", f"FROM {POSTIZ_IMAGE}:v2.20.0\n"))
    values = f"postiz:\n  image:\n    repository: {POSTIZ_IMAGE}\n    tag: v2.20.0\n"
    assert POSTIZ_PIN in _image_ids(_write(tmp_path / "c", "values.yaml", values))
    assert POSTIZ_PIN not in _image_ids(_compose(tmp_path / "d", "gitroomhq/postiz-app:v2.20.0"))  # not GHCR
    assert POSTIZ_PIN not in _image_ids(_compose(tmp_path / "e", "# image: ghcr.io/gitroomhq/postiz-app:v2.20.0"))


def test_postiz_evidence_names_the_range() -> None:
    (finding,) = [f for f in run_scan(CVES / "cve-2026-141281-postiz" / "vulnerable").findings
                  if f.rule_id == POSTIZ_PIN]
    assert "from v1.65.1 below v2.26.1" in finding.evidence and POSTIZ in finding.evidence


def test_the_npm_cli_is_not_read(tmp_path: Path) -> None:
    """npm's `postiz` is the CLI client (gitroomhq/postiz-agent); the record does not name it."""
    assert POSTIZ_PIN not in _rule_ids(_package_json(tmp_path, "postiz", "2.0.0"))
    assert not [p for p in mcp_cve_pins_2026_07._PINS if any("postiz" in n for n in p.names)]


def test_the_rule_states_where_the_mcp_reach_starts() -> None:
    rule = RULES[POSTIZ_PIN]
    assert "v2.8.0 is the first release whose MCP tools pass a post's provider settings" in rule.description
    assert "before v2.8.0 the MCP tools could not set the post type" in rule.limitations
    assert "`ALPHA-0.1.0`, built on 2025-07-27 inside the range" in rule.limitations


def test_the_postiz_record_maps_to_no_package() -> None:
    assert nvd_feed.record_packages(_nvd(POSTIZ), nvd_feed.load_package_map()) == []
    assert _entries(POSTIZ) == []


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1206", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_new_rows_report_every_release_the_records_list() -> None:
    """`pin floor stale` no longer holds for either record the watcher titled so."""
    w = _watcher()
    rows = w.pin_rows()
    for cve in (PRAISON, OPENCLAW):
        for entry in _entries(cve):
            named = [r for r in rows if r.names_package(entry["ecosystem"], entry["name"])]
            assert named and w.stale_pin(entry, named) is None, (cve, entry["name"])


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in (PRAISON, OPENCLAW, AIDB, POSTIZ)]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


def test_the_watcher_files_none_of_the_four_again(tmp_path: Path) -> None:
    w = _watcher()
    assert {PRAISON, OPENCLAW, AIDB, POSTIZ} <= _already_tracked(w, LEDGER)
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_all_four(tmp_path: Path) -> None:
    """Not vacuous: the dry run, on the ledger with this section cut out, files each record.
    The 2026-12-07 servers section names the Postiz rule, which CVE-2026-141287 joined, so it
    is cut out too."""
    text = LEDGER.read_text(encoding="utf-8")
    for heading in (_HEADING, re.compile(r"\n## 2026-12-07 \([^)]*\): 12 records the watcher has not filed, ")):
        start = heading.search(text)
        assert start
        end = text.index("\n## ", start.start() + 1)
        text = text[:start.start()] + text[end:]
    (tmp_path / "ledger.md").write_text(text, encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(
        [PRAISON, OPENCLAW, AIDB, POSTIZ])


def _already_tracked(w: Any, ledger: Path) -> set[str]:
    w.CHANGELOG_PATH = ledger
    tracked: set[str] = w._already_tracked()
    return tracked


# ---- the ledger -----------------------------------------------------------------------------


# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-05 \((?:unreleased|v\d+\.\d+\.\d+)\): #1317, #1318, #1325 and #1326")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-05 section for #1317, #1318, #1325 and #1326 is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize("issue", sorted(ISSUES))
def test_every_issue_has_one_ledger_row(issue: str) -> None:
    cve, rule_id = ISSUES[issue]
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    assert f"`{rule_id}`" in rows[0] and "out of scope" not in rows[0].lower()
    label = {POSTIZ_PIN: "**New image pin**", AIDB_RULE: "**Covered**"}.get(rule_id, "**New pin**")
    assert label in rows[0]


def test_the_covered_row_names_the_release_and_the_pr() -> None:
    (row,) = [line for line in _ledger_section_rows() if line.startswith(f"| {AIDB} ")]
    assert "shipped in 0.6.38 (#1309)" in row


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(
        cve for cve, _rule in ISSUES.values())


@pytest.mark.parametrize("issue", sorted(ISSUES))
def test_every_record_is_saved_and_has_its_heading(issue: str) -> None:
    cve, _rule = ISSUES[issue]
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert [h for h in headings if cve in h and issue in h]


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-05 (LABEL): #1317, #1318, #1325 and #1326, PraisonAI, AIDB, OpenClaw and Postiz, "
        "3 new rules")
    assert len(NEW) == 3 and all(rule_id in RULES for rule_id in NEW)
    named = {rule_id for line in _ledger_section_rows() for rule_id in NEW if f"`{rule_id}`" in line}
    assert named == set(NEW)


def test_the_section_states_why_postiz_is_pinned() -> None:
    """The 2026-11-11 ruling stays explicit: the record's naming of the MCP tools is the line."""
    text = " ".join(_ledger_section().split())
    assert ("The record names the MCP tools as an attacker path, which is what separates it from NocoDB "
            "and Vikunja; a newer ruling beats the 2026-11-11 out-of-scope line, as the 2026-11-25 queue "
            "note recorded.") in text


def test_the_section_sits_above_the_2026_12_04_sections() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match and match.start() < text.index("\n## 2026-12-04 ")

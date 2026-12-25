"""The second 22 Dec 2026 ledger section: 25 records, four of them filed as #1581 to #1584.

VulnCheck published 19 records for mcp-memory-service on 22 December. Eighteen get 13 new pin
rules, one per fix release, each range read in PyPI's wheels; the nineteenth, the HTTP compose
file's placeholder key (CVE-2026-157278), joins AAK-AUTH-PLACEHOLDER-KEY-001, whose word list gains
the record's value. cert.pl's three Sylius records are Composer packages, out of scope; VulDB's
PraisonAI record is off the MCP path and names no package; two Linux kernel records matched on a
credit line. NVD's records are saved unedited under tests/fixtures/nvd_cna and OSV's for the four
filed ones under tests/fixtures/osv, all read on 2026-12-22. Nothing touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners._helpers import PLACEHOLDER_SECRET_WORDS
from agent_audit_kit.scanners.known_vulns import evidence_ids
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 22, 18, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
PLACEHOLDER_RULE = "AAK-AUTH-PLACEHOLDER-KEY-001"
SERVICE, LITE = "mcp-memory-service", "mcp-memory-service-lite"
WORD = "your-secure-api-key-here"


def _cve(n: int) -> str:
    return f"CVE-2026-{n}"


def _rule(n: int) -> str:
    return f"AAK-MCP-MEMSERVICE-CVE-2026-{n}-001"


#: Each new rule, keyed by the record its id names: the fix release, the release its range starts
#: at (None: every release), its records with the release each starts at, and its level.
PINS: dict[int, tuple[str, str | None, dict[int, str | None], Severity]] = {
    157275: ("11.8.2", "10.20.0", {157275: "10.20.0"}, Severity.CRITICAL),
    157276: ("11.11.0", None, {157277: None, 157276: "10.18.0", 157284: "10.20.0"}, Severity.CRITICAL),
    157285: ("11.14.0", "8.24.0", {157285: "8.24.0"}, Severity.MEDIUM),
    157279: ("11.15.0", None, {157279: None}, Severity.CRITICAL),
    157286: ("12.0.1", "10.20.0", {157286: "10.20.0"}, Severity.MEDIUM),
    157280: ("12.1.0", "7.2.1", {157280: "7.2.1"}, Severity.HIGH),
    157281: ("12.1.1", "8.5.7", {157281: "8.5.7", 157287: "11.8.0"}, Severity.HIGH),
    157288: ("12.3.0", "10.73.0", {157288: "10.73.0"}, Severity.MEDIUM),
    157289: ("12.6.0", "10.18.0", {157289: "10.18.0"}, Severity.HIGH),
    157290: ("12.9.0", "10.6.0", {157292: "10.6.0", 157290: "12.4.0"}, Severity.MEDIUM),
    157282: ("12.10.0", "10.20.0", {157282: "10.20.0"}, Severity.HIGH),
    157291: ("13.2.1", None, {157291: None, 157293: None}, Severity.HIGH),
    157283: ("13.6.0", None, {157283: None}, Severity.HIGH),
}
#: The PyPI release before each fix, and before each start: the boundaries read in the wheels.
LAST_AFFECTED = {"11.8.2": "11.8.0", "11.11.0": "11.10.0", "11.14.0": "11.13.0", "11.15.0": "11.14.0",
                 "12.0.1": "12.0.0", "12.1.0": "12.0.1", "12.1.1": "12.1.0", "12.3.0": "12.2.1",
                 "12.6.0": "12.5.0", "12.9.0": "12.8.0", "12.10.0": "12.9.0", "13.2.1": "13.2.0",
                 "13.6.0": "13.5.0"}
BEFORE_START = {"10.20.0": "10.19.0", "10.18.0": "10.17.16", "10.73.0": "10.72.0", "10.6.0": "10.5.1"}

PINNED = tuple(_cve(n) for pin in PINS.values() for n in pin[2])
COMPOSE = _cve(157278)
SERVICE_RECORDS = (*PINNED, COMPOSE)
SYLIUS = {_cve(151211): 1581, _cve(151212): 1582, _cve(151213): 1583}
PRAISONAI = _cve(156831)
KERNEL = (_cve(146369), _cve(157357))
ISSUES = {**SYLIUS, PRAISONAI: 1584}
RECORDS = (*SERVICE_RECORDS, *SYLIUS, PRAISONAI, *KERNEL)
#: The repository advisory each mcp-memory-service record cites.
ADVISORIES = {
    157275: "GHSA-5p27-64mv-pr73", 157276: "GHSA-2hh8-qjxc-43x3", 157277: "GHSA-6mvm-q4j3-27qg",
    157278: "GHSA-xv2j-8j5x-m228", 157279: "GHSA-26rx-6fvr-qjqg", 157280: "GHSA-j664-v823-6p9f",
    157281: "GHSA-6q59-m6vq-x65x", 157282: "GHSA-w8p9-5v6q-h9ch", 157283: "GHSA-89fp-vjff-8j6v",
    157284: "GHSA-7crr-2r7w-cpfm", 157285: "GHSA-7w86-2vmv-fqwm", 157286: "GHSA-9x7v-2vjj-xghg",
    157287: "GHSA-2mw6-h564-86wv", 157288: "GHSA-xhjp-vf97-77wf", 157289: "GHSA-8p26-g7wp-65jw",
    157290: "GHSA-wpp8-2qcw-x4pc", 157291: "GHSA-w5c8-7f4v-22fv", 157292: "GHSA-hm53-3f6c-cm5h",
    157293: "GHSA-6wcg-fr6r-q2m5",
}
SYLIUS_ADVISORIES = {_cve(151211): "GHSA-2rxv-w6fp-7rw6", _cve(151212): "GHSA-qgc5-x2ww-hfwf",
                     _cve(151213): "GHSA-5hcf-2vp2-2w46"}
#: The score each ledger row carries: the CNA's CVSS 3.1, or cert.pl's CVSS 4.0.
SCORES = {
    157275: 9.4, 157276: 9.4, 157277: 9.4, 157278: 9.4, 157279: 9.4, 157289: 8.8, 157280: 8.7,
    157281: 8.7, 157283: 8.7, 157282: 8.3, 157291: 7.5, 157284: 6.5, 157286: 6.5, 157290: 6.5,
    157285: 5.3, 157287: 4.3, 157288: 4.3, 157292: 4.3, 157293: 3.5, 156831: 5.3,
}
SCORES_40 = {151211: 7.7, 151212: 5.1, 151213: 7.4}


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return " ".join(text.split())


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> None:
    """The cached feed `aak update` writes from NVD's 25 records (HOME is per test)."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in RECORDS for e in _entries(cve)], None)
    collector.write(now=NOW)


def _project(tmp_path: Path, name: str, text: str) -> Path:
    root = tmp_path / "project"
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _pins(root: Path) -> dict[str, str]:
    """Each mcp-memory-service rule a scan of `root` reports, with the records its evidence names."""
    return {f.rule_id: f.evidence.split("Affected by:")[-1] if "Affected by:" in f.evidence else ""
            for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id.startswith("AAK-MCP-MEMSERVICE-")}


def _known(root: Path) -> dict[str, str]:
    """Each id AAK-KNOWN-VULN-001 names in a whole scan of `root`, so it stands down for the pins."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root).findings:
        if f.rule_id != KNOWN:
            continue
        for text, level in advisories(f):
            for ident in evidence_ids(text):
                named[ident] = level.value
    return named


# ---- NVD's and OSV's records ----------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    for cve in RECORDS:
        record = _nvd(cve)["cve"]
        assert record["id"] == cve and record["published"][:10] == "2026-12-22", cve
    for cve in SERVICE_RECORDS:
        assert _nvd(cve)["cve"]["sourceIdentifier"] == "disclosure@vulncheck.com", cve
        assert _nvd(cve)["cve"]["published"].startswith("2026-12-22T14:2"), cve
        assert nvd_feed.cited_advisories(_nvd(cve)["cve"]) == [ADVISORIES[int(cve[9:])]], cve
    for cve in SYLIUS:
        assert _nvd(cve)["cve"]["sourceIdentifier"] == "cvd@cert.pl", cve
        assert nvd_feed.cited_advisories(_nvd(cve)["cve"]) == [SYLIUS_ADVISORIES[cve]], cve
    assert _nvd(PRAISONAI)["cve"]["sourceIdentifier"] == "cna@vuldb.com"


def test_the_scores_each_row_carries() -> None:
    for n, score in SCORES.items():
        (metric,) = [m for m in _nvd(_cve(n))["cve"]["metrics"]["cvssMetricV31"] if m["type"] == "Primary"]
        assert metric["cvssData"]["baseScore"] == score, n
    for n, score in SCORES_40.items():
        metrics = _nvd(_cve(n))["cve"]["metrics"]
        assert "cvssMetricV31" not in metrics, n
        (metric,) = metrics["cvssMetricV40"]
        assert metric["cvssData"]["baseScore"] == score, n
    for cve in KERNEL:
        assert _nvd(cve)["cve"]["metrics"] == {}, cve


def test_what_nvd_maps() -> None:
    for cve in SERVICE_RECORDS:
        names = sorted(e["name"] for e in _entries(cve))
        assert names == ([SERVICE, LITE] if cve == _cve(157283) else [SERVICE]), cve
        assert {e["ecosystem"] for e in _entries(cve)} == {"PyPI"}, cve
    for cve in (*SYLIUS, PRAISONAI, *KERNEL):
        assert _entries(cve) == [], cve


def test_osv_holds_the_filed_records_with_a_git_range_alone() -> None:
    for cve in ISSUES:
        record = json.loads((OSV / f"{cve}.json").read_text(encoding="utf-8"))
        assert record["id"] == cve
        assert [r["type"] for a in record["affected"] for r in a["ranges"]] == ["GIT"], cve
        for ecosystem in advisory_feed.ADVISORY_ECOSYSTEMS:
            assert advisory_feed.advisory_entries(record, ecosystem) == [], (cve, ecosystem)


def test_the_kernel_records_matched_on_a_credit_line() -> None:
    assert "Claude Code (Anthropic) reviewed it" in _text(KERNEL[0])
    assert "found with the help of Anthropic's Claude" in _text(KERNEL[1])
    for cve in KERNEL:
        assert _text(cve).startswith("In the Linux kernel, the following vulnerability has been resolved")
        assert "mcp" not in _text(cve).lower(), cve


def test_the_praisonai_record_names_the_sdk_path_and_no_package() -> None:
    text = _text(PRAISONAI)
    for words in ("MervinPraison PraisonAI up to 4.8.4", "_execute_sdk",
                  "src/praisonai/praisonai/integrations/claude_code.py", "argument disallowed_tools",
                  "Upgrading to version 4.8.5", "91571921841bca7e6b8fbf948c4c7f8710d90a87"):
        assert words in text, words
    (affected,) = [a for s in _nvd(PRAISONAI)["cve"]["affected"] for a in s["affectedData"]]
    assert (affected["vendor"], affected["product"]) == ("MervinPraison", "PraisonAI")
    assert "packageName" not in affected and "collectionURL" not in affected


def test_the_sylius_records_name_their_repositories_alone() -> None:
    repos = {_cve(151211): "https://github.com/Sylius/McpServerPlugin",
             _cve(151212): "https://github.com/Sylius/AdminMcpServerPlugin",
             _cve(151213): "https://github.com/Sylius/AdminMcpServerPlugin"}
    ranges = {_cve(151211): ("0.3.0", "0.4.0"), _cve(151212): ("0.1.0", "0.2.2"), _cve(151213): ("0.1.0", "0.2.2")}
    for cve in SYLIUS:
        (affected,) = [a for s in _nvd(cve)["cve"]["affected"] for a in s["affectedData"]]
        assert affected["repo"] == repos[cve] and "packageName" not in affected, cve
        (span,) = affected["versions"]
        assert (span["version"], span["lessThan"]) == ranges[cve], cve


# ---- the new rules --------------------------------------------------------------------------


def test_the_new_rules() -> None:
    for n, (fix, start, records, level) in PINS.items():
        rule = RULES[_rule(n)]
        assert rule.severity == level, n
        assert sorted(rule.cve_references) == sorted(_cve(r) for r in records), n
        assert f"below {fix}" in rule.title, n
        assert _rule(n) in PIN_TABLE_FIXABLE, n
        assert rule.limitations.endswith("a lockfile entry keeps its line at any depth."), n
        assert "`latest` was 14.0.0 on 2026-12-22" in rule.limitations, n
    for n in set(PINS) - {157283}:
        assert "`mcp-memory-service-lite`" in RULES[_rule(n)].limitations, n


def test_each_rule_has_one_row_with_its_records() -> None:
    by_rule: dict[str, list[Any]] = {}
    for pin in mcp_cve_pins_2026_07._PINS:
        if pin.rule_id in {_rule(n) for n in PINS}:
            by_rule.setdefault(pin.rule_id, []).append(pin)
    assert sorted(by_rule) == sorted(_rule(n) for n in PINS)
    for n, (fix, start, records, _level) in PINS.items():
        (pin,) = by_rule[_rule(n)]
        assert pin.floor == tuple(int(p) for p in fix.split(".")), n
        assert pin.requires_version and pin.ecosystem == "py", n
        assert pin.names == ((SERVICE, LITE) if n == 157283 else (SERVICE,)), n
        if len(records) > 1:
            assert [c for c, _ in pin.records] == [_cve(r) for r in records], n


@pytest.mark.parametrize("n", sorted(PINS))
def test_each_rule_fires_at_its_last_affected_release_and_not_at_its_fix(tmp_path: Path, n: int) -> None:
    fix, start, _records, _level = PINS[n]
    last = LAST_AFFECTED[fix]
    assert _rule(n) in _pins(_project(tmp_path / "last", "requirements.txt", f"{SERVICE}=={last}\n"))
    assert _rule(n) not in _pins(_project(tmp_path / "fix", "requirements.txt", f"{SERVICE}=={fix}\n"))
    if start in BEFORE_START:
        before = BEFORE_START[start]
        assert _rule(n) in _pins(_project(tmp_path / "start", "requirements.txt", f"{SERVICE}=={start}\n"))
        assert _rule(n) not in _pins(_project(tmp_path / "before", "requirements.txt", f"{SERVICE}=={before}\n"))
    else:
        assert _rule(n) in _pins(_project(tmp_path / "oldest", "requirements.txt", f"{SERVICE}==8.24.0\n"))


@pytest.mark.parametrize(("version", "rule", "named"), [
    ("10.17.16", 157276, [157277]),
    ("10.19.0", 157276, [157277, 157276]),
    ("11.10.0", 157276, [157277, 157276, 157284]),
    ("11.7.0", 157281, [157281]),
    ("12.1.0", 157281, [157281, 157287]),
    ("12.3.1", 157290, [157292]),
    ("12.8.0", 157290, [157292, 157290]),
    ("13.2.0", 157291, [157291, 157293]),
])
def test_a_finding_names_the_records_its_release_has(tmp_path: Path, version: str, rule: int,
                                                     named: list[int]) -> None:
    evidence = _pins(_project(tmp_path, "requirements.txt", f"{SERVICE}=={version}\n"))[_rule(rule)]
    assert re.findall(r"CVE-\d{4}-\d+", evidence) == [_cve(n) for n in named]


def test_the_lite_package_is_read_by_the_one_rule_whose_record_names_it(tmp_path: Path) -> None:
    assert list(_pins(_project(tmp_path / "a", "requirements.txt", f"{LITE}==13.5.0\n"))) == [_rule(157283)]
    assert list(_pins(_project(tmp_path / "b", "requirements.txt", f"{LITE}==8.76.0\n"))) == [_rule(157283)]
    assert _pins(_project(tmp_path / "c", "requirements.txt", f"{LITE}==13.6.0\n")) == {}


def test_the_fixture_pairs() -> None:
    for n in PINS:
        root = CVES / f"cve-2026-{n}-{SERVICE}"
        assert _rule(n) in _pins(root / "vulnerable"), n
        assert _rule(n) not in _pins(root / "negative"), n


def test_a_version_needs_stating_and_the_newest_is_clean(tmp_path: Path) -> None:
    # The 2026-08-15 rule reports an unversioned reference; none of the new ones does.
    assert list(_pins(_project(tmp_path / "bare", "requirements.txt", f"{SERVICE}\n"))) == [
        "AAK-MCP-MEMSERVICE-CVE-2026-50027-001"]
    assert _pins(_project(tmp_path / "new", "requirements.txt", f"{SERVICE}==14.0.0\n")) == {}


def test_the_new_rules_stay_quiet_on_every_fix_release_and_the_newest(tmp_path: Path) -> None:
    quiet = (
        "AAK-MCP-MEMSERVICE-CVE-2026-157275-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157276-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157279-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157280-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157281-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157282-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157283-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157285-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157286-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157288-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157289-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157290-001",
        "AAK-MCP-MEMSERVICE-CVE-2026-157291-001",
    )
    assert sorted(quiet) == sorted(_rule(n) for n in PINS)
    for version in ("13.6.0", "14.0.0"):
        for name in (SERVICE, LITE):
            found = _pins(_project(tmp_path / name / version, "requirements.txt", f"{name}=={version}\n"))
            for rule in quiet:
                assert rule not in found, (rule, name, version)


def test_the_earlier_rules_keep_their_floors_and_records() -> None:
    assert RULES["AAK-MCP-MEMSERVICE-CVE-2026-50027-001"].cve_references == ["CVE-2026-50027"]
    assert RULES["AAK-MCP-MEMSERVICE-CVE-2026-151186-001"].cve_references == ["CVE-2026-151186"]
    floors = {p.rule_id: p.floor for p in mcp_cve_pins_2026_07._PINS
              if p.rule_id in ("AAK-MCP-MEMSERVICE-CVE-2026-50027-001", "AAK-MCP-MEMSERVICE-CVE-2026-151186-001")}
    assert floors == {"AAK-MCP-MEMSERVICE-CVE-2026-50027-001": (10, 67, 1),
                      "AAK-MCP-MEMSERVICE-CVE-2026-151186-001": (12, 11, 0)}


# ---- the compose record ---------------------------------------------------------------------


def test_the_compose_record_joins_the_placeholder_rule() -> None:
    assert WORD in PLACEHOLDER_SECRET_WORDS
    rule = RULES[PLACEHOLDER_RULE]
    assert COMPOSE in rule.cve_references and rule.severity == Severity.CRITICAL
    assert f"`{WORD}`" in rule.description
    text = _text(COMPOSE)
    for words in ("mcp-memory-service 5.0.4 before 13.0.0", "tools/docker/docker-compose.http.yml",
                  "sets MCP_API_KEY to a documented placeholder value", "port 8000"):
        assert words in text, words


def test_the_record_s_compose_file_is_reported_at_high_and_the_fix_s_is_not() -> None:
    root = CVES / f"cve-2026-157278-{SERVICE}"
    vulnerable = root / "vulnerable" / "tools" / "docker" / "docker-compose.http.yml"
    negative = root / "negative" / "tools" / "docker" / "docker-compose.http.yml"
    assert f"MCP_API_KEY=${{MCP_API_KEY:-{WORD}}}" in vulnerable.read_text(encoding="utf-8")
    assert "MCP_API_KEY=${MCP_API_KEY:?" in negative.read_text(encoding="utf-8")
    found = [(f.file_path, f.line_number, f.severity) for f in run_scan(project_root=root / "vulnerable").findings
             if f.rule_id == PLACEHOLDER_RULE]
    assert found == [("tools/docker/docker-compose.http.yml", 35, Severity.HIGH)]
    assert not [f for f in run_scan(project_root=root / "negative").findings if f.rule_id == PLACEHOLDER_RULE]


# ---- the advisory feed ----------------------------------------------------------------------


@pytest.mark.parametrize(("version", "named"), [
    ("8.24.0", {COMPOSE: "critical", _cve(157282): "high", _cve(157288): "medium", _cve(157289): "high"}),
    ("10.19.0", {COMPOSE: "critical", _cve(157282): "high", _cve(157288): "medium"}),
    ("11.10.0", {COMPOSE: "critical"}),
    ("12.10.0", {COMPOSE: "critical"}),
    ("13.2.0", {}),
    ("13.5.0", {}),
    ("14.0.0", {}),
])
def test_after_aak_update_the_feed_stands_down_for_the_rules(tmp_path: Path, version: str,
                                                            named: dict[str, str]) -> None:
    _update()
    assert _known(_project(tmp_path, "requirements.txt", f"{SERVICE}=={version}\n")) == named


def test_after_aak_update_the_lite_record_stands_down_too(tmp_path: Path) -> None:
    _update()
    assert _known(_project(tmp_path, "requirements.txt", f"{LITE}==13.5.0\n")) == {}


@pytest.mark.usefixtures("feed_as_bundled_on_2026_12_22")
def test_the_bundled_feed_holds_none_of_them() -> None:
    data = json.loads(advisory_feed.BUNDLED_FEED.read_text(encoding="utf-8"))
    assert data["generated_at"] == "2026-12-22T05:03:27Z"
    held = {i for key in ("entries", "nvd", "repo_advisories") for e in data.get(key) or []
            for i in (e.get("id"), *(e.get("aliases") or []))}
    assert not held & set(RECORDS)


def _composer_lock(packages: dict[str, str]) -> str:
    return json.dumps({"packages": [{"name": n, "version": v} for n, v in packages.items()]}, indent=4)


SYLIUS_LOCK = {"sylius/mcp-server-plugin": "v0.3.1", "sylius/admin-mcp-server-plugin": "v0.2.1"}


def test_after_aak_update_nothing_reports_sylius_or_praisonai(tmp_path: Path) -> None:
    _update()
    assert _known(_project(tmp_path / "php", "composer.lock", _composer_lock(SYLIUS_LOCK))) == {}
    assert _known(_project(tmp_path / "py", "requirements.txt", "praisonai==4.8.4\n")) == {}


def test_a_packagist_entry_would_be_read_from_composer_lock(tmp_path: Path) -> None:
    """The reopen condition: once OSV's or NVD's entry names the Packagist package, the feed
    reports it from a composer.lock with no change here. Measured on an entry written as OSV
    would write it, which no source holds on 2026-12-22."""
    record = {"id": "GHSA-2rxv-w6fp-7rw6", "aliases": [_cve(151211)], "modified": "2026-12-22T00:00:00Z",
              "affected": [{"package": {"ecosystem": "Packagist", "name": "sylius/mcp-server-plugin"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0.3.0"}, {"fixed": "0.4.0"}]}]}],
              "database_specific": {"severity": "HIGH"}}
    collector = advisory_feed.Collector()
    collector.add("Packagist", record)
    collector.write(now=NOW)
    named = _known(_project(tmp_path / "a", "composer.lock", _composer_lock(SYLIUS_LOCK)))
    assert _cve(151211) in named or "GHSA-2rxv-w6fp-7rw6" in named
    assert _known(_project(tmp_path / "b", "composer.lock",
                           _composer_lock({"sylius/mcp-server-plugin": "v0.4.0"}))) == {}


def test_no_rule_names_the_unpinned_records() -> None:
    for ident in (*SYLIUS, *SYLIUS_ADVISORIES.values(), PRAISONAI, *KERNEL):
        assert not [r for r in RULES.values() if ident in (*r.cve_references, *r.incident_references)], ident


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1222b", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    records = [_nvd(cve) for cve in RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}], now=NOW),
    )
    return sorted(found, key=lambda entry: entry["id"])


_HEADING = re.compile(r"\n## 2026-12-22 \([^)]*\): 25 records, 4 filed as #1581 to #1584")
_LABEL = re.compile(r"\([^)]*\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def _bounds() -> tuple[str, int, int]:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    return text, match.start(), text.index("\n## ", match.start() + 1)


def _section() -> str:
    text, start, end = _bounds()
    return text[start:end]


def _without_section() -> str:
    text, start, end = _bounds()
    return text[:start] + text[end:]


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(RECORDS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_all_25_and_no_floor_is_stale(tmp_path: Path) -> None:
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert [entry["id"] for entry in found] == sorted(RECORDS)
    assert not [entry for entry in found if "pin floor stale" in str(entry.get("title", ""))]


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines() if line.startswith("| CVE-")}


def _score(row: str) -> float:
    cell = row.split(" | ")[1]
    return 0.0 if cell == "n/a" else float(cell.split()[0])


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert sorted(rows) == sorted(RECORDS) and len(rows) == 25
    scores = [_score(row) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for n, score in SCORES.items():
        assert rows[_cve(n)].split(" | ")[1] == str(score), n
    for n, score in SCORES_40.items():
        assert rows[_cve(n)].split(" | ")[1] == f"{score} (4.0)", n
    for cve, row in rows.items():
        issue = f"#{ISSUES[cve]}" if cve in ISSUES else "not filed"
        assert row.rstrip().endswith(f"| {issue} |"), row


def test_what_each_row_says() -> None:
    rows = _rows()
    for n, (_fix, _start, records, level) in PINS.items():
        assert f"**New pin** `{_rule(n)}` ({level.name})" in rows[_cve(n)], n
        for other in set(records) - {n}:
            assert f"The same pin as {_cve(n)}, `{_rule(n)}`" in rows[_cve(other)], other
    assert f"**Class-covered** by `{PLACEHOLDER_RULE}`" in rows[COMPOSE]
    assert "**Not reported**" in rows[PRAISONAI]
    for cve in (*SYLIUS, *KERNEL):
        assert "**Out of scope**, non-pinnable" in rows[cve], cve
    for cve in (*PINNED, COMPOSE, PRAISONAI):
        assert "out of scope" not in rows[cve].lower(), cve


def test_the_headings_and_title() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        "### 18 mcp-memory-service records (not filed): pinned by new rules",
        f"### {COMPOSE} (not filed): class-covered by {PLACEHOLDER_RULE}",
        f"### {PRAISONAI} (#1584): not reported",
        "### CVE-2026-151211, CVE-2026-151212 and CVE-2026-151213 (#1581 to #1583): out of scope",
        f"### {KERNEL[0]} and {KERNEL[1]} (not filed): out of scope",
    ]
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-22 (LABEL): 25 records, 4 filed as #1581 to #1584 and 21 the watcher has not filed, "
        "18 pinned by new rules, 1 class-covered by an existing rule, 1 not reported, 5 out of scope, 13 new rules")


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Earlier records are cited by product and date: an id here would track that record too."""
    advisories = {ADVISORIES[157278], *SYLIUS_ADVISORIES.values()}
    assert set(_IDS.findall(_section())) == set(RECORDS) | advisories


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("at 14:52 UTC on `main` before this section, would have filed 21 more",
                 "PyPI's wheels of `mcp-memory-service` (360 releases, 8.24.0 to 14.0.0)",
                 "the bundled feed, built at 05:03 UTC that day, holds none of them",
                 "with this section it files none",
                 "none of them titled `pin floor stale`",
                 "have fixes in 13 releases from 11.8.2 to 13.6.0",
                 "`latest` was 14.0.0 on 2026-12-22",
                 "read in 12 of its 68 wheels",
                 "measured on 8.24.0, 10.19.0, 11.10.0, 12.10.0, 13.2.0 and 13.5.0",
                 "8.24.0 for CVE-2026-157282, CVE-2026-157288 and CVE-2026-157289, measured",
                 "It reports the v12.11.0 file at HIGH, measured",
                 "v5.0.3's file has no such fallback",
                 "2.3.43 has no `claude_code.py`",
                 "as with Kiro Crew's sandbox record on 2026-12-17",
                 "nothing reports it, after `aak update` included, measured",
                 "as phpMyFAQ's record was on 2026-10-15",
                 "they are out of scope, non-pinnable: Composer",
                 "`aak update` adds nothing, measured",
                 "measured on such an entry",
                 "as with the five kernel records of 2026-12-07"):
        assert text in section, text


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-22" for m in _DATED.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1222b", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_rows() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in (*SERVICE_RECORDS, PRAISONAI):
        assert shipped[cve][0] == date(2026, 12, 22) and cve not in out_of_scope, cve
    for cve in (*SYLIUS, *KERNEL):
        assert cve in out_of_scope and cve not in shipped, cve


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in (*SERVICE_RECORDS, PRAISONAI):
        assert published[cve] == _nvd(cve)["cve"]["published"], cve

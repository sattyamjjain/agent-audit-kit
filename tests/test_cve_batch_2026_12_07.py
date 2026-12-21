"""2026-12-07 dispositions: #1348 to #1352, five records the watcher filed on 6 Dec.

* CVE-2026-76811 (#1351, CKAN MCP Server): `sparql_query`'s one up-front host check, which
  missed redirects, rebound names and failed lookups. The same request path and the same vendor
  fix as CVE-2026-76812, so it joins AAK-MCP-CKAN-CVE-2026-76812-001 (CRITICAL, 0.4.66 below
  0.4.112) rather than a second rule on one dependency.
* CVE-2026-76813 (#1352, CKAN MCP Server): `makeCkanRequest` read a response whole and
  decompressed it in one synchronous call with no size limit. A rule of its own, HIGH, every
  release below 0.4.112: AAK-MCP-CKAN-CVE-2026-76813-001. Both advisories' fixes (0.4.110,
  0.4.111) were never published; 0.4.112 is the first release carrying them.
* CVE-2026-145676 (#1348, LiteLLM): the password-hash replay of GHSA-69x8-hrgq-fjj8. Not on
  LiteLLM's MCP path, so no pin; AAK-KNOWN-VULN-001 reports it from the bundled feed.
* CVE-2026-145671 (#1350, LiteLLM): Entra ID credential parameters missing from the proxy's
  request-body blocklist, filed `pin floor stale` against the CVE-2026-136535 rule. No pin and no
  floor moves; the bundled feed carries NVD's entry.
* CVE-2026-139219 (#1349, the Linux kernel): out of scope, an unrelated match on its credit line.

NVD's API records are saved unedited under tests/fixtures/nvd_cna and OSV's current record of
GHSA-69x8-hrgq-fjj8 under tests/fixtures/cves/cve-2026-145676-litellm/osv, as the APIs returned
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
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)

SSRF, BOMB, HASH_REPLAY, ENTRA, KERNEL = (
    "CVE-2026-76811", "CVE-2026-76813", "CVE-2026-145676", "CVE-2026-145671", "CVE-2026-139219")
CKAN_76812 = "CVE-2026-76812"
G69X8 = "GHSA-69x8-hrgq-fjj8"
OSV_69X8 = CVES / "cve-2026-145676-litellm" / "osv" / f"{G69X8}.json"

CKAN = "@aborruso/ckan-mcp-server"
CKAN_SSRF = "AAK-MCP-CKAN-CVE-2026-76812-001"
CKAN_BOMB = "AAK-MCP-CKAN-CVE-2026-76813-001"
CKAN_OLD, CKAN_IPV6 = "AAK-MCP-CKAN-CVE-2026-73846-001", "AAK-MCP-CKAN-CVE-2026-92146-001"
LL_STDIO = "AAK-MCP-LITELLM-CVE-2026-136535-001"
#: LiteLLM's proxy advisories of 16 and 18 December 2026, pinned on 2026-12-21
#: (tests/test_cve_batch_2026_12_21.py) from below 1.108.33 with no lower bound: it reports
#: every release these tests read, so the checks below leave it out and judge the pins
#: this batch knew.
PROXY_ADVISORIES_RULE = "AAK-MCP-LITELLM-PROXY-ADVISORIES-2026-12-001"
LL_OLD = "AAK-MCP-LITELLM-CVE-2026-59822-001"

ISSUES = {SSRF: "#1351", BOMB: "#1352", HASH_REPLAY: "#1348", ENTRA: "#1350", KERNEL: "#1349"}
FEED = (HASH_REPLAY, ENTRA)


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


def _uv_lock(root: Path, name: str, version: str) -> Path:
    return _write(root, "uv.lock", f'version = 1\n\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
                  'source = { registry = "https://pypi.org/simple" }\n')


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> advisory_feed.Written:
    """The feed `aak update` writes (HOME is per test) after reading OSV's PyPI export with
    today's GHSA-69x8-hrgq-fjj8 in it and NVD's records of the two LiteLLM CVEs."""
    collector = advisory_feed.Collector()
    collector.add("PyPI", json.loads(OSV_69X8.read_text(encoding="utf-8")))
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
    (SSRF, "security-advisories@github.com",
     "CKAN MCP Server is a tool for querying CKAN open data portals. Prior to version 0.4.110, the "
     "sparql_query tool does not use the proper request path."),
    (BOMB, "security-advisories@github.com",
     "CKAN MCP Server is a tool for querying CKAN open data portals. Prior to version 0.4.111, "
     "makeCkanRequest fetches upstream responses into memory with no size limit"),
    (HASH_REPLAY, "disclosure@vulncheck.com",
     "LiteLLM before 1.83.0 contains an authentication bypass vulnerability that allows authenticated "
     "users to log in as other users by replaying exposed unsalted SHA-256 password hashes."),
    (ENTRA, "disclosure@vulncheck.com",
     "BerriAI LiteLLM before 1.106.9, and later branches before 1.108.6, 1.109.1, and 1.110.0-rc.2, has "
     "an incomplete proxy request-body blocklist that omits Azure Entra ID credential parameters."),
    (KERNEL, "416baaa9-dc9f-4396-8d5f-8c081fb06d67",
     "In the Linux kernel, the following vulnerability has been resolved:"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "score"), [
    (SSRF, 7.5), (BOMB, 7.5), (HASH_REPLAY, 8.1), (ENTRA, 7.7), (KERNEL, 7.8),
])
def test_scores_decide_each_band(cve: str, score: float) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (score, "HIGH")


@pytest.mark.parametrize(("cve", "reference"), [
    (SSRF, "https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-38f8-m897-jm7w"),
    (BOMB, "https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-q5gv-wppg-53fv"),
    (HASH_REPLAY, f"https://github.com/BerriAI/litellm/security/advisories/{G69X8}"),
    (ENTRA, "https://github.com/BerriAI/litellm/security/advisories/GHSA-2rwg-2wh4-7c4f"),
])
def test_records_cite_the_vendor_advisory(cve: str, reference: str) -> None:
    assert reference in [r["url"] for r in _nvd(cve)["cve"]["references"]]


@pytest.mark.parametrize(("cve", "packages"), [
    (SSRF, []), (BOMB, []),   # the GitHub project alone, as for CVE-2026-76812
    (HASH_REPLAY, [("PyPI", "litellm", "packageURL")]),
    (ENTRA, [("PyPI", "litellm", "packageURL")]),
    (KERNEL, []),             # a git range in the kernel tree
])
def test_which_registry_package_each_record_names(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


@pytest.mark.parametrize(("cve", "bound"), [(SSRF, "< 0.4.110"), (BOMB, "< 0.4.111")])
def test_the_ckan_records_give_no_lower_bound(cve: str, bound: str) -> None:
    (block,) = _nvd(cve)["cve"]["affected"]
    (data,) = block["affectedData"]
    assert (data["vendor"], data["product"]) == ("ondata", "ckan-mcp-server")
    assert data["versions"] == [{"version": bound, "status": "affected"}]
    assert _entries(cve) == []


# ---- CKAN MCP Server, CVE-2026-76811 joins the CVE-2026-76812 rule ---------------------------


def test_the_ssrf_record_joins_the_76812_rule() -> None:
    rule = RULES[CKAN_SSRF]
    assert rule.cve_references == [CKAN_76812, SSRF]
    assert rule.severity is Severity.CRITICAL
    assert "GHSA-38f8-m897-jm7w: below 0.4.110" in rule.description
    assert "returns when the lookup throws" in rule.description
    assert "CVE-2026-76811 is HIGH and is reported at this rule's CRITICAL" in rule.limitations
    assert "Both records name the GitHub project alone" in rule.limitations
    assert rule.limitations.endswith(CAP_ENDING)


def test_the_76812_row_does_not_move() -> None:
    rows = [(p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id == CKAN_SSRF]
    assert rows == [((CKAN,), (0, 4, 112), (0, 4, 66), (), True, "js")]


@pytest.mark.parametrize("cve", [SSRF, BOMB])
def test_each_ckan_record_is_named_by_one_rule(cve: str) -> None:
    assert _names_cve(cve) == [CKAN_SSRF if cve == SSRF else CKAN_BOMB]


def test_the_76812_fixture_pair_reports_the_joined_record() -> None:
    fixture = CVES / "cve-2026-76812-ckan-mcp-server"
    (hit,) = [f for f in run_scan(fixture / "vulnerable").findings if f.rule_id == CKAN_SSRF]
    assert SSRF in hit.cve_references and hit.severity is Severity.CRITICAL
    assert CKAN_SSRF not in _rule_ids(fixture / "negative")


# ---- CKAN MCP Server, CVE-2026-76813 --------------------------------------------------------


def test_bomb_rule_metadata() -> None:
    rule = RULES[CKAN_BOMB]
    assert rule.severity is Severity.HIGH
    assert rule.cve_references == [BOMB]
    assert rule.owasp_mcp_references == ["MCP04:2025"]
    assert rule.owasp_agentic_references == ["ASI04", "ASI08"]
    assert rule.adversa_references == ["ADV-DOS-01"]
    assert "STA-08" in rule.aicm_references
    assert "below 0.4.112" in rule.title and "<" not in rule.title
    assert "GHSA-q5gv-wppg-53fv: below 0.4.111" in rule.description
    assert "npm and the git tags have no 0.4.109 to 0.4.111" in rule.description
    assert "`latest` was 0.4.147 on 2026-12-07" in rule.limitations
    assert "the synchronous decode arrives in 0.4.31" in rule.limitations
    assert "the MCP configs AAK-SUPPLY-001 reads" in rule.limitations
    assert rule.limitations.endswith(CAP_ENDING)


def test_bomb_pin_row() -> None:
    rows = [(p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg, p.fix_label)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id == CKAN_BOMB]
    assert rows == [((CKAN,), (0, 4, 112), None, (), True, "js", None,
                     "0.4.112 (the advisory's 0.4.111 was never published)")]


def test_bomb_fixture_pair() -> None:
    fixture = CVES / "cve-2026-76813-ckan-mcp-server"
    assert json.loads((fixture / "vulnerable" / "package.json").read_text())["dependencies"] == {CKAN: "0.4.108"}
    assert json.loads((fixture / "negative" / "package.json").read_text())["dependencies"] == {CKAN: "0.4.112"}
    vulnerable = [f for f in run_scan(fixture / "vulnerable").findings if f.rule_id == CKAN_BOMB]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert CKAN_BOMB not in _rule_ids(fixture / "negative")


@pytest.mark.parametrize(("version", "bomb", "ssrf", "old", "ipv6"), [
    ("0.3.1", True, False, True, True),       # the first release: axios with no maxContentLength
    ("0.4.30", True, False, True, True),      # the last before the synchronous decode
    ("0.4.31", True, False, True, True),      # the synchronous decode arrives, uncapped
    ("0.4.65", True, False, True, True),
    ("0.4.66", True, True, True, True),       # sparql_query arrives
    ("0.4.108", True, True, True, True),      # the last published release before the fixes
    ("0.4.110", True, True, True, True),      # GHSA-38f8's fix, never published
    ("0.4.111", True, True, True, True),      # GHSA-q5gv's fix, never published
    ("0.4.112", False, False, False, True),   # both caps and safeFetch; the first published fix
    ("0.4.118", False, False, False, True),
    ("0.4.119", False, False, False, False),
    ("0.4.147", False, False, False, False),  # `latest` on 2026-12-07
    ("*", False, False, True, False),         # the new row needs a version
    ("^0.4.108", True, True, True, True),
    (">=0.4.112", False, False, False, True),
])
def test_ckan_package_json(tmp_path: Path, version: str, bomb: bool, ssrf: bool, old: bool, ipv6: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, CKAN, version))
    assert (CKAN_BOMB in found, CKAN_SSRF in found, CKAN_OLD in found, CKAN_IPV6 in found) == (bomb, ssrf, old, ipv6)


def test_ckan_npx_lockfile_and_pypi_twin(tmp_path: Path) -> None:
    assert CKAN_BOMB in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", f"{CKAN}@0.4.31"))
    assert CKAN_BOMB not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", CKAN))
    assert CKAN_BOMB not in _pin_ids(_mcp(tmp_path / "c", "npx", "-y", f"{CKAN}@0.4.112"))
    assert CKAN_BOMB in _pin_ids(_npm_lock(tmp_path / "d", CKAN, "0.4.108"))
    assert CKAN_BOMB not in _pin_ids(_npm_lock(tmp_path / "e", CKAN, "0.4.147"))
    assert CKAN_BOMB not in _pin_ids(_requirements(tmp_path / "f", "ckan-mcp-server==0.0.1"))


def test_one_row_per_ckan_rule() -> None:
    ckan = sorted(p.rule_id for p in mcp_cve_pins_2026_07._PINS if CKAN in p.names)
    assert ckan == sorted([CKAN_OLD, CKAN_IPV6, CKAN_SSRF, CKAN_BOMB])


# ---- LiteLLM, CVE-2026-145676 and CVE-2026-145671 -------------------------------------------


def test_the_saved_osv_record_is_today_s_ghsa_with_the_cve_alias() -> None:
    record = json.loads(OSV_69X8.read_text(encoding="utf-8"))
    assert record["id"] == G69X8 and record["aliases"] == [HASH_REPLAY]
    assert record["modified"].startswith("2026-12-06")
    (affected,) = record["affected"]
    assert affected["package"] == {"name": "litellm", "ecosystem": "PyPI", "purl": "pkg:pypi/litellm"}
    assert [r["events"] for r in affected["ranges"]] == [[{"introduced": "0"}, {"fixed": "1.83.0"}]]


def test_the_litellm_records_map_to_pypi_with_their_lines() -> None:
    (replay,) = _entries(HASH_REPLAY)
    assert replay["ranges"] == [{"introduced": "0", "fixed": "1.83.0"}]
    (entra,) = _entries(ENTRA)
    assert entra["ranges"] == [{"introduced": "0", "fixed": "1.106.9"}, {"introduced": "1.108.0", "fixed": "1.108.6"},
                               {"introduced": "1.109.0", "fixed": "1.109.1"},
                               {"introduced": "0", "fixed": "1.110.0-rc.2"}]


def test_aak_update_keeps_osv_s_record_for_the_ghsa_twin() -> None:
    """NVD's entry for CVE-2026-145676 is dropped: OSV's GHSA record names the CVE."""
    written = _update()
    assert written.nvd == 1 and written.nvd_twins == 1
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    assert [e["id"] for e in cached["nvd"]] == [ENTRA]
    assert [(e["id"], e["aliases"]) for e in cached["entries"]] == [(G69X8, [HASH_REPLAY])]


@pytest.mark.parametrize(("version", "replay", "entra"), [
    ("1.60.0", True, True),
    ("1.82.6", True, True),       # stored hash accepted at /v2/login (read at v1.82.6-nightly)
    ("1.83.0", False, True),      # scrypt; the replay's fix
    ("1.106.8", False, True),     # no Entra params in the blocklist (read at v1.106.8)
    ("1.106.9", False, True),     # fixed at the tag, still inside the record's fourth line
    ("1.107.0rc4", False, True),  # not fixed at v1.107.0-rc.4
    ("1.108.5", False, True),
    ("1.108.6", False, True),     # fixed at the tag, fourth line
    ("1.109.0", False, True),
    ("1.109.1", False, True),     # fixed at the tag, fourth line
    ("1.110.0", False, False),    # fixed; PyPI has no 1.110.0 pre-release
    ("1.112.2", False, False),    # `latest` on 2026-12-07
])
def test_the_feed_reports_both_records(tmp_path: Path, version: str, replay: bool, entra: bool) -> None:
    """After `aak update`. The suite reads a frozen copy of the bundled feed, older than both
    records; the feed shipped on 2026-12-06 holds both, which the ledger states as measured
    outside the suite, since no test may depend on what a release cut puts in it."""
    _update()
    found = _feed(run_scan(_uv_lock(tmp_path, "litellm", version)).findings)
    assert (HASH_REPLAY in found, ENTRA in found) == (replay, entra)
    assert all(found[cve] is Severity.HIGH for cve in FEED if cve in found)


def test_the_replay_is_reported_as_its_ghsa(tmp_path: Path) -> None:
    _update()
    (hit,) = [f for f in run_scan(_uv_lock(tmp_path, "litellm", "1.82.6")).findings
              if f.rule_id == KNOWN and HASH_REPLAY in evidence_cves(f.evidence)]
    assert G69X8 in hit.evidence and hit.severity is Severity.HIGH


@pytest.mark.parametrize("version", ["1.106.8", "1.108.5", "1.109.0"])
def test_past_the_stdio_floor_the_feed_reports_the_entra_record_alone(tmp_path: Path, version: str) -> None:
    _update()
    findings = run_scan(_uv_lock(tmp_path, "litellm", version)).findings
    assert not [f for f in findings if "LITELLM" in f.rule_id and f.rule_id != PROXY_ADVISORIES_RULE]
    assert ENTRA in _feed(findings)


@pytest.mark.parametrize(("fixture", "cve"), [
    ("cve-2026-145676-litellm", HASH_REPLAY),
    ("cve-2026-145671-litellm", ENTRA),
])
def test_litellm_fixture_pairs(fixture: str, cve: str) -> None:
    _update()
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings
                  if f.rule_id == KNOWN and cve in evidence_cves(f.evidence)]
    assert len(vulnerable) == 1
    assert not [f for f in run_scan(CVES / fixture / "negative").findings
                if f.rule_id == KNOWN and cve in evidence_cves(f.evidence)]


def test_no_rule_names_either_litellm_record_and_the_floors_stay() -> None:
    assert _names_cve(HASH_REPLAY) == [] and _names_cve(ENTRA) == []
    rows = {p.rule_id: (p.floor, p.introduced, p.also) for p in mcp_cve_pins_2026_07._PINS if p.names == ("litellm",)}
    assert rows[LL_STDIO] == ((1, 104, 0), (1, 74, 3), ())
    assert rows[LL_OLD] == ((1, 84, 0), None, ())


# ---- the Linux kernel, CVE-2026-139219 ------------------------------------------------------


def test_the_kernel_record_is_relevant_only_through_its_credit_line() -> None:
    w = _watcher()
    (text,) = [d["value"] for d in _nvd(KERNEL)["cve"]["descriptions"] if d["lang"] == "en"]
    assert "This issue was found by Anthropic using Claude" in text
    assert w.is_relevant(text) and not w.is_relevant(text.replace("Anthropic", "a vendor"))
    assert _entries(KERNEL) == [] and _names_cve(KERNEL) == []


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1207", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_replay_record_was_never_past_a_floor() -> None:
    """Filed as a plain CVE-response: the CVE-2026-59822 row reports every release below 1.84.0."""
    w = _watcher()
    (entry,) = _entries(HASH_REPLAY)
    assert w.stale_pin(entry, [r for r in w.pin_rows() if r.names_package("PyPI", "litellm")]) is None


def test_the_entra_record_stays_past_the_stdio_floor() -> None:
    """No floor moves, so `pin floor stale` still holds; the ledger names the record instead."""
    w = _watcher()
    (entry,) = _entries(ENTRA)
    found = w.stale_pin(entry, [r for r in w.pin_rows() if r.names_package("PyPI", "litellm")
                                and r.rule_id != PROXY_ADVISORIES_RULE])
    assert found is not None and found[0].rule_id == LL_STDIO


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in sorted(ISSUES)]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


def test_the_watcher_files_none_of_the_five_again(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ISSUES) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


# The 2026-12-10 (b) section cites CVE-2026-145671 as the precedent for two LiteLLM records.
_LATER_1210_B = re.compile(r"\n## 2026-12-10 \(b, (?:unreleased|v\d+\.\d+\.\d+)\): 19 records the watcher has "
                           r"not filed")


def test_without_this_section_the_watcher_would_file_all_five(tmp_path: Path) -> None:
    """Not vacuous: the dry run, on the ledger with this section (and the later one that cites
    CVE-2026-145671) cut out, files each record."""
    text = LEDGER.read_text(encoding="utf-8")
    for heading in (_HEADING, _LATER_1210_B):
        start = heading.search(text)
        assert start
        end = text.index("\n## ", start.start() + 1)
        text = text[:start.start()] + text[end:]
    (tmp_path / "ledger.md").write_text(text, encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


# ---- the ledger -----------------------------------------------------------------------------

# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-07 \((?:unreleased|v\d+\.\d+\.\d+)\): #1348 to #1352, ")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-07 section for #1348 to #1352 is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(cve: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    if cve == KERNEL:
        assert "**Out of scope**, non-pinnable" in rows[0]
        return
    assert "out of scope" not in rows[0].lower()
    if cve == SSRF:
        assert f"The same pin as {CKAN_76812}, `{CKAN_SSRF}` (CRITICAL)" in rows[0]
    elif cve == BOMB:
        assert f"**New pin** `{CKAN_BOMB}` (HIGH)" in rows[0]
    else:
        assert "**Advisory feed**" in rows[0] and "No pin" in rows[0]


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_is_saved_and_has_its_heading(cve: str, issue: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert [h for h in headings if cve in h and issue in h]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue.
    The ids inside rule ids count too; every one of them is already ledgered."""
    named = set(_IDS.findall(_ledger_section()))
    assert named == {
        *ISSUES, CKAN_76812, "CVE-2026-73846", "CVE-2026-136535", "CVE-2026-59822", G69X8,
        "GHSA-38f8-m897-jm7w", "GHSA-q5gv-wppg-53fv", "GHSA-vmrr-v4xp-42cx", "GHSA-2rwg-2wh4-7c4f",
        "GHSA-g5ff-637f-6q2m",
    }


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-07 (LABEL): #1348 to #1352, two CKAN MCP Server records, two LiteLLM records left to "
        "the advisory feed and a kernel record out of scope, 1 new rule")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {CKAN_SSRF, CKAN_BOMB, KNOWN}


def test_the_latency_page_reads_four_shipped_and_one_out_of_scope() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1207", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in (SSRF, BOMB, *FEED):
        assert shipped[cve][0].isoformat() == "2026-12-07"
    assert KERNEL in out_of_scope and KERNEL not in shipped


def test_the_section_sits_above_the_other_2026_12_07_sections() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    maven = re.search(r"\n## 2026-12-07 \([^)]*\): Maven in the advisory feed", text)
    assert match and maven and match.start() < maven.start() < text.index("\n## 2026-12-06 ")

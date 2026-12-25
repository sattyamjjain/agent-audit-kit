"""2026-12-06 dispositions: #1338 to #1342, five records the watcher filed on 6 Dec.

* CVE-2026-120068 (#1341, Langflow): one more record of IBM bulletin 7297616, a missing
  authorization check in the public flow build. A rule of its own on PyPI `langflow` from
  1.0.0 below 1.13.1, IBM's range, beside the CRITICAL 1.13.0 row and the twelve rules of
  2026-12-03 to 2026-12-05: AAK-LANGFLOW-CVE-2026-120068-001. Not traced to a commit.
* CVE-2026-145672 (#1338, LiteLLM): a file read through logging callback parameters on
  Enterprise-licensed proxies, filed `pin floor stale` against the CVE-2026-136535 rule. Not on
  LiteLLM's MCP path, so no pin and no floor moves; AAK-KNOWN-VULN-001 reports it after
  `aak update` from the record's packageURL.
* CVE-2026-145673 (#1342, LiteLLM): the CVE id of GHSA-g5ff-637f-6q2m, which the advisory feed
  has reported since 2026-11-11. OSV's ranges win over NVD's for the same CVE.
* CVE-2026-142275 (#1339, Filestash) and CVE-2026-145153 (#1340, LangChain4j): out of scope,
  nothing AAK reads states a version (a git range and untagged images; Maven coordinates).

NVD's API records are saved unedited under tests/fixtures/nvd_cna and OSV's current record of
GHSA-g5ff-637f-6q2m under tests/fixtures/cves/cve-2026-145673-litellm/osv, as the APIs returned
them on 2026-12-06. `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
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
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."
BULLETIN = "https://www.ibm.com/support/pages/node/7297616"
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)

PUBLIC_BUILD, CALLBACK_READ, TRANSFORM_READ = "CVE-2026-120068", "CVE-2026-145672", "CVE-2026-145673"
FILESTASH, LC4J = "CVE-2026-142275", "CVE-2026-145153"
G5FF = "GHSA-g5ff-637f-6q2m"
OSV_G5FF = CVES / "cve-2026-145673-litellm" / "osv" / f"{G5FF}.json"

LF_PIN = "AAK-LANGFLOW-CVE-2026-120068-001"
LF_OLD = "AAK-MCP-LANGFLOW-CVE-2026-12940-001"
LL_STDIO = "AAK-MCP-LITELLM-CVE-2026-136535-001"
#: LiteLLM's proxy advisories of 16 and 18 December 2026, pinned on 2026-12-21
#: (tests/test_cve_batch_2026_12_21.py) from below 1.108.33 with no lower bound: it reports
#: every release these tests read, so the checks below leave it out and judge the pins
#: this batch knew.
PROXY_ADVISORIES_RULE = "AAK-MCP-LITELLM-PROXY-ADVISORIES-2026-12-001"

ISSUES = {PUBLIC_BUILD: "#1341", CALLBACK_READ: "#1338", TRANSFORM_READ: "#1342", FILESTASH: "#1339",
          LC4J: "#1340"}
FEED = (CALLBACK_READ, TRANSFORM_READ)
OUT = (FILESTASH, LC4J)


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


def _uv_lock(root: Path, name: str, version: str) -> Path:
    return _write(root, "uv.lock", f'version = 1\n\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
                  'source = { registry = "https://pypi.org/simple" }\n')


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update(*, osv: bool = True, nvd: tuple[str, ...] = (CALLBACK_READ, TRANSFORM_READ)) -> advisory_feed.Written:
    """The feed `aak update` writes (HOME is per test) after reading OSV's PyPI export with
    today's GHSA-g5ff-637f-6q2m in it and NVD's records of `nvd`."""
    collector = advisory_feed.Collector()
    if osv:
        collector.add("PyPI", json.loads(OSV_G5FF.read_text(encoding="utf-8")))
    collector.add_nvd([e for cve in nvd for e in _entries(cve)], None)
    return collector.write(now=NOW)


def _cache_nvd(*cves: str) -> None:
    """The advisory feed `aak update` would cache after reading these NVD records alone."""
    entries = [e for cve in cves for e in _entries(cve)]
    path = advisory_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "generated_at": "t", "source": "test", "entries": [],
        "nvd": [e for e in entries if e["ecosystem"] != advisory_feed.LAUNCH],
        "launch": [e for e in entries if e["ecosystem"] == advisory_feed.LAUNCH],
    }), encoding="utf-8")


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: level for f in findings if f.rule_id == KNOWN
            for text, level in advisories(f) for cve in evidence_cves(text)}


def _rule_ids(root: Path) -> set[str]:
    return {f.rule_id for f in run_scan(root).findings}


def _names_cve(cve: str) -> list[str]:
    return [rule_id for rule_id, rule in RULES.items() if cve in rule.cve_references]


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "opening"), [
    (PUBLIC_BUILD, "psirt@us.ibm.com",
     "IBM Langflow OSS 1.0.0 through 1.13.0 could allow an unauthenticated attacker to execute arbitrary "
     "code on the server due to a missing authorization check in the public flow build functionality."),
    (CALLBACK_READ, "disclosure@vulncheck.com",
     "BerriAI LiteLLM before 1.103.10, 1.104.x before 1.104.8, 1.105.x before 1.105.6, and 1.106.x before "
     "1.106.5 contains an unauthenticated file read vulnerability on Enterprise-licensed proxies"),
    (TRANSFORM_READ, "disclosure@vulncheck.com",
     "BerriAI LiteLLM before 1.88.6, 1.89.x before 1.89.7, 1.90.x before 1.90.7, 1.91.x before 1.91.5, "
     "1.92.x before 1.92.2, 1.93.x before 1.93.2, and 1.94.x before 1.94.3 lets authenticated users pass "
     "Vertex AI credentials in request_body to /utils/transform_request"),
    (FILESTASH, "disclosure@vulncheck.com",
     "Filestash before commit a634722 contains an open redirect vulnerability in the MCP OAuth flow"),
    (LC4J, "disclosure@vulncheck.com",
     "LangChain4j before 1.5.4-beta11, 1.11.12-beta19, 1.19.4-beta29, and 1.23.0-beta33 contains an "
     "injection vulnerability in embedding store metadata filters"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "score", "severity"), [
    (PUBLIC_BUILD, 8.1, "HIGH"), (CALLBACK_READ, 10.0, "CRITICAL"), (TRANSFORM_READ, 8.1, "HIGH"),
    (FILESTASH, 8.1, "HIGH"), (LC4J, 8.1, "HIGH"),
])
def test_scores_decide_each_band(cve: str, score: float, severity: str) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (score, severity)


@pytest.mark.parametrize(("cve", "reference"), [
    (PUBLIC_BUILD, BULLETIN),
    (CALLBACK_READ, "https://github.com/BerriAI/litellm/security/advisories/GHSA-w4c7-34wj-hqm8"),
    (TRANSFORM_READ, f"https://github.com/BerriAI/litellm/security/advisories/{G5FF}"),
    (FILESTASH, "https://github.com/mickael-kerjean/filestash/commit/a6347229a578c7659257b90e2d5f3980d2afdc44"),
    (LC4J, "https://github.com/langchain4j/langchain4j/security/advisories/GHSA-6wgf-c23j-fj2v"),
])
def test_records_cite_the_vendor_source(cve: str, reference: str) -> None:
    assert reference in [r["url"] for r in _nvd(cve)["cve"]["references"]]


@pytest.mark.parametrize(("cve", "packages"), [
    (PUBLIC_BUILD, [("PyPI", "langflow", "map")]),
    (CALLBACK_READ, [("PyPI", "litellm", "packageURL")]),
    (TRANSFORM_READ, [("PyPI", "litellm", "packageURL")]),
    (FILESTASH, []),   # pkg:github, a git range
    # pkg:maven: dropped when this batch was disposed; read since Maven joined the feeds.
    (LC4J, [("Maven", f"dev.langchain4j:langchain4j-{m}", "packageURL")
            for m in ("chroma", "mariadb", "milvus", "milvus-v2", "mongodb-atlas", "pgvector")]),
])
def test_which_registry_package_each_record_names(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


def test_the_out_of_scope_records_name_nothing_aak_read_then() -> None:
    """Filestash names a git range, which no feed reads. LangChain4j's record named only
    Maven packages, which the feed did not read when the batch was disposed; it does now,
    in Maven's own order, so the record's four release lines are judged as written."""
    (filestash,) = _nvd(FILESTASH)["cve"]["affected"][0]["affectedData"]
    assert filestash["packageURL"] == "pkg:github/mickael-kerjean/filestash"
    assert [v["versionType"] for v in filestash["versions"]] == ["git"]
    purls = {d["packageURL"] for d in _nvd(LC4J)["cve"]["affected"][0]["affectedData"]}
    assert purls == {f"pkg:maven/dev.langchain4j/langchain4j-{m}"
                     for m in ("pgvector", "mariadb", "milvus", "milvus-v2", "mongodb-atlas", "chroma")}
    assert _entries(FILESTASH) == []
    entries = {e["name"]: e for e in _entries(LC4J)}
    pgvector = advisory_feed._advisory("Maven", entries["dev.langchain4j:langchain4j-pgvector"])
    assert [pgvector.matches(v) for v in ("1.5.3-beta10", "1.5.4-beta11", "1.6.0-beta12", "1.11.12-beta19",
                                          "1.23.0-beta32", "1.23.0-beta33", "1.23.0")] == [
        True, False, True, False, True, False, False]


# ---- Langflow, CVE-2026-120068 --------------------------------------------------------------


def test_langflow_record_is_ibm_bulletin_7297616() -> None:
    record = _nvd(PUBLIC_BUILD)["cve"]
    assert [r["url"] for r in record["references"]] == [BULLETIN]
    (block,) = record["affected"]
    (data,) = block["affectedData"]
    assert (data["vendor"], data["product"]) == ("IBM", "Langflow OSS")
    assert data["versions"] == [{"version": "1.0.0", "lessThanOrEqual": "1.13.0", "versionType": "semver",
                                 "status": "affected"}]
    assert [w["description"][0]["value"] for w in record["weaknesses"]] == ["CWE-862"]


def test_langflow_rule_metadata() -> None:
    rule = RULES[LF_PIN]
    assert rule.severity is Severity.HIGH
    assert rule.cve_references == [PUBLIC_BUILD]
    assert rule.owasp_mcp_references == []
    assert rule.owasp_agentic_references == ["ASI03", "ASI04", "ASI05"]
    assert rule.adversa_references == ["ADV-AUTH-01"]
    assert "STA-08" in rule.aicm_references
    assert "from 1.0.0 below 1.13.1" in rule.title
    assert "CVSS 3.1 8.1, CWE-862, IBM bulletin 7297616" in rule.description
    assert "`latest` was 1.13.5 on 2026-12-06" in rule.limitations
    assert "IBM's record names no MCP surface." in rule.limitations
    assert rule.limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in rule.limitations
    assert "`langflow-base`, `lfx` and the `langflowai/langflow` image are not read" in rule.limitations


def test_the_langflow_rule_says_the_fix_was_not_traced() -> None:
    rule = RULES[LF_PIN]
    assert "the fix was not traced" in rule.description
    assert "same file at the v1.13.0 and v1.13.1 tags" in rule.description
    assert "was not checked against the code" in rule.limitations
    assert "`build_public_tmp` is in `chat.py` from 1.3.0" in rule.limitations


def test_langflow_fixture_pair() -> None:
    fixture = CVES / "cve-2026-120068-langflow"
    assert (fixture / "vulnerable" / "requirements.txt").read_text() == "langflow==1.13.0\n"
    assert (fixture / "negative" / "requirements.txt").read_text() == "langflow==1.13.1\n"
    vulnerable = [f for f in run_scan(fixture / "vulnerable").findings if f.rule_id == LF_PIN]
    assert len(vulnerable) == 1 and vulnerable[0].line_number == 1
    assert LF_PIN not in _rule_ids(fixture / "negative")


def test_langflow_pin_row() -> None:
    rows = [(p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg, p.fix_label)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id == LF_PIN]
    assert rows == [(("langflow",), (1, 13, 1), (1, 0, 0), (), True, "py", None, "1.13.1 (IBM bulletin 7297616)")]


def test_the_record_is_named_by_its_own_rule_alone() -> None:
    assert _names_cve(PUBLIC_BUILD) == [LF_PIN]


@pytest.mark.parametrize(("line", "new", "old"), [
    ("langflow==0.6.12", False, False),       # below IBM's range
    ("langflow==1.0.0", True, True),          # IBM's lower bound
    ("langflow==1.2.0", True, True),          # no public build route yet, still IBM's range
    ("langflow==1.3.0", True, True),          # `build_public_tmp` arrives
    ("langflow==1.12.10", True, True),
    ("langflow==1.13.0.dev47", True, False),  # a pre-release reads as 1.13.0
    ("langflow==1.13.0", True, False),        # passed the CRITICAL row, inside this record
    ("langflow==1.13.1rc0", False, False),    # a release candidate reads as 1.13.1
    ("langflow==1.13.1", False, False),       # IBM's fix
    ("langflow==1.13.5", False, False),       # `latest` on 2026-12-06
    ("langflow", False, True),                # the new row needs a version
    ("langflow>=1.13,<1.14", True, False),
    ("langflow>=1.13.1", False, False),
])
def test_langflow_requirements(tmp_path: Path, line: str, new: bool, old: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert (LF_PIN in found) is new
    assert (LF_OLD in found) is old


def test_langflow_uvx_lockfile_and_twins(tmp_path: Path) -> None:
    assert LF_PIN in _pin_ids(_mcp(tmp_path / "a", "uvx", "langflow@1.13.0"))
    assert LF_PIN not in _pin_ids(_mcp(tmp_path / "b", "uvx", "langflow"))
    assert LF_PIN not in _pin_ids(_mcp(tmp_path / "c", "uvx", "langflow@1.13.1"))
    assert LF_PIN in _pin_ids(_uv_lock(tmp_path / "d", "langflow", "1.12.10"))
    assert LF_PIN not in _pin_ids(_uv_lock(tmp_path / "e", "langflow", "1.13.1"))
    assert LF_PIN not in _pin_ids(_package_json(tmp_path / "f", "langflow", "1.5.1"))
    assert LF_PIN not in _pin_ids(_requirements(tmp_path / "g", "langflow-base==0.12.0"))
    assert LF_PIN not in _pin_ids(_requirements(tmp_path / "h", "lfx==1.12.0"))


def test_langflow_record_maps_to_pypi_through_the_package_map() -> None:
    (entry,) = _entries(PUBLIC_BUILD)
    assert (entry["ecosystem"], entry["name"]) == ("PyPI", "langflow")
    assert entry["ranges"] == [{"introduced": "1.0.0", "last_affected": "1.13.0"}]


@pytest.mark.parametrize(("version", "pinned"), [("0.6.12", False), ("1.12.10", True), ("1.13.0", True),
                                                 ("1.13.1", False)])
def test_langflow_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool) -> None:
    """The pin reports its CVE on the line, so the feed stands down there."""
    _cache_nvd(PUBLIC_BUILD)
    findings = run_scan(_uv_lock(tmp_path, "langflow", version)).findings
    assert (LF_PIN in {f.rule_id for f in findings}) is pinned
    assert PUBLIC_BUILD not in _feed(findings)


def test_with_the_pin_off_the_feed_reports_the_langflow_record(tmp_path: Path) -> None:
    _cache_nvd(PUBLIC_BUILD)
    findings = run_scan(_uv_lock(tmp_path, "langflow", "1.13.0"), exclude_rules=[LF_PIN]).findings
    assert _feed(findings).get(PUBLIC_BUILD) is Severity.HIGH


# ---- LiteLLM, CVE-2026-145672 and CVE-2026-145673 -------------------------------------------


def test_the_saved_osv_record_is_today_s_ghsa_with_the_cve_alias() -> None:
    record = json.loads(OSV_G5FF.read_text(encoding="utf-8"))
    assert record["id"] == G5FF and record["aliases"] == [TRANSFORM_READ]
    assert record["modified"].startswith("2026-12-06")
    (affected,) = record["affected"]
    assert affected["package"] == {"name": "litellm", "ecosystem": "PyPI", "purl": "pkg:pypi/litellm"}
    assert [r["events"] for r in affected["ranges"]] == [[{"introduced": "0"}, {"fixed": "1.95.0"}]]


def test_the_litellm_records_map_to_pypi_with_their_lines() -> None:
    (callback,) = _entries(CALLBACK_READ)
    assert callback["ranges"] == [{"introduced": "0", "fixed": "1.103.10"}, {"introduced": "1.104.0", "fixed": "1.104.8"},
                                  {"introduced": "1.105.0", "fixed": "1.105.6"}, {"introduced": "1.106.0", "fixed": "1.106.5"}]
    (transform,) = _entries(TRANSFORM_READ)
    assert transform["ranges"][0] == {"introduced": "0", "fixed": "1.88.6"}
    assert transform["ranges"][-1] == {"introduced": "1.94.0", "fixed": "1.94.3"} and len(transform["ranges"]) == 7


def test_aak_update_keeps_osv_s_ranges_for_the_ghsa_twin() -> None:
    """NVD's entry for CVE-2026-145673 is dropped: OSV's GHSA record names the CVE."""
    written = _update()
    assert written.nvd == 1 and written.nvd_twins == 1
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    assert [e["id"] for e in cached["nvd"]] == [CALLBACK_READ]


@pytest.mark.parametrize(("version", "fires"), [
    ("1.60.0", True), ("1.103.9", True), ("1.103.10", False), ("1.104.0", True), ("1.104.7", True),
    ("1.104.8", False), ("1.105.5", True), ("1.105.6", False), ("1.106.4", True), ("1.106.5", False),
    ("1.112.2", False),  # `latest` on 2026-12-06
])
def test_the_callback_record_reaches_the_feed_rule(tmp_path: Path, version: str, fires: bool) -> None:
    _update()
    found = _feed(run_scan(_uv_lock(tmp_path, "litellm", version)).findings)
    assert (CALLBACK_READ in found) is fires
    if fires:
        assert found[CALLBACK_READ] is Severity.CRITICAL


@pytest.mark.parametrize("version", ["1.104.0", "1.104.7", "1.105.5", "1.106.4"])
def test_past_the_stdio_floor_the_feed_reports_it_alone(tmp_path: Path, version: str) -> None:
    _update()
    findings = run_scan(_uv_lock(tmp_path, "litellm", version)).findings
    assert not [f for f in findings if "LITELLM" in f.rule_id and f.rule_id != PROXY_ADVISORIES_RULE]
    assert sorted(_feed(findings)) == [CALLBACK_READ]


@pytest.mark.parametrize(("version", "fires"), [
    ("1.60.0", True), ("1.88.5", True),
    ("1.88.6", True),   # the record's backport; OSV's range is GitHub's, below 1.95.0
    ("1.94.2", True), ("1.94.3", True), ("1.95.0", False),
])
def test_the_transform_record_is_reported_as_its_ghsa(tmp_path: Path, version: str, fires: bool) -> None:
    _update()
    hits = [(text, level) for f in run_scan(_uv_lock(tmp_path, "litellm", version)).findings
            if f.rule_id == KNOWN for text, level in advisories(f) if G5FF in text]
    assert bool(hits) is fires
    if fires:
        ((text, level),) = hits
        assert level is Severity.HIGH and TRANSFORM_READ in evidence_cves(text)


def test_without_aak_update_neither_litellm_record_is_reported(tmp_path: Path) -> None:
    findings = run_scan(_uv_lock(tmp_path, "litellm", "1.104.7")).findings
    assert not set(_feed(findings)) & set(FEED)
    assert not [f for f in findings if G5FF in f.evidence]


@pytest.mark.parametrize(("fixture", "cve", "ident"), [
    ("cve-2026-145672-litellm", CALLBACK_READ, CALLBACK_READ),
    ("cve-2026-145673-litellm", TRANSFORM_READ, G5FF),
])
def test_litellm_fixture_pairs(fixture: str, cve: str, ident: str) -> None:
    _update()
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == KNOWN and ident in f.evidence]
    assert len(vulnerable) == 1 and cve in evidence_cves(vulnerable[0].evidence)
    assert not [f for f in run_scan(CVES / fixture / "negative").findings if f.rule_id == KNOWN and ident in f.evidence]


def test_no_rule_names_either_litellm_record_and_the_stdio_floor_stays() -> None:
    assert _names_cve(CALLBACK_READ) == [] and _names_cve(TRANSFORM_READ) == []
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == LL_STDIO]
    assert (row.floor, row.introduced, row.also) == ((1, 104, 0), (1, 74, 3), ())


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1206b", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_langflow_row_reports_every_release_the_record_lists() -> None:
    w = _watcher()
    (entry,) = _entries(PUBLIC_BUILD)
    rows = [r for r in w.pin_rows() if r.names_package(entry["ecosystem"], entry["name"])]
    assert rows and w.stale_pin(entry, rows) is None


def test_the_callback_record_stays_past_the_stdio_floor() -> None:
    """No floor moves, so `pin floor stale` still holds; the ledger names the record instead."""
    w = _watcher()
    (entry,) = _entries(CALLBACK_READ)
    found = w.stale_pin(entry, [r for r in w.pin_rows() if r.names_package("PyPI", "litellm")
                                and r.rule_id != PROXY_ADVISORIES_RULE])
    assert found is not None and found[0].rule_id == LL_STDIO
    assert "no release of it from 1.104.0 up" in found[1]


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


def test_without_this_section_the_watcher_would_file_all_five(tmp_path: Path) -> None:
    """Not vacuous: the dry run, on the ledger with this section cut out, files each record
    but LangChain4j's, which the 2026-12-07 Maven section names as well; cut that one too
    and it is filed."""
    text = LEDGER.read_text(encoding="utf-8")
    start = _HEADING.search(text)
    assert start
    end = text.index("\n## ", start.start() + 1)
    (tmp_path / "ledger.md").write_text(text[:start.start()] + text[end:], encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(set(ISSUES) - {LC4J})
    later = re.search(r"\n## 2026-12-07 \((?:unreleased|v\d+\.\d+\.\d+)\): Maven in the advisory feed, ", text)
    assert later and later.start() < start.start()
    later_end = text.index("\n## ", later.start() + 1)
    (tmp_path / "ledger2.md").write_text(text[:later.start()] + text[later_end:start.start()] + text[end:],
                                         encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger2.md", tmp_path / "state2.json") == sorted(ISSUES)


# ---- the ledger -----------------------------------------------------------------------------

# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-06 \((?:unreleased|v\d+\.\d+\.\d+)\): #1338 to #1342, ")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-06 section for #1338 to #1342 is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(cve: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    if cve in OUT:
        assert "**Out of scope**, non-pinnable" in rows[0]
        return
    assert "out of scope" not in rows[0].lower()
    if cve == PUBLIC_BUILD:
        assert f"**New pin** `{LF_PIN}` (HIGH)" in rows[0]
    else:
        assert "**Advisory feed, after `aak update`**" in rows[0] and "No pin" in rows[0]


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_is_saved_and_has_its_heading(cve: str, issue: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert [h for h in headings if cve in h and issue in h]


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-06 (LABEL): #1338 to #1342, a Langflow record of IBM's bulletin, two LiteLLM records "
        "left to the advisory feed and two out of scope, 1 new rule")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {LF_PIN, KNOWN}


def test_the_latency_page_reads_three_shipped_here_and_langchain4j_later() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1206b", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in (PUBLIC_BUILD, *FEED):
        assert shipped[cve][0].isoformat() == "2026-12-06"
    # LangChain4j's row here still says out of scope; the 2026-12-07 Maven section's row,
    # the advisory feed reading Maven, is the one the page counts.
    assert FILESTASH in out_of_scope and LC4J not in out_of_scope
    assert shipped[LC4J][0].isoformat() == "2026-12-07"


def test_the_section_sits_above_the_2026_12_05_sections() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match and match.start() < text.index("\n## 2026-12-05 ")

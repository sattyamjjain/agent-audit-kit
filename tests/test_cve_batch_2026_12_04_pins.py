"""2026-12-04: #1287 and #1295 to #1299, six records on products the pin tables already name.

* CVE-2026-136641 (#1287, Pydantic AI Harness): PlaywrightBrowser's egress policy does not
  cover WebRTC, WebTransport, WebSocketStream or FedCM. The same component, range and fix as
  the CVE-2026-136638 row, but another flaw, rated LOW since the CNA rescored it on 26 Nov, so
  a rule of its own, AAK-PYDANTICAI-HARNESS-CVE-2026-136641-001.
* CVE-2026-138028 (#1298, Bagel): the rsync pipeline task let `-e` and `--rsync-path` through.
  The same fix as the CVE-2026-138027 SQL row, another flaw: AAK-MCP-BAGEL-CVE-2026-138028-001.
* CVE-2026-138030 (#1299, PDF Reader MCP): the TypeScript URL loader checked a host's
  addresses and fetched it unpinned. Which releases run that loader was read in each npm
  tarball; the row reports the record's releases, and the limitation states that 3.0.17 and
  3.0.18, which it leaves out, send read_pdf to the same TypeScript handlers by default:
  AAK-MCP-PDFREADER-CVE-2026-138030-001.
* CVE-2026-137957, -137958 and -137959 (#1295 to #1297, n8n): integration nodes, the AWS
  Bedrock nodes and workflow activation, none on n8n's MCP surface. As with the 2026-11-14 n8n
  records, AAK-KNOWN-VULN-001 reports them after `aak update`, no pin moves, and the
  CVE-2026-72768 floor stays at 2.41.4.

The NVD API records are saved unedited under tests/fixtures/nvd_cna, read on 2026-12-04, and
`CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
"""

from __future__ import annotations

import re
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import known_vulns, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."

HARNESS, BAGEL, PDF = "CVE-2026-136641", "CVE-2026-138028", "CVE-2026-138030"
N8N_PATHS, N8N_BEDROCK, N8N_ACTIVATION = "CVE-2026-137957", "CVE-2026-137958", "CVE-2026-137959"
N8N_CVES = [N8N_PATHS, N8N_BEDROCK, N8N_ACTIVATION]
ISSUES = {HARNESS: "#1287", N8N_PATHS: "#1295", N8N_BEDROCK: "#1296", N8N_ACTIVATION: "#1297",
          BAGEL: "#1298", PDF: "#1299"}

HARNESS_PIN = "AAK-PYDANTICAI-HARNESS-CVE-2026-136641-001"
HARNESS_BACKSLASH = "AAK-PYDANTICAI-HARNESS-CVE-2026-136638-001"
HARNESS_ANSI = "AAK-PYDANTICAI-HARNESS-CVE-2026-133161-001"
BAGEL_PIN = "AAK-MCP-BAGEL-CVE-2026-138028-001"
BAGEL_SQL = "AAK-MCP-BAGEL-CVE-2026-138027-001"
PDF_PIN = "AAK-MCP-PDFREADER-CVE-2026-138030-001"
PDF_APIKEY = "AAK-MCP-PDFREADER-CVE-2026-62264-001"
N8N_HIGH = "AAK-MCP-N8N-CVE-2026-72768-001"

# rule -> (CVE, severity, fixture, OWASP MCP ids, OWASP Agentic ids)
NEW: dict[str, tuple[str, Severity, str, list[str], list[str]]] = {
    HARNESS_PIN: (HARNESS, Severity.LOW, "cve-2026-136641-pydantic-ai-harness", [], ["ASI02", "ASI04"]),
    BAGEL_PIN: (BAGEL, Severity.HIGH, "cve-2026-138028-bagel-mcp", ["MCP05:2025", "MCP04:2025"],
                ["ASI02", "ASI04", "ASI05"]),
    PDF_PIN: (PDF, Severity.LOW, "cve-2026-138030-pdf-reader-mcp", ["MCP05:2025", "MCP04:2025"],
              ["ASI02", "ASI04"]),
}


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


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: f.severity for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)}


def _placed(findings: list[Finding], *rule_ids: str) -> list[tuple[str, int | None, Severity]]:
    return sorted((f.rule_id, f.line_number, f.severity) for f in findings if f.rule_id in rule_ids)


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (HARNESS, "Pydantic AI Harness's PlaywrightBrowser enforces its egress policy on HTTP requests and page WebSockets"),
    (BAGEL, "Bagel (bagel-mcp) before 2.5.5 contains an argument injection vulnerability in RsyncFilesToLocalDirectory"),
    (PDF, "SylphxAI pdf-reader-mcp 2.4.1 through 3.0.14, 3.0.16, and 3.1.2 through 3.1.4 contains a server-side"),
    (N8N_PATHS, "n8n before 1.123.96, 2.47.6, 2.48.3, and 3.2.2 contains a path traversal vulnerability in integration"),
    (N8N_BEDROCK, "n8n before 2.47.6, 2.48.x before 2.48.3, and 3.x before 3.2.2 contains a server-side request forgery"),
    (N8N_ACTIVATION, "n8n before 1.123.96, 2.x before 2.47.6, 2.48.x before 2.48.3, and 3.x before 3.2.2 does not verify"),
])
def test_saved_records(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "score", "severity"), [
    (HARNESS, 3.7, "LOW"),          # #1287 says 6.8: the CNA replaced that vector on 26 Nov
    (BAGEL, 7.5, "HIGH"),
    (PDF, 3.4, "LOW"),
    (N8N_PATHS, 8.2, "HIGH"),
    (N8N_BEDROCK, 6.4, "MEDIUM"),
    (N8N_ACTIVATION, 8.2, "HIGH"),
])
def test_scores_decide_each_band(cve: str, score: float, severity: str) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["baseSeverity"]) == (score, severity)
    for rule_id, spec in NEW.items():
        if spec[0] == cve:
            assert RULES[rule_id].severity.name == severity


def test_the_harness_record_is_scored_low_today() -> None:
    (metric,) = _nvd(HARNESS)["cve"]["metrics"]["cvssMetricV31"]
    assert metric["cvssData"]["vectorString"] == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"


@pytest.mark.parametrize(("cve", "mapped", "ranges", "versions"), [
    (HARNESS, ("PyPI", "pydantic-ai-harness", "collectionURL"),
     [{"introduced": "0.24.0", "last_affected": "0.73.0"}], []),
    (BAGEL, ("PyPI", "bagel-mcp", "packageURL"), [{"introduced": "0", "fixed": "2.5.5"}], []),
    (PDF, ("npm", "@sylphx/pdf-reader-mcp", "packageURL"),
     [{"introduced": "2.4.1", "fixed": "3.0.15"}, {"introduced": "3.1.2", "fixed": "3.2.0"}], ["3.0.16"]),
    (N8N_PATHS, ("npm", "n8n", "packageURL"),
     [{"introduced": "0", "fixed": "1.123.96"}, {"introduced": "2.0.0", "fixed": "2.47.6"},
      {"introduced": "2.48.0", "fixed": "2.48.3"}, {"introduced": "3.0.0", "fixed": "3.2.2"}], []),
    (N8N_BEDROCK, ("npm", "n8n", "packageURL"),
     [{"introduced": "0", "fixed": "2.47.6"}, {"introduced": "2.48.0", "fixed": "2.48.3"},
      {"introduced": "3.0.0", "fixed": "3.2.2"}], []),
    (N8N_ACTIVATION, ("npm", "n8n", "packageURL"),
     [{"introduced": "0", "fixed": "1.123.96"}, {"introduced": "2.0.0", "fixed": "2.47.6"},
      {"introduced": "2.48.0", "fixed": "2.48.3"}, {"introduced": "3.0.0", "fixed": "3.2.2"}], []),
])
def test_what_aak_update_keeps_of_each_record(
        cve: str, mapped: tuple[str, str, str], ranges: list[dict[str, str]], versions: list[str]) -> None:
    (entry,) = _entries(cve)
    assert (entry["ecosystem"], entry["name"], entry["mapped_by"]) == mapped
    assert sorted(entry["ranges"], key=lambda r: tuple(int(p) for p in r["introduced"].split("."))) == ranges
    assert entry["versions"] == versions


def test_none_is_in_the_bundled_feed() -> None:
    """The bundled feed is held to the pins (tests/test_pin_floors_vs_advisories.py)."""
    text = advisory_feed.BUNDLED_FEED.read_text(encoding="utf-8")
    assert [cve for cve in ISSUES if cve in text] == []


# ---- the rules, rows and fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_rule_metadata(rule_id: str) -> None:
    cve, severity, _fixture, mcp, agentic = NEW[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve]
    assert rule.severity is severity
    assert rule.category is Category.SUPPLY_CHAIN
    assert rule.owasp_mcp_references == mcp
    assert rule.owasp_agentic_references == agentic
    assert "STA-08" in rule.aicm_references
    assert "2026-12-04" in rule.limitations
    assert len(rule.adversa_references) == 1


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_pins_end_with_the_manifest_caps(rule_id: str) -> None:
    limitations = RULES[rule_id].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations


@pytest.mark.parametrize("rule_id", sorted(NEW))
def test_fixture_pairs(rule_id: str) -> None:
    _cve, severity, fixture, _mcp, _agentic = NEW[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert vulnerable[0].severity is severity
    assert rule_id not in {f.rule_id for f in run_scan(CVES / fixture / "negative").findings}


def test_pin_rows() -> None:
    rows: dict[str, list[Any]] = {}
    for p in mcp_cve_pins_2026_07._PINS:
        if p.rule_id in NEW:
            rows.setdefault(p.rule_id, []).append(
                (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg))
    assert rows == {
        HARNESS_PIN: [(("pydantic-ai-harness",), (0, 74, 0), (0, 24, 0), (), True, "py", None)],
        BAGEL_PIN: [(("bagel-mcp",), (2, 5, 5), None, (), True, "py", None)],
        PDF_PIN: [(("@sylphx/pdf-reader-mcp",), (3, 0, 15), (2, 4, 1),
                   (((3, 0, 16), (3, 0, 17)), ((3, 1, 2), (3, 2, 0))), True, "js", None)],
    }


def test_the_older_rows_stand() -> None:
    rows = {(p.rule_id, p.names): (p.floor, p.introduced, p.also) for p in mcp_cve_pins_2026_07._PINS}
    assert rows[(HARNESS_BACKSLASH, ("pydantic-ai-harness",))] == ((0, 74, 0), (0, 24, 0), ())
    assert rows[(HARNESS_ANSI, ("pydantic-ai-harness",))] == ((0, 70, 0), (0, 4, 0), ())
    assert rows[(BAGEL_SQL, ("bagel-mcp",))] == ((2, 5, 5), None, ())
    assert rows[(PDF_APIKEY, ("@sylphx/pdf-reader-mcp",))] == ((3, 0, 1), (2, 2, 0), ())
    n8n = {rule_id: (floor, also) for (rule_id, names), (floor, _i, also) in rows.items() if names == ("n8n",)}
    assert n8n[N8N_HIGH] == ((2, 41, 4), (((2, 42, 0), (2, 42, 1)),))
    assert sorted(n8n) == ["AAK-MCP-N8N-CVE-2026-126386-001", "AAK-MCP-N8N-CVE-2026-59207-001",
                           "AAK-MCP-N8N-CVE-2026-65594-001", N8N_HIGH, "AAK-N8N-CVE-2026-142024-001"]


def test_each_record_is_named_by_one_rule_or_none() -> None:
    named = {cve: rule_id for rule_id, rule in RULES.items() for cve in rule.cve_references if cve in ISSUES}
    assert named == {HARNESS: HARNESS_PIN, BAGEL: BAGEL_PIN, PDF: PDF_PIN}


# ---- Pydantic AI Harness, CVE-2026-136641 (#1287) -------------------------------------------


@pytest.mark.parametrize(("line", "new", "backslash", "ansi"), [
    ("pydantic-ai-harness==0.23.0", False, False, True),   # no `playwright` capability
    ("pydantic-ai-harness==0.24.0", True, True, True),     # PlaywrightBrowser and its policy arrive
    ("pydantic-ai-harness==0.69.0", True, True, True),
    ("pydantic-ai-harness==0.70.0", True, True, False),
    ("pydantic-ai-harness==0.73.0", True, True, False),    # the record's last affected release
    ("pydantic-ai-harness==0.74.0", False, False, False),  # the four APIs deleted, FedCm off
    ("pydantic-ai-harness==0.78.0", False, False, False),  # `latest` on 2026-12-04
    ("pydantic-ai-harness", False, False, False),          # a stated version is required
    ("pydantic-ai-harness>=0.70,<0.75", True, True, False),
    ("pydantic-ai-harness>=0.74.0", False, False, False),
    ("pydantic_ai_harness==0.73.0", True, True, False),    # PEP 503 name
])
def test_harness_requirements(tmp_path: Path, line: str, new: bool, backslash: bool, ansi: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert (HARNESS_PIN in found, HARNESS_BACKSLASH in found, HARNESS_ANSI in found) == (new, backslash, ansi)


def test_harness_uvx_lockfile_and_npm_twin(tmp_path: Path) -> None:
    assert HARNESS_PIN in _pin_ids(_mcp(tmp_path / "a", "uvx", "pydantic-ai-harness@0.73.0"))
    assert HARNESS_PIN not in _pin_ids(_mcp(tmp_path / "b", "uvx", "pydantic-ai-harness"))
    assert HARNESS_PIN in _pin_ids(_uv_lock(tmp_path / "c", "pydantic-ai-harness", "0.24.0"))
    assert HARNESS_PIN not in _pin_ids(_package_json(tmp_path / "d", "pydantic-ai-harness", "0.73.0"))


@pytest.mark.parametrize(("version", "pinned", "held"), [
    ("0.23.0", False, False),
    ("0.73.0", True, True),    # the feed's MEDIUM, its floor for a 3.7, stands down for the LOW pin
    ("0.74.0", False, False),
])
def test_harness_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool, held: bool) -> None:
    _cache(HARNESS)
    root = _uv_lock(tmp_path, "pydantic-ai-harness", version)
    raw = [f for f in known_vulns.scan(root)[0] if HARNESS in evidence_cves(f.evidence)]
    assert [f.severity for f in raw] == ([Severity.MEDIUM] if held else [])
    findings = run_scan(root).findings
    pins = [f for f in findings if f.rule_id == HARNESS_PIN]
    assert bool(pins) is pinned
    assert HARNESS not in _feed(findings)
    if pinned:
        assert [f.line_number for f in pins] == [raw[0].line_number]


# ---- Bagel, CVE-2026-138028 (#1298) ---------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("bagel-mcp==2.5.1", True),    # the first release on PyPI: the denylist
    ("bagel-mcp==2.5.4", True),
    ("bagel-mcp==2.5.5", False),   # an allowlist, and no source starting with `-`
    ("bagel-mcp==2.5.6", False),   # `latest` on 2026-12-04
    ("bagel-mcp>=2.5.0", True),
    ("bagel-mcp", False),          # a stated version is required
    ("bagel_mcp==2.5.4", True),    # PEP 503 name
    ("bagel==0.11.7", False),      # Neurobagel's package, another project
])
def test_bagel_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    found = _pin_ids(_requirements(tmp_path, line))
    assert (BAGEL_PIN in found) is fires
    assert (BAGEL_SQL in found) is fires    # the same fix release as the SQL flaw


@pytest.mark.parametrize(("command", "args", "fires"), [
    ("uvx", ["bagel-mcp==2.5.4"], True),
    ("uvx", ["--from", "bagel-mcp[ros]==2.5.4", "bagel-mcp", "--transport", "stdio"], True),
    ("uvx", ["--from", "bagel-mcp[ros]", "bagel-mcp", "--transport", "stdio"], False),  # the README's
    ("uvx", ["bagel-mcp==2.5.5"], False),
    ("npx", ["-y", "bagel-mcp@2.5.4"], False),   # not an npm name; the pin is PyPI's
])
def test_bagel_launches(tmp_path: Path, command: str, args: list[str], fires: bool) -> None:
    assert (BAGEL_PIN in _pin_ids(_mcp(tmp_path, command, *args))) is fires


def test_bagel_npm_manifest_is_not_judged(tmp_path: Path) -> None:
    assert BAGEL_PIN not in _pin_ids(_package_json(tmp_path, "bagel-mcp", "2.5.4"))


def test_bagel_feed_stands_down_for_the_pin(tmp_path: Path) -> None:
    _cache(BAGEL)
    root = _requirements(tmp_path, "bagel-mcp==2.5.4")
    findings = run_scan(root).findings
    assert BAGEL_PIN in {f.rule_id for f in findings} and BAGEL not in _feed(findings)
    # The feed entry is live: with the pin's rule left out, the feed reports the same line.
    (line,) = {f.line_number for f in findings if f.rule_id == BAGEL_PIN}
    kept = run_scan(root, rules=[KNOWN]).findings
    assert [(f.line_number, f.severity) for f in kept if f.rule_id == KNOWN and BAGEL in f.evidence] == [
        (line, Severity.HIGH)]


# ---- PDF Reader MCP, CVE-2026-138030 (#1299) ------------------------------------------------


@pytest.mark.parametrize(("version", "new", "apikey"), [
    ("2.2.0", False, True),     # no address check at all (GHSA-34gp-w56h-r2mv's range)
    ("2.4.0", False, True),
    ("2.4.1", True, True),      # validateUrlHop arrives, fetch unpinned
    ("3.0.0", True, True),
    ("3.0.1", True, False),     # the older row's fix
    ("3.0.14", True, False),    # the record's last release of the first band
    ("3.0.15", False, False),   # runs only the Rust server
    ("3.0.16", True, False),    # dist/index.js again
    ("3.0.17", False, False),   # outside the record; its Rust server sends read_pdf to the
    ("3.0.18", False, False),   # TypeScript handlers by default, which the limitation states
    ("3.1.0", False, False),    # pure Rust, no TypeScript shipped
    ("3.1.1", False, False),
    ("3.1.2", True, False),     # dist/index.js again
    ("3.1.3", True, False),
    ("3.1.4", True, False),
    ("3.2.0", False, False),    # the native binary from its platform package
    ("3.2.2", False, False),    # TypeScript only as a fallback
    ("4.0.0", False, False),    # no TypeScript loader shipped
    ("8.5.19", False, False),   # `latest` on 2026-12-04, an alias of @sylphx/anymd
    ("^3.0.15", True, False),   # admits 3.0.16
    ("~3.0.17", False, False),  # 3.0.17 and 3.0.18 only
    ("~3.1.0", True, False),    # admits 3.1.2
    ("^4.0.0", False, False),
    ("latest", False, False),   # a stated version is required
    ("*", False, False),        # both rows need a stated version
])
def test_pdf_reader_package_json(tmp_path: Path, version: str, new: bool, apikey: bool) -> None:
    found = _pin_ids(_package_json(tmp_path, "@sylphx/pdf-reader-mcp", version))
    assert (PDF_PIN in found, PDF_APIKEY in found) == (new, apikey)


def test_pdf_reader_npx_lockfile_and_pypi_twin(tmp_path: Path) -> None:
    assert PDF_PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", "@sylphx/pdf-reader-mcp@3.1.4"))
    assert PDF_PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", "@sylphx/pdf-reader-mcp"))
    assert PDF_PIN not in _pin_ids(_mcp(tmp_path / "c", "npx", "-y", "@sylphx/pdf-reader-mcp@3.2.0"))
    assert PDF_PIN in _pin_ids(_npm_lock(tmp_path / "d", "@sylphx/pdf-reader-mcp", "3.0.16"))
    assert PDF_PIN not in _pin_ids(_requirements(tmp_path / "e", "pdf-reader-mcp==0.1.1"))  # zixma13's


@pytest.mark.parametrize(("version", "pinned", "fed"), [
    ("2.4.0", False, False),
    ("3.0.14", True, True),
    ("3.0.16", True, True),     # the record's single release
    ("3.0.17", False, False),   # the record and the row leave it out
    ("3.1.4", True, True),
    ("3.2.0", False, False),
])
def test_pdf_reader_beside_the_advisory_feed(tmp_path: Path, version: str, pinned: bool, fed: bool) -> None:
    """The feed holds the record at MEDIUM, its floor for a score below 4.0, and stands down on
    the LOW pin's line, so each release is reported once."""
    _cache(PDF)
    root = _npm_lock(tmp_path, "@sylphx/pdf-reader-mcp", version)
    raw = [f for f in known_vulns.scan(root)[0] if PDF in evidence_cves(f.evidence)]
    assert [f.severity for f in raw] == ([Severity.MEDIUM] if fed else [])
    findings = run_scan(root).findings
    assert (PDF_PIN in {f.rule_id for f in findings}) is pinned
    assert PDF not in _feed(findings)


# ---- n8n, CVE-2026-137957, -137958 and -137959 (#1295 to #1297): the advisory feed ---------

_FOUR_LINES = [("1.123.95", True), ("1.123.96", False), ("1.123.103", False), ("2.0.0", True),
               ("2.45.5", True), ("2.47.5", True), ("2.47.6", False), ("2.47.7", False), ("2.48.0", True),
               ("2.48.2", True), ("2.48.3", False), ("2.49.9", False), ("2.50.6", False)]
_NO_1X_FIX = [("1.123.96", True), ("1.123.103", True), ("2.47.5", True), ("2.47.6", False),
              ("2.48.2", True), ("2.48.3", False), ("2.49.9", False), ("2.50.6", False)]
_N8N_CASES = ([(cve, v, fires) for cve in (N8N_PATHS, N8N_ACTIVATION) for v, fires in _FOUR_LINES]
              + [(N8N_BEDROCK, v, fires) for v, fires in _NO_1X_FIX])
_N8N_SEVERITY = {N8N_PATHS: Severity.HIGH, N8N_BEDROCK: Severity.MEDIUM, N8N_ACTIVATION: Severity.HIGH}


@pytest.mark.parametrize(("cve", "version", "fires"), _N8N_CASES)
def test_each_n8n_record_reaches_the_advisory_feed_rule(tmp_path: Path, cve: str, version: str, fires: bool) -> None:
    _cache(cve)
    found = _feed(run_scan(_npm_lock(tmp_path, "n8n", version)).findings)
    assert (cve in found) is fires
    if fires:
        assert found[cve] is _N8N_SEVERITY[cve]


@pytest.mark.parametrize("version", ["2.47.5", "2.48.2"])
def test_between_the_older_floors_and_the_fix_the_feed_reports_all_three_alone(tmp_path: Path, version: str) -> None:
    """2.45.5 to 2.47.5 and 2.48.0 to 2.48.2 are above every older n8n row and below these fixes."""
    _cache(*N8N_CVES)
    findings = run_scan(_npm_lock(tmp_path, "n8n", version)).findings
    assert sorted(_feed(findings)) == N8N_CVES
    assert not [f for f in findings if "N8N" in f.rule_id]


def test_without_aak_update_no_n8n_record_is_reported(tmp_path: Path) -> None:
    findings = run_scan(_npm_lock(tmp_path, "n8n", "2.47.5")).findings
    assert not set(_feed(findings)) & set(N8N_CVES)


def test_the_n8n_image_reference_is_not_read(tmp_path: Path) -> None:
    _cache(*N8N_CVES)
    (tmp_path / "compose.yaml").write_text("services:\n  n8n:\n    image: n8nio/n8n:2.47.5\n", encoding="utf-8")
    findings = run_scan(tmp_path).findings
    assert not [f for f in findings if "N8N" in f.rule_id or set(evidence_cves(f.evidence)) & set(N8N_CVES)]


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_pins_1204", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_new_rows_report_every_release_the_records_list() -> None:
    w = _watcher()
    rows = w.pin_rows()
    for cve in (HARNESS, BAGEL, PDF):
        (entry,) = _entries(cve)
        assert w.stale_pin(entry, [r for r in rows if r.names_package(entry["ecosystem"], entry["name"])]) is None


def test_the_n8n_records_stay_past_the_floor_and_the_ledger_names_them(monkeypatch: pytest.MonkeyPatch) -> None:
    """No pin moves, so `pin floor stale` still finds 2.45.5 up unreported; the ledger names all
    six records, so the watcher never files one of them again."""
    w = _watcher()
    rows = [r for r in w.pin_rows() if r.names_package("npm", "n8n")]
    for cve in N8N_CVES:
        (entry,) = _entries(cve)
        found = w.stale_pin(entry, rows)
        assert found is not None and found[0].rule_id == N8N_HIGH, cve
        assert "no release of it from 2.45.5 up" in found[1], cve
    monkeypatch.setattr(w, "CHANGELOG_PATH", LEDGER)
    assert set(ISSUES) <= w._already_tracked()


# ---- the ledger -----------------------------------------------------------------------------

# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
SECTION = re.compile(r"\n## 2026-12-04 \((?:unreleased|v\d+\.\d+\.\d+)\): #1287, #1295 to #1299, ")
LEDGER_RULE = {HARNESS: HARNESS_PIN, BAGEL: BAGEL_PIN, PDF: PDF_PIN}


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = SECTION.search(text)
    assert match, "the 2026-12-04 pins section is missing"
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
    if cve in LEDGER_RULE:
        assert f"**New pin** `{LEDGER_RULE[cve]}`" in rows[0]
    else:
        assert "**Advisory feed, after `aak update`**" in rows[0] and "No pin." in rows[0]


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


@pytest.mark.parametrize("cve", sorted(ISSUES))
def test_every_record_has_its_heading(cve: str) -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert [h for h in headings if cve in h and ISSUES[cve] in h]


def test_the_title_counts_the_new_rules() -> None:
    assert _ledger_section().splitlines()[1].endswith(", 3 new rules")


def test_the_section_sits_above_the_2026_12_03_section() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = SECTION.search(text)
    assert match and match.start() < text.index("\n## 2026-12-03 ")


def test_the_pdf_reader_limitation_states_what_was_read_of_3_0_17_and_3_0_18() -> None:
    """The row takes the record's releases; the code finding that disagrees is stated, not pinned."""
    limitations = RULES[PDF_PIN].limitations
    assert "3.0.17 and 3.0.18 are not reported" in limitations
    assert "default full-parity mode sends `read_pdf` to the same TypeScript" in limitations
    assert "not run" in limitations and "the record leaves both releases out" in limitations
    assert "3.0.18" not in RULES[PDF_PIN].title

"""2026-12-09, group a: four records and two revised dispositions.

* GHSA-5572-g2vw-qp6f (fast-mcp-telegram, PyPI, no CVE id): from 0.30.1 the attachment guard
  resolves the host and the download resolves it again, so a DNS-rebinding name passes. Fixed in
  0.46.0, a later release than CVE-2026-55096's 0.30.1, so a rule of its own,
  AAK-MCP-FASTMCPTELEGRAM-SSRF-REBIND-001.
* CVE-2026-28361 and CVE-2026-47388 (NocoDB, npm `nocodb` and the `nocodb/nocodb` image): two
  flaws in its MCP server, two fixed releases, two rules. No npm release fixes CVE-2026-47388.
  The watcher filed CVE-2026-47388 in June as #358, closed then with no ledger row.
* CVE-2026-87003 (Gortex): a Go binary shipped from release archives and system packages, which
  nothing AAK reads names. Out of scope.
* CVE-2026-104120 (mcp-server-fetch, #851): ledgered on 2026-10-03 with no pin, since no release
  was fixed; 2026.10.10 shipped the guard, so AAK-MCP-SERVERFETCH-CVE-2026-104120-001 pins it.
* AAK-MCP-K8S-CVE-2026-61459-001 (CRITICAL) reads the `flux159/mcp-server-kubernetes` image too.

NVD's API records and OSV's NocoDB records are saved unedited under tests/fixtures/nvd_cna and
tests/fixtures/osv, as the APIs returned them on 2026-12-09. `CHANGELOG.cves.md` holds the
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
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07, ssrf_toctou
from agent_audit_kit.scanners.known_vulns import evidence_cves
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."
NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
# The records are months old; the watcher's own 168-hour window would see none of them.
WIDE_WINDOW_HOURS = 24 * 400

REBIND_GHSA = "GHSA-5572-g2vw-qp6f"
TOKENS, ATTACH, GORTEX, FETCH, K8S = (
    "CVE-2026-28361", "CVE-2026-47388", "CVE-2026-87003", "CVE-2026-104120", "CVE-2026-61459")
TOKENS_GHSA, ATTACH_GHSA, GORTEX_GHSA = "GHSA-p9x3-w98f-7j3q", "GHSA-xxpj-q764-9r6q", "GHSA-6vhf-4wcm-2r83"

REBIND_PIN = "AAK-MCP-FASTMCPTELEGRAM-SSRF-REBIND-001"
FETCH_PIN = "AAK-MCP-SERVERFETCH-CVE-2026-104120-001"
TOKENS_PIN = "AAK-MCP-NOCODB-CVE-2026-28361-001"
ATTACH_PIN = "AAK-MCP-NOCODB-CVE-2026-47388-001"
K8S_PIN = "AAK-MCP-K8S-CVE-2026-61459-001"
# Rules beside them, ledgered earlier.
OLD_TELEGRAM_PIN = "AAK-MCP-FASTMCPTELEGRAM-CVE-2026-55096-001"
SITE_LOCAL_PIN = "AAK-MCP-SERVERFETCH-CVE-2026-134492-001"
K8S_HIGH_PIN = "AAK-MCP-K8S-CVE-2026-134817-001"
SHAPE_RULE = "AAK-MCP-SSRF-001"
TOCTOU_RULE = "AAK-SSRF-TOCTOU-001"
NEW_PINS = (REBIND_PIN, FETCH_PIN, TOKENS_PIN, ATTACH_PIN)

NOCODB_IMAGE, K8S_IMAGE = "nocodb/nocodb", "flux159/mcp-server-kubernetes"

# record -> the issue the watcher filed it under.
ISSUES: dict[str, str] = {REBIND_GHSA: "not filed", TOKENS: "not filed", ATTACH: "#358", GORTEX: "not filed"}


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


def _ours(findings: list[Finding]) -> list[str]:
    return sorted(f.rule_id for f in findings if f.rule_id in (*NEW_PINS, K8S_PIN, OLD_TELEGRAM_PIN,
                                                                 SITE_LOCAL_PIN, K8S_HIGH_PIN))


def _pins(root: Path) -> list[str]:
    return _ours(mcp_cve_pins_2026_07.scan(root)[0])


def _image(root: Path, ref: str) -> list[str]:
    return _ours(container_image_pins.scan(_write(root, "docker-compose.yml",
                                                  f"services:\n  app:\n    image: {ref}\n"))[0])


def _package_json(root: Path, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"name": "app", "dependencies": {"nocodb": version}}))


def _npm_lock(root: Path, version: str) -> Path:
    return _write(root, "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app", "dependencies": {"nocodb": version}},
        "node_modules/nocodb": {"version": version}}}, indent=2))


def _mcp(root: Path, command: str, *args: str) -> Path:
    return _write(root, ".mcp.json", json.dumps({"mcpServers": {"s": {"command": command, "args": list(args)}}}))


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "opening"), [
    (TOKENS, "security-advisories@github.com",
     "NocoDB is software for building databases as spreadsheets. Prior to version 0.301.3, the MCP token service"),
    (ATTACH, "security-advisories@github.com",
     "NocoDB is software for building databases as spreadsheets. Prior to 2026.05.1, a low-privilege MCP token"),
    (FETCH, "cna@vuldb.com",
     "A security vulnerability has been detected in modelcontextprotocol mcp-server-fetch and mcp-server-everything"),
    (K8S, "disclosure@vulncheck.com", "MCP Server Kubernetes before 3.9.0 contains an argument injection"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    assert _text(cve).startswith(opening)


@pytest.mark.parametrize(("cve", "metric", "score", "band"), [
    (TOKENS, "cvssMetricV31", 6.3, "MEDIUM"),     # NVD's own (Primary) score
    (TOKENS, "cvssMetricV40", 4.9, "MEDIUM"),     # the advisory's
    (ATTACH, "cvssMetricV40", 2.3, "LOW"),
    (FETCH, "cvssMetricV31", 7.3, "HIGH"),
])
def test_the_scores_the_ledger_states(cve: str, metric: str, score: float, band: str) -> None:
    (scored,) = _nvd(cve)["cve"]["metrics"][metric]
    assert (scored["cvssData"]["baseScore"], scored["cvssData"]["baseSeverity"]) == (score, band)


def test_the_tokens_score_is_nvds_and_the_attachment_score_its_only_one() -> None:
    (primary,) = _nvd(TOKENS)["cve"]["metrics"]["cvssMetricV31"]
    assert (primary["source"], primary["type"]) == ("nvd@nist.gov", "Primary")
    assert [k for k in _nvd(ATTACH)["cve"]["metrics"] if k.startswith("cvssMetric")] == ["cvssMetricV40"]


@pytest.mark.parametrize("cve", [TOKENS, ATTACH])
def test_nocodb_records_are_cwe_639(cve: str) -> None:
    assert [d["value"] for w in _nvd(cve)["cve"]["weaknesses"] for d in w["description"]] == ["CWE-639"]


@pytest.mark.parametrize(("cve", "ghsa"), [(TOKENS, TOKENS_GHSA), (ATTACH, ATTACH_GHSA)])
def test_nocodb_records_cite_the_vendor_advisory(cve: str, ghsa: str) -> None:
    assert f"https://github.com/nocodb/nocodb/security/advisories/{ghsa}" in [
        r["url"] for r in _nvd(cve)["cve"]["references"]]


def test_which_package_each_record_names() -> None:
    package_map = nvd_feed.load_package_map()
    assert nvd_feed.record_packages(_nvd(TOKENS), package_map) == []
    assert nvd_feed.record_packages(_nvd(ATTACH), package_map) == []
    assert nvd_feed.record_packages(_nvd(FETCH), package_map) == []
    assert nvd_feed.record_packages(_nvd(K8S), package_map) == [("npm", "mcp-server-kubernetes", "packageURL")]


def test_nvd_held_no_gortex_record() -> None:
    saved = json.loads((NVD_CNA / f"{GORTEX}.json").read_text(encoding="utf-8"))
    assert saved["totalResults"] == 0 and saved["vulnerabilities"] == []


@pytest.mark.parametrize(("ghsa", "cve", "fixed", "severity"), [
    (TOKENS_GHSA, TOKENS, "0.301.3", "MODERATE"),
    (ATTACH_GHSA, ATTACH, "2026.05.1", "LOW"),
])
def test_osv_records(ghsa: str, cve: str, fixed: str, severity: str) -> None:
    record = _osv(ghsa)
    assert record["id"] == ghsa and record["aliases"] == [cve]
    assert record["database_specific"]["severity"] == severity
    (affected,) = record["affected"]
    assert affected["package"] == {"name": "nocodb", "ecosystem": "npm", "purl": "pkg:npm/nocodb"}
    (span,) = affected["ranges"]
    assert span["events"] == [{"introduced": "0"}, {"fixed": fixed}]


# ---- the four new rules ---------------------------------------------------------------------

# rule -> (severity, CVE references, incident references, OWASP MCP, OWASP Agentic, AICM)
META: dict[str, tuple[Severity, list[str], list[str], list[str], list[str], list[str]]] = {
    REBIND_PIN: (Severity.MEDIUM, [], [REBIND_GHSA], ["MCP04:2025", "MCP05:2025"], ["ASI02", "ASI04"],
                 ["I&S-04", "STA-08"]),
    FETCH_PIN: (Severity.HIGH, [FETCH], [], ["MCP05:2025", "MCP04:2025"], ["ASI02", "ASI04"], ["I&S-04", "STA-08"]),
    TOKENS_PIN: (Severity.MEDIUM, [TOKENS], [], ["MCP07:2025", "MCP04:2025"], ["ASI03", "ASI04"],
                 ["IAM-01", "IAM-05", "STA-08"]),
    ATTACH_PIN: (Severity.LOW, [ATTACH], [], ["MCP07:2025", "MCP04:2025"], ["ASI03", "ASI04"],
                 ["IAM-01", "DSP-17", "STA-08"]),
}


@pytest.mark.parametrize("rule_id", NEW_PINS)
def test_rule_metadata(rule_id: str) -> None:
    rule = RULES[rule_id]
    severity, cves, incidents, mcp, agentic, aicm = META[rule_id]
    assert rule.severity is severity
    assert (rule.cve_references, rule.incident_references) == (cves, incidents)
    assert (rule.owasp_mcp_references, rule.owasp_agentic_references) == (mcp, agentic)
    assert rule.aicm_references == aicm
    assert "<" not in rule.title and ">" not in rule.title
    assert rule.limitations.endswith(CAP_ENDING)


@pytest.mark.parametrize(("rule_id", "bound"), [
    (REBIND_PIN, "0.30.1 to 0.45.0"),
    (FETCH_PIN, "below 2026.10.10"),
    (TOKENS_PIN, "0.263.2 to 0.301.2"),
    (ATTACH_PIN, "from 0.263.2 below 2026.05.1"),
])
def test_titles_state_the_bound(rule_id: str, bound: str) -> None:
    assert bound in RULES[rule_id].title


@pytest.mark.parametrize(("rule_id", "texts"), [
    (REBIND_PIN, ("`_validate_url_security`", "`socket.getaddrinfo`", "CWE-367 and CWE-918", "no CVE id",
                  "`_resolve_and_validate_url`", "`_get_pinned`", "`pin_url_to_ip`")),
    (FETCH_PIN, ("CVSS 3.1 7.3", "CWE-918", "`_refuse_private_destination`", "`--allow-private-ips`",
                 "2025.4.7, 2026.6.4, 2026.7.10 and 2026.8.18", "closed unmerged")),
    (TOKENS_PIN, ("CVSS 3.1 6.3", "CWE-639", TOKENS_GHSA, "`regenerateToken`", "0.263.1 has no MCP token service",
                  "`fk_user_id`")),
    (ATTACH_PIN, ("CVSS 4.0 2.3", "CWE-639", ATTACH_GHSA, "`readAttachment`", "`nc_file_references`",
                  "acf647ab", "so no npm release is fixed")),
])
def test_descriptions_state_what_was_read(rule_id: str, texts: tuple[str, ...]) -> None:
    for text in texts:
        assert text in RULES[rule_id].description, text


@pytest.mark.parametrize(("rule_id", "texts"), [
    (REBIND_PIN, ("`latest` was 0.46.2 on 2026-12-09", OLD_TELEGRAM_PIN, TOCTOU_RULE,
                  "OSV holds no record of it", "npm has no package of that name")),
    (FETCH_PIN, ("2026.7.10 and 2026.8.18 have the same unchecked fetch", "`latest` was 2026.12.5 on 2026-12-09",
                 "not whether `--allow-private-ips` is passed", SHAPE_RULE, "npm's `mcp-server-fetch` is a security")),
    (TOKENS_PIN, ("`0.301.3-test-build` tags read as 0.301.3", "the 2026.11.0 build on 2026-12-09", ATTACH_PIN,
                  "`docker.io/nocodb/nocodb`")),
    (ATTACH_PIN, ("2026.05.1-pre.1 reads as 2026.05.1", "follows the advisory and NVD",
                  "every one from 0.263.2 to 0.301.3, the newest, is reported", TOKENS_PIN,
                  "`docker.io/nocodb/nocodb`")),
])
def test_limitations_state_the_bounds(rule_id: str, texts: tuple[str, ...]) -> None:
    for text in texts:
        assert text in RULES[rule_id].limitations, text


def test_neighbouring_rules_name_the_new_ones() -> None:
    assert REBIND_PIN in RULES[OLD_TELEGRAM_PIN].limitations and REBIND_GHSA in RULES[OLD_TELEGRAM_PIN].limitations
    assert FETCH_PIN in RULES[SITE_LOCAL_PIN].limitations
    assert f"also reported by {K8S_PIN}" in RULES[K8S_HIGH_PIN].limitations


def test_the_shape_rule_keeps_the_fetch_record() -> None:
    assert FETCH in RULES[SHAPE_RULE].cve_references
    assert sorted(r for r, rule in RULES.items() if FETCH in rule.cve_references) == sorted([SHAPE_RULE, FETCH_PIN])


def test_no_rule_names_gortex() -> None:
    assert not [r for r, rule in RULES.items() if GORTEX in rule.cve_references or GORTEX in rule.description]


def test_the_rebinding_advisory_is_on_one_rule() -> None:
    assert [r for r, rule in RULES.items() if REBIND_GHSA in rule.incident_references] == [REBIND_PIN]


@pytest.mark.parametrize("rule_id", [r for r in NEW_PINS if r != ATTACH_PIN])
def test_new_pin_rules_are_table_fixes(rule_id: str) -> None:
    """Every new pin but the attachment rule, whose fix no npm release carries."""
    assert rule_id in PIN_TABLE_FIXABLE


def test_the_kubernetes_image_rule_is_still_a_table_fix() -> None:
    """Its npm row raises a pin; the image row adds nothing `aak fix` writes."""
    assert K8S_PIN in PIN_TABLE_FIXABLE


# ---- the pin rows ---------------------------------------------------------------------------


@pytest.mark.parametrize(("rule_id", "row"), [
    (REBIND_PIN, (("fast-mcp-telegram",), (0, 46, 0), (0, 30, 1), "py", True)),
    (FETCH_PIN, (("mcp-server-fetch",), (2026, 10, 10), None, "py", True)),
    (TOKENS_PIN, (("nocodb",), (0, 301, 3), (0, 263, 2), "js", True)),
    (ATTACH_PIN, (("nocodb",), (2026, 5, 1), (0, 263, 2), "js", False)),
])
def test_one_pin_row(rule_id: str, row: tuple[Any, ...]) -> None:
    rows = [(p.names, p.floor, p.introduced, p.ecosystem, p.requires_version)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id == rule_id]
    assert rows == [row]


def test_the_fetch_pin_names_only_the_fetch_package() -> None:
    """The record names mcp-server-everything too: PyPI has no such package and npm's is a
    placeholder, so no row reads it."""
    assert not [p for p in mcp_cve_pins_2026_07._PINS if "mcp-server-everything" in p.names]


@pytest.mark.parametrize(("rule_id", "row"), [
    (TOKENS_PIN, (NOCODB_IMAGE, (0, 301, 3), (0, 263, 2), (TOKENS,), False, None)),
    (ATTACH_PIN, (NOCODB_IMAGE, (2026, 5, 1), (0, 263, 2), (ATTACH,), False, None)),
    (K8S_PIN, (K8S_IMAGE, (3, 9, 0), None, (K8S,), False, None)),
])
def test_one_image_row(rule_id: str, row: tuple[Any, ...]) -> None:
    rows = [(p.image, p.floor, p.introduced, p.cves, p.floating_affected, p.suffix)
            for p in container_image_pins._PINS if p.rule_id == rule_id]
    assert rows == [row]


# ---- GHSA-5572-g2vw-qp6f: fast-mcp-telegram ------------------------------------------------


@pytest.mark.parametrize(("version", "rules"), [
    ("0.29.0", [OLD_TELEGRAM_PIN]),
    ("0.30.0", [OLD_TELEGRAM_PIN]),   # the guard never resolves the name
    ("0.30.1", [REBIND_PIN]),         # resolves it, then the download resolves it again
    ("0.45.0", [REBIND_PIN]),
    ("0.46.0", []),                   # dials the address it approved
    ("0.46.2", []),
])
def test_telegram_versions(tmp_path: Path, version: str, rules: list[str]) -> None:
    root = _write(tmp_path, "requirements.txt", f"fast-mcp-telegram=={version}\n")
    assert _pins(root) == sorted(rules)


def test_an_unversioned_launch_is_left_to_the_older_rule(tmp_path: Path) -> None:
    assert _pins(_mcp(tmp_path, "uvx", "fast-mcp-telegram")) == [OLD_TELEGRAM_PIN]


def test_telegram_fixtures() -> None:
    root = CVES / "ghsa-5572-g2vw-qp6f-fast-mcp-telegram"
    (found,) = [f for f in run_scan(root / "vulnerable").findings if f.rule_id == REBIND_PIN]
    assert (found.file_path, found.line_number, found.severity) == ("requirements.txt", 4, Severity.MEDIUM)
    assert found.evidence == ("fast-mcp-telegram referenced as 'fast-mcp-telegram==0.45.0' — fixed in 0.46.0 "
                              "(affected from 0.30.1); pin the patched release.")
    assert not [f for f in run_scan(root / "negative").findings if f.rule_id.startswith("AAK-MCP-FASTMCPTELEGRAM-")]


def test_the_class_rule_reads_the_two_shapes() -> None:
    """Trimmed copies of 0.45.0's check-then-fetch and 0.46.0's pinned dial, in upstream names."""
    root = CVES / "ghsa-5572-g2vw-qp6f-fast-mcp-telegram"
    (found,) = ssrf_toctou.scan(root / "rebind")[0]
    assert (found.rule_id, found.file_path, found.line_number) == (TOCTOU_RULE, "server.py", 44)
    assert ssrf_toctou.scan(root / "pinned")[0] == []


# ---- CVE-2026-104120: mcp-server-fetch -----------------------------------------------------


@pytest.mark.parametrize(("version", "rules"), [
    ("0.6.2", [FETCH_PIN]),                   # the old line sorts below the date versions
    ("2025.4.7", [FETCH_PIN]),
    ("2026.6.4", [FETCH_PIN]),                # the record's last named release
    ("2026.7.10", [FETCH_PIN]),
    ("2026.8.18", [FETCH_PIN]),               # past the record's range, as unchecked
    ("2026.10.10", [SITE_LOCAL_PIN]),         # the guard, with its IPv6 site-local gap
    ("2026.11.4", [SITE_LOCAL_PIN]),
    ("2026.11.11", []),
    ("2026.12.5", []),
])
def test_fetch_versions(tmp_path: Path, version: str, rules: list[str]) -> None:
    assert _pins(_write(tmp_path, "requirements.txt", f"mcp-server-fetch=={version}\n")) == sorted(rules)


def test_fetch_unversioned_and_guard_off(tmp_path: Path) -> None:
    assert _pins(_mcp(tmp_path / "a", "uvx", "mcp-server-fetch")) == []
    # A fixed release with its guard turned off: the flag is not read.
    assert _pins(_mcp(tmp_path / "b", "uvx", "mcp-server-fetch==2026.11.11", "--allow-private-ips")) == []


def test_fetch_fixtures() -> None:
    root = CVES / "cve-2026-104120-mcp-server-fetch"
    (found,) = [f for f in run_scan(root / "pin-vulnerable").findings if f.rule_id == FETCH_PIN]
    assert (found.file_path, found.line_number, found.severity) == ("requirements.txt", 3, Severity.HIGH)
    assert found.evidence == ("mcp-server-fetch referenced as 'mcp-server-fetch==2026.8.18' — fixed in 2026.10.10; "
                              "pin the patched release.")
    negative = _ours(run_scan(root / "pin-negative").findings)
    assert negative == [SITE_LOCAL_PIN]


# ---- NocoDB ---------------------------------------------------------------------------------


@pytest.mark.parametrize(("version", "rules"), [
    ("0.263.1", []),                          # no MCP server yet
    ("0.263.2", [TOKENS_PIN, ATTACH_PIN]),
    ("0.301.2", [TOKENS_PIN, ATTACH_PIN]),
    ("0.301.3", [ATTACH_PIN]),                # the newest npm release, and no attachment check
    ("~0.263.1", [TOKENS_PIN, ATTACH_PIN]),   # a range that admits 0.263.2
    ("^0.301.0", [TOKENS_PIN, ATTACH_PIN]),
    ("latest", [ATTACH_PIN]),                 # states no version; every release from 0.263.2 is affected
    ("*", [ATTACH_PIN]),
])
def test_nocodb_npm_versions(tmp_path: Path, version: str, rules: list[str]) -> None:
    assert _pins(_package_json(tmp_path, version)) == sorted(rules)


@pytest.mark.parametrize(("tag", "rules"), [
    ("0.263.1", []),
    ("0.263.2", [TOKENS_PIN, ATTACH_PIN]),
    ("0.301.2", [TOKENS_PIN, ATTACH_PIN]),
    ("0.301.3", [ATTACH_PIN]),
    ("0.301.3-test-build", [ATTACH_PIN]),     # reads as 0.301.3
    ("0.301.5", [ATTACH_PIN]),
    ("0.301.5-test.1", [ATTACH_PIN]),
    ("2026.05.0", [ATTACH_PIN]),
    ("2026.05.1-pre.1", []),                  # reads as 2026.05.1; its tag carries the check
    ("2026.05.1", []),                        # the release the advisory and NVD name
    ("2026.05.2", []),
    ("2026.11.0", []),
    ("latest", []),                           # the 2026.11.0 build on 2026-12-09
])
def test_nocodb_image_tags(tmp_path: Path, tag: str, rules: list[str]) -> None:
    assert _image(tmp_path, f"{NOCODB_IMAGE}:{tag}") == sorted(rules)


def test_nocodb_untagged_and_other_registries_are_quiet(tmp_path: Path) -> None:
    assert _image(tmp_path / "a", NOCODB_IMAGE) == []
    assert _image(tmp_path / "b", f"docker.io/{NOCODB_IMAGE}:0.301.2") == []


def test_nocodb_fixtures() -> None:
    tokens, attach = CVES / "cve-2026-28361-nocodb", CVES / "cve-2026-47388-nocodb"
    found = sorted((f.rule_id, f.file_path) for f in run_scan(tokens / "vulnerable").findings
                   if f.rule_id in (TOKENS_PIN, ATTACH_PIN))
    assert found == [(TOKENS_PIN, "docker-compose.yml"), (TOKENS_PIN, "package.json"),
                     (ATTACH_PIN, "docker-compose.yml"), (ATTACH_PIN, "package.json")]
    # 0.301.3 fixes the token check and not the attachment read.
    assert _ours(run_scan(tokens / "negative").findings) == [ATTACH_PIN, ATTACH_PIN]
    assert _ours(run_scan(attach / "vulnerable").findings) == [ATTACH_PIN, ATTACH_PIN]
    assert _ours(run_scan(attach / "negative").findings) == []


def test_nocodb_evidence() -> None:
    findings = run_scan(CVES / "cve-2026-47388-nocodb" / "vulnerable").findings
    assert sorted(f.evidence for f in findings if f.rule_id == ATTACH_PIN) == [
        "`nocodb/nocodb:2026.05.0` in docker-compose.yml: NocoDB from 0.263.2 below 2026.05.1 "
        f"({ATTACH}). Fixed in 2026.05.1.",
        "nocodb referenced as '\"nocodb\": \"0.301.3\"' — fixed in no npm release: 0.301.3, the newest, has no "
        "ownership check; the `nocodb/nocodb` image is fixed from 2026.05.1 (affected from 0.263.2); "
        "pin the patched release."]


def test_aak_fix_raises_only_the_tokens_pin(tmp_path: Path) -> None:
    """0.301.3 fixes the tokens record on npm; no npm release fixes the attachment
    record, so even `--unsafe-fixes` writes no floor for it."""
    from _cli import split_runner

    from agent_audit_kit.cli import cli

    _package_json(tmp_path, "0.301.2")
    result = split_runner().invoke(cli, ["fix", str(tmp_path), "--dry-run", "--unsafe-fixes"])
    assert f"{TOKENS_PIN}: Raised 1 nocodb declaration(s) to 0.301.3\n" in result.output
    assert ATTACH_PIN not in result.output
    assert "2026.5.1" not in result.output


# ---- the advisory feed ----------------------------------------------------------------------


def _cache_osv() -> None:
    """The cached feed `aak update` writes from OSV's two npm records (HOME is per test)."""
    collector = advisory_feed.Collector()
    for ghsa in (TOKENS_GHSA, ATTACH_GHSA):
        collector.add("npm", _osv(ghsa))
    collector.write(now=NOW)


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    """CVE -> the level the feed finding carries for that advisory (one finding names both)."""
    return {cve: level for f in findings if f.rule_id == KNOWN for text, level in advisories(f)
            for cve in evidence_cves(text) if cve in (TOKENS, ATTACH)}


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_2")
def test_the_feed_0_7_2_bundled_held_no_nocodb_record() -> None:
    # Measured on 2026-12-09 against the feed 0.7.2 bundled; the 0.7.3 refresh carries both
    # NocoDB records, so this reads the saved copy of the feed as 0.7.2 shipped it.
    bundled = advisory_feed.BUNDLED_FEED.read_text(encoding="utf-8")
    for text in (TOKENS, ATTACH, TOKENS_GHSA, ATTACH_GHSA, REBIND_GHSA, GORTEX_GHSA, GORTEX):
        assert text not in bundled


@pytest.mark.parametrize(("version", "feed", "rules"), [
    # No MCP server below 0.263.2, but OSV's ranges start at 0: the feed reports both, the
    # attachment record at LOW, GitHub's label for it.
    ("0.263.1", {TOKENS: Severity.MEDIUM, ATTACH: Severity.LOW}, []),
    # From 0.263.2 the feed stands down for both rules: each reports at the feed's level or above.
    # Through 0.7.16 the feed held the attachment record at MEDIUM and kept it beside the LOW rule.
    ("0.301.2", {}, [TOKENS_PIN, ATTACH_PIN]),
    ("0.301.3", {}, [ATTACH_PIN]),
])
def test_the_feed_after_aak_update(tmp_path: Path, version: str, feed: dict[str, Severity],
                                   rules: list[str]) -> None:
    _cache_osv()
    findings = run_scan(_npm_lock(tmp_path, version)).findings
    assert _feed(findings) == feed
    assert _ours(findings) == sorted(rules)
    lines = {(f.file_path, f.line_number) for f in findings if f.rule_id in (KNOWN, TOKENS_PIN, ATTACH_PIN)
             and (f.rule_id != KNOWN or set(evidence_cves(f.evidence)) & {TOKENS, ATTACH})}
    assert lines == {("package-lock.json", 10)}


def test_github_rates_the_attachment_record_low_and_the_feed_reads_it_as_medium() -> None:
    assert _osv(ATTACH_GHSA)["database_specific"]["severity"] == "LOW"
    assert RULES[ATTACH_PIN].severity is Severity.LOW


def test_nvd_names_no_nocodb_package() -> None:
    rows = nvd_feed.load_package_map()
    assert [e for cve in (TOKENS, ATTACH) for e in nvd_feed.record_entries(_nvd(cve), rows, nvd_feed.Tally())] == []


# ---- the Kubernetes image row ---------------------------------------------------------------


@pytest.mark.parametrize(("tag", "rules"), [
    ("0.2.5", [K8S_PIN]),                     # the oldest tag, below the HIGH rule's 0.3.0
    ("1.6.2", [K8S_PIN, K8S_HIGH_PIN]),
    ("2.4.3", [K8S_PIN, K8S_HIGH_PIN]),       # the last `X.Y.Z` tag
    ("v2.4.5", [K8S_PIN, K8S_HIGH_PIN]),
    ("v3.8.0", [K8S_PIN, K8S_HIGH_PIN]),
    ("v3.9.0", [K8S_HIGH_PIN]),
    ("v4.1.9", [K8S_HIGH_PIN]),
    ("v4.2.5", []),
    ("latest", []),                           # the v4.2.5 build on 2026-12-09
])
def test_kubernetes_image_tags(tmp_path: Path, tag: str, rules: list[str]) -> None:
    assert _image(tmp_path, f"{K8S_IMAGE}:{tag}") == sorted(rules)


def test_kubernetes_untagged_and_other_registries_are_quiet(tmp_path: Path) -> None:
    assert _image(tmp_path / "a", K8S_IMAGE) == []
    assert _image(tmp_path / "b", f"docker.io/{K8S_IMAGE}:v3.8.0") == []


def test_kubernetes_docker_run_argument(tmp_path: Path) -> None:
    root = _mcp(tmp_path, "docker", "run", "-i", "--rm", f"{K8S_IMAGE}:3.8.0")
    assert _ours(run_scan(root).findings) == sorted([K8S_PIN, K8S_HIGH_PIN])


def test_kubernetes_fixtures() -> None:
    root = CVES / "cve-2026-61459-mcp-kubernetes-image"
    found = [f for f in run_scan(root / "vulnerable").findings if f.rule_id == K8S_PIN]
    assert [(f.file_path, f.line_number, f.severity, f.evidence) for f in found] == [
        ("docker-compose.yml", 4, Severity.CRITICAL,
         f"`{K8S_IMAGE}:v3.8.0` in docker-compose.yml: mcp-server-kubernetes below 3.9.0 ({K8S}). Fixed in 3.9.0.")]
    assert _ours(run_scan(root / "negative").findings) == [K8S_HIGH_PIN]


def test_kubernetes_limitation_text() -> None:
    limitations = RULES[K8S_PIN].limitations
    for text in ("Since 2026-12-09 it also reports", "and `X.Y.Z` up to 2.4.3", "the v4.2.5 build on 2026-12-09",
                 f"`docker.io/{K8S_IMAGE}` and mirrors under another registry are not matched"):
        assert text in limitations, text
    assert limitations.endswith(CAP_ENDING)


@pytest.mark.parametrize("rule_id", [REBIND_PIN, FETCH_PIN, TOKENS_PIN, ATTACH_PIN, K8S_PIN])
def test_limitation_pairs(rule_id: str) -> None:
    pair = HERE / "fixtures" / "limitations" / rule_id
    assert any(f.rule_id == rule_id for f in run_scan(pair / "positive").findings)
    assert not any(f.rule_id == rule_id for f in run_scan(pair / "blind_spot").findings)


# ---- the disclosure ledger ------------------------------------------------------------------


def test_the_disclosure_ledger_does_not_name_the_server() -> None:
    """It is keyed by MCP Security Index slug, and the index has no entry for fast-mcp-telegram."""
    text = (REPO / "benchmarks" / "disclosure_ledger.json").read_text(encoding="utf-8")
    assert "telegram" not in text.lower() and REBIND_GHSA not in text


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1209_a", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    """NVD's keyword feed and its package source serve the four saved records, and OSV the two
    NocoDB advisories, all over a window wide enough to reach them. No issue is read
    (`owner_repo=None`), so #358 suppresses nothing here: the ledger alone decides."""
    records = [_nvd(cve) for cve in (TOKENS, ATTACH, FETCH, K8S)]
    osv = {ghsa: _osv(ghsa) for ghsa in (TOKENS_GHSA, ATTACH_GHSA)}

    def http(url: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        if url == w.OSV_QUERYBATCH:
            assert payload is not None
            return {"results": [{"vulns": [{"id": ghsa, "modified": record["modified"]}
                                           for ghsa, record in osv.items()
                                           if q["package"] == {"ecosystem": "npm", "name": "nocodb"}]}
                                for q in payload["queries"]]}
        return osv[url.rsplit("/", 1)[1]]

    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        osv_source=lambda suppressed: w.osv_records(
            suppressed, packages=[("npm", "nocodb")], http=http, window_hours=WIDE_WINDOW_HOURS,
            scorer=lambda _cve: None, ghsa_scorer=lambda _ghsa: None, now=NOW),
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}],
            window_hours=WIDE_WINDOW_HOURS, now=NOW),
    )
    return sorted(entry["id"] for entry in found)


def test_the_watcher_reads_nocodb_now() -> None:
    assert ("npm", "nocodb") in _watcher().pinned_packages()


def test_the_watcher_tracks_every_id() -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert {*ISSUES, TOKENS_GHSA, ATTACH_GHSA, GORTEX_GHSA, FETCH, K8S} <= w._already_tracked()


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_nocodbs_two(tmp_path: Path) -> None:
    """Not vacuous: on the ledger with this section cut out, the dry run files both NocoDB
    records; the two older records stay suppressed by their earlier rows."""
    text = LEDGER.read_text(encoding="utf-8")
    start = _HEADING.search(text)
    assert start
    end = text.index("\n## ", start.start() + 1)
    (tmp_path / "ledger.md").write_text(text[:start.start()] + text[end:], encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted([TOKENS, ATTACH])


@pytest.mark.parametrize("cve", [TOKENS, ATTACH])
def test_the_nocodb_texts_pass_the_relevance_filter(cve: str) -> None:
    assert _watcher().is_relevant(_text(cve))


# ---- the ledger -----------------------------------------------------------------------------

_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-09 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records the watcher has not filed "
                      r"and one it filed as #358, NocoDB's two MCP records")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-09 group a section is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith(("| CVE-", "| GHSA-"))]


@pytest.mark.parametrize(("record", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(record: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {record} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    if record == GORTEX:
        assert "**Out of scope**, non-pinnable" in rows[0]
    else:
        assert "**New pin** `" in rows[0] and "out of scope" not in rows[0].lower()


def test_the_correction_row() -> None:
    (row,) = [line for line in _ledger_section_rows() if line.startswith(f"| {FETCH} ")]
    assert row.startswith(f"| {FETCH} | 7.3 | `mcp-server-fetch` (PyPI) | **Correction** to the 2026-10-03 row: `{FETCH_PIN}`")
    assert row.rstrip().endswith("| #851 |") and "out of scope" not in row.lower()


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted([*ISSUES, FETCH])


@pytest.mark.parametrize(("record", "score"), [
    (REBIND_GHSA, "n/a"), (TOKENS, "6.3"), (ATTACH, "2.3 (4.0)"), (GORTEX, "5.5"), (FETCH, "7.3")])
def test_the_scores_in_the_rows(record: str, score: str) -> None:
    (row,) = [line for line in _ledger_section_rows() if line.startswith(f"| {record} ")]
    assert row.startswith(f"| {record} | {score} | ")


def test_the_headings() -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {REBIND_GHSA} (not filed): new pin 2026-12-09",
        f"### {TOKENS} (not filed) and {ATTACH} (#358): new pins 2026-12-09",
        f"### {GORTEX} (not filed): out of scope",
        f"### {FETCH} (#851): mcp-server-fetch gets its pin",
        "### mcp-server-kubernetes's image row for its CRITICAL rule (no new record)",
    ]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue.
    The others are ledgered already: CVE-2026-55096, CVE-2026-134492 and CVE-2026-134817 inside
    the neighbouring rules' names and text, CVE-2026-61459 inside the CRITICAL Kubernetes rule's."""
    named = set(_IDS.findall(_ledger_section()))
    assert named == {*ISSUES, FETCH, TOKENS_GHSA, ATTACH_GHSA, GORTEX_GHSA, K8S,
                     "CVE-2026-55096", "CVE-2026-134492", "CVE-2026-134817"}


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_ledger_section().split())
    for text in ("published 19 Oct, rated medium with no score", "`AAK-SSRF-TOCTOU-001` fires on 0.30.1's and "
                 "0.45.0's `file_handling.py`", "benchmarks/disclosure_ledger.json is unchanged",
                 "0.263.2 (16 May 2025) brings it", "the repository's `2026.05.1` tag does not",
                 "`latest` was the 2026.11.0 build (26 Nov) on 2026-12-09", "`aak fix` offers no fix for it",
                 "keeps a MEDIUM finding beside the LOW rule on every npm line", "PyPI and npm have no `gortex` (both answer 404)",
                 "That pull request was closed unmerged", "0.2.5, the oldest tag, got none",
                 "`latest` was the v4.2.5 build (7 Dec) on 2026-12-09"):
        assert text in section, text


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-09 (LABEL): 3 records the watcher has not filed and one it filed as #358, NocoDB's two MCP "
        "records and a fast-mcp-telegram advisory pinned, Gortex out of scope, a pin for an older "
        "mcp-server-fetch record and an image row for a CRITICAL Kubernetes rule, 4 new rules")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {*NEW_PINS, SHAPE_RULE}


_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    """Every section above it is dated 2026-12-09 or later: a later batch may sit above it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    above = [m.group(1) for m in _DATED.finditer(text) if m.start() < match.start()]
    assert all(day >= "2026-12-09" for day in above)
    first_older = next(m for m in _DATED.finditer(text) if m.group(1) < "2026-12-09")
    assert match.start() < first_older.start()
    sqlite = text.index("\n## 2026-12-09 (v0.7.2): 1 record the watcher has not filed, isaacgounton's")
    assert match.start() < sqlite


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1209_a", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_section() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in (TOKENS, ATTACH):
        assert shipped[cve][0].isoformat() == "2026-12-09" and cve not in out_of_scope
    # The correction keeps the record's first date.
    assert shipped[FETCH][0].isoformat() == "2026-10-03"
    assert GORTEX in out_of_scope and GORTEX not in shipped


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in (TOKENS, ATTACH, FETCH):
        assert published[cve] == _nvd(cve)["cve"]["published"]


def test_the_changelog_lines_sit_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.2]")
    for rule_id in (*NEW_PINS, K8S_PIN):
        assert unreleased < text.index(rule_id) < released, rule_id


def test_aak_fix_offers_no_npm_floor_for_47388(tmp_path: Path) -> None:
    """No npm release fixes CVE-2026-47388 (the fix shipped only in the 2026.05.1
    image), so `aak fix` must not write `nocodb >=2026.5.1`, which npm cannot
    resolve: the rule stays out of the pin-table raise. The 28361 rule, whose floor
    0.301.3 is on npm, stays fixable."""
    from agent_audit_kit.autofix.dependency_pins import TABLE_RULES

    assert "AAK-MCP-NOCODB-CVE-2026-47388-001" not in PIN_TABLE_FIXABLE
    assert "AAK-MCP-NOCODB-CVE-2026-47388-001" not in TABLE_RULES
    assert RULES["AAK-MCP-NOCODB-CVE-2026-47388-001"].auto_fixable is False
    assert "AAK-MCP-NOCODB-CVE-2026-28361-001" in PIN_TABLE_FIXABLE
    rows = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == "AAK-MCP-NOCODB-CVE-2026-47388-001"]
    assert rows and all(p.no_release for p in rows)

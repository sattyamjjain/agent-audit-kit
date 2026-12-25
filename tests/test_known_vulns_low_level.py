"""AAK-KNOWN-VULN-001, -002 and -003 report an advisory its source rates LOW at LOW.

The advisory feed's file has no LOW level: a CVSS 3.x score below 4.0 and GitHub's LOW
label both come back MEDIUM (`advisory_feed.bucket`, `_GITHUB_LABELS`), and through
0.7.16 the finding took that MEDIUM. On 16 MCP server repositories scanned on 25 Dec 2026
advisories GitHub rates LOW were reported as MEDIUM. `Advisory.level` now reads the score,
or the label the entry keeps as `rated`, and reports such an advisory at LOW. A finding
that cannot say which release runs (-003's launch that may fetch the fix, -002's launch
whose version could not be read) stays MEDIUM, and is LOW for a LOW advisory: never above
the advisory's own level.

Every record here is made up, in OSV's or NVD's shape, for made-up package names, except at
the end: three pins whose text says the feed now stands down beside them, NocoDB's record
in OSV's shape and LangChain Redis's and mcp-server-fetch's from the shipped feed.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.scanners import known_vulns, known_vulns_launch

RULE, RULE_LAUNCH, RULE_RUN = known_vulns.RULE, known_vulns.RULE_LAUNCH, known_vulns_launch.RULE
NAME = "demo-low-lib"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
LOW_SCORE_VECTOR = "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"  # 2.6
MEDIUM_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"  # 5.3


def _record(ident: str, fixed: str | None = "1.2.0", vector: str | None = None,
            label: str | None = None) -> dict[str, Any]:
    events: list[dict[str, str]] = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    record: dict[str, Any] = {
        "id": ident, "aliases": [], "modified": "2026-12-20T00:00:00Z",
        "affected": [{"package": {"ecosystem": "PyPI", "name": NAME},
                      "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}
    if vector:
        record["severity"] = [{"type": "CVSS_V3", "score": vector}]
    if label:
        record["database_specific"] = {"severity": label}
    return record


def _cache(*records: dict[str, Any]) -> None:
    """The cached feed `aak update` writes, holding these records (HOME is per test)."""
    collector = advisory_feed.Collector()
    for record in records:
        collector.add("PyPI", record)
    collector.write(now=NOW)


def _requirements(root: Path, version: str) -> Path:
    (root / "requirements.txt").write_text(f"{NAME}=={version}\n", encoding="utf-8")
    return root


@pytest.mark.parametrize(("record", "severity"), [
    (_record("GHSA-demo-lowc-0001", vector=LOW_SCORE_VECTOR), Severity.LOW),
    (_record("GHSA-demo-lowg-0002", label="LOW"), Severity.LOW),
    (_record("GHSA-demo-modg-0003", label="MODERATE"), Severity.MEDIUM),
    (_record("GHSA-demo-medc-0004", vector=MEDIUM_VECTOR), Severity.MEDIUM),
    (_record("GHSA-demo-none-0005"), Severity.MEDIUM),
], ids=["cvss-2.6", "github-low", "github-moderate", "cvss-5.3", "unscored"])
def test_a_pinned_release_takes_the_level_its_source_rates(tmp_path: Path, record: dict[str, Any],
                                                          severity: Severity) -> None:
    _cache(record)
    findings = [f for f in run_scan(project_root=_requirements(tmp_path, "1.1.0")).findings if f.rule_id == RULE]
    assert [f.severity for f in findings] == [severity]
    assert record["id"] in findings[0].evidence


def test_the_feed_file_still_holds_the_low_advisory_at_medium(tmp_path: Path) -> None:
    """The level is read at scan time, so a feed written by any release reads the same."""
    _cache(_record("GHSA-demo-lowg-0002", label="LOW"))
    (entry,) = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))["entries"]
    assert (entry["severity"], entry["rated"]) == ("MEDIUM", "LOW")


def test_a_label_scored_entry_written_before_rated_stays_medium(tmp_path: Path) -> None:
    """A feed cached by 0.7.10 or earlier kept no label, so it cannot tell LOW from MODERATE."""
    _cache(_record("GHSA-demo-lowg-0002", label="LOW"))
    path = advisory_feed.cache_path()
    data = json.loads(path.read_text(encoding="utf-8"))
    for entry in data["entries"]:
        entry.pop("rated")
    path.write_text(json.dumps(data), encoding="utf-8")
    (finding,) = [f for f in run_scan(project_root=_requirements(tmp_path, "1.1.0")).findings if f.rule_id == RULE]
    assert finding.severity is Severity.MEDIUM and "GitHub rates it MODERATE or LOW" in finding.evidence


# ---- AAK-KNOWN-VULN-003: a launch that may fetch the fix is MEDIUM, never above the advisory --------


def _uvx(root: Path) -> Path:
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": {"demo": {"command": "uvx", "args": [NAME]}}}),
                                    encoding="utf-8")
    return root


@pytest.mark.parametrize(("record", "severity"), [
    (_record("GHSA-demo-lowc-0001", vector=LOW_SCORE_VECTOR), Severity.LOW),
    (_record("GHSA-demo-lowg-0002", label="LOW"), Severity.LOW),
    (_record("GHSA-demo-medc-0004", vector=MEDIUM_VECTOR), Severity.MEDIUM),
    (_record("GHSA-demo-high-0006", vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"), Severity.MEDIUM),
], ids=["cvss-2.6", "github-low", "cvss-5.3", "cvss-8.1"])
def test_an_unpinned_launch_with_a_fix_is_medium_or_its_low(tmp_path: Path, record: dict[str, Any],
                                                            severity: Severity) -> None:
    _cache(record)
    findings, _ = known_vulns.scan(_uvx(tmp_path))
    assert [(f.rule_id, f.severity) for f in findings] == [(RULE_LAUNCH, severity)]


def test_an_unpinned_launch_with_no_fix_takes_a_low_advisory_s_low(tmp_path: Path) -> None:
    _cache(_record("GHSA-demo-lowg-0002", fixed=None, label="LOW"))
    findings, _ = known_vulns.scan(_uvx(tmp_path))
    assert [(f.rule_id, f.severity) for f in findings] == [(RULE_LAUNCH, Severity.LOW)]


# ---- AAK-KNOWN-VULN-002: a launch whose version could not be read -----------------------------------


def _launch_entry(score: float, severity: str) -> dict[str, Any]:
    return {"id": "CVE-2026-990301", "aliases": [], "ecosystem": "launch", "name": "example/low-agent",
            "ranges": [{"introduced": "0", "fixed": "1.2.3"}], "versions": [], "fixed": ["1.2.3"],
            "severity": severity, "score": score, "scored_by": "nvd-cvss3", "modified": "t",
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-990301", "source": "nvd", "cna": "test",
            "mapped_by": "map", "repo": "github.com/example/low-agent",
            "match": {"commands": [], "go_modules": [], "images": ["example/low-agent"]}}


@pytest.mark.parametrize(("score", "stored", "tag", "severity"), [
    (3.1, "MEDIUM", "1.2.2", Severity.LOW),       # in the range: the record's LOW
    (3.1, "MEDIUM", "latest", Severity.LOW),      # no release to read: MEDIUM, but not above LOW
    (7.5, "HIGH", "1.2.2", Severity.HIGH),
    (7.5, "HIGH", "latest", Severity.MEDIUM),
], ids=["low-in-range", "low-unread", "high-in-range", "high-unread"])
def test_a_launch_takes_the_record_s_level_and_an_unread_one_at_most_medium(
        tmp_path: Path, score: float, stored: str, tag: str, severity: Severity) -> None:
    path = advisory_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"generated_at": "t", "source": "test", "entries": [], "nvd": [],
                                "launch": [_launch_entry(score, stored)]}), encoding="utf-8")
    (tmp_path / "compose.yaml").write_text(f"services:\n  a:\n    image: example/low-agent:{tag}\n",
                                           encoding="utf-8")
    findings, _ = known_vulns_launch.scan(tmp_path)
    assert [(f.rule_id, f.severity) for f in findings] == [(RULE_RUN, severity)]


# ---- the stand-down: a LOW pin and a feed finding rated LOW by label -----------------------------

NOCODB_PIN_RULE = "AAK-MCP-NOCODB-CVE-2026-47388-001"


def _nocodb(label: str) -> dict[str, Any]:
    """OSV's shape of GitHub's record for CVE-2026-47388, which GitHub labels LOW."""
    return {"id": "GHSA-xxpj-q764-9r6q", "aliases": ["CVE-2026-47388"], "modified": "2026-12-20T00:00:00Z",
            "database_specific": {"severity": label},
            "affected": [{"package": {"ecosystem": "npm", "name": "nocodb"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2026.05.1"}]}]}]}


@pytest.mark.parametrize(("label", "feed"), [("LOW", []), ("MODERATE", [Severity.MEDIUM])])
def test_a_low_pin_stands_down_the_feed_finding_github_labels_low(tmp_path: Path, label: str,
                                                                 feed: list[Severity]) -> None:
    """Through 0.7.16 the feed finding stood beside the LOW pin at MEDIUM, a label counting as
    no score; a MODERATE label still keeps it there."""
    collector = advisory_feed.Collector()
    collector.add("npm", _nocodb(label))
    collector.write(now=NOW)
    (tmp_path / "package.json").write_text(json.dumps({"name": "app", "dependencies": {"nocodb": "0.263.2"}}),
                                           encoding="utf-8")
    findings = run_scan(project_root=tmp_path).findings
    assert [f.severity for f in findings if f.rule_id == NOCODB_PIN_RULE] == [Severity.LOW]
    assert [f.severity for f in findings if f.rule_id == RULE] == feed


@pytest.mark.shipped_feeds
@pytest.mark.parametrize(("name", "text", "pin", "cve"), [
    ("package.json", json.dumps({"name": "app", "dependencies": {"@langchain/redis": "1.1.0"}}),
     "AAK-MCP-LANGCHAIN-REDIS-CVE-2026-105799-001", "CVE-2026-105799"),     # GitHub labels it LOW
    ("requirements.txt", "mcp-server-fetch==2026.11.4\n",
     "AAK-MCP-SERVERFETCH-CVE-2026-134492-001", "CVE-2026-134492"),         # NVD labels it LOW
])
def test_the_shipped_feed_stands_down_for_the_low_pins_its_label_rates(tmp_path: Path, name: str, text: str,
                                                                       pin: str, cve: str) -> None:
    (tmp_path / name).write_text(text, encoding="utf-8")
    raw = [f.severity for f in known_vulns.scan(tmp_path)[0] if cve in known_vulns.evidence_cves(f.evidence)]
    assert raw == [Severity.LOW]
    findings = run_scan(project_root=tmp_path).findings
    assert [f.severity for f in findings if f.rule_id == pin] == [Severity.LOW]
    assert not [f for f in findings if f.rule_id == RULE and cve in known_vulns.evidence_cves(f.evidence)]


@pytest.mark.shipped_feeds
@pytest.mark.parametrize("version", ["1.1.1", "1.2.0"])
def test_a_fixed_langchain_redis_release_stays_quiet(tmp_path: Path, version: str) -> None:
    """From the fix, 1.1.1, neither the pin nor the feed reports the flaw."""
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "app", "dependencies": {"@langchain/redis": version}}), encoding="utf-8")
    findings = run_scan(project_root=tmp_path).findings
    assert "AAK-MCP-LANGCHAIN-REDIS-CVE-2026-105799-001" not in {f.rule_id for f in findings}
    assert not [f for f in findings if "CVE-2026-105799" in known_vulns.evidence_cves(f.evidence)]

"""AAK-KNOWN-VULN-001 and -003: one finding per release and place, naming every advisory.

Through 0.7.16 the rules filed one finding per file, package and advisory. On 16 MCP
server repositories scanned on 25 Dec 2026 one uv.lock entry gave 21 findings and the
entry beside it 20 more, all for one dependency, and a pnpm-lock.yaml entry gave eight,
each a full block in the console. A finding now stands for one release in one place
(a lockfile entry, a declaration, an installed dist-info, a launch), names every
advisory that lists it, carries the highest severity among them, and ends with the
lowest release that fixes them all, or says that none does and why.

The stand-down against version pins stays per advisory: an advisory a pin reports
leaves the finding (`known_vulns.FeedGroup.without`), which is written again from the
rest, so a pinned advisory is reported once and never lifts the feed finding's level.

Every record here is made up, in OSV's shape, for the made-up PyPI package
`demo-agent-lib`; the KEV row is a test row.
"""

from __future__ import annotations

import dataclasses
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed
from agent_audit_kit.engine import _drop_known_vulns_a_rule_reports, run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.output.sarif import format_results as sarif_results
from agent_audit_kit.scanners import known_vulns
from agent_audit_kit.scanners._helpers import make_finding

RULE, RULE_LAUNCH = known_vulns.RULE, known_vulns.RULE_LAUNCH
NAME = "demo-agent-lib"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
CRITICAL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
HIGH_VECTOR = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 8.1
LOW_SCORE_VECTOR = "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"  # 2.6
#: The pins the stand-down tests put beside the feed finding: HIGH and LOW, each naming one CVE.
HIGH_PIN_RULE, HIGH_PIN_CVE = "AAK-MCP-LITELLM-CVE-2026-59822-001", "CVE-2026-59822"
LOW_PIN_RULE, LOW_PIN_CVE = "AAK-MCP-CONCORD-CVE-2026-154435-001", "CVE-2026-154435"


def _record(ident: str, events: list[dict[str, str]], vector: str | None = None, label: str | None = None,
            aliases: tuple[str, ...] = ()) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": ident, "aliases": list(aliases), "modified": "2026-12-20T00:00:00Z",
        "affected": [{"package": {"ecosystem": "PyPI", "name": NAME},
                      "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}
    if vector:
        record["severity"] = [{"type": "CVSS_V3", "score": vector}]
    if label:
        record["database_specific"] = {"severity": label}
    return record


def _below(fixed: str, start: str = "0") -> list[dict[str, str]]:
    return [{"introduced": start}, {"fixed": fixed}]


#: Two advisories that list 1.1.0, and one that lists the higher fix, 1.3.0, fixed in 1.3.2.
CRIT = _record("GHSA-demo-crit-0001", _below("1.2.0"), CRITICAL_VECTOR, aliases=("CVE-2026-990201",))
MOD = _record("GHSA-demo-mode-0002", _below("1.3.0"), label="MODERATE")
NEXT = _record("GHSA-demo-next-0003", _below("1.3.2", "1.3.0"), HIGH_VECTOR)


def _cache(*records: dict[str, Any]) -> None:
    """The cached feed `aak update` writes, holding these records (HOME is per test)."""
    collector = advisory_feed.Collector()
    for record in records:
        collector.add("PyPI", record)
    collector.write(now=NOW)


def _kev(cve: str) -> None:
    advisory_feed.write_kev({"catalogVersion": "2026.12.24", "dateReleased": "2026-12-24T00:00:00Z",
                             "read_at": "2026-12-25T12:00:00Z", "source": advisory_feed.KEV_URL, "count": 1,
                             "vulnerabilities": [{"cveID": cve, "vendorProject": "Test", "product": "Test",
                                                  "dateAdded": "2026-12-22", "dueDate": "2027-01-12",
                                                  "knownRansomwareCampaignUse": "Unknown", "ghsa": []}]})


def _uv_lock(root: Path, *versions: str) -> Path:
    blocks = "".join(f'[[package]]\nname = "{NAME}"\nversion = "{version}"\n'
                     'source = { registry = "https://pypi.org/simple" }\n\n' for version in versions)
    (root / "uv.lock").write_text("version = 1\n\n" + blocks, encoding="utf-8")
    return root


def _ids(finding: Finding) -> list[str]:
    group = known_vulns.feed_group(finding)
    assert group is not None, "a finding this module builds carries its advisories"
    return [part.advisory.id for part in group.parts]


# ---- one finding per release ---------------------------------------------------------------------


def test_one_locked_release_is_one_finding_naming_every_advisory(tmp_path: Path) -> None:
    _cache(CRIT, MOD, NEXT)
    (finding,) = known_vulns.scan(_uv_lock(tmp_path, "1.1.0"))[0]
    assert finding.severity is Severity.CRITICAL and finding.line_number == 4
    assert _ids(finding) == ["GHSA-demo-crit-0001", "GHSA-demo-mode-0002"]  # highest level first
    assert finding.evidence.startswith(
        f"uv.lock resolves {NAME} 1.1.0, which 2 advisories list as affected: GHSA-demo-crit-0001 "
        "(CVE-2026-990201, CVSS 3.x 9.8), fixed in 1.2.0; GHSA-demo-mode-0002 (GitHub rates it MODERATE), "
        "fixed in 1.3.0. 1.3.2 is ")
    # 1.3.0, the higher fix, is listed by GHSA-demo-next-0003; its fix is the release to take.
    assert "1.3.2 is the lowest release at or above all 2 fixes that no advisory lists." in finding.evidence
    assert finding.evidence.endswith(f"Feed: the cached copy generated {NOW.strftime('%Y-%m-%dT%H:%M:%SZ')}.")


def test_a_single_advisory_keeps_its_own_wording(tmp_path: Path) -> None:
    _cache(CRIT)
    (finding,) = known_vulns.scan(_uv_lock(tmp_path, "1.1.0"))[0]
    assert finding.evidence.startswith(
        f"uv.lock resolves {NAME} 1.1.0, which GHSA-demo-crit-0001 (CVE-2026-990201, CVSS 3.x 9.8) lists as "
        "affected; it is fixed in 1.2.0 (https://osv.dev/vulnerability/GHSA-demo-crit-0001). Feed: the cached copy")
    assert "advisories list" not in finding.evidence


def test_each_affected_release_of_a_lockfile_is_a_finding_at_its_entry(tmp_path: Path) -> None:
    _cache(CRIT, MOD, NEXT)
    findings = known_vulns.scan(_uv_lock(tmp_path, "1.1.0", "1.3.0", "1.3.2"))[0]
    assert [(f.line_number, f.severity, _ids(f)) for f in findings] == [
        (4, Severity.CRITICAL, ["GHSA-demo-crit-0001", "GHSA-demo-mode-0002"]),
        (9, Severity.HIGH, ["GHSA-demo-next-0003"]),
    ]


def test_a_kev_listed_advisory_makes_the_finding_critical_and_is_marked(tmp_path: Path) -> None:
    """The KEV-listed advisory scores MODERATE on its own; CISA's listing makes it, and so
    the finding, CRITICAL, and only its entry names CISA's dates."""
    kev_listed = _record("GHSA-demo-kev0-0004", _below("1.2.0"), label="MODERATE", aliases=("CVE-2026-990204",))
    high = _record("GHSA-demo-high-0005", _below("1.2.0"), HIGH_VECTOR)
    _cache(kev_listed, high)
    _kev("CVE-2026-990204")
    (finding,) = known_vulns.scan(_uv_lock(tmp_path, "1.1.0"))[0]
    assert finding.severity is Severity.CRITICAL
    group = known_vulns.feed_group(finding)
    assert group is not None
    assert [(part.advisory.id, part.level) for part in group.parts] == [
        ("GHSA-demo-kev0-0004", "CRITICAL"), ("GHSA-demo-high-0005", "HIGH")]
    assert finding.evidence.count("CISA KEV, added 2026-12-22, due 2027-01-12") == 1
    assert "CISA KEV" in group.parts[0].text and "CISA KEV" not in group.parts[1].text


def test_no_single_release_when_an_advisory_names_no_fix(tmp_path: Path) -> None:
    unfixed = _record("GHSA-demo-open-0006", [{"introduced": "0"}], label="HIGH")
    _cache(CRIT, MOD, unfixed)
    (finding,) = known_vulns.scan(_uv_lock(tmp_path, "1.1.0"))[0]
    assert finding.severity is Severity.CRITICAL
    assert "GHSA-demo-open-0006 (GitHub rates it HIGH), no fixed release listed" in finding.evidence
    assert "No single release fixes all 3: GHSA-demo-open-0006 lists no fixed release." in finding.evidence


def test_no_single_release_when_the_fixes_lead_to_a_release_listed_with_no_fix(tmp_path: Path) -> None:
    later = _record("GHSA-demo-late-0007", [{"introduced": "1.3.0"}], label="HIGH")
    _cache(CRIT, MOD, later)
    (finding,) = known_vulns.scan(_uv_lock(tmp_path, "1.1.0"))[0]
    assert ("No single release fixes all 2: GHSA-demo-late-0007 lists 1.3.0, at or above all their fixes, and "
            "no fixed release above it.") in finding.evidence


def _chain(links: int) -> list[dict[str, Any]]:
    """Two advisories fixed in 1.5.0 and 2.0.0, then `links` advisories each listing the
    last fix. The walk starts at the higher fix: from 1.5.0 it would spend a step
    reaching 2.0.0, and the longest chain the bound allows would come out one short."""
    records = [_record("GHSA-demo-base-000a", _below("2.0.0"), label="HIGH"),
               _record("GHSA-demo-base-000b", _below("1.5.0"), label="MODERATE")]
    records += [_record(f"GHSA-demo-link-{k:04d}", _below(f"2.{k}.0", "2.0.0" if k == 1 else f"2.{k - 1}.0"),
                        label="MODERATE") for k in range(1, links + 1)]
    return records


@pytest.mark.parametrize("links, found", [(0, "2.0.0"), (7, "2.7.0"), (8, None)])
def test_the_release_that_fixes_them_all_is_looked_for_in_at_most_8_steps(
        tmp_path: Path, links: int, found: str | None) -> None:
    """The bound in the rule's limitations, at its edge: each step reads the feed once
    for the release reached, as `aak fix` does (`_MAX_FIX_HOPS`)."""
    assert known_vulns._MAX_FIX_HOPS == 8
    _cache(*_chain(links))
    (finding,) = known_vulns.scan(_uv_lock(tmp_path, "1.0.0"))[0]
    if found:
        assert f"{found} is the lowest release at or above all 2 fixes that no advisory lists." in finding.evidence
    else:
        assert ("No release at or above all 2 fixes that no advisory lists was found in 8 steps from them."
                in finding.evidence)


# ---- the other places a release is read ----------------------------------------------------------


def test_a_pinned_declaration_is_one_finding(tmp_path: Path) -> None:
    _cache(CRIT, MOD, NEXT)
    (tmp_path / "requirements.txt").write_text(f"{NAME}==1.1.0\n", encoding="utf-8")
    (finding,) = known_vulns.scan(tmp_path)[0]
    assert finding.severity is Severity.CRITICAL and _ids(finding) == ["GHSA-demo-crit-0001", "GHSA-demo-mode-0002"]
    assert finding.evidence.startswith(f"`{NAME}==1.1.0` in requirements.txt installs {NAME} 1.1.0, which 2 "
                                       "advisories list as affected: ")


def test_a_range_every_release_of_which_two_advisories_list_is_one_finding(tmp_path: Path) -> None:
    _cache(CRIT, MOD, NEXT)
    (tmp_path / "requirements.txt").write_text(f"{NAME}<1.1.5\n", encoding="utf-8")
    (finding,) = known_vulns.scan(tmp_path)[0]
    assert finding.severity is Severity.CRITICAL
    assert finding.evidence.startswith(f"every release `{NAME}<1.1.5` in requirements.txt admits is one that each "
                                       "of 2 advisories lists as affected: GHSA-demo-crit-0001 (")
    assert "1.3.2 is the lowest release at or above all 2 fixes that no advisory lists." in finding.evidence


def test_an_installed_dist_info_is_one_finding(tmp_path: Path) -> None:
    _cache(CRIT, MOD)
    dist = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages" / "demo_agent_lib-1.1.0.dist-info"
    dist.mkdir(parents=True)
    (dist / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {NAME}\nVersion: 1.1.0\n", encoding="utf-8")
    (finding,) = known_vulns.scan(tmp_path)[0]
    assert finding.line_number == 3 and _ids(finding) == ["GHSA-demo-crit-0001", "GHSA-demo-mode-0002"]


def test_an_unpinned_launch_is_one_finding_and_stands_the_unpinned_rules_down(tmp_path: Path) -> None:
    unfixed = _record("GHSA-demo-open-0006", [{"introduced": "0"}], label="HIGH")
    _cache(MOD, unfixed)
    (tmp_path / ".mcp.json").write_text(json.dumps(
        {"mcpServers": {"demo": {"command": "uvx", "args": [NAME]}}}, indent=2), encoding="utf-8")
    findings = run_scan(tmp_path).findings
    (launch,) = [f for f in findings if f.rule_id == RULE_LAUNCH]
    group = known_vulns.feed_group(launch)
    assert group is not None
    # An advisory with no end lists the newest release too, so it counts at its own level;
    # one that names a fix counts at MEDIUM, since the launcher may fetch the fixed release.
    assert [(part.advisory.id, part.level) for part in group.parts] == [
        ("GHSA-demo-open-0006", "HIGH"), ("GHSA-demo-mode-0002", "MEDIUM")]
    assert launch.severity is Severity.HIGH
    assert launch.evidence.startswith(f"Server 'demo' arg: {NAME} is launched by `uvx {NAME}` in .mcp.json")
    assert "2 advisories list releases of demo-agent-lib as affected" in launch.evidence
    assert "GHSA-demo-open-0006 names no fixed release" in launch.evidence
    assert not [f for f in findings if f.rule_id in ("AAK-SUPPLY-001", "AAK-MCP-007")]


# ---- the stand-down against version pins, advisory by advisory -----------------------------------


def _grouped(tmp_path: Path, *records: dict[str, Any]) -> Finding:
    _cache(*records)
    (finding,) = known_vulns.scan(_uv_lock(tmp_path, "1.1.0"))[0]
    return finding


def _pin(rule: str, line: int = 4) -> Finding:
    return make_finding(rule, "uv.lock", "a version pin on this entry", line)


PINNED_HIGH = _record("GHSA-demo-pinh-0008", _below("1.2.0"), HIGH_VECTOR, aliases=(HIGH_PIN_CVE,))
PINNED_CRITICAL = _record("GHSA-demo-pinc-0009", _below("1.2.0"), CRITICAL_VECTOR, aliases=(HIGH_PIN_CVE,))
LOW_SCORE = _record("GHSA-demo-lows-0010", _below("1.2.0"), LOW_SCORE_VECTOR, aliases=(LOW_PIN_CVE,))


def test_a_pinned_advisory_leaves_the_finding_which_keeps_the_rest(tmp_path: Path) -> None:
    feed = _grouped(tmp_path, PINNED_HIGH, MOD)
    assert feed.severity is Severity.HIGH
    pin = _pin(HIGH_PIN_RULE)
    left = _drop_known_vulns_a_rule_reports([pin, feed])
    assert pin in left
    (narrowed,) = [f for f in left if f.rule_id == RULE]
    assert narrowed.severity is Severity.MEDIUM and _ids(narrowed) == ["GHSA-demo-mode-0002"]
    assert HIGH_PIN_CVE not in narrowed.evidence
    assert narrowed.evidence.startswith(f"uv.lock resolves {NAME} 1.1.0, which GHSA-demo-mode-0002 (GitHub rates it "
                                        "MODERATE) lists as affected; it is fixed in 1.3.0 (https://osv.dev/")


def test_a_finding_every_advisory_of_which_is_pinned_is_dropped(tmp_path: Path) -> None:
    feed = _grouped(tmp_path, PINNED_HIGH, LOW_SCORE)
    pins = [_pin(HIGH_PIN_RULE), _pin(LOW_PIN_RULE)]
    assert [f.rule_id for f in _drop_known_vulns_a_rule_reports([*pins, feed])] == [HIGH_PIN_RULE, LOW_PIN_RULE]


def test_a_low_pin_takes_only_the_advisory_scored_below_4(tmp_path: Path) -> None:
    """The 18 Dec 2026 ruling, per advisory: GHSA-demo-lows-0010 scores 2.6, so its MEDIUM
    counts as LOW and the LOW pin stands it down; the HIGH advisory beside it stays."""
    feed = _grouped(tmp_path, PINNED_HIGH, LOW_SCORE)
    left = _drop_known_vulns_a_rule_reports([_pin(LOW_PIN_RULE), feed])
    (narrowed,) = [f for f in left if f.rule_id == RULE]
    assert narrowed.severity is Severity.HIGH and _ids(narrowed) == ["GHSA-demo-pinh-0008"]


@pytest.mark.parametrize("why, pin_line, records", [
    ("the pin is on another line", 9, (PINNED_HIGH, MOD)),
    ("the pin is below the advisory's level", 4, (PINNED_CRITICAL, MOD)),
])
def test_the_finding_stays_whole(tmp_path: Path, why: str, pin_line: int, records: tuple[dict[str, Any], ...]) -> None:
    feed = _grouped(tmp_path, *records)
    left = _drop_known_vulns_a_rule_reports([_pin(HIGH_PIN_RULE, pin_line), feed])
    assert feed in left, why


def test_an_advisory_with_no_id_a_pin_can_name_never_leaves_the_finding(tmp_path: Path) -> None:
    """A PYSEC record with no GHSA twin and no CVE gives a pin nothing to report, so it
    stays when the pinned advisory beside it leaves."""
    no_id = _record("PYSEC-2026-990301", _below("1.2.0"), label="MODERATE")
    feed = _grouped(tmp_path, PINNED_HIGH, no_id)
    (narrowed,) = [f for f in _drop_known_vulns_a_rule_reports([_pin(HIGH_PIN_RULE), feed]) if f.rule_id == RULE]
    assert _ids(narrowed) == ["PYSEC-2026-990301"]


def test_a_finding_rebuilt_without_its_group_is_judged_by_its_evidence_as_one(tmp_path: Path) -> None:
    """`dataclasses.replace` drops the group, so the engine reads the ids back from the
    evidence: one advisory unpinned keeps the whole finding, as before grouping."""
    feed = dataclasses.replace(_grouped(tmp_path, PINNED_HIGH, MOD))
    assert known_vulns.feed_group(feed) is None
    assert feed in _drop_known_vulns_a_rule_reports([_pin(HIGH_PIN_RULE), feed])


# ---- SARIF: the grouped finding keeps the alert key ---------------------------------------------


def test_the_grouped_finding_keeps_the_sarif_line_hash_of_the_per_advisory_findings(tmp_path: Path) -> None:
    """GitHub matches alerts on `partialFingerprints.primaryLocationLineHash`: the line's
    text and the rule id, not the evidence. The per-advisory findings on one entry shared
    one value, and the grouped finding has it too, so the alert keeps its key."""
    grouped = _grouped(tmp_path, CRIT, MOD)
    single = make_finding(RULE, "uv.lock", "GHSA-demo-crit-0001 alone, as through 0.7.16", 4)
    result = run_scan(tmp_path)
    result.findings = [grouped, single]
    runs = json.loads(sarif_results(result, project_root=tmp_path))["runs"]
    hashes = {r["partialFingerprints"]["primaryLocationLineHash"] for r in runs[0]["results"]}
    assert len(hashes) == 1

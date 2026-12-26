"""The 26 Dec 2026 (d) ledger section, in CHANGELOG.cves.md: n8n's and Trigger.dev's records of 61 to
119 days back.

Lifted-cap watcher dry runs over 119 days printed 483 records that no section answers and that the
watcher, reading 7 days back, never filed. This section answers 112 of them, n8n's 96 and Trigger.dev's
16: VulnCheck's records, which name the npm package; GitHub's advisories, which OSV serves; and n8n's
repository advisories, which have no CVE id on GitHub and which VulnCheck's record of the same flaw
cites. Each is left to the advisory feed only where a feed built here from the saved records names it
on the releases its range lists and on no fix.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-26 (ten older n8n records as the last batch saved them); GitHub's advisories, as OSV served
them, under tests/fixtures/osv; n8n's repository advisories, trimmed, under
tests/fixtures/repo_advisories. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from _feed_parts import advisories
from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
CANNED = HERE / "fixtures" / "repo_advisories"
LEDGER = REPO / "CHANGELOG.cves.md"
PAGE = "n8n-io_n8n_2026-09-02_to_10-14"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"


def _cve(n: int) -> str:
    return f"CVE-2026-{n}"


# The ranges the records name, as written in each: n8n's 1.x line, then its 2.x lines.
_TO_2_36 = ("<2.35.4", ">=2.36.0,<2.36.2")
_TO_2_36_RC = ("<1.123.73", ">=2.0.0-rc.0,<2.35.4", ">=2.36.0,<2.36.2")
_TO_2_34 = ("<2.33.4", ">=2.34.0,<2.34.1")
_TO_2_38_1 = ("<2.37.7", ">=2.38.0,<2.38.1")
_TO_2_38 = ("<2.37.7", ">=2.38.0,<2.38.2")
_TO_2_38_ONE = ("<1.123.76", ">=2.0.0,<2.37.7", ">=2.38.0,<2.38.2")
_TO_2_38_RC = ("<1.123.76", ">=2.0.0-rc.0,<2.37.7", ">=2.38.0,<2.38.2")
_TO_2_40_ONE = ("<1.123.80", ">=2.0.0,<2.39.6", ">=2.40.0,<2.40.1")
_TO_2_40 = ("<2.39.6", ">=2.40.0,<2.40.1")
_ONE_80 = ("<1.123.80",)
_TO_2_42 = ("<2.41.4", ">=2.42.0,<2.42.1")
_TO_2_41 = ("<2.41.4",)
_ONE_83 = ("<1.123.83",)
_TO_2_42_ONE = ("<1.123.83", ">=2.0.0,<2.41.4", ">=2.42.0,<2.42.1")
_TO_2_44_ONE = ("<1.123.85", ">=2.0.0,<2.43.5", ">=2.44.0,<2.44.1")

#: VulnCheck's n8n records, each with the level the feed names it at and its ranges.
N8N_NVD: dict[str, tuple[str, tuple[str, ...]]] = {
    _cve(85165): ("critical", _TO_2_36), _cve(85167): ("medium", _TO_2_36),
    _cve(85168): ("high", _TO_2_36_RC), _cve(85169): ("high", _TO_2_36_RC),
    _cve(85170): ("medium", _TO_2_36_RC), _cve(85171): ("medium", _TO_2_36_RC),
    _cve(85172): ("medium", _TO_2_34), _cve(85173): ("medium", _TO_2_36),
    _cve(92587): ("medium", _TO_2_38_RC), _cve(92588): ("medium", _TO_2_38_RC),
    _cve(103245): ("medium", _TO_2_40_ONE), _cve(103246): ("high", _TO_2_40),
    _cve(103247): ("high", _ONE_80), _cve(103248): ("critical", _TO_2_40_ONE),
    _cve(103249): ("high", _TO_2_40_ONE), _cve(103250): ("high", _TO_2_40_ONE),
    _cve(103251): ("high", _TO_2_40_ONE), _cve(103252): ("high", _TO_2_40_ONE),
    _cve(103253): ("high", _TO_2_40_ONE), _cve(103254): ("medium", _TO_2_40_ONE),
    _cve(103255): ("critical", _TO_2_40_ONE), _cve(103256): ("high", _TO_2_40),
    _cve(103257): ("high", _TO_2_40_ONE), _cve(103258): ("medium", _TO_2_40),
    _cve(103259): ("high", _TO_2_40), _cve(103260): ("medium", _TO_2_40),
    _cve(110840): ("high", _TO_2_42), _cve(110841): ("medium", _TO_2_41),
    _cve(110843): ("high", _TO_2_42), _cve(110844): ("high", _ONE_83),
    _cve(110845): ("high", _TO_2_42_ONE), _cve(110846): ("high", _TO_2_42),
    _cve(110847): ("high", _TO_2_42_ONE), _cve(110848): ("medium", _TO_2_42_ONE),
    _cve(110849): ("high", _TO_2_42_ONE), _cve(110850): ("high", _TO_2_42),
    _cve(110851): ("medium", _TO_2_42), _cve(110853): ("high", _ONE_83),
}
#: GitHub's n8n advisories, which carry a CVE id and which OSV serves: the OSV record, the level, the
#: ranges.
N8N_OSV: dict[str, tuple[str, str, tuple[str, ...]]] = {
    _cve(86073): ("GHSA-cw9w-vv67-hf73", "medium", _TO_2_38_1),
    _cve(86074): ("GHSA-q5wm-mgqx-fv2f", "medium", _TO_2_38),
    _cve(86075): ("GHSA-hh89-3r9w-qj3j", "high", _TO_2_38),
    _cve(86076): ("GHSA-hw8v-xxg5-vvvx", "high", _TO_2_38_ONE),
    _cve(86077): ("GHSA-35jj-42hp-8gmq", "medium", _TO_2_38),
    _cve(86078): ("GHSA-679f-58pq-4v2c", "medium", _TO_2_38),
    _cve(86079): ("GHSA-f2cp-m7mv-8jpv", "medium", _TO_2_38_ONE),
    _cve(86080): ("GHSA-5m98-cgcr-xx3q", "medium", _TO_2_38_ONE),
    _cve(86081): ("GHSA-j535-v25q-vx3q", "high", _TO_2_38_ONE),
    _cve(86082): ("GHSA-34ff-336r-5q23", "high", _TO_2_38_ONE),
    _cve(86083): ("GHSA-6xcw-7xm6-48c6", "high", _TO_2_38_ONE),
    _cve(86084): ("GHSA-pf83-w3f9-8m37", "medium", _TO_2_38_ONE),
    _cve(86085): ("GHSA-cqr2-h44g-v75v", "medium", _TO_2_38),
    _cve(86993): ("GHSA-pq6c-vh67-xpm3", "medium", _TO_2_38_ONE),
    _cve(86994): ("GHSA-65xw-2v52-jhxc", "medium", _TO_2_38_ONE),
    _cve(86995): ("GHSA-qgpw-8g46-w95v", "medium", _TO_2_38_ONE),
    _cve(86996): ("GHSA-7hgx-277f-7vmg", "medium", _TO_2_38),
}
#: n8n's repository advisories, which have no CVE id on GitHub: VulnCheck's record of the same flaw,
#: which cites the advisory, the level the feed names that record at, and its ranges. Thirty of those
#: records are rows here too; the other eleven an older section answers (`OLDER`).
N8N_TWINS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "GHSA-29xw-66fq-4xc3": (_cve(110849), "high", _TO_2_42_ONE),
    "GHSA-2r5r-xgvc-rj4p": (_cve(110851), "medium", _TO_2_42),
    "GHSA-342v-gmh6-738j": (_cve(103260), "medium", _TO_2_40),
    "GHSA-3c3p-5959-3ghr": (_cve(118679), "high", _TO_2_42_ONE),
    "GHSA-3p2g-2wpm-8h3g": (_cve(110848), "medium", _TO_2_42_ONE),
    "GHSA-3qcw-p65v-c7vq": (_cve(110843), "high", _TO_2_42),
    "GHSA-43v8-hjhm-chjp": (_cve(118640), "medium", _TO_2_44_ONE),
    "GHSA-4c7j-qff5-r9cx": (_cve(110852), "medium", _TO_2_42_ONE),
    "GHSA-4wf3-rgqr-xcp3": (_cve(103253), "high", _TO_2_40_ONE),
    "GHSA-597w-c3jh-g8fg": (_cve(103254), "medium", _TO_2_40_ONE),
    "GHSA-5pg9-2vqx-r6jm": (_cve(103258), "medium", _TO_2_40),
    "GHSA-5qpp-pqww-h7fp": (_cve(110840), "high", _TO_2_42),
    "GHSA-728h-pmr2-7cgh": (_cve(110846), "high", _TO_2_42),
    "GHSA-7gjv-rcf8-x5qc": (_cve(103247), "high", _ONE_80),
    "GHSA-7gvh-q9w3-wqqx": (_cve(103252), "high", _TO_2_40_ONE),
    "GHSA-866p-xg8v-g2q7": (_cve(110853), "high", _ONE_83),
    "GHSA-89p4-6h98-c7xm": (_cve(103257), "high", _TO_2_40_ONE),
    "GHSA-8crx-5h96-q72q": (_cve(118675), "high", _TO_2_44_ONE),
    "GHSA-8vrr-mgc5-jg55": (_cve(118642), "high", _TO_2_44_ONE),
    "GHSA-9rhv-fhr8-7q5r": (_cve(103246), "high", _TO_2_40),
    "GHSA-c2wp-6fgc-xjq4": (_cve(103249), "high", _TO_2_40_ONE),
    "GHSA-cwm2-vhf5-27q9": (_cve(118677), "medium", _TO_2_42),
    "GHSA-fm93-2x43-6676": (_cve(92587), "medium", _TO_2_38_RC),
    "GHSA-fmmv-p585-7c8x": (_cve(103251), "high", _TO_2_40_ONE),
    "GHSA-fvv4-gmv9-xqf5": (_cve(118678), "high", _TO_2_42),
    "GHSA-gx6g-2hm7-c4xf": (_cve(103256), "high", _TO_2_40),
    "GHSA-hvrx-jc5j-pg3w": (_cve(92588), "medium", _TO_2_38_RC),
    "GHSA-hwv9-jhc7-f7c4": (_cve(103245), "medium", _TO_2_40_ONE),
    "GHSA-m7gv-mpg5-7c9v": (_cve(118646), "medium", _TO_2_44_ONE),
    "GHSA-mgpr-56r4-5c67": (_cve(118641), "high", _TO_2_44_ONE),
    "GHSA-mp7q-23hg-35cf": (_cve(118648), "high", _TO_2_44_ONE),
    "GHSA-p3pg-xw4f-m72c": (_cve(110841), "medium", _TO_2_41),
    "GHSA-r6g9-5cpp-ppwr": (_cve(110844), "high", _ONE_83),
    "GHSA-rqch-9jrh-cr8w": (_cve(103255), "critical", _TO_2_40_ONE),
    "GHSA-rx55-8qhx-4hwx": (_cve(103259), "high", _TO_2_40),
    "GHSA-v9cx-v88r-42vw": (_cve(118676), "high", _TO_2_44_ONE),
    "GHSA-w24g-6454-7w7f": (_cve(103250), "high", _TO_2_40_ONE),
    "GHSA-x25p-9mr6-cwgp": (_cve(110850), "high", _TO_2_42),
    "GHSA-x5cw-hm7v-q7mj": (_cve(110847), "high", _TO_2_42_ONE),
    "GHSA-x8wx-g24x-3549": (_cve(110845), "high", _TO_2_42_ONE),
    "GHSA-xrqg-3xcp-h45x": (_cve(103248), "critical", _TO_2_40_ONE),
}
#: VulnCheck's Trigger.dev records, which name `pkg:npm/trigger.dev`.
TRIGGER_NVD: dict[str, tuple[str, tuple[str, ...]]] = {
    _cve(114065): ("medium", ("<4.7.3",)), _cve(114074): ("medium", ("<4.5.10",)),
    _cve(114077): ("high", ("<4.5.6",)), _cve(114078): ("high", ("<4.5.6",)),
    _cve(114085): ("high", ("<4.9.0",)), _cve(114092): ("medium", ("<4.5.0",)),
}
#: GitHub's Trigger.dev advisories, which OSV serves, nine under a CVE id and one with none.
TRIGGER_OSV: dict[str, tuple[str, str, tuple[str, ...]]] = {
    _cve(85650): ("GHSA-xxv7-2vv3-h682", "high", ("<4.5.2",)),
    _cve(85651): ("GHSA-qxpp-qjg8-x4jv", "high", ("<4.5.2",)),
    _cve(114073): ("GHSA-fj2x-mqqp-3v2w", "medium", ("<4.5.9",)),
    _cve(114076): ("GHSA-q567-cr4x-96w4", "medium", ("<4.5.2",)),
    _cve(114079): ("GHSA-4672-hwv6-gq62", "medium", ("<4.5.6",)),
    _cve(114081): ("GHSA-9q4r-4842-93vw", "high", ("<4.5.6",)),
    _cve(114086): ("GHSA-59h8-w5q6-mfmp", "medium", ("<4.5.5",)),
    _cve(114087): ("GHSA-pqxw-g93w-hj9x", "high", ("<4.5.6",)),
    _cve(114088): ("GHSA-gg6r-gp4c-89hp", "critical", ("<4.5.4",)),
    "GHSA-pp95-gc86-jq6q": ("GHSA-pp95-gc86-jq6q", "high", ("<4.5.2",)),
}
#: The seven Trigger.dev advisories VulnCheck's record of the same CVE cites too, with the package
#: URL; the feed drops that record's entry as the OSV entry's twin.
TRIGGER_CITED = (_cve(114073), _cve(114076), _cve(114079), _cve(114081), _cve(114086), _cve(114087),
                 _cve(114088))

ROWS = (*N8N_NVD, *N8N_OSV, *N8N_TWINS, *TRIGGER_NVD, *TRIGGER_OSV)
NVD_LANE = (*N8N_NVD, *TRIGGER_NVD)
OSV_LANE: dict[str, tuple[str, str, tuple[str, ...]]] = {**N8N_OSV, **TRIGGER_OSV}
#: The rows with a CVE id, each with its NVD record saved.
CVE_ROWS = tuple(i for i in ROWS if i.startswith("CVE-"))
#: The records that cite eleven of n8n's advisories, which older sections answer.
OLDER = tuple(sorted({cve for cve, _level, _specs in N8N_TWINS.values()} - set(N8N_NVD)))

# The one pin whose floor a record here runs past, by id only here, in code: the id embeds its own
# record, which an older section answers.
TRIGGER_PIN = "AAK-MCP-TRIGGERDEV-CVE-2026-145065-001"


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    record: dict[str, Any] = vuln["cve"]
    return record


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["descriptions"] if d["lang"] == "en"]
    return " ".join(text.split())


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _osv(ident: str) -> dict[str, Any]:
    record: dict[str, Any] = json.loads((OSV / f"{ident}.json").read_text(encoding="utf-8"))
    return record


def _page() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / f"{PAGE}.json").read_text(encoding="utf-8"))
    return data


def _purls(cve: str) -> set[str | None]:
    return {d.get("packageURL") for a in _nvd(cve).get("affected", []) for d in a.get("affectedData", [])}


def _project(root: Path, name: str, version: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(
        json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}}), encoding="utf-8")
    return root


def _named(root: Path) -> dict[str, str]:
    """Each id AAK-KNOWN-VULN-001 names in a scan of `root`, at the level the finding carries for the
    advisory that names it. One finding names every advisory of a release, at the highest of them."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root, rules=[KNOWN]).findings:
        for text, level in advisories(f):
            for ident in evidence_ids(text):
                named[ident] = level.value
    return named


_BOUND = re.compile(r"(==|<=|>=|<)(.+)")


def _lists(version: str, specs: tuple[str, ...]) -> bool:
    """Whether a range as written above lists `version`, in npm's order (a pre-release sorts below its
    release, so `<4.5.0` lists 4.5.0-rc.7)."""
    key = advisory_feed.version_order("npm", version)
    assert key is not None, version

    def holds(part: str) -> bool:
        match = _BOUND.fullmatch(part)
        assert match, part
        op, bound = match.groups()
        other = advisory_feed.version_order("npm", bound)
        assert other is not None, bound
        return {"==": key == other, "<=": key <= other, ">=": key >= other, "<": key < other}[op]

    return any(all(holds(p) for p in spec.split(",")) for spec in specs)


def _range(spec: str) -> dict[str, str]:
    """One of the specifier strings above as the feed writes a range."""
    low, _, high = spec.rpartition(",")
    return {"introduced": low[2:] if low else "0", "fixed": high[1:]}


def _ranges(specs: tuple[str, ...]) -> list[dict[str, str]]:
    return sorted((_range(s) for s in specs), key=lambda r: sorted(r.items()))


def _sorted(ranges: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted(ranges, key=lambda r: sorted(r.items()))


# ---- the saved records ----------------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    """VulnCheck's records name the npm package; GitHub's, and VulnCheck's two Trigger.dev records of
    4 September, name a product only."""
    for cve in (*CVE_ROWS, *OLDER):
        assert _nvd(cve)["id"] == cve
    for cve in N8N_NVD:
        assert (_nvd(cve)["sourceIdentifier"], _purls(cve)) == ("disclosure@vulncheck.com", {"pkg:npm/n8n"}), cve
    for cve in (*TRIGGER_NVD, *TRIGGER_CITED):
        assert (_nvd(cve)["sourceIdentifier"], _purls(cve)) == (
            "disclosure@vulncheck.com", {"pkg:npm/trigger.dev"}), cve
    for cve in (_cve(85650), _cve(85651)):
        assert (_nvd(cve)["sourceIdentifier"], _purls(cve)) == ("disclosure@vulncheck.com", {None}), cve
    for cve in N8N_OSV:
        assert (_nvd(cve)["sourceIdentifier"], _purls(cve)) == ("security-advisories@github.com", {None}), cve
    days = {cve: _nvd(cve)["published"][:10] for cve in CVE_ROWS}
    assert sorted(set(days.values())) == ["2026-09-03", "2026-09-04", "2026-09-08", "2026-09-16", "2026-10-01",
                                          "2026-10-14", "2026-10-21"]


def test_what_the_records_say() -> None:
    for cve, words in (
        (_cve(85165), ("n8n versions before 2.36.2", "expression sandbox bypass")),
        (_cve(85172), ("n8n versions before 2.34.1", "legacy request helper")),
        (_cve(85173), ("n8n versions before 2.36.2", "Insights API")),
        (_cve(103245), ("before 1.123.80, from 2.0.0 before 2.39.6, and from 2.40.0 before 2.40.1",
                        "Webflow Trigger")),
        (_cve(110841), ("n8n before 2.41.4 and 2.42.0", "agent chat resume endpoint")),
        (_cve(110845), ("before 1.123.83, 2.x before 2.41.4, and 2.42.x before 2.42.1", "Git node Log")),
        (_cve(86073), ("Prior to 2.37.7 and 2.38.1", "OAuth token endpoint")),
        (_cve(114085), ("Trigger.dev before 4.9.0", "supervisor workload server")),
        (_cve(114092), ("Trigger.dev before 4.5.0", "run replay route")),
    ):
        for word in words:
            assert word in _text(cve), (cve, word)


def test_what_nvd_maps() -> None:
    """VulnCheck's records map by their package URL to the ranges their version data gives, which for
    three n8n records ends a 2.x line at a fix the text leaves out (2.35.4, 2.33.4). GitHub's records,
    and VulnCheck's two Trigger.dev records that name a product, map nothing."""
    for name, table in (("n8n", N8N_NVD), ("trigger.dev", TRIGGER_NVD)):
        for cve, (_level, specs) in table.items():
            (entry,) = _entries(cve)
            assert (entry["ecosystem"], entry["name"]) == ("npm", name), cve
            assert _sorted(entry["ranges"]) == _ranges(specs), cve
            assert not entry.get("versions"), cve
    for cve in (*N8N_OSV, _cve(85650), _cve(85651)):
        assert _entries(cve) == [], cve


def test_trigger_dev_s_cited_records_drop_out_as_osv_s_twins() -> None:
    """Seven of VulnCheck's Trigger.dev records cite the advisory OSV serves under the same CVE id and
    give its range; the feed drops each record's entry, so it reads each flaw once, from OSV."""
    osv = [e for _row, (ident, _l, _s) in TRIGGER_OSV.items() for e in advisory_feed.advisory_entries(_osv(ident), "npm")]
    nvd = [e for cve in TRIGGER_CITED for e in _entries(cve)]
    for cve in TRIGGER_CITED:
        (entry,) = _entries(cve)
        ghsa, _level, specs = TRIGGER_OSV[cve]
        assert entry["advisories"] == [ghsa] and _sorted(entry["ranges"]) == _ranges(specs), cve
    assert advisory_feed.without_osv_twins(osv, nvd) == ([], 7)


def test_the_osv_records() -> None:
    for row, (ident, _level, specs) in OSV_LANE.items():
        record = _osv(ident)
        assert (record["id"], record.get("withdrawn")) == (ident, None), row
        (entry,) = advisory_feed.advisory_entries(record, "npm")
        name = "n8n" if row in N8N_OSV else "trigger.dev"
        assert (entry["name"], _sorted(entry["ranges"])) == (name, _ranges(specs)), row
        assert entry["aliases"] == ([] if row == ident else [row]), row
        assert "2026-09-08" <= record["published"][:10] <= "2026-10-02", row


def test_the_canned_page() -> None:
    """The page holds n8n's 41 advisories, none withdrawn and none with a CVE id, published on the days
    the section gives. VulnCheck's record of each flaw cites it and gives its ranges, which for three
    reach further than the advisory's own: 2.0.0-rc.0 for two, and the 2.42 line for one."""
    page = _page()
    assert sorted(a["ghsa_id"] for a in page) == sorted(N8N_TWINS)
    for a in page:
        assert (a["state"], a["withdrawn_at"], a["cve_id"]) == ("published", None, None), a["ghsa_id"]
    assert sorted({a["published_at"][:10] for a in page}) == ["2026-09-02", "2026-09-16", "2026-09-30", "2026-10-14"]
    for ghsa, (cve, level, specs) in N8N_TWINS.items():
        (entry,) = _entries(cve)
        assert (entry["name"], entry["advisories"]) == ("n8n", [ghsa]), cve
        assert _sorted(entry["ranges"]) == _ranges(specs), cve
        # The scans read one table, where the advisory's line stands for the record's.
        assert N8N_NVD.get(cve, (level, specs)) == (level, specs), ghsa
    rows = advisory_feed.load_repo_sources()
    own = {e["id"]: _sorted(e["ranges"]) for a in page
           for e in advisory_feed.repo_advisory_entries(a, "n8n-io/n8n", rows)}
    wider = {ghsa for ghsa, (_cve_id, _level, specs) in N8N_TWINS.items() if own[ghsa] != _ranges(specs)}
    assert wider == {"GHSA-fm93-2x43-6676", "GHSA-hvrx-jc5j-pg3w", "GHSA-fvv4-gmv9-xqf5"}


# ---- the feed -------------------------------------------------------------------------------


def _feed_document() -> dict[str, Any]:
    """A bundled feed holding only what these records give, read as the refresh reads them: the
    repository rows from the saved page, NVD's entries from the saved records, the eleven older ones
    included, and OSV's from GitHub's advisories."""
    rows = advisory_feed.load_repo_sources()
    repo = [e for a in _page() for e in advisory_feed.repo_advisory_entries(a, "n8n-io/n8n", rows)]
    nvd = [e for cve in (*CVE_ROWS, *OLDER) for e in _entries(cve)]
    osv = [e for ident, _l, _s in OSV_LANE.values() for e in advisory_feed.advisory_entries(_osv(ident), "npm")]
    return {"generated_at": "2026-12-26T12:00:00Z", "source": "test", "entries": osv, "nvd": nvd, "launch": [],
            "repo_advisories": repo}


@pytest.fixture(scope="module")
def _feed_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("feed") / "advisories.json"
    path.write_text(json.dumps(_feed_document()), encoding="utf-8")
    return path


@pytest.fixture
def built_feed(_feed_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", _feed_path)
    return _feed_path


def test_the_feed_reads_n8n_s_41_advisories_from_the_records_that_cite_them() -> None:
    rows = advisory_feed.load_repo_sources()
    repo = [e for a in _page() for e in advisory_feed.repo_advisory_entries(a, "n8n-io/n8n", rows)]
    assert sorted(e["id"] for e in repo) == sorted(N8N_TWINS)
    cited = sorted({cve for cve, _level, _specs in N8N_TWINS.values()})
    assert advisory_feed.without_twins([e for cve in cited for e in _entries(cve)], repo) == ([], 41)


def _table(name: str) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Each id the feed names a package's records by, with its level and ranges: n8n's advisories by
    the CVE id of the record that cites each."""
    if name == "trigger.dev":
        return {**TRIGGER_NVD, **{row: (level, specs) for row, (_i, level, specs) in TRIGGER_OSV.items()}}
    return {**N8N_NVD, **{row: (level, specs) for row, (_i, level, specs) in N8N_OSV.items()},
            **{cve: (level, specs) for cve, level, specs in N8N_TWINS.values()}}


#: The releases measured: for each record the highest and lowest its ranges list and each fix.
RELEASES: dict[str, tuple[str, ...]] = {
    "n8n": ("0.0.1", "1.123.72", "1.123.73", "1.123.75", "1.123.76", "1.123.79", "1.123.80", "1.123.82",
            "1.123.83", "1.123.84", "1.123.85", "2.0.0-rc.0", "2.0.0", "2.33.3", "2.33.4", "2.34.0", "2.34.1",
            "2.35.3", "2.35.4", "2.36.0", "2.36.2", "2.37.6", "2.37.7", "2.38.0", "2.38.1", "2.38.2", "2.39.5",
            "2.39.6", "2.40.0", "2.40.1", "2.41.3", "2.41.4", "2.42.0", "2.42.1", "2.43.4", "2.43.5", "2.44.0",
            "2.44.1"),
    "trigger.dev": ("0.0.0-beta-20240327133444", "4.5.0-rc.7", "4.5.0", "4.5.1", "4.5.2", "4.5.3", "4.5.4",
                    "4.5.5", "4.5.6", "4.5.8", "4.5.9", "4.5.10", "4.7.2", "4.7.3", "4.8.10", "4.9.0"),
}
_CASES = [(name, version) for name, versions in RELEASES.items() for version in versions]


@pytest.mark.parametrize(("name", "version"), _CASES)
def test_the_feed_names_each_record_on_the_releases_its_range_lists(
        tmp_path: Path, built_feed: Path, name: str, version: str) -> None:
    """On each release measured, AAK-KNOWN-VULN-001 names exactly the records whose ranges list it,
    each at its level, and none on a fix. n8n's advisories are named by the CVE id of the record that
    cites each, never by their own id."""
    table = _table(name)
    named = _named(_project(tmp_path, name, version))
    assert {i: level for i, level in named.items() if i in table} == {
        i: level for i, (level, specs) in table.items() if _lists(version, specs)}
    assert not set(named) & set(N8N_TWINS)


def test_each_record_has_a_release_named_and_one_not() -> None:
    """The releases measured hold, for every record, one its ranges list and one they do not, and
    each fix the record names."""
    for name, versions in RELEASES.items():
        for ident, (_level, specs) in _table(name).items():
            assert any(_lists(v, specs) for v in versions), (name, ident)
            assert any(not _lists(v, specs) for v in versions), (name, ident)
            for spec in specs:
                assert spec.rpartition("<")[2] in versions, (name, ident, spec)


def test_n8n_2_42_0_is_not_named_for_the_agent_chat_flaw(tmp_path: Path, built_feed: Path) -> None:
    """CVE-2026-110841's text names 2.42.0 as affected; its version data, and GitHub's advisory of the
    flaw, end below 2.41.4. The feed reads the data, so 2.42.0 is not named for it."""
    named = _named(_project(tmp_path, "n8n", "2.42.0"))
    assert _cve(110841) not in named
    assert named[_cve(110840)] == "high"


# ---- the pins beside them -------------------------------------------------------------------


def test_no_pin_moves_and_no_rule_names_them() -> None:
    """The watcher titles CVE-2026-114085 `pin floor stale` against the Trigger.dev CLI's token-file
    pin. Its floor is its own record's fix and this is another flaw, so the floor stays, and no rule
    cites these records."""
    rows = {p.rule_id: (p.floor, p.introduced) for p in mcp_cve_pins_2026_07._PINS}
    assert rows[TRIGGER_PIN] == ((4, 8, 2), None)
    for ident in (*ROWS, *(i for i, _l, _s in OSV_LANE.values())):
        assert not [r for r, d in RULES.items() if ident in (*d.cve_references, *d.incident_references)], ident


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1226d", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 200   # measures the dedup, not the cap
    return module


#: The dry runs' 119 days, which reach n8n's advisories of 2 September.
_WINDOW = 24 * 119


def _osv_http(url: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """OSV's API over the saved records: the query batch lists each package's records, and a record's
    URL serves it."""
    if payload is not None:
        by_package: dict[str, list[str]] = {}
        for row, (ident, _l, _s) in OSV_LANE.items():
            by_package.setdefault("n8n" if row in N8N_OSV else "trigger.dev", []).append(ident)
        return {"results": [
            {"vulns": [{"id": i, "modified": _osv(i)["modified"]} for i in by_package.get(q["package"]["name"], [])]}
            for q in payload["queries"]]}
    return _osv(url.rsplit("/", 1)[1])


def _repo_http(url: str, _token: str) -> object:
    return _page() if "/repos/n8n-io/n8n/security-advisories" in url else []


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    package = [{"cve": _nvd(cve)} for cve in (*CVE_ROWS, *OLDER)]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: [],
        osv_source=lambda suppressed: w.osv_records(
            suppressed, packages=[("npm", "n8n"), ("npm", "trigger.dev")], window_hours=_WINDOW, http=_osv_http,
            scorer=lambda _cve: None, ghsa_scorer=lambda _ghsa: None, now=NOW),
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": package}], window_hours=_WINDOW, now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo == "n8n-io/n8n"],
            http=_repo_http, token="t", window_hours=_WINDOW, now=NOW),
    )
    return sorted(found, key=lambda entry: str(entry["id"]))


_HEADING = re.compile(r"\n## 2026-12-26 \((?:d, unreleased|v\d+\.\d+\.\d+, d)\): 112 records ")
_LABEL = re.compile(r"\((?:d, unreleased|v\d+\.\d+\.\d+, d)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_SECTION_DATE = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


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
    assert set(ROWS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_all_112(tmp_path: Path) -> None:
    """Every record here, GitHub's advisories under their CVE ids; one comes titled as a stale floor,
    against a pin whose floor is its own record's fix."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert [entry["id"] for entry in found] == sorted(ROWS)
    stale = {entry["id"]: entry["title"].split(": ", 1)[1].split(", ")[0]
             for entry in found if entry.get("title", "").startswith("pin floor stale: ")}
    assert stale == {_cve(114085): TRIGGER_PIN}


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines()
            if line.startswith(("| CVE-", "| GHSA-"))}


def _cvss(row: str) -> float:
    cell = row.split(" | ")[1].split(" ")[0]
    return -1.0 if cell == "n/a" else float(cell)


def _cell(ident: str) -> str:
    """A row's CVSS cell: the score the watcher would file a CVE with (`pick_cvss`), marked when it is
    CVSS 4.0; for n8n's advisories the advisory's own score, its CVSS 3 one first; for the Trigger.dev
    advisory with no CVE id the score of the vector OSV gives."""
    if ident.startswith("CVE-"):
        picked = _watcher().pick_cvss(_nvd(ident)["metrics"])
        return f"{picked['score']:.1f}" + (" (4.0)" if picked["version"] == "4.0" else "")
    if ident in N8N_TWINS:
        (advisory,) = [a for a in _page() if a["ghsa_id"] == ident]
        scores = advisory["cvss_severities"]
        if scores["cvss_v3"]["score"]:
            return f"{float(scores['cvss_v3']['score']):.1f}"
        return f"{float(scores['cvss_v4']['score']):.1f} (4.0)" if scores["cvss_v4"]["score"] else "n/a"
    (entry,) = advisory_feed.advisory_entries(_osv(ident), "npm")
    return f"{float(entry['score']):.1f}"


def _level(ident: str) -> str:
    for table in (N8N_NVD, TRIGGER_NVD):
        if ident in table:
            return table[ident][0]
    return {**N8N_OSV, **TRIGGER_OSV, **N8N_TWINS}[ident][1]


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert set(rows) == set(ROWS) and len(rows) == 112
    scores = [_cvss(row) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for ident, row in rows.items():
        assert row.rstrip().endswith("| not filed |"), row
        assert "out of scope" not in row.lower(), ident
        assert "**Advisory feed**" in row, ident
        assert row.split(" | ")[1] == _cell(ident), ident
        assert f" at {_level(ident).upper()}" in row, ident
    for ghsa, (cve, _level_name, _specs) in N8N_TWINS.items():
        if cve in OLDER:
            assert "under VulnCheck's record of the same flaw, which an older section answers" in rows[ghsa], ghsa
        else:
            assert f"under {cve}, which cites it" in rows[ghsa], ghsa
    for row, (ident, _l, _s) in OSV_LANE.items():
        if row != ident:
            assert f"GitHub's advisory ({ident})" in rows[row], row


def test_the_heading_counts_match_the_rows() -> None:
    rows = _rows()
    heading = _section().splitlines()[1]
    assert _LABEL.sub("(LABEL)", heading, count=1) == (
        f"## 2026-12-26 (LABEL): {len(rows)} records the watcher has not filed, {len(rows)} left to the "
        "advisory feed")


def test_the_section_names_no_record_another_section_names() -> None:
    """The eleven older records, and the pins whose ids embed older records, are named in words: an id
    written here would stop those sections' tests from seeing the watcher file them without them."""
    named = set(_IDS.findall(_section()))
    assert named == {*ROWS, *(i for i, _l, _s in OSV_LANE.values())}
    assert not named & set(_IDS.findall(_without_section()))
    assert "AAK-MCP-TRIGGERDEV-" not in _section()
    assert not set(OLDER) & named


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-26" for m in _SECTION_DATE.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1226d", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_rows() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in CVE_ROWS:
        assert cve in shipped and cve not in out_of_scope, cve
        assert shipped[cve][0].isoformat() == "2026-12-26", cve


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in CVE_ROWS:
        assert published[cve] == _nvd(cve)["published"], cve

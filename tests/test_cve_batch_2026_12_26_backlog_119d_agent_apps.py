"""The 26 Dec 2026 (f) ledger section, in CHANGELOG.cves.md: the records of 61 to 119 days back for
five agent applications, OpenClaw, Open WebUI, Knowns, 9router and DeepSeek-TUI (now CodeWhale).

Lifted-cap watcher dry runs over 119 days printed 483 records that no section answers and that the
watcher, reading 7 days back, never filed. The second section before this one answers n8n's and
Trigger.dev's; this one answers 115 more: VulnCheck's records, which name the npm or PyPI package;
GitHub's advisories, which OSV serves; and one advisory Open WebUI's repository published, which OSV
does not carry. Each is left to the advisory feed only where a feed built here from the saved
records, through the bundle's lane, names it on the releases its range lists and on no fix.

DeepSeek-TUI's seven advisories name four packages: `deepseek-tui` and `codewhale` on npm,
`deepseek-tui` and `codewhale-tui` on crates.io. The bundle's lane admits all four, `codewhale-tui`
since the section before this one.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-26; GitHub's advisories, as OSV served them, under tests/fixtures/osv; Open WebUI's
repository advisories, trimmed, under tests/fixtures/repo_advisories. Nothing here touches the
network.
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
PAGE = "open-webui_open-webui_2026-08-29_to_10-18"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"


def _cve(n: int) -> str:
    return f"CVE-2026-{n}"


#: VulnCheck's OpenClaw records, which name `pkg:npm/openclaw`: the level the feed names each at, and
#: its range.
OPENCLAW: dict[str, tuple[str, tuple[str, ...]]] = {
    _cve(100527): ("medium", ("<2026.8.2",)),
    _cve(100528): ("medium", ("<2026.8.1",)),
    _cve(100529): ("medium", ("<2026.8.1",)),
    _cve(100530): ("high", ("<2026.8.1",)),
    _cve(100533): ("medium", ("<2026.8.1",)),
    _cve(100534): ("low", ("<2026.8.1",)),
    _cve(100535): ("high", (">=2026.4.5,<2026.8.1",)),
    _cve(100536): ("medium", ("<2026.8.1",)),
    _cve(100537): ("low", ("<2026.8.1",)),
    _cve(100538): ("medium", ("<2026.8.1",)),
    _cve(100539): ("low", ("<2026.8.1",)),
    _cve(100542): ("low", (">=2026.5.28,<2026.8.1",)),
    _cve(100543): ("high", ("<2026.8.1",)),
    _cve(100545): ("medium", ("<2026.8.1",)),
    _cve(100546): ("medium", (">=2026.7.2,<2026.9.2",)),
    _cve(100547): ("medium", (">=2026.7.1-2,<2026.8.1",)),
    _cve(100548): ("medium", (">=2026.3.28,<2026.8.1",)),
    _cve(100549): ("medium", ("<2026.8.1",)),
    _cve(100550): ("medium", ("<2026.8.1",)),
    _cve(100552): ("high", ("<2026.8.1",)),
    _cve(100553): ("medium", (">=2026.6.9,<2026.8.1",)),
    _cve(100554): ("medium", (">=2026.5.12,<2026.8.1",)),
    _cve(100555): ("high", (">=2026.7.1,<2026.8.1",)),
    _cve(100556): ("medium", (">=2026.5.2,<2026.8.1",)),
    _cve(100557): ("high", ("<2026.8.1",)),
    _cve(100558): ("high", ("<2026.8.1",)),
    _cve(100559): ("high", ("<2026.8.1",)),
    _cve(100560): ("high", ("<2026.8.1",)),
    _cve(100561): ("high", (">=2026.3.22,<2026.8.1",)),
    _cve(100562): ("medium", ("<2026.8.1",)),
    _cve(100563): ("medium", ("<2026.8.1",)),
    _cve(100564): ("medium", ("<2026.8.1",)),
    _cve(100567): ("high", (">=2026.4.5,<2026.8.1",)),
    _cve(100568): ("high", ("<2026.8.1",)),
    _cve(100569): ("medium", (">=2026.4.25,<2026.8.1",)),
    _cve(100571): ("medium", (">=2026.6.6,<2026.8.1",)),
    _cve(100572): ("medium", (">=2026.3.25,<2026.8.1",)),
    _cve(100573): ("low", ("<2026.8.1",)),
    _cve(100576): ("medium", ("<2026.8.1",)),
    _cve(100577): ("medium", ("<2026.8.1",)),
    _cve(100578): ("high", ("<2026.7.1",)),
    _cve(100584): ("medium", (">=2026.2.26,<2026.7.1",)),
    _cve(100586): ("high", ("<2026.7.1",)),
    _cve(100588): ("high", ("<2026.7.1",)),
    _cve(100589): ("high", ("<2026.7.1",)),
    _cve(100590): ("medium", ("<2026.7.1",)),
    _cve(100591): ("medium", ("<2026.7.1",)),
    _cve(100592): ("medium", (">=2026.4.10,<2026.7.1",)),
    _cve(100594): ("medium", ("<2026.7.1",)),
    _cve(100595): ("medium", ("<2026.7.1",)),
    _cve(100598): ("high", ("<2026.7.1",)),
    _cve(100599): ("high", (">=2026.5.1,<2026.7.1",)),
    _cve(102806): ("medium", ("<2026.9.5",)),
}
#: VulnCheck's Open WebUI records, which name `pkg:pypi/open-webui`: the repository advisory each
#: cites, which carries the same CVE id, the level, the range.
WEBUI_NVD: dict[str, tuple[str, str, tuple[str, ...]]] = {
    _cve(109283): ("GHSA-2rr4-q6pg-m5g3", "medium", (">=0.11.1,<0.11.4",)),
    _cve(109284): ("GHSA-6fjc-5cg3-mgvh", "medium", (">=0.11.0,<0.11.4",)),
    _cve(109285): ("GHSA-9cxp-636w-4997", "medium", (">=0.6.0,<0.11.4",)),
    _cve(109286): ("GHSA-vpq8-f445-hcq7", "high", (">=0.7.0,<0.11.4",)),
    _cve(109287): ("GHSA-jx3w-3pqq-7f3w", "medium", (">=0.9.6,<0.11.4",)),
    _cve(109288): ("GHSA-wf9m-46cp-c6h6", "medium", ("<0.11.4",)),
    _cve(109289): ("GHSA-6g45-8g27-fh8q", "medium", (">=0.8.8,<0.11.4",)),
    _cve(109290): ("GHSA-f9xp-mfmq-x6cg", "high", (">=0.11.1,<0.11.4",)),
    _cve(109291): ("GHSA-qpqv-xwg8-cqpj", "high", (">=0.6.33,<0.11.4",)),
    _cve(109292): ("GHSA-gqfh-jxvw-74rp", "medium", (">=0.6.27,<0.11.4",)),
    _cve(109293): ("GHSA-2h26-836q-4jh2", "medium", (">=0.11.0,<0.11.4",)),
    _cve(109294): ("GHSA-w8j8-jv6j-3m47", "medium", (">=0.6.42,<0.11.4",)),
    _cve(109295): ("GHSA-gfjp-5hc9-852r", "medium", (">=0.11.0,<0.11.4",)),
    _cve(109296): ("GHSA-hm62-64q2-6gxw", "medium", ("<0.11.4",)),
    _cve(109297): ("GHSA-whgc-vpjx-m3qh", "medium", (">=0.11.0,<0.11.4",)),
    _cve(109298): ("GHSA-gww9-mhgj-pfqh", "medium", (">=0.11.0,<0.11.4",)),
    _cve(109299): ("GHSA-5w58-mwmh-vf2m", "medium", (">=0.9.0,<0.11.4",)),
    _cve(109300): ("GHSA-9wj4-mcm3-ppj6", "medium", (">=0.6.31,<0.11.4",)),
    _cve(109572): ("GHSA-q46m-r89w-j74p", "high", (">=0.8.6,<0.11.4",)),
}
#: GitHub's Open WebUI advisories, which OSV serves: the OSV record, the level, the range.
WEBUI_OSV: dict[str, tuple[str, str, tuple[str, ...]]] = {
    _cve(87011): ("GHSA-3g9q-v48f-hh9w", "high", (">=0.9.0,<0.11.1",)),
    _cve(87012): ("GHSA-v39v-59xw-j98g", "medium", (">=0.9.0,<0.11.1",)),
    _cve(87013): ("GHSA-8r35-5x5r-hv74", "medium", (">=0.10.0,<0.11.1",)),
    _cve(87014): ("GHSA-wjwr-xfp9-r66p", "medium", (">=0.9.0,<0.11.1",)),
    _cve(87015): ("GHSA-p78m-89r6-pgf7", "medium", (">=0.6.27,<0.11.1",)),
    _cve(87016): ("GHSA-wpmr-8h3q-fwj7", "high", (">=0.6.41,<0.11.1",)),
    _cve(87017): ("GHSA-pcvc-8vrv-8q6w", "medium", (">=0.7.0,<0.11.1",)),
    _cve(87994): ("GHSA-fmqh-xp37-5hr8", "medium", (">=0.9.5,<0.11.1",)),
    _cve(87995): ("GHSA-jmc6-2wr8-h3wj", "high", (">=0.8.11,<0.11.1",)),
    _cve(87996): ("GHSA-4v28-j6q3-5m4r", "high", (">=0.9.6,<0.11.1",)),
    _cve(87997): ("GHSA-3pf7-q2g3-wj28", "medium", (">=0.10.0,<0.11.1",)),
    _cve(87998): ("GHSA-2724-6cpj-gf3v", "high", (">=0.10.0,<0.11.1",)),
    _cve(87999): ("GHSA-34r3-9m95-vq73", "high", ("<0.11.1",)),
    _cve(88000): ("GHSA-3cgp-3cqx-j8w2", "medium", (">=0.10.0,<0.11.1",)),
    _cve(88001): ("GHSA-5x7x-4c3c-qf5w", "medium", (">=0.9.5,<0.11.1",)),
    _cve(88006): ("GHSA-wvm9-9g5j-623f", "medium", (">=0.8.0,<0.11.1",)),
}
#: The advisory Open WebUI's repository published that OSV does not carry; GitHub's record of the
#: CVE names the product only.
WEBUI_REPO: dict[str, tuple[str, str, tuple[str, ...]]] = {
    _cve(154676): ("GHSA-3vvh-g22g-jq6r", "medium", (">=0.7.0,<0.12.2",)),
}
#: VulnCheck's Knowns records, which name `pkg:npm/knowns`. Two end at 0.37.8, the latest release on
#: npm on 2026-12-26, so no release past them can be measured.
KNOWNS_NVD: dict[str, tuple[str, tuple[str, ...]]] = {
    _cve(86538): ("high", ("<0.30.0",)),
    _cve(86539): ("high", ("<=0.37.8",)),
    _cve(86541): ("high", ("<0.30.0",)),
    _cve(86542): ("critical", ("<0.30.0",)),
    _cve(86543): ("critical", ("<0.30.0",)),
    _cve(86544): ("high", ("<0.30.0",)),
    _cve(86775): ("high", ("<0.30.0",)),
    _cve(88899): ("critical", ("<0.31.0",)),
    _cve(88937): ("high", ("<=0.37.8",)),
    _cve(88939): ("high", ("<=0.33.0",)),
    _cve(88940): ("medium", ("<=0.33.0",)),
}
#: GitHub's Knowns advisory, which OSV serves; VulnCheck's record of the CVE cites it.
KNOWNS_OSV: dict[str, tuple[str, str, tuple[str, ...]]] = {
    _cve(86540): ("GHSA-mc52-mwq4-vfx3", "high", ("<0.30.0",)),
}
#: VulnCheck's 9router record, which names `pkg:npm/9router`.
ROUTER_NVD: dict[str, tuple[str, tuple[str, ...]]] = {
    _cve(108593): ("medium", (">=0.4.1,<=0.5.99",)),
}
#: GitHub's 9router advisories, which OSV serves. npm has no 9router 0.5.6, 56678's fix; 0.5.8 is the
#: first release past it.
ROUTER_OSV: dict[str, tuple[str, str, tuple[str, ...]]] = {
    _cve(56675): ("GHSA-x5c9-v98j-722r", "high", ("<0.5.2",)),
    _cve(56676): ("GHSA-cmhj-wh2f-9cgx", "high", ("<0.5.2",)),
    _cve(56678): ("GHSA-6mwv-4mrm-5p3m", "medium", ("<0.5.6",)),
    _cve(56679): ("GHSA-vmjq-hvgq-2wv4", "high", ("<0.5.4",)),
    _cve(56681): ("GHSA-5mj8-gf6m-fhw8", "high", ("<0.5.8",)),
    _cve(56682): ("GHSA-32gc-64m7-hj7v", "medium", ("<0.5.8",)),
}
UNPUBLISHED_FIX = {("npm", "9router", "0.5.6"): "0.5.8"}
#: GitHub's DeepSeek-TUI advisories, which OSV serves: the OSV record, the level, the range on npm
#: `deepseek-tui`, and on crates.io `deepseek-tui`, where each ends at 0.8.41, the last release there,
#: or runs on.
DEEPSEEK: dict[str, tuple[str, str, tuple[str, ...], tuple[str, ...]]] = {
    _cve(75856): ("GHSA-6v2g-fpxh-pmmh", "high", (">=0.8.5,<0.8.41",), (">=0.8.5,<=0.8.41",)),
    _cve(75859): ("GHSA-62f5-cp2p-vq95", "high", (">=0.8.8,<0.8.41",), (">=0.8.8",)),
    _cve(75911): ("GHSA-gx45-xrj5-g6c4", "high", (">=0.8.6,<0.8.41",), (">=0.8.6,<=0.8.41",)),
    _cve(75912): ("GHSA-c6mw-8xh8-gpq6", "high", (">=0.3.27,<0.8.41",), (">=0.3.27,<=0.8.41",)),
    _cve(75913): ("GHSA-7j5w-7r7x-9v27", "critical", (">=0.3.27,<0.8.41",), (">=0.3.27,<=0.8.41",)),
    _cve(75914): ("GHSA-w7wx-5q49-r59w", "high", (">=0.8.32,<0.8.41",), (">=0.8.32,<=0.8.41",)),
    _cve(75915): ("GHSA-h539-c7r8-3xq4", "high", (">=0.8.32,<0.8.41",), (">=0.8.32,<=0.8.41",)),
}
#: Every DeepSeek-TUI advisory's range on npm `codewhale` and crates.io `codewhale-tui`.
CODEWHALE = (">=0.8.41,<0.8.64",)

ROWS = (*OPENCLAW, *WEBUI_NVD, *WEBUI_OSV, *WEBUI_REPO, *KNOWNS_NVD, *KNOWNS_OSV, *ROUTER_NVD, *ROUTER_OSV,
        *DEEPSEEK)
#: GitHub's advisories the feed reads from OSV, by the CVE row of each.
OSV_LANE: dict[str, str] = {
    **{cve: ghsa for cve, (ghsa, _l, _s) in WEBUI_OSV.items()},
    **{cve: ghsa for cve, (ghsa, _l, _s) in KNOWNS_OSV.items()},
    **{cve: ghsa for cve, (ghsa, _l, _s) in ROUTER_OSV.items()},
    **{cve: ghsa for cve, (ghsa, _l, _s, _c) in DEEPSEEK.items()},
}
#: The records VulnCheck filed, each naming its package by a package URL.
VULNCHECK = (*OPENCLAW, *WEBUI_NVD, *KNOWNS_NVD, *KNOWNS_OSV, *ROUTER_NVD, *DEEPSEEK)



def _pin(name: str, floor: tuple[int, ...]) -> str:
    """The rule id of the one pin for `name` that reports every release below `floor`. Each such id
    embeds its own record, which an older section answers, so the section names these pins in words;
    and this module asserts nothing about when either pin stays quiet."""
    (rule_id,) = [p.rule_id for p in mcp_cve_pins_2026_07._PINS
                  if name in p.names and p.floor == floor and p.introduced is None]
    return rule_id


#: The two pins whose floors records here run past.
OPENCLAW_PIN = _pin("openclaw", (2026, 7, 1))
ROUTER_PIN = _pin("9router", (0, 5, 2))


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


def _osv_entries(ident: str) -> list[dict[str, Any]]:
    record = _osv(ident)
    return [e for ecosystem in ("npm", "PyPI", "crates.io") for e in advisory_feed.advisory_entries(record, ecosystem)]


def _page() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / f"{PAGE}.json").read_text(encoding="utf-8"))
    return data


def _repo_entries() -> list[dict[str, Any]]:
    rows = advisory_feed.load_repo_sources()
    return [e for a in _page() for e in advisory_feed.repo_advisory_entries(a, "open-webui/open-webui", rows)]


def _purls(cve: str) -> set[str | None]:
    return {d.get("packageURL") for a in _nvd(cve).get("affected", []) for d in a.get("affectedData", [])}


_LOCK = ('version = 3\n\n[[package]]\nname = "demo"\nversion = "0.1.0"\ndependencies = [\n "{name}",\n]\n\n'
         '[[package]]\nname = "{name}"\nversion = "{version}"\n'
         'source = "registry+https://github.com/rust-lang/crates.io-index"\n')


def _project(root: Path, ecosystem: str, name: str, version: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    if ecosystem == "npm":
        (root / "package.json").write_text(
            json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}}), encoding="utf-8")
    elif ecosystem == "PyPI":
        (root / "requirements.txt").write_text(f"{name}=={version}\n", encoding="utf-8")
    else:
        (root / "Cargo.lock").write_text(_LOCK.format(name=name, version=version), encoding="utf-8")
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


def _lists(ecosystem: str, version: str, specs: tuple[str, ...]) -> bool:
    """Whether a range as written above lists `version`, in the registry's order (on npm a
    pre-release sorts below its release, so `>=2026.7.1-2` lists 2026.7.1)."""
    key = advisory_feed.version_order(ecosystem, version)
    assert key is not None, version

    def holds(part: str) -> bool:
        match = _BOUND.fullmatch(part)
        assert match, part
        op, bound = match.groups()
        other = advisory_feed.version_order(ecosystem, bound)
        assert other is not None, bound
        return {"==": key == other, "<=": key <= other, ">=": key >= other, "<": key < other}[op]

    return any(all(holds(p) for p in spec.split(",")) for spec in specs)


def _range(spec: str) -> dict[str, str]:
    """One of the specifier strings above as the feed writes a range."""
    out = {"introduced": "0"}
    for part in spec.split(","):
        match = _BOUND.fullmatch(part)
        assert match, part
        op, bound = match.groups()
        out[{">=": "introduced", "<": "fixed", "<=": "last_affected"}[op]] = bound
    return out


def _ranges(specs: tuple[str, ...]) -> list[dict[str, str]]:
    return sorted((_range(s) for s in specs), key=lambda r: sorted(r.items()))


def _sorted(ranges: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted(ranges, key=lambda r: sorted(r.items()))


# ---- the saved records ----------------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    """VulnCheck's records name the package by its URL, DeepSeek-TUI's all four; GitHub's name a
    product only."""
    for cve in ROWS:
        assert _nvd(cve)["id"] == cve
    for table, purls in ((OPENCLAW, {"pkg:npm/openclaw"}), (WEBUI_NVD, {"pkg:pypi/open-webui"}),
                         (KNOWNS_NVD, {"pkg:npm/knowns"}), (KNOWNS_OSV, {"pkg:npm/knowns"}),
                         (ROUTER_NVD, {"pkg:npm/9router"}),
                         (DEEPSEEK, {"pkg:npm/deepseek-tui", "pkg:npm/codewhale", "pkg:cargo/deepseek-tui",
                                     "pkg:cargo/codewhale-tui"})):
        for cve in table:
            assert (_nvd(cve)["sourceIdentifier"], _purls(cve)) == ("disclosure@vulncheck.com", purls), cve
    for cve in (*WEBUI_OSV, *WEBUI_REPO, *ROUTER_OSV):
        assert (_nvd(cve)["sourceIdentifier"], _purls(cve)) == ("security-advisories@github.com", {None}), cve
    days = {cve: _nvd(cve)["published"][:10] for cve in ROWS}
    assert min(days.values()) == "2026-07-10" and max(days.values()) == "2026-12-24"


def test_what_the_records_say() -> None:
    for cve, words in (
        (_cve(100527), ("OpenClaw before 2026.8.2", "Browser extension relay")),
        (_cve(100546), (">= 2026.7.2 and < 2026.9.2", "Discord realtime voice")),
        (_cve(100599), ("2026.5.1 through 2026.7.0", "Google Meet")),
        (_cve(102806), ("OpenClaw before 2026.9.5", "media root allowlist")),
        (_cve(109283), ("Open WebUI from 0.11.1 before 0.11.4", "OAuth token exchange")),
        (_cve(87011), ("From 0.9.0 until 0.11.1", "backchannel-logout")),
        (_cve(154676), ("Starting in version 0.7.0 and prior to version 0.12.2", "channel message")),
        (_cve(86539), ("knowns through 0.37.8", "server-side request forgery")),
        (_cve(88939), ("knowns through 0.33.0", "project.set")),
        (_cve(86540), ("knowns versions before 0.30.0", "settings.lsp.languages")),
        (_cve(56678), ("Prior to 0.5.6", "Kiro API-key")),
        (_cve(108593), ("9router 0.4.1 through 0.5.99", "hermes-settings")),
        (_cve(75913), ("0.3.27 through 0.8.41 on crates.io", "codewhale / codewhale-tui >= 0.8.41 and < 0.8.64")),
    ):
        for word in words:
            assert word in _text(cve), (cve, word)


def test_what_nvd_maps() -> None:
    """VulnCheck's records map by their package URL to the ranges their version data gives; GitHub's
    map nothing. Six of DeepSeek-TUI's give `deepseek-tui` on crates.io a fix at 0.8.41, where
    GitHub's advisories name 0.8.41 as affected; the seventh's text and data name it too."""
    for name, ecosystem, table in (("openclaw", "npm", OPENCLAW), ("knowns", "npm", KNOWNS_NVD),
                                   ("9router", "npm", ROUTER_NVD)):
        for cve, (_level, specs) in table.items():
            (entry,) = _entries(cve)
            assert (entry["ecosystem"], entry["name"], _sorted(entry["ranges"])) == (ecosystem, name, _ranges(specs)), cve
            assert not entry.get("versions"), cve
    for cve, (ghsa, _level, specs) in WEBUI_NVD.items():
        (entry,) = _entries(cve)
        assert (entry["ecosystem"], entry["name"], entry["advisories"]) == ("PyPI", "open-webui", [ghsa]), cve
        assert _sorted(entry["ranges"]) == _ranges(specs), cve
    for cve, (ghsa, _level, specs) in KNOWNS_OSV.items():
        (entry,) = _entries(cve)
        assert (entry["name"], entry["advisories"], _sorted(entry["ranges"])) == ("knowns", [ghsa], _ranges(specs))
    for cve, (ghsa, _level, npm, _crates) in DEEPSEEK.items():
        got = {(e["ecosystem"], e["name"]): (_sorted(e["ranges"]), e["advisories"]) for e in _entries(cve)}
        end = "last_affected" if cve == _cve(75913) else "fixed"
        crates = [{end: "0.8.41", "introduced": _range(npm[0])["introduced"]}]
        assert got == {("npm", "deepseek-tui"): (_ranges(npm), [ghsa]), ("crates.io", "deepseek-tui"): (crates, [ghsa]),
                       ("npm", "codewhale"): (_ranges(CODEWHALE), [ghsa]),
                       ("crates.io", "codewhale-tui"): (_ranges(CODEWHALE), [ghsa])}, cve
    for cve in (*WEBUI_OSV, *WEBUI_REPO, *ROUTER_OSV):
        assert _entries(cve) == [], cve


def test_the_osv_records() -> None:
    """GitHub's advisories, as OSV served them, each under its CVE id, with the ranges above."""
    for table, ecosystem, name in ((WEBUI_OSV, "PyPI", "open-webui"), (KNOWNS_OSV, "npm", "knowns"),
                                   (ROUTER_OSV, "npm", "9router")):
        for cve, (ghsa, _level, specs) in table.items():
            record = _osv(ghsa)
            assert (record["id"], record.get("withdrawn"), record["aliases"][0]) == (ghsa, None, cve), cve
            # Open WebUI's carry PyPI's own advisory id beside the CVE's.
            assert all(a.startswith("PYSEC-") for a in record["aliases"][1:]) and (ecosystem == "PyPI") == (
                len(record["aliases"]) == 2), cve
            (entry,) = _osv_entries(ghsa)
            assert (entry["ecosystem"], entry["name"], _sorted(entry["ranges"])) == (ecosystem, name, _ranges(specs)), cve
    for cve, (ghsa, _level, npm, crates) in DEEPSEEK.items():
        record = _osv(ghsa)
        assert (record["id"], record.get("withdrawn"), record["aliases"]) == (ghsa, None, [cve]), cve
        got = {(e["ecosystem"], e["name"]): _sorted(e["ranges"]) for e in _osv_entries(ghsa)}
        assert got == {("npm", "deepseek-tui"): _ranges(npm), ("crates.io", "deepseek-tui"): _ranges(crates),
                       ("npm", "codewhale"): _ranges(CODEWHALE), ("crates.io", "codewhale-tui"): _ranges(CODEWHALE)}, cve
    published = sorted(_osv(ghsa)["published"][:10] for ghsa in OSV_LANE.values())
    assert (published[0], published[-1]) == ("2026-09-04", "2026-10-06")


def test_the_canned_page() -> None:
    """The page holds the 36 advisories Open WebUI's repository published for these records, none
    withdrawn. VulnCheck's records carry the CVE id of the advisory each cites, and the feed drops
    those 19, and GitHub's 16 that OSV serves, as twins; the one OSV does not carry stays."""
    page = _page()
    by_id = {a["ghsa_id"]: a for a in page}
    wanted = {**{g: c for c, (g, _l, _s) in WEBUI_NVD.items()}, **{g: c for c, (g, _l, _s) in WEBUI_OSV.items()},
              **{g: c for c, (g, _l, _s) in WEBUI_REPO.items()}}
    assert sorted(by_id) == sorted(wanted)
    for ghsa, cve in wanted.items():
        assert (by_id[ghsa]["state"], by_id[ghsa]["withdrawn_at"], by_id[ghsa]["cve_id"]) == ("published", None, cve)
    repo = _repo_entries()
    assert sorted(e["id"] for e in repo) == sorted(wanted)
    covered = [e for cve in WEBUI_NVD for e in _entries(cve)] + [
        e for cve in WEBUI_OSV for e in _osv_entries(WEBUI_OSV[cve][0])]
    kept, dropped = advisory_feed.without_twins(covered, repo)
    assert (sorted(e["id"] for e in kept), dropped) == (["GHSA-3vvh-g22g-jq6r"], 35)
    ((ghsa, _level, specs),) = WEBUI_REPO.values()
    (entry,) = kept
    assert (entry["aliases"], _sorted(entry["ranges"])) == ([_cve(154676)], _ranges(specs))
    assert by_id[ghsa]["published_at"][:10] == "2026-10-18"


def test_vulncheck_s_cited_records_drop_out_as_osv_s_twins() -> None:
    """VulnCheck's records of DeepSeek-TUI's seven advisories and of Knowns' one cite the advisory OSV
    serves under the same CVE id; the feed drops each of their entries, so it reads each flaw from
    OSV, which names 0.8.41 on crates.io as affected."""
    osv = [e for cve in (*DEEPSEEK, *KNOWNS_OSV) for e in _osv_entries(OSV_LANE[cve])]
    nvd = [e for cve in (*DEEPSEEK, *KNOWNS_OSV) for e in _entries(cve)]
    assert advisory_feed.without_osv_twins(osv, nvd) == ([], 29)


# ---- the feed -------------------------------------------------------------------------------


def _refresh() -> Any:
    spec = importlib.util.spec_from_file_location("refresh_bundled_batch_1226f",
                                                  REPO / "scripts" / "refresh_bundled_advisories.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _all_entries() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    osv = [e for ghsa in OSV_LANE.values() for e in _osv_entries(ghsa)]
    nvd = [e for cve in ROWS for e in _entries(cve)]
    return osv, nvd


def _document(osv: list[dict[str, Any]], nvd: list[dict[str, Any]]) -> dict[str, Any]:
    return {"generated_at": "2026-12-26T12:00:00Z", "source": "test", "entries": osv, "nvd": nvd, "launch": [],
            "repo_advisories": _repo_entries()}


def _feed_document() -> dict[str, Any]:
    """A bundled feed holding only what these records give, read as the refresh reads them and kept
    to the bundle's lane: the repository rows from the saved page, NVD's entries from the saved
    records, and OSV's from GitHub's advisories."""
    lane = _refresh().bundle_lane
    osv, nvd = _all_entries()
    return _document([e for e in osv if lane(e["ecosystem"], e["name"]) is not None],
                     [e for e in nvd if lane(e["ecosystem"], e["name"]) is not None])


@pytest.fixture(scope="module")
def _feed_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("feed") / "advisories.json"
    path.write_text(json.dumps(_feed_document()), encoding="utf-8")
    return path


@pytest.fixture
def built_feed(_feed_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", _feed_path)
    return _feed_path


def test_the_bundle_s_lane_admits_every_package_they_name() -> None:
    """The lane admits every package these records name, `codewhale-tui` on crates.io included, so it
    drops no entry of theirs."""
    lane = _refresh().bundle_lane
    osv, nvd = _all_entries()
    assert [e["id"] for e in (*osv, *nvd) if lane(e["ecosystem"], e["name"]) is None] == []
    for ecosystem, name in RELEASES:
        assert lane(ecosystem, name) is not None, name


def _table(ecosystem: str, name: str) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Each record the feed names a package's releases by, with its level and ranges."""
    if name == "openclaw":
        return dict(OPENCLAW)
    if name == "open-webui":
        return {cve: (level, specs) for table in (WEBUI_NVD, WEBUI_OSV, WEBUI_REPO)
                for cve, (_g, level, specs) in table.items()}
    if name == "knowns":
        return {**KNOWNS_NVD, **{cve: (level, specs) for cve, (_g, level, specs) in KNOWNS_OSV.items()}}
    if name == "9router":
        return {**ROUTER_NVD, **{cve: (level, specs) for cve, (_g, level, specs) in ROUTER_OSV.items()}}
    if name == "deepseek-tui":
        return {cve: (level, npm if ecosystem == "npm" else crates)
                for cve, (_g, level, npm, crates) in DEEPSEEK.items()}
    return {cve: (level, CODEWHALE) for cve, (_g, level, _n, _c) in DEEPSEEK.items()}


#: The releases measured: for each record the highest and lowest its ranges list and each fix, or
#: the next release past a range that ends on its last affected one.
RELEASES: dict[tuple[str, str], tuple[str, ...]] = {
    ("npm", "openclaw"): ("0.0.1", "2026.2.26", "2026.3.22", "2026.3.28-beta.1", "2026.3.28", "2026.4.5", "2026.4.10",
                          "2026.4.25", "2026.5.2-beta.1", "2026.5.2", "2026.5.12", "2026.5.28", "2026.6.6", "2026.6.9",
                          "2026.7.1-beta.6", "2026.7.1", "2026.7.1-2", "2026.7.33", "2026.8.1-beta.3", "2026.8.1",
                          "2026.8.2", "2026.9.1", "2026.9.2", "2026.9.4", "2026.9.5"),
    ("PyPI", "open-webui"): ("0.1.124", "0.6.0", "0.6.27", "0.6.31", "0.6.33", "0.6.41", "0.6.42", "0.7.0", "0.8.0",
                             "0.8.6", "0.8.8", "0.8.11", "0.9.0", "0.9.5", "0.9.6", "0.10.0", "0.11.0", "0.11.1",
                             "0.11.3", "0.11.4", "0.12.1", "0.12.2"),
    ("npm", "knowns"): ("0.1.0", "0.29.1", "0.30.0", "0.31.0", "0.33.0", "0.34.0", "0.37.8"),
    ("npm", "9router"): ("0.2.13", "0.4.1", "0.4.80", "0.5.2", "0.5.3", "0.5.4", "0.5.8", "0.5.99", "0.5.104"),
    ("npm", "deepseek-tui"): ("0.3.28", "0.8.7", "0.8.8", "0.8.32", "0.8.39", "0.8.41"),
    ("crates.io", "deepseek-tui"): ("0.3.26", "0.3.27", "0.8.4", "0.8.7", "0.8.8", "0.8.31", "0.8.32", "0.8.41"),
    ("npm", "codewhale"): ("0.8.41", "0.8.63", "0.8.64"),
    ("crates.io", "codewhale-tui"): ("0.8.41", "0.8.63", "0.8.64"),
}
_CASES = [(ecosystem, name, version) for (ecosystem, name), versions in RELEASES.items() for version in versions]
#: The two Knowns records that end at its latest release.
NO_RELEASE_PAST = (_cve(86539), _cve(88937))


@pytest.mark.parametrize(("ecosystem", "name", "version"), _CASES)
def test_the_feed_names_each_record_on_the_releases_its_range_lists(
        tmp_path: Path, built_feed: Path, ecosystem: str, name: str, version: str) -> None:
    """On each release measured, AAK-KNOWN-VULN-001 names exactly the records whose ranges list it,
    each at its level, and none on a fix."""
    table = _table(ecosystem, name)
    named = _named(_project(tmp_path, ecosystem, name, version))
    assert {i: level for i, level in named.items() if i in table} == {
        i: level for i, (level, specs) in table.items() if _lists(ecosystem, version, specs)}


def test_each_record_has_a_release_named_and_one_not() -> None:
    """The releases measured hold, for every record, one its ranges list and each fix it names (for
    9router's 0.5.6, which npm lacks, the first release past it); and one they do not list, but for
    the two Knowns records that end at the latest release."""
    for (ecosystem, name), versions in RELEASES.items():
        for ident, (_level, specs) in _table(ecosystem, name).items():
            assert any(_lists(ecosystem, v, specs) for v in versions), (name, ident)
            if ident not in NO_RELEASE_PAST:
                assert any(not _lists(ecosystem, v, specs) for v in versions), (name, ident)
            for spec in specs:
                if "<" in spec and "<=" not in spec:
                    fix = spec.rpartition("<")[2]
                    assert UNPUBLISHED_FIX.get((ecosystem, name, fix), fix) in versions, (name, ident, spec)
    assert all(spec.endswith("<=0.37.8") for cve in NO_RELEASE_PAST for spec in KNOWNS_NVD[cve][1])


# ---- the pins beside them -------------------------------------------------------------------


def test_the_floors_stay() -> None:
    """The watcher titles 40 OpenClaw records and one 9router record `pin floor stale`. Each floor is
    its own record's fix, and these are other flaws, so the floors stay: each package keeps one pin
    from its first release, with the floor it had."""
    for name, pin, floor in (("openclaw", OPENCLAW_PIN, (2026, 7, 1)), ("9router", ROUTER_PIN, (0, 5, 2))):
        rows = {p.rule_id: p.floor for p in mcp_cve_pins_2026_07._PINS if name in p.names and p.introduced is None}
        assert rows == {pin: floor}, name


def test_no_rule_cites_these_records() -> None:
    for ident in (*ROWS, *OSV_LANE.values()):
        assert not [r for r, d in RULES.items() if ident in (*d.cve_references, *d.incident_references)], ident


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1226f", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 200   # measures the dedup, not the cap
    return module


#: The dry runs' 119 days.
_WINDOW = 24 * 119
_OSV_PACKAGES = {"9router": (*ROUTER_OSV,), "knowns": (*KNOWNS_OSV,), "open-webui": (*WEBUI_OSV,),
                 "deepseek-tui": (*DEEPSEEK,), "codewhale": (*DEEPSEEK,)}


def _osv_http(url: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """OSV's API over the saved records: the query batch lists each package's records, and a record's
    URL serves it."""
    if payload is not None:
        return {"results": [
            {"vulns": [{"id": OSV_LANE[cve], "modified": _osv(OSV_LANE[cve])["modified"]}
                       for cve in _OSV_PACKAGES.get(q["package"]["name"], ())]}
            for q in payload["queries"]]}
    return _osv(url.rsplit("/", 1)[1])


def _repo_http(url: str, _token: str) -> object:
    return _page() if "/repos/open-webui/open-webui/security-advisories" in url else []


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    package = [{"cve": _nvd(cve)} for cve in ROWS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: [],
        osv_source=lambda suppressed: w.osv_records(
            suppressed, packages=[("npm", "9router"), ("npm", "knowns"), ("PyPI", "open-webui"),
                                  ("npm", "deepseek-tui"), ("npm", "codewhale")],
            window_hours=_WINDOW, http=_osv_http, scorer=lambda _cve: None, ghsa_scorer=lambda _ghsa: None, now=NOW),
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": package}], window_hours=_WINDOW, now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo == "open-webui/open-webui"],
            http=_repo_http, token="t", window_hours=_WINDOW, now=NOW),
    )
    return sorted(found, key=lambda entry: str(entry["id"]))


_HEADING = re.compile(r"\n## 2026-12-26 \((?:f, unreleased|v\d+\.\d+\.\d+, f)\): 115 records ")
_LABEL = re.compile(r"\((?:f, unreleased|v\d+\.\d+\.\d+, f)\)")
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


def test_without_this_section_the_watcher_files_all_115(tmp_path: Path) -> None:
    """Every record here; 41 come titled as a stale floor: the OpenClaw records whose range lists
    2026.7.1, that pin's floor, and the 9router record, whose range lists 0.5.2."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert [entry["id"] for entry in found] == sorted(ROWS)
    stale = {entry["id"]: entry["title"].split(": ", 1)[1].split(", ")[0]
             for entry in found if entry.get("title", "").startswith("pin floor stale: ")}
    expected = {cve: OPENCLAW_PIN for cve, (_l, specs) in OPENCLAW.items() if _lists("npm", "2026.7.1", specs)}
    assert len(expected) == 40
    assert stale == {**expected, _cve(108593): ROUTER_PIN}


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines() if line.startswith("| CVE-")}


def _cvss(row: str) -> float:
    return float(row.split(" | ")[1].split(" ")[0])


def _cell(cve: str) -> str:
    """A row's CVSS cell: the score the watcher would file the CVE with (`pick_cvss`), marked when it
    is CVSS 4.0."""
    picked = _watcher().pick_cvss(_nvd(cve)["metrics"])
    return f"{picked['score']:.1f}" + (" (4.0)" if picked["version"] == "4.0" else "")


def _level(cve: str) -> str:
    levels = {level for (ecosystem, name) in RELEASES for i, (level, _s) in _table(ecosystem, name).items() if i == cve}
    (level,) = levels
    return level


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert set(rows) == set(ROWS) and len(rows) == 115
    scores = [_cvss(row) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for cve, row in rows.items():
        assert row.rstrip().endswith("| not filed |"), row
        assert "out of scope" not in row.lower(), cve
        assert "**Advisory feed**" in row, cve
        assert row.split(" | ")[1] == _cell(cve), cve
        assert f" at {_level(cve).upper()}" in row, cve
    for cve, ghsa in OSV_LANE.items():
        assert f"GitHub's advisory ({ghsa})" in rows[cve], cve
    for cve in DEEPSEEK:
        assert "crates.io `codewhale-tui` from 0.8.41 below 0.8.64" in rows[cve] and "lane" not in rows[cve], cve
    for cve in NO_RELEASE_PAST:
        assert "latest" in rows[cve], cve


def test_the_heading_counts_match_the_rows() -> None:
    rows = _rows()
    heading = _section().splitlines()[1]
    assert _LABEL.sub("(LABEL)", heading, count=1) == (
        f"## 2026-12-26 (LABEL): {len(rows)} records the watcher has not filed, {len(rows)} left to the "
        "advisory feed")


def test_the_section_names_no_record_another_section_names() -> None:
    """The pins whose ids embed older records are named in words: an id written here would stop those
    sections' tests from seeing the watcher file them without them."""
    named = set(_IDS.findall(_section()))
    cited = {ghsa for ghsa, _l, _s in (*WEBUI_NVD.values(), *WEBUI_REPO.values())}
    assert named == {*ROWS, *OSV_LANE.values(), *cited}
    assert not named & set(_IDS.findall(_without_section()))
    for prefix in ("AAK-MCP-OPENCLAW-", "AAK-OPENCLAW-", "AAK-MCP-9ROUTER-"):
        assert prefix not in _section(), prefix


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-26" for m in _SECTION_DATE.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1226f", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_rows() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in ROWS:
        assert cve in shipped and cve not in out_of_scope, cve
        assert shipped[cve][0].isoformat() == "2026-12-26", cve


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in ROWS:
        assert published[cve] == _nvd(cve)["published"], cve

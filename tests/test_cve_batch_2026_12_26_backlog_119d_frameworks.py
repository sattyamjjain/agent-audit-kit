"""The 26 Dec 2026 (g) ledger section, in CHANGELOG.cves.md: the records of 61 to 119 days back for
agent frameworks: Langflow, PraisonAI, Flowise, Omnigent, Letta, LangBot, Atomic Agents, GPT
Researcher, open-multi-agent, Serena, LangGraph's API server, DB-GPT and AgentScope.

Lifted-cap watcher dry runs over 119 days printed 483 records that no section answers and that the
watcher, reading 7 days back, never filed. The (d) and (f) sections answer 227; this one
answers 120 more: IBM's records of Langflow, which NVD maps by a reviewed row; VulnCheck's, which
name the npm or PyPI package; and GitHub's advisories, which OSV serves. Each is left to the
advisory feed only where a feed built here from the saved records, through the bundle's lane, names
it on the releases its range lists and on no fix.

Four of these records, VulnCheck's of Flowise, also name `flowise-components` on npm. The bundle's
lane admits it since #1677, but the refresh carries NVD's entries over from its previous copy, which
holds none for it, so the bundled feed names none of the four on it; a feed built from the same
records with NVD's entries for it does, measured below.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-26; GitHub's advisories and PyPI's records of the same flaws, as OSV served them, under
tests/fixtures/osv; and GitHub's own record of the one advisory with no CVE id, which the watcher
reads its score from, under tests/fixtures/github_advisories. Nothing here touches the network.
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
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
GITHUB = HERE / "fixtures" / "github_advisories"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
LAUNCH = "AAK-KNOWN-VULN-002"


def _cve(n: int) -> str:
    return f"CVE-2026-{n}"


#: Each record: the lane its feed entry comes from (`nvd`, NVD's record; `osv`, the OSV record
#: named), the level the feed names it at, and its ranges on each package the bundle's lane admits.
ROWS: dict[str, tuple[str, str | None, str, dict[tuple[str, str], tuple[str, ...]]]] = {
    _cve(7700): ("osv", "GHSA-9fpm-3445-2vx4", "high", {("PyPI", "langflow"): (">=1.3.0,<1.10.3",)}),
    _cve(8447): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(8505): ("osv", "GHSA-cf6m-vc3m-7cgm", "critical", {("PyPI", "langflow"): (">=1.7.0,<1.9.1",)}),
    _cve(9138): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(9205): ("osv", "GHSA-jxw3-mjmx-3pqm", "critical", {("PyPI", "langflow"): ("<1.10.1",)}),
    _cve(9225): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(10561): ("osv", "GHSA-8qpj-27x8-pwpq", "critical", {("PyPI", "langflow"): ("<1.10.1",)}),
    _cve(12763): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(12765): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.10.2",)}),
    _cve(12766): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(12767): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(12944): ("nvd", None, "critical", {("PyPI", "langflow"): (">=1.0.0,<=1.10.0",)}),
    _cve(14470): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.10.2",)}),
    _cve(17621): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.10.2",)}),
    _cve(17622): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.10.2",)}),
    _cve(17627): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.10.2",)}),
    _cve(17628): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.10.2",)}),
    _cve(17631): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.10.2",)}),
    _cve(19298): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(19299): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(19300): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(19301): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(19302): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(19303): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(19304): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(19305): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(19306): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.2",)}),
    _cve(51886): ("osv", "GHSA-w584-2h2r-2hvf", "high", {("PyPI", "langflow"): (">=1.7.2,<1.10.1",)}),
    _cve(55236): ("osv", "GHSA-jfj5-wrj9-63x4", "medium", {("PyPI", "langgraph-api"): ("<0.10.0",)}),
    _cve(55522): ("osv", "GHSA-hxmv-c4g6-5fqc", "high", {
        ("PyPI", "praisonaiagents"): (">=0.12.12,<1.6.58",),
        ("PyPI", "praisonai"): (">=3.9.26,<4.6.58",),
    }),
    _cve(55523): ("osv", "GHSA-8hjw-25cg-g52h", "high", {("PyPI", "praisonaiagents"): (">=1.5.128,<1.6.58",)}),
    _cve(55524): ("osv", "GHSA-vg6p-v9vm-6fgj", "high", {("PyPI", "praisonaiagents"): ("<1.6.58",)}),
    _cve(55525): ("osv", "GHSA-5r34-2g38-6569", "high", {("PyPI", "praisonaiagents"): ("<1.6.58",)}),
    _cve(55526): ("osv", "GHSA-x44h-65qv-cw74", "high", {("PyPI", "praisonaiagents"): ("<1.6.58",)}),
    _cve(55527): ("osv", "GHSA-gxmw-5f7x-6g22", "high", {("PyPI", "praisonaiagents"): ("<1.6.58",)}),
    _cve(55528): ("osv", "GHSA-7g3p-92qq-8wvh", "high", {("PyPI", "praisonaiagents"): ("<1.6.58",)}),
    _cve(55530): ("osv", "GHSA-cfxv-8fw8-rwpv", "medium", {("PyPI", "praisonaiagents"): ("<1.6.58",)}),
    _cve(55533): ("osv", "GHSA-gfq8-hmph-9gjv", "high", {("PyPI", "praisonai"): ("<4.6.58",)}),
    _cve(55534): ("osv", "GHSA-7ww9-85pg-cv4x", "high", {("PyPI", "praisonai"): (">=4.6.34,<4.6.58",)}),
    _cve(55535): ("osv", "GHSA-hmfx-4v44-9qw9", "medium", {("PyPI", "praisonai"): ("<4.6.58",)}),
    _cve(55536): ("osv", "GHSA-6g6r-q6gw-w8fg", "critical", {("PyPI", "praisonai"): ("<4.6.58",)}),
    _cve(55537): ("osv", "GHSA-rg5q-pp8p-f7jm", "high", {("PyPI", "praisonai"): ("<4.6.58",)}),
    _cve(55538): ("osv", "GHSA-r7v3-x45f-g7hp", "high", {("PyPI", "praisonai"): ("<4.6.58",)}),
    _cve(55539): ("osv", "GHSA-2jgc-f764-c5r2", "high", {("PyPI", "praisonai"): ("<4.6.58",)}),
    _cve(55540): ("osv", "GHSA-ch89-h4r2-c8f8", "high", {("PyPI", "praisonai"): ("<4.6.58",)}),
    _cve(55541): ("osv", "GHSA-pvxx-r596-f5qj", "high", {("PyPI", "praisonai"): ("<4.6.58",)}),
    _cve(60085): ("osv", "GHSA-5r6c-gj4g-r697", "high", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(60086): ("osv", "GHSA-4r3p-w3mc-5v34", "medium", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(60087): ("osv", "GHSA-29r9-67vg-qj56", "medium", {("PyPI", "praisonaiagents"): ("<1.6.78",)}),
    _cve(60088): ("osv", "GHSA-xpx6-x8c2-mw5w", "medium", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(60089): ("osv", "GHSA-qjw5-xwrp-xwpq", "medium", {("PyPI", "praisonaiagents"): ("<1.6.78",)}),
    _cve(60090): ("osv", "GHSA-wf65-4jjx-q444", "medium", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(60091): ("osv", "GHSA-4w49-gwv8-fpjg", "high", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(61426): ("osv", "GHSA-6wjp-v33h-5cvq", "high", {("npm", "praisonai"): ("<1.7.3",)}),
    _cve(61428): ("osv", "GHSA-qj9c-59p6-8cgx", "high", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(61429): ("osv", "GHSA-6g59-gm2v-qhvq", "high", {("PyPI", "praisonaiagents"): ("<1.6.78",)}),
    _cve(61430): ("osv", "GHSA-qg25-6gc4-48mg", "high", {("PyPI", "praisonaiagents"): ("<1.6.78",)}),
    _cve(61431): ("osv", "GHSA-q7m5-3jmv-vm48", "medium", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(61432): ("osv", "GHSA-4xxv-6wmf-xf45", "medium", {("PyPI", "praisonaiagents"): ("<1.6.78",)}),
    _cve(61433): ("osv", "GHSA-79fv-7hq9-w7xg", "high", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(61434): ("osv", "GHSA-cv3g-hj65-pcfh", "high", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(61435): ("osv", "GHSA-2gpf-2492-q9jh", "high", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(61436): ("osv", "GHSA-7c92-x8vg-4258", "high", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(61437): ("osv", "GHSA-4gfv-wg42-7jw5", "high", {("PyPI", "praisonaiagents"): ("<1.6.78",)}),
    _cve(61439): ("osv", "GHSA-fj8f-m44g-c479", "high", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(61443): ("osv", "GHSA-c44f-37qr-gw3f", "high", {("PyPI", "praisonaiagents"): ("<1.6.78",)}),
    _cve(61444): ("osv", "GHSA-g6j7-pffp-8whg", "critical", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(61445): ("osv", "GHSA-9mp3-24cc-77mg", "critical", {("PyPI", "praisonai"): ("<4.6.78",)}),
    _cve(61446): ("osv", "GHSA-m6wp-h223-4c8g", "high", {("PyPI", "praisonaiagents"): ("<1.6.78",)}),
    _cve(61447): ("osv", "GHSA-2xv2-w8cq-5gxw", "critical", {("PyPI", "praisonaiagents"): ("<1.6.78",)}),
    _cve(62675): ("osv", "GHSA-756x-9hf6-q4h4", "high", {("PyPI", "omnigent"): ("<0.3.0",)}),
    _cve(62676): ("osv", "GHSA-7mqg-cx4g-x2rf", "high", {("PyPI", "omnigent"): ("<0.3.0",)}),
    _cve(62677): ("osv", "GHSA-p8rw-8qj3-hf33", "high", {("PyPI", "omnigent"): ("<0.3.0",)}),
    "CVE-2025-65720": ("osv", "GHSA-8j86-h8gg-797p", "critical", {
        ("PyPI", "gpt-researcher"): (">=0.14.5,<=0.14.7",),
    }),
    _cve(73487): ("osv", "GHSA-w7x8-q2gp-5cgg", "critical", {
        ("npm", "flowise"): ("<3.1.3",),
        ("npm", "flowise-components"): ("<3.1.3",),
    }),
    _cve(76059): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(77932): ("nvd", None, "critical", {("PyPI", "dbgpt-app"): ("<=0.8.2",)}),
    _cve(77936): ("nvd", None, "critical", {("PyPI", "letta"): ("<=0.16.8",)}),
    _cve(77937): ("nvd", None, "high", {("PyPI", "letta"): ("<=0.16.8",)}),
    _cve(77938): ("nvd", None, "medium", {("PyPI", "letta"): ("<=0.16.8",)}),
    _cve(78569): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(78571): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(79723): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(79724): ("nvd", None, "critical", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(79725): ("nvd", None, "medium", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(79742): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(81204): ("nvd", None, "critical", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(81211): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(81213): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(81265): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(81268): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(81940): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.11.5",)}),
    _cve(84889): ("nvd", None, "high", {("PyPI", "langflow"): (">=1.0.0,<=1.10.3",)}),
    _cve(85685): ("nvd", None, "high", {("PyPI", "agentscope"): ("<=2.0.7.post1",)}),
    _cve(90533): ("nvd", None, "medium", {("npm", "flowise"): ("<3.1.4",)}),
    _cve(90534): ("nvd", None, "medium", {("npm", "flowise"): ("<3.1.4",)}),
    _cve(90535): ("nvd", None, "high", {("npm", "flowise"): ("<3.1.4",)}),
    _cve(90562): ("nvd", None, "high", {("PyPI", "langbot"): (">=4.0.8.1,<4.10.11",)}),
    _cve(91929): ("nvd", None, "high", {("npm", "flowise"): ("<3.1.4",)}),
    _cve(91930): ("nvd", None, "high", {("npm", "flowise"): ("<3.1.4",)}),
    _cve(91933): ("nvd", None, "high", {("npm", "flowise"): ("<3.1.4",)}),
    _cve(91934): ("nvd", None, "high", {("npm", "flowise"): ("<3.1.4",)}),
    _cve(91935): ("nvd", None, "high", {("npm", "flowise"): ("<3.1.4",)}),
    _cve(91936): ("nvd", None, "medium", {("npm", "flowise"): ("<3.1.4",)}),
    _cve(91937): ("nvd", None, "high", {("npm", "flowise"): ("<3.1.4",)}),
    _cve(91938): ("nvd", None, "high", {("npm", "flowise"): ("<3.1.4",)}),
    _cve(91987): ("osv", "GHSA-j659-8xh6-5pq5", "high", {("PyPI", "atomic-agents-stack"): ("<1.1.0",)}),
    _cve(91989): ("osv", "GHSA-rm43-82j9-r4mj", "high", {("PyPI", "atomic-agents-stack"): ("<1.1.0",)}),
    _cve(100605): ("nvd", None, "high", {("npm", "flowise"): ("<=3.1.4",)}),
    _cve(100606): ("nvd", None, "high", {("npm", "flowise"): ("<=3.1.4",)}),
    _cve(100607): ("nvd", None, "high", {("npm", "flowise"): ("<=3.1.4",)}),
    _cve(100608): ("nvd", None, "high", {("npm", "flowise"): ("<=3.1.4",)}),
    _cve(100609): ("nvd", None, "medium", {("npm", "flowise"): ("<=3.1.4",)}),
    _cve(100610): ("nvd", None, "high", {("npm", "flowise"): ("<=3.1.4",)}),
    _cve(105698): ("osv", "GHSA-gh98-4phw-6fmw", "medium", {
        ("PyPI", "langflow"): (">=1.0.0,<1.10.1",),
        ("PyPI", "langflow-base"): ("<0.10.1",),
    }),
    _cve(108600): ("nvd", None, "medium", {("npm", "@open-multi-agent/core"): (">=1.5.0,<=1.21.2",)}),
    _cve(109965): ("nvd", None, "high", {("PyPI", "serena-agent"): ("<2.0.0",)}),
    _cve(112015): ("nvd", None, "high", {("PyPI", "omnigent"): (">=0.3.0,<0.14.0",)}),
    _cve(112265): ("nvd", None, "medium", {("PyPI", "langbot"): ("<=4.11.0",)}),
    "GHSA-j8f7-x8jm-wmm4": ("osv", "GHSA-j8f7-x8jm-wmm4", "medium", {
        ("PyPI", "langflow"): ("<1.10.3",),
        ("PyPI", "langflow-base"): ("<0.10.3",),
        ("PyPI", "lfx"): ("<1.10.3",),
        ("PyPI", "lfx-docling"): ("<0.1.2",),
    }),
}

#: The package records here name that the bundled feed's NVD entries do not reach, with each record's
#: ranges there: the lane admits `flowise-components` since #1677, but the refresh carries NVD's
#: entries over from its previous copy (`--nvd-days 0`), which holds none for it.
LEFT_OUT: dict[tuple[str, str], dict[str, tuple[str, ...]]] = {
    ("npm", "flowise-components"): {
        _cve(91934): ("<3.1.4",),
        _cve(91935): ("<3.1.4",),
        _cve(91938): ("<3.1.4",),
        _cve(100609): ("<=3.1.4",),
    },
}

#: The CNA of each NVD record.
CNAS: dict[str, tuple[str, ...]] = {
    "cna@vuldb.com": (
        _cve(7700),
    ),
    "cve@mitre.org": (
        _cve(51886), "CVE-2025-65720",
    ),
    "disclosure@vulncheck.com": (
        _cve(60085), _cve(60086), _cve(60087), _cve(60088), _cve(60089), _cve(60090), _cve(60091), _cve(61426),
        _cve(61428), _cve(61429), _cve(61430), _cve(61431), _cve(61432), _cve(61433), _cve(61434), _cve(61435),
        _cve(61436), _cve(61437), _cve(61439), _cve(61443), _cve(61444), _cve(61445), _cve(61446), _cve(61447),
        _cve(73487), _cve(77932), _cve(77936), _cve(77937), _cve(77938), _cve(85685), _cve(90533), _cve(90534),
        _cve(90535), _cve(90562), _cve(91929), _cve(91930), _cve(91933), _cve(91934), _cve(91935), _cve(91936),
        _cve(91937), _cve(91938), _cve(91987), _cve(91989), _cve(100605), _cve(100606), _cve(100607), _cve(100608),
        _cve(100609), _cve(100610), _cve(108600), _cve(109965), _cve(112015), _cve(112265),
    ),
    "psirt@us.ibm.com": (
        _cve(8447), _cve(8505), _cve(9138), _cve(9205), _cve(9225), _cve(10561), _cve(12763), _cve(12765),
        _cve(12766), _cve(12767), _cve(12944), _cve(14470), _cve(17621), _cve(17622), _cve(17627), _cve(17628),
        _cve(17631), _cve(19298), _cve(19299), _cve(19300), _cve(19301), _cve(19302), _cve(19303), _cve(19304),
        _cve(19305), _cve(19306), _cve(76059), _cve(78569), _cve(78571), _cve(79723), _cve(79724), _cve(79725),
        _cve(79742), _cve(81204), _cve(81211), _cve(81213), _cve(81265), _cve(81268), _cve(81940), _cve(84889),
    ),
    "security-advisories@github.com": (
        _cve(55236), _cve(55522), _cve(55523), _cve(55524), _cve(55525), _cve(55526), _cve(55527), _cve(55528),
        _cve(55530), _cve(55533), _cve(55534), _cve(55535), _cve(55536), _cve(55537), _cve(55538), _cve(55539),
        _cve(55540), _cve(55541), _cve(62675), _cve(62676), _cve(62677), _cve(105698),
    ),
}

#: The releases measured: for each record the highest and lowest its ranges list and each fix, or the
#: next release past a range that ends on its last affected one (the next final release too, where the
#: next is a pre-release).
RELEASES: dict[tuple[str, str], tuple[str, ...]] = {
    ("PyPI", "agentscope"): ("0.0.1", "2.0.7.post1", "2.0.8"),
    ("PyPI", "atomic-agents-stack"): ("1.0.0", "1.1.0"),
    ("PyPI", "dbgpt-app"): ("0.8.0rc1", "0.8.0", "0.8.2"),
    ("PyPI", "gpt-researcher"): ("0.14.5", "0.14.7", "0.14.8"),
    ("PyPI", "langbot"): ("4.1.0", "4.5.1", "4.10.10", "4.10.11", "4.11.0", "4.11.1"),
    ("PyPI", "langflow"): ("0.0.31", "1.0.0", "1.3.0", "1.7.0", "1.7.2", "1.9.0", "1.9.1", "1.10.0", "1.10.1rc0",
                           "1.10.1rc3", "1.10.1", "1.10.2", "1.10.3rc0", "1.10.3", "1.11.0.dev0", "1.11.0", "1.11.2",
                           "1.11.3rc0", "1.11.3", "1.11.5", "1.11.6", "1.12.0"),
    ("PyPI", "langflow-base"): ("0.0.13", "0.10.1rc3", "0.10.1", "0.10.2", "0.10.3rc0", "0.10.3", "0.11.0"),
    ("PyPI", "langgraph-api"): ("0.0.1", "0.10.0rc3", "0.10.0"),
    ("PyPI", "letta"): ("0.1.0", "0.16.8", "0.32.13"),
    ("PyPI", "lfx"): ("0.1.0", "1.10.3rc0", "1.10.3", "1.11.0"),
    ("PyPI", "lfx-docling"): ("0.1.1", "0.1.2"),
    ("PyPI", "omnigent"): ("0.0.1rc1", "0.1.0", "0.3.0rc1", "0.3.0", "0.4.0", "0.14.0rc1", "0.14.0", "0.15.0"),
    ("PyPI", "praisonai"): ("0.0.1", "3.9.26", "4.6.34", "4.6.57", "4.6.58", "4.6.77", "4.6.81"),
    ("PyPI", "praisonaiagents"): ("0.0.1", "0.12.12", "1.5.128", "1.6.57", "1.6.58", "1.6.77", "1.6.78"),
    ("PyPI", "serena-agent"): ("0.1.3", "1.7.0", "2.0.0"),
    ("npm", "@open-multi-agent/core"): ("1.5.0", "1.21.2", "1.21.3"),
    ("npm", "flowise"): ("1.0.0", "3.1.2", "3.1.3", "3.1.4"),
    ("npm", "flowise-components"): ("1.0.0", "3.1.2", "3.1.3", "3.1.4"),
    ("npm", "praisonai"): ("1.0.0", "1.7.2", "1.7.3"),
}

#: The records of `nvd` lane, and those of `osv` lane by their OSV ids.
NVD_LANE = tuple(i for i, (lane, _o, _l, _p) in ROWS.items() if lane == "nvd")
OSV_LANE = {i: osv for i, (lane, osv, _l, _p) in ROWS.items() if lane == "osv" and osv is not None}
CVE_ROWS = tuple(i for i in ROWS if i.startswith("CVE-"))
#: The releases of each package whose ranges end on the newest release: Flowise's six through 3.1.4,
#: its last, and DB-GPT's through 0.8.2, PyPI's newest (its fix, 0.8.3, is a GitHub tag and an image).
NO_RELEASE_PAST = (*(_cve(n) for n in range(100605, 100611)), _cve(77932))
#: A fix PyPI never published, and the first release past it.
UNPUBLISHED_FIX = {("PyPI", "praisonai", "4.6.78"): "4.6.81"}
#: DB-GPT's images, which a reviewed launch row maps VulnCheck's record to.
DBGPT_IMAGES = ("eosphorosai/dbgpt-openai", "eosphorosai/dbgpt")
#: The two rules that already cite GPT Researcher's record, which no section answered.
GPT_RESEARCHER = "CVE-2025-65720"
GPT_RESEARCHER_RULES = ("AAK-GPTRESEARCHER-MCP-STDIO-MITM-001", "AAK-STDIO-001")
#: The row whose GitHub advisory an older section answers, under the rule that cites it (the
#: sidecar-dashboard wave, before the record had a CVE id): the section names that advisory in words.
OLDER_ADVISORY = {_cve(91989): "AAK-MCP-SIDECAR-NOAUTH-001"}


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
    return [e for ecosystem in ("npm", "PyPI") for e in advisory_feed.advisory_entries(_osv(ident), ecosystem)]


def _pysec(ident: str) -> tuple[str, ...]:
    """PyPI's own records of a row's flaw, which GitHub's advisory names; OSV serves both."""
    return tuple(a for a in _osv(OSV_LANE[ident]).get("aliases", []) if a.startswith("PYSEC-"))


def _purls(cve: str) -> set[str | None]:
    return {d.get("packageURL") for a in _nvd(cve).get("affected", []) for d in a.get("affectedData", [])}


def _project(root: Path, ecosystem: str, name: str, version: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    if ecosystem == "npm":
        (root / "package.json").write_text(
            json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}}), encoding="utf-8")
    else:
        (root / "requirements.txt").write_text(f"{name}=={version}\n", encoding="utf-8")
    return root


def _named(root: Path, rule: str = KNOWN) -> dict[str, str]:
    """Each id `rule` names in a scan of `root`, at the level the finding carries for the advisory
    that names it. One AAK-KNOWN-VULN-001 finding names every advisory of a release, at the highest
    of them."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root, rules=[rule]).findings:
        for text, level in advisories(f):
            for ident in evidence_ids(text):
                named[ident] = level.value
    return named


_BOUND = re.compile(r"(==|<=|>=|<)(.+)")


def _lists(ecosystem: str, version: str, specs: tuple[str, ...]) -> bool:
    """Whether a range as written above lists `version`, in the registry's order."""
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


def _packages(ident: str) -> dict[tuple[str, str], tuple[str, ...]]:
    """A record's ranges on every package it names: those the lane admits, then those it leaves out."""
    return {**ROWS[ident][3], **{package: table[ident] for package, table in LEFT_OUT.items() if ident in table}}


def _got(entries: list[dict[str, Any]]) -> dict[tuple[str, str], list[dict[str, str]]]:
    got = {(e["ecosystem"], e["name"]): _sorted(e["ranges"]) for e in entries}
    assert len(got) == len(entries)
    assert not [e for e in entries if e.get("versions")]
    return got


# ---- the saved records ----------------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    """IBM's records name the product only, and NVD maps them by a reviewed row; VulnCheck's name each
    package by its URL; GitHub's, MITRE's and VulDB's name a product only. One record, GitHub's
    advisory of Langflow's components with no CVE id, has none."""
    assert sorted(i for ids in CNAS.values() for i in ids) == sorted(CVE_ROWS)
    assert [i for i in ROWS if i not in CVE_ROWS] == ["GHSA-j8f7-x8jm-wmm4"]
    for cna, ids in CNAS.items():
        for cve in ids:
            record = _nvd(cve)
            assert (record["id"], record["sourceIdentifier"]) == (cve, cna), cve
            purls = _purls(cve)
            if cna == "disclosure@vulncheck.com":
                assert purls == {f"pkg:{'pypi' if e == 'PyPI' else 'npm'}/{n.replace('@', '%40')}"
                                 for e, n in _packages(cve)}, cve
            else:
                assert purls <= {None}, cve
    days = {cve: _nvd(cve)["published"][:10] for cve in CVE_ROWS}
    assert min(days.values()) == "2026-05-03" and max(days.values()) == "2026-10-20"


def test_what_the_records_say() -> None:
    for cve, words in (
        (_cve(8447), ("IBM Langflow OSS 1.0.0 through 1.11.2", "Playground chat")),
        (_cve(12944), ("IBM Langflow OSS 1.0.0 through 1.10.0", "socket or urllib imports")),
        (_cve(84889), ("IBM Langflow OSS 1.0.0 through 1.10.3", "pathname")),
        (_cve(55522), ("versions 3.9.26 through 4.6.57 of praiseonai and 0.12.12 through 1.6.57", "include")),
        (_cve(61426), ("PraisonAI before 1.7.3", "wildcard CORS")),
        (_cve(62675), ("Prior to 0.3.0", "validate_agent_bundle")),
        (_cve(73487), ("Flowise before 3.1.3", "pd.read_json()")),
        (_cve(100605), ("Flowise through 3.1.4", "route-level RBAC")),
        (_cve(77932), ("DB-GPT through 0.8.2", "/api/v1/chat/react-agent")),
        (_cve(77936), ("Letta through 0.16.8", "LETTA_SERVER_SECURE")),
        (_cve(85685), ("AgentScope through 2.0.7.post1", "LocalWorkspace.add_skill")),
        (_cve(90562), ("LangBot before 4.10.11", "24 bits of entropy")),
        (_cve(112265), ("LangBot through 4.11.0", "Lark/Feishu")),
        (_cve(91987), ("atomic-agents-stack before 1.1.0", "_estimate_batch_cost")),
        (_cve(105698), ("From 1.0.0 until 1.10.1", "flow ownership")),
        (_cve(108600), ("(@open-multi-agent/core) 1.5.0 through 1.21.2", "dangling symlinks")),
        (_cve(109965), ("Serena before 2.0.0", "is_path_in_project")),
        (_cve(112015), ("Omnigent 0.3.0 before 0.14.0", "os_env.cwd")),
        (_cve(55236), ("Prior to 0.10.0", "assistants.search")),
        (_cve(7700), ("langflow-ai langflow up to 1.10.2", "LambdaFilterComponent")),
        ("CVE-2025-65720", ("GPT Researcher", "crafted HTML page")),
    ):
        for word in words:
            assert word in _text(cve), (cve, word)


def test_what_nvd_maps() -> None:
    """The records of `nvd` lane map to the ranges above, on each package they name; VulnCheck's
    DB-GPT record also to DB-GPT's images, by a reviewed launch row. NVD's entries for the records of
    `osv` lane, where it has any, drop out as OSV's twins (below)."""
    for cve in NVD_LANE:
        entries = _entries(cve)
        packages = [e for e in entries if e["ecosystem"] != advisory_feed.LAUNCH]
        assert _got(packages) == {p: _ranges(s) for p, s in _packages(cve).items()}, cve
        launch = [e for e in entries if e["ecosystem"] == advisory_feed.LAUNCH]
        if cve == _cve(77932):
            (entry,) = launch
            assert (entry["name"], _sorted(entry["ranges"]), entry["match"]["images"]) == (
                "eosphoros-ai/DB-GPT", _ranges(("<=0.8.2",)), list(DBGPT_IMAGES))
        else:
            assert launch == [], cve


def test_the_osv_records() -> None:
    """GitHub's advisories, as OSV served them, each with the CVE id of its row, and the ranges above
    on each package they name."""
    for ident, osv in OSV_LANE.items():
        record = _osv(osv)
        assert (record["id"], record.get("withdrawn")) == (osv, None), ident
        cves = [a for a in record.get("aliases", []) if a.startswith("CVE-")]
        assert (ident in cves) if ident.startswith("CVE-") else (cves == [] and ident == osv), ident
        assert _got(_osv_entries(osv)) == {p: _ranges(s) for p, s in _packages(ident).items()}, ident
    published = sorted(_osv(osv)["published"][:10] for osv in OSV_LANE.values())
    assert (published[0], published[-1]) == ("2026-07-16", "2026-10-08")


def test_pypi_s_twins() -> None:
    """PyPI's records name the same flaw on the same package, by the row's CVE id and GitHub's
    advisory. OSV published them on 2026-09-10 or 2026-10-15, inside the dry runs' 119 days, where
    it published some of GitHub's before them: the watcher reads both."""
    pysec = {ident: _pysec(ident) for ident in OSV_LANE}
    assert sum(len(ids) for ids in pysec.values()) == 53
    for ident, ids in pysec.items():
        for pid in ids:
            record = _osv(pid)
            assert (record["id"], record.get("withdrawn")) == (pid, None), pid
            assert {ident, OSV_LANE[ident]} <= set(record["aliases"]), pid
            assert set(_got(_osv_entries(pid))) <= set(_packages(ident)), pid
            assert record["published"][:10] in ("2026-09-10", "2026-10-15"), pid


def test_nvd_s_entries_for_osv_s_records_drop_out_as_twins() -> None:
    """Where NVD maps a record OSV also serves (IBM's, by the reviewed row; VulnCheck's, by its package
    URL), the feed keeps OSV's entry and drops NVD's; it drops no entry of the `nvd` lane."""
    osv, nvd = _all_entries()
    kept, dropped = advisory_feed.without_osv_twins(osv, nvd)
    twins = [e for e in nvd if e["id"] in OSV_LANE]
    assert twins and dropped == len(twins)
    assert sorted(e["id"] for e in kept) == sorted(e["id"] for e in nvd if e["id"] in NVD_LANE)


# ---- the feed -------------------------------------------------------------------------------


def _refresh() -> Any:
    spec = importlib.util.spec_from_file_location("refresh_bundled_batch_1226g",
                                                  REPO / "scripts" / "refresh_bundled_advisories.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _all_entries() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    osv = [e for ident, osv in OSV_LANE.items() for record in (osv, *_pysec(ident)) for e in _osv_entries(record)]
    nvd = [e for cve in CVE_ROWS for e in _entries(cve)]
    return osv, nvd


def _document(osv: list[dict[str, Any]], nvd: list[dict[str, Any]]) -> dict[str, Any]:
    return {"generated_at": "2026-12-26T12:00:00Z", "source": "test", "entries": osv,
            "nvd": [e for e in nvd if e["ecosystem"] != advisory_feed.LAUNCH],
            "launch": [e for e in nvd if e["ecosystem"] == advisory_feed.LAUNCH], "repo_advisories": []}


def _nvd_lane(refresh: Any) -> Any:
    """The packages the bundle's NVD entries reach: the lane, less those it admits only through
    `AGENT_PACKAGES` (#1677), since the refresh carries NVD's entries over from its previous copy."""
    def reach(ecosystem: str, name: str) -> str | None:
        if name in refresh.AGENT_PACKAGES.get(ecosystem, ()):
            return None
        reason: str | None = refresh.bundle_lane(ecosystem, name)
        return reason
    return reach


def _feed_document() -> dict[str, Any]:
    """A bundled feed holding only what these records give, read as the refresh reads them: OSV's
    entries from GitHub's advisories, kept to the bundle's lane; NVD's from the saved records, kept to
    the packages its NVD entries reach (`_nvd_lane`); and every launch entry."""
    refresh = _refresh()
    lane, reach = refresh.bundle_lane, _nvd_lane(refresh)
    osv, nvd = _all_entries()
    return _document([e for e in osv if lane(e["ecosystem"], e["name"]) is not None],
                     [e for e in nvd if "match" in e or reach(e["ecosystem"], e["name"]) is not None])


@pytest.fixture(scope="module")
def _feed_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("feed") / "advisories.json"
    path.write_text(json.dumps(_feed_document()), encoding="utf-8")
    return path


@pytest.fixture
def built_feed(_feed_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", _feed_path)
    return _feed_path


def test_the_bundle_s_nvd_entries_leave_out_one_package() -> None:
    """The lane admits every package these records name; the bundle's NVD entries reach all but
    `flowise-components`, which the lane admits through `AGENT_PACKAGES`, so the entries dropped,
    of the records the feed reads from NVD, are VulnCheck's four on it alone."""
    refresh = _refresh()
    lane, reach = refresh.bundle_lane, _nvd_lane(refresh)
    osv, nvd = _all_entries()
    assert [e["id"] for e in (*osv, *nvd) if "match" not in e and lane(e["ecosystem"], e["name"]) is None] == []
    # NVD's entry for a record the feed reads from OSV drops out as OSV's twin either way.
    dropped = [e for e in nvd
               if "match" not in e and e["id"] not in OSV_LANE and reach(e["ecosystem"], e["name"]) is None]
    assert {(e["ecosystem"], e["name"], e["id"]) for e in dropped} == {
        (ecosystem, name, ident) for (ecosystem, name), table in LEFT_OUT.items() for ident in table}
    for ecosystem, name in (*RELEASES, *LEFT_OUT):
        assert lane(ecosystem, name) is not None, name
    for ecosystem, name in LEFT_OUT:
        assert name in refresh.AGENT_PACKAGES[ecosystem], name


def _table(ecosystem: str, name: str) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Each record the feed names a package's releases by, with its level and ranges."""
    return {i: (level, packages[(ecosystem, name)]) for i, (_lane, _o, level, packages) in ROWS.items()
            if (ecosystem, name) in packages}


_CASES = [(ecosystem, name, version) for (ecosystem, name), versions in RELEASES.items() for version in versions]


@pytest.mark.parametrize(("ecosystem", "name", "version"), _CASES)
def test_the_feed_names_each_record_on_the_releases_its_range_lists(
        tmp_path: Path, built_feed: Path, ecosystem: str, name: str, version: str) -> None:
    """On each release measured, AAK-KNOWN-VULN-001 names exactly the records whose ranges list it,
    each at its level, and none on a fix."""
    table = _table(ecosystem, name)
    named = _named(_project(tmp_path, ecosystem, name, version))
    assert {i: level for i, level in named.items() if i in table} == {
        i: level for i, (level, specs) in table.items() if _lists(ecosystem, version, specs)}


@pytest.mark.parametrize(("image", "listed"), [
    ("eosphorosai/dbgpt-openai:v0.8.2", True),
    ("eosphorosai/dbgpt:v0.8.0", True),
    ("eosphorosai/dbgpt-openai:v0.8.3", False),     # the fix, an image and a GitHub tag
])
def test_the_launch_row_names_db_gpt_s_record_on_its_images(
        tmp_path: Path, built_feed: Path, image: str, listed: bool) -> None:
    (tmp_path / "compose.yaml").write_text(f"services:\n  s:\n    image: {image}\n", encoding="utf-8")
    named = _named(tmp_path, LAUNCH)
    assert (named.get(_cve(77932)) == ROWS[_cve(77932)][2]) is listed


#: The releases measured of the package the bundle's NVD entries do not reach.
LEFT_OUT_RELEASES = {("npm", "flowise-components"): ("3.1.2", "3.1.3", "3.1.4")}


@pytest.mark.parametrize(("ecosystem", "name", "version"),
                         [(e, n, v) for (e, n), versions in LEFT_OUT_RELEASES.items() for v in versions])
def test_the_bundled_feed_names_none_of_the_four_there(
        tmp_path: Path, built_feed: Path, ecosystem: str, name: str, version: str) -> None:
    named = _named(_project(tmp_path, ecosystem, name, version))
    assert not set(named) & set(LEFT_OUT[(ecosystem, name)])


@pytest.mark.parametrize(("ecosystem", "name", "version"),
                         [(e, n, v) for (e, n), versions in LEFT_OUT_RELEASES.items() for v in versions])
def test_a_feed_with_nvd_s_entries_there_names_the_four(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ecosystem: str, name: str, version: str) -> None:
    """The gap is the NVD half's: a feed built from the same records with NVD's entries for the
    package names each record on the releases its range lists there, at the level its row gives."""
    path = tmp_path / "advisories.json"
    path.write_text(json.dumps(_document(*_all_entries())), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    table = LEFT_OUT[(ecosystem, name)]
    named = _named(_project(tmp_path / "in", ecosystem, name, version))
    assert {i: level for i, level in named.items() if i in table} == {
        i: ROWS[i][2] for i, specs in table.items() if _lists(ecosystem, version, specs)}


def test_each_record_has_a_release_named_and_one_not() -> None:
    """The releases measured hold, for every record, one its ranges list and each fix it names (for
    PraisonAI's 4.6.78, which PyPI lacks, the first release past it); and one they do not list, but
    for the records that end at a package's newest release."""
    for (ecosystem, name), versions in (*RELEASES.items(), *LEFT_OUT_RELEASES.items()):
        table = _table(ecosystem, name) if (ecosystem, name) in RELEASES else {
            i: (ROWS[i][2], s) for i, s in LEFT_OUT[(ecosystem, name)].items()}
        for ident, (_level, specs) in table.items():
            assert any(_lists(ecosystem, v, specs) for v in versions), (name, ident)
            if ident not in NO_RELEASE_PAST:
                assert any(not _lists(ecosystem, v, specs) for v in versions), (name, ident)
            for spec in specs:
                if "<" in spec and "<=" not in spec:
                    fix = spec.rpartition("<")[2]
                    assert UNPUBLISHED_FIX.get((ecosystem, name, fix), fix) in versions, (name, ident, spec)
    for ident in NO_RELEASE_PAST:
        (((ecosystem, name), (spec,)),) = ROWS[ident][3].items()
        assert spec == f"<={RELEASES[(ecosystem, name)][-1]}", ident


# ---- the pins beside them -------------------------------------------------------------------


def _pin(name: str, floor: tuple[int, ...]) -> str:
    """The rule id of the one pin for `name` with this floor, as the watcher reads the pin tables.
    Each such id embeds its own record, which an older section answers, so the section names these
    pins in words; and this module asserts nothing about when either pin stays quiet."""
    (rule_id,) = {r.rule_id for r in _watcher().pin_rows() if name in r.names and r.floor == floor}
    return rule_id


def test_the_floors_stay() -> None:
    """The watcher titles Letta's three records and one Omnigent record `pin floor stale`. Each floor
    is its own record's fix, and these are other flaws, so the floors stay: each package keeps its one
    pin, with the floor it had."""
    for name, floor in (("letta", (0, 16, 5)), ("omnigent", (0, 3, 0))):
        rows = {r.rule_id: (r.floor, r.introduced) for r in _watcher().pin_rows() if name in r.names}
        assert rows == {_pin(name, floor): (floor, None)}, name


def test_no_rule_cites_these_records_but_gpt_researcher_s() -> None:
    """Two rules cite GPT Researcher's record: its pin, which reads every release as affected, and the
    MCP STDIO class rule; and the sidecar rule cites one atomic-agents advisory."""
    for ident in (*ROWS, *OSV_LANE.values()):
        cited = sorted(r for r, d in RULES.items() if ident in (*d.cve_references, *d.incident_references))
        expected = {GPT_RESEARCHER: sorted(GPT_RESEARCHER_RULES),
                    **{OSV_LANE[i]: [rule] for i, rule in OLDER_ADVISORY.items()}}
        assert cited == expected.get(ident, []), ident


@pytest.mark.parametrize("version", RELEASES[("PyPI", "gpt-researcher")])
def test_gpt_researcher_s_pin_reports_every_release(tmp_path: Path, version: str) -> None:
    root = _project(tmp_path, "PyPI", "gpt-researcher", version)
    pin = GPT_RESEARCHER_RULES[0]
    assert [f.rule_id for f in run_scan(project_root=root, rules=[pin]).findings] == [pin]


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1226g", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 200   # measures the dedup, not the cap
    return module


#: The dry runs' 119 days.
_WINDOW = 24 * 119


def _osv_http(url: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """OSV's API over the saved records: the query batch lists each package's records, and a record's
    URL serves it."""
    if payload is not None:
        records = [r for ident, osv in OSV_LANE.items() for r in (osv, *_pysec(ident))]
        return {"results": [
            {"vulns": [{"id": r, "modified": _osv(r)["modified"]} for r in records
                       if (q["package"]["ecosystem"], q["package"]["name"]) in _got(_osv_entries(r))]}
            for q in payload["queries"]]}
    return _osv(url.rsplit("/", 1)[1])


def _keyword(word: str) -> list[dict[str, Any]]:
    """NVD's keyword search over the saved records: those whose text holds the word."""
    return [{"cve": _nvd(cve)} for cve in CVE_ROWS if word.lower() in _text(cve).lower()]


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    package = [{"cve": _nvd(cve)} for cve in CVE_ROWS]
    packages = [p for p in w.pinned_packages() if p in {p for i in ROWS for p in _packages(i)}]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None, fetcher=_keyword,
        osv_source=lambda suppressed: w.osv_records(
            suppressed, packages=packages, window_hours=_WINDOW, http=_osv_http, scorer=lambda _cve: None,
            ghsa_scorer=lambda ghsa: _github_score(ghsa) if (GITHUB / f"{ghsa}.json").exists() else None, now=NOW),
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": package}], window_hours=_WINDOW, now=NOW),
    )
    return sorted(found, key=lambda entry: str(entry["id"]))


_HEADING = re.compile(r"\n## 2026-12-26 \((?:g, unreleased|v\d+\.\d+\.\d+, g)\): 120 records ")
_LABEL = re.compile(r"\((?:g, unreleased|v\d+\.\d+\.\d+, g)\)")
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


def test_without_this_section_the_watcher_files_all_120(tmp_path: Path) -> None:
    """Every record here; four come titled as a stale floor: Letta's three, whose ranges list 0.16.5,
    that pin's floor, and the Omnigent record whose range lists 0.3.0."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert [entry["id"] for entry in found] == sorted(ROWS)
    stale = {entry["id"]: entry["title"].split(": ", 1)[1].split(", ")[0]
             for entry in found if entry.get("title", "").startswith("pin floor stale: ")}
    letta, omnigent = _pin("letta", (0, 16, 5)), _pin("omnigent", (0, 3, 0))
    assert stale == {_cve(77936): letta, _cve(77937): letta, _cve(77938): letta, _cve(112015): omnigent}


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines()
            if line.startswith(("| CVE-", "| GHSA-"))}


def _cvss(row: str) -> float:
    cell = row.split(" | ")[1].split(" ")[0]
    return -1.0 if cell == "n/a" else float(cell)


def _cell(ident: str) -> str:
    """A row's CVSS cell: the score the watcher would file a record with, marked when it is CVSS 4.0,
    or n/a when there is none: NVD's (`pick_cvss`) for a CVE, GitHub's (`pick_github_cvss`) for the
    advisory with no CVE id."""
    picked = _watcher().pick_cvss(_nvd(ident)["metrics"]) if ident.startswith("CVE-") else _github_score(ident)
    if picked is None:
        return "n/a"
    return f"{picked['score']:.1f}" + (" (4.0)" if picked["version"] == "4.0" else "")


def _github_score(ghsa: str) -> dict[str, Any] | None:
    data = json.loads((GITHUB / f"{ghsa}.json").read_text(encoding="utf-8"))
    assert (data["ghsa_id"], data["cve_id"]) == (ghsa, None)
    picked: dict[str, Any] | None = _watcher().pick_github_cvss(data["cvss_severities"], "GitHub advisory database")
    return picked


def _range_words(spec: str) -> str:
    """How a row writes one of the ranges above."""
    if spec.startswith("=="):
        return f"on {spec[2:]}"
    bits = {}
    for part in spec.split(","):
        match = _BOUND.fullmatch(part)
        assert match, part
        bits[match.group(1)] = match.group(2)
    high = f"to {bits['<=']}" if "<=" in bits else f"below {bits['<']}" if "<" in bits else "with no end"
    return f"from {bits['>=']} {high}" if ">=" in bits else high


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert set(rows) == set(ROWS) and len(rows) == 120
    scores = [_cvss(row) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for ident, row in rows.items():
        assert row.rstrip().endswith("| not filed |"), row
        assert "out of scope" not in row.lower(), ident
        assert "**Advisory feed**" in row, ident
        assert row.split(" | ")[1] == _cell(ident), ident
        assert f" at {ROWS[ident][2].upper()}" in row, ident
        for specs in ROWS[ident][3].values():
            for spec in specs:
                assert _range_words(spec) in row, (ident, spec)
    for ident, osv in OSV_LANE.items():
        if ident in OLDER_ADVISORY:
            assert osv not in rows[ident] and "an older section answers" in rows[ident], ident
        else:
            assert f"({osv})" in rows[ident] or ident == osv, ident
    for (ecosystem, name), table in LEFT_OUT.items():
        for ident in table:
            assert f"`{name}` ({ecosystem})" in rows[ident] and "NVD entries" in rows[ident], ident
    for ident in NO_RELEASE_PAST:
        assert "newest" in rows[ident], ident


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
    assert named == {*ROWS, *(osv for ident, osv in OSV_LANE.items() if ident not in OLDER_ADVISORY)}
    assert not named & set(_IDS.findall(_without_section()))
    for prefix in ("AAK-MCP-LETTA-", "AAK-MCP-OMNIGENT-", "AAK-DBGPT-"):
        assert prefix not in _section(), prefix


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-26" for m in _SECTION_DATE.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1226g", REPO / "scripts" / "cve_latency.py")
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

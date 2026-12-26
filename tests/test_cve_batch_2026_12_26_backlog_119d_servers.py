"""The 26 Dec 2026 (h) ledger section, in CHANGELOG.cves.md: the records of 61 to 119 days back for
MCP servers, SDKs and LLM tooling: FastMCP, djust, SGLang, LiteLLM, Pydantic AI, the MCP Inspector,
MCP Atlassian, Next.js, the reference filesystem server, MKP, ToolHive, rmcp and twelve more; and
four out of scope.

Lifted-cap watcher dry runs over 119 days printed 483 records that no section answers and that the
watcher, reading 7 days back, never filed. The (d), (f) and (g) sections answer 347, and the (e)
section one more; this one answers 115 more, as left to the advisory feed: GitHub's advisories,
which OSV serves (with PyPI's and Go's records of the same flaws); VulnCheck's and VulDB's records,
which NVD maps; and the advisories three reviewed repositories published, which the feed reads from
the repositories. Each is left to the advisory feed only where a feed built here from the saved
records, through the bundle's lane, names it on the releases its range lists and on no fix. Four
more, the Linux kernel's record and three of two WordPress plugins, which the keyword search finds,
are answered out of scope.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-26; GitHub's advisories and PyPI's and Go's records, as OSV served them, under
tests/fixtures/osv; GitHub's own records of the three OSV advisories with no CVE id, which the
watcher scores them from, under tests/fixtures/github_advisories; and the three repositories'
advisories, as GitHub's API returned them and trimmed to these records, under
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
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
GITHUB = HERE / "fixtures" / "github_advisories"
CANNED = HERE / "fixtures" / "repo_advisories"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"


def _cve(n: int) -> str:
    return f"CVE-2026-{n}"


#: The three reviewed repositories, and the page of each, trimmed to these records.
PAGES = {"PrefectHQ/fastmcp": "PrefectHQ_fastmcp_2026-10-16_to_10-20",
         "modelcontextprotocol/inspector": "modelcontextprotocol_inspector_2026-10-21",
         "modelcontextprotocol/servers": "modelcontextprotocol_servers_2026-10-25"}
#: The inspector advisory with no CVE id that VulnCheck's record of the same flaw cites: the feed
#: reads it from that record, under its CVE id, which an older section answers, so the section
#: names that record in words.
VIA = {"GHSA-q978-78c7-phqw": _cve(119025)}
#: The row whose GitHub advisory an older section names, the DBHub section that gives ZDI's report a
#: pin of its own (read-only mode never applied below 0.22.6): the section names that advisory in words.
OLDER_ADVISORY = (_cve(61788),)
#: The out-of-scope records: product, CNA, and words their records hold.
OUT_OF_SCOPE: dict[str, tuple[str, str, str]] = {
    _cve(89141): ("AI Engine (WordPress plugin)", "security@wordfence.com",
                  "The Chatbot, AI Framework & MCP for WordPress plugin"),
    _cve(89852): ("Linux kernel", "416baaa9-dc9f-4396-8d5f-8c081fb06d67", "In the Linux kernel"),
    _cve(96525): ("MCP Server for WordPress (WordPress plugin)", "contact@wpscan.com",
                  "The MCP Server for WordPress WordPress plugin before 1.8.2"),
    _cve(96526): ("MCP Server for WordPress (WordPress plugin)", "contact@wpscan.com",
                  "The MCP Server for WordPress WordPress plugin before 1.8.2"),
}

#: Each record: where its feed entry comes from (`nvd`, NVD's record, named where it is another
#: record's; `osv`, the OSV record named; `repo`, the repository advisory), the level the feed names
#: it at, and its ranges on each package it names.
ROWS: dict[str, tuple[str, str | None, str, dict[tuple[str, str], tuple[str, ...]]]] = {
    _cve(12770): ("osv", "GHSA-6qr3-3g89-m4jj", "medium", {("PyPI", "litellm"): ("<=1.63.1",)}),
    _cve(12771): ("osv", "GHSA-qmf3-4767-5fg3", "medium", {("PyPI", "litellm"): ("<=1.82.2",)}),
    _cve(12772): ("osv", "GHSA-mf52-j94g-746m", "medium", {("PyPI", "litellm"): ("<=1.82.2",)}),
    _cve(12795): ("osv", "GHSA-j37q-q7p9-vpwm", "high", {("PyPI", "litellm"): ("<=1.82.2",)}),
    _cve(12796): ("osv", "GHSA-w2mh-qq9q-453x", "medium", {("PyPI", "litellm"): ("<=1.82.2",)}),
    _cve(12797): ("osv", "GHSA-p897-vf7j-f5h8", "medium", {("PyPI", "litellm"): ("<=1.82.5",)}),
    _cve(12799): ("osv", "GHSA-m2v5-74w2-qhcj", "medium", {("PyPI", "litellm"): ("<=1.82.2",)}),
    _cve(12958): ("osv", "GHSA-6v3r-4p5c-mrp5", "high", {("npm", "@aws/lsp-codewhisperer"): ("<0.0.117",)}),
    _cve(37004): ("osv", "GHSA-6wvf-77m9-58rm", "critical", {("PyPI", "litellm"): ("<1.83.7",)}),
    _cve(50125): ("osv", "GHSA-qw5r-ppcg-f8rj", "high", {("Go", "github.com/StacklokLabs/mkp"): ("<0.4.1",)}),
    _cve(54450): ("osv", "GHSA-pph6-vfjv-vpjw", "low", {("Go", "github.com/stacklok/toolhive"): ("<0.29.1",)}),
    _cve(54547): ("osv", "GHSA-2v2f-mvfg-ph56", "high", {("PyPI", "meta-ads-mcp"): ("<1.0.115",)}),
    _cve(54561): ("osv", "GHSA-f7wf-v2vw-mpcx", "medium", {("npm", "mcp-memory-keeper"): ("<0.13.0",)}),
    _cve(54688): ("osv", "GHSA-q87f-qc2r-2gw4", "medium", {("npm", "mcp-searxng"): ("<1.2.1",)}),
    _cve(54689): ("osv", "GHSA-wppf-h75h-6pm6", "medium", {("npm", "mcp-searxng"): ("<1.2.1",)}),
    _cve(55571): ("osv", "GHSA-xx4j-w367-7247", "high", {("PyPI", "djust"): ("<1.0.4",)}),
    _cve(57441): ("osv", "GHSA-j99q-93c9-h869", "medium", {("npm", "@bitbonsai/mcpvault"): ("<0.11.4",)}),
    _cve(57442): ("osv", "GHSA-9c83-rr99-vfwj", "medium", {("npm", "@bitbonsai/mcpvault"): ("<0.11.5",)}),
    _cve(58196): ("osv", "GHSA-pr64-jmmf-jp54", "medium", {("Go", "github.com/stacklok/toolhive"): ("<0.31.0",)}),
    _cve(58485): ("osv", "GHSA-mrvx-jmjw-vggc", "high", {("npm", "mcp-searxng"): ("<1.7.1",)}),
    _cve(59823): ("osv", "GHSA-hx8v-g79f-8w5f", "medium", {("PyPI", "litellm"): ("<1.83.9",)}),
    _cve(61588): ("osv", "GHSA-pvg3-6q9j-mj3x", "medium", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61589): ("osv", "GHSA-v9rj-xjfv-xj9r", "medium", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61590): ("osv", "GHSA-8g2f-g3gq-5rjv", "high", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61591): ("osv", "GHSA-c67v-vqrp-m5wj", "high", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61592): ("osv", "GHSA-f795-p5jw-j6g2", "high", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61593): ("osv", "GHSA-pg97-jvmf-qfvc", "high", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61594): ("osv", "GHSA-xhhm-f6hp-2qwj", "critical", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61595): ("osv", "GHSA-3492-cvg7-9mr2", "high", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61596): ("osv", "GHSA-c7c5-5j6r-q957", "high", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61597): ("osv", "GHSA-4mf4-73j6-mvrw", "medium", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61598): ("osv", "GHSA-cc7c-9jff-58wj", "high", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61599): ("osv", "GHSA-7prp-2623-8g45", "high", {("PyPI", "djust"): ("<1.0.7",)}),
    _cve(61647): ("osv", "GHSA-jjhp-8crj-mppq", "high", {("npm", "@roomi-fields/notebooklm-mcp"): (">=1.6.0,<2.0.3",)}),
    _cve(61742): ("osv", "GHSA-fm8p-53ww-hf6w", "critical", {("npm", "@bytebase/dbhub"): ("<0.22.5",)}),
    _cve(61788): ("osv", "GHSA-mwwr-p57h-56pf", "high", {("npm", "@bytebase/dbhub"): ("<0.22.6",)}),
    _cve(63128): ("osv", "GHSA-9pj6-vhgr-3mwh", "high", {("crates.io", "rmcp"): ("<2.0.0",)}),
    _cve(64684): ("osv", "GHSA-9g45-5xwm-f3wc", "medium", {("crates.io", "rmcp"): ("<2.1.0",)}),
    _cve(75604): ("osv", "GHSA-p293-qw3h-jr36", "critical", {
        ("npm", "next"): (">=13.4.0,<15.5.24", ">=16.0.0,<16.3.3"),
    }),
    _cve(77247): ("osv", "GHSA-f6pj-qv47-g96w", "high", {("PyPI", "mcp-atlassian"): ("<0.22.0",)}),
    _cve(77249): ("osv", "GHSA-v9m3-wfh8-5646", "medium", {("PyPI", "mcp-atlassian"): ("<0.22.0",)}),
    _cve(77251): ("osv", "GHSA-w66g-j6c4-hcfc", "high", {("PyPI", "mcp-atlassian"): ("<0.22.0",)}),
    _cve(77257): ("osv", "GHSA-mrq8-fv7v-hhjg", "high", {("PyPI", "mcp-atlassian"): ("<0.22.0",)}),
    _cve(77260): ("osv", "GHSA-f4p7-qx46-wc5j", "high", {("PyPI", "mcp-atlassian"): ("<0.22.0",)}),
    _cve(77267): ("osv", "GHSA-5wf4-jqxh-8gm3", "high", {("PyPI", "mcp-atlassian"): ("<0.22.0",)}),
    _cve(77271): ("osv", "GHSA-6vmq-24h2-pj7j", "high", {("PyPI", "mcp-atlassian"): ("<0.22.0",)}),
    _cve(77274): ("osv", "GHSA-hgcf-4mq8-5266", "high", {("PyPI", "mcp-atlassian"): ("<0.22.0",)}),
    _cve(84377): ("osv", "GHSA-3cv6-jpf6-8222", "medium", {
        ("PyPI", "litellm"): (
            "<1.88.6", ">=1.89.0,<1.89.7", ">=1.90.0,<1.90.7", ">=1.91.0,<1.91.5", ">=1.92.0,<1.92.2",
            ">=1.93.0,<1.93.2", ">=1.94.0,<1.94.3", ">=1.95.0,<1.95.1", ">=1.96.0,<1.96.2",
        ),
    }),
    _cve(85661): ("nvd", None, "critical", {("PyPI", "excel-mcp-server"): ("<=0.1.8",)}),
    _cve(89032): ("osv", "GHSA-237m-2qxv-ww7c", "high", {("PyPI", "litellm"): (">=1.90.0rc1,<1.101.0",)}),
    _cve(90474): ("nvd", None, "medium", {("npm", "@samanhappy/mcphub"): ("<1.0.32",)}),
    _cve(92972): ("nvd", None, "high", {("PyPI", "sglang"): ("<=0.5.19",)}),
    _cve(93688): ("nvd", None, "high", {("PyPI", "sglang"): ("<=0.5.19",)}),
    _cve(93838): ("nvd", None, "medium", {("PyPI", "sglang"): ("<=0.5.20",)}),
    _cve(94047): ("nvd", None, "medium", {
        ("npm", "@samanhappy/mcphub"): (
            "==1.0.0", "==1.0.1", "==1.0.10", "==1.0.11", "==1.0.12", "==1.0.13", "==1.0.14", "==1.0.15", "==1.0.16",
            "==1.0.17", "==1.0.18", "==1.0.19", "==1.0.2", "==1.0.20", "==1.0.21", "==1.0.22", "==1.0.23",
            "==1.0.24", "==1.0.25", "==1.0.26", "==1.0.27", "==1.0.28", "==1.0.29", "==1.0.3", "==1.0.30",
            "==1.0.31", "==1.0.32", "==1.0.4", "==1.0.5", "==1.0.6", "==1.0.7", "==1.0.8", "==1.0.9",
        ),
    }),
    _cve(94483): ("osv", "GHSA-cjq9-62q9-8jv4", "medium", {("npm", "next"): (">=16.0.0,<16.3.8",)}),
    _cve(94543): ("osv", "GHSA-4jqv-mc3x-m676", "medium", {("npm", "next"): (">=15.0.0,<15.5.27", ">=16.0.0,<16.3.8")}),
    _cve(94544): ("osv", "GHSA-3w37-wq28-93x7", "medium", {("npm", "next"): (">=16.3.0,<16.3.8",)}),
    _cve(100647): ("nvd", None, "high", {("PyPI", "vllm"): ("<0.29.0",)}),
    _cve(102634): ("nvd", None, "high", {("PyPI", "sglang"): ("<=0.5.20",)}),
    _cve(103004): ("osv", "GHSA-h694-7cp9-m8p3", "medium", {("npm", "next"): (">=16.3.0,<16.3.8",)}),
    _cve(107286): ("osv", "GHSA-6fqq-452j-qhrp", "high", {
        ("PyPI", "pydantic-ai"): (">=2.10.0,<2.53.0",),
        ("PyPI", "pydantic-ai-slim"): (">=2.10.0,<2.53.0",),
    }),
    _cve(107287): ("osv", "GHSA-v36g-jcw9-x7cw", "medium", {
        ("PyPI", "pydantic-ai"): (">=1.77.0,<1.107.7", ">=2.0.0b1,<2.52.0"),
        ("PyPI", "pydantic-ai-slim"): (">=1.77.0,<1.107.7", ">=2.0.0b1,<2.52.0"),
    }),
    _cve(107289): ("osv", "GHSA-vmxc-h2x2-jmf3", "medium", {
        ("PyPI", "pydantic-ai"): (">=1.56.0,<1.107.6", ">=2.0.0b1,<2.44.0"),
        ("PyPI", "pydantic-ai-slim"): (">=1.56.0,<1.107.6", ">=2.0.0b1,<2.44.0"),
    }),
    _cve(107290): ("osv", "GHSA-fpf4-vwcp-v4hp", "medium", {
        ("PyPI", "pydantic-ai"): (">=1.77.0,<1.107.6", ">=2.0.0b1,<2.44.0"),
        ("PyPI", "pydantic-ai-slim"): (">=1.77.0,<1.107.6", ">=2.0.0b1,<2.44.0"),
    }),
    _cve(107291): ("osv", "GHSA-4x9p-g9wm-8q7f", "low", {
        ("PyPI", "pydantic-ai"): (">=0.3.4,<1.107.6", ">=2.0.0b1,<2.44.0"),
        ("PyPI", "pydantic-ai-slim"): (">=0.3.4,<1.107.6", ">=2.0.0b1,<2.44.0"),
    }),
    _cve(107292): ("osv", "GHSA-q2xc-rrxj-58x9", "medium", {
        ("PyPI", "pydantic-ai"): (">=1.34.0,<1.107.5", ">=2.0.0b1,<2.30.0"),
        ("PyPI", "pydantic-ai-slim"): (">=1.34.0,<1.107.5", ">=2.0.0b1,<2.30.0"),
    }),
    _cve(107293): ("osv", "GHSA-3gh4-cghq-f8v4", "low", {
        ("PyPI", "pydantic-ai"): (">=0.3.4,<1.107.4", ">=2.0.0b1,<2.27.1"),
        ("PyPI", "pydantic-ai-slim"): (">=0.3.4,<1.107.4", ">=2.0.0b1,<2.27.1"),
    }),
    _cve(107294): ("osv", "GHSA-v2xh-2vp8-57h8", "medium", {
        ("PyPI", "pydantic-ai"): (">=1.77.0,<1.107.2", ">=2.0.0b1,<2.24.0"),
        ("PyPI", "pydantic-ai-slim"): (">=1.77.0,<1.107.2", ">=2.0.0b1,<2.24.0"),
    }),
    _cve(107295): ("osv", "GHSA-h4xc-3qfq-jf93", "high", {
        ("PyPI", "pydantic-ai"): (">=1.34.0,<1.107.4", ">=2.0.0b1,<2.28.0"),
        ("PyPI", "pydantic-ai-slim"): (">=1.34.0,<1.107.4", ">=2.0.0b1,<2.28.0"),
    }),
    _cve(109225): ("nvd", None, "high", {("PyPI", "sglang"): ("<=0.5.21",)}),
    _cve(109226): ("nvd", None, "high", {("PyPI", "sglang"): ("<=0.5.21",)}),
    _cve(109227): ("nvd", None, "high", {("PyPI", "sglang"): ("<=0.5.21",)}),
    _cve(109228): ("nvd", None, "high", {("PyPI", "sglang"): ("<=0.5.21",)}),
    _cve(109229): ("nvd", None, "high", {("PyPI", "sglang"): ("<=0.5.21",)}),
    _cve(109330): ("nvd", None, "medium", {("npm", "network-ai"): (">=5.0.0,<5.15.2",)}),
    _cve(111391): ("nvd", None, "high", {("PyPI", "sglang"): (">=0.5.10,<=0.5.22",)}),
    _cve(112266): ("nvd", None, "medium", {("PyPI", "sglang"): ("<=0.5.22",)}),
    _cve(112267): ("nvd", None, "medium", {("PyPI", "sglang"): ("<=0.5.22",)}),
    _cve(112269): ("nvd", None, "medium", {("PyPI", "sglang"): ("<=0.5.22",)}),
    _cve(112270): ("nvd", None, "medium", {("PyPI", "sglang"): ("<=0.5.22",)}),
    _cve(114386): ("osv", "GHSA-3589-pxp7-3gj8", "medium", {("PyPI", "pydantic-ai-harness"): ("<0.59.0",)}),
    _cve(125112): ("osv", "GHSA-xjw9-38cr-6372", "high", {("PyPI", "djust"): ("<1.0.10", ">=1.1.0,<1.1.2")}),
    "GHSA-2qh8-g8rv-3mx5": ("repo", "GHSA-2qh8-g8rv-3mx5", "high", {
        ("PyPI", "fastmcp"): (">=3.0.0b2,<3.4.8", ">=4.0.0a1,<4.0.0b4"),
    }),
    "GHSA-2rq8-f55p-j2jp": ("repo", "GHSA-2rq8-f55p-j2jp", "medium", {
        ("npm", "@modelcontextprotocol/inspector"): (">=0.14.1,<=1.0.2",),
    }),
    "GHSA-2xp9-vwfh-vxw4": ("osv", "GHSA-2xp9-vwfh-vxw4", "critical", {
        ("npm", "next"): (">=10.0.0,<15.5.24", ">=16.0.0,<16.3.3"),
    }),
    "GHSA-4fc4-wcmh-4g86": ("repo", "GHSA-4fc4-wcmh-4g86", "critical", {
        ("npm", "@modelcontextprotocol/inspector"): (">=0.13.0,<=1.0.2",),
    }),
    "GHSA-4gxg-m5jx-9j57": ("repo", "GHSA-4gxg-m5jx-9j57", "medium", {
        ("npm", "@modelcontextprotocol/server-filesystem"): (">=1.0.0,<2.0.1", "==2026.8.31"),
    }),
    "GHSA-53mr-w429-c597": ("repo", "GHSA-53mr-w429-c597", "low", {
        ("npm", "@modelcontextprotocol/server-filesystem"): ("<2.0.1", ">=2025.1.14,<=2026.8.31"),
    }),
    "GHSA-57vm-5fr9-3r5x": ("repo", "GHSA-57vm-5fr9-3r5x", "high", {
        ("PyPI", "fastmcp"): ("<3.4.8", ">=4.0.0,<4.0.11"),
    }),
    "GHSA-63pr-7fpf-v477": ("repo", "GHSA-63pr-7fpf-v477", "medium", {
        ("PyPI", "fastmcp"): ("<3.4.8", ">=4.0.0,<4.0.11"),
    }),
    "GHSA-6868-q46w-rmjv": ("repo", "GHSA-6868-q46w-rmjv", "medium", {
        ("PyPI", "fastmcp"): (">=3.4.3,<3.4.8", ">=4.0.0,<4.0.11"),
    }),
    "GHSA-6x67-4w4w-9f3w": ("repo", "GHSA-6x67-4w4w-9f3w", "critical", {
        ("npm", "@modelcontextprotocol/inspector"): (">=0.20.0,<=1.0.2",),
    }),
    "GHSA-76mv-6cmh-q7fj": ("repo", "GHSA-76mv-6cmh-q7fj", "medium", {("PyPI", "fastmcp"): (">=4.0.0b1,<4.1.0",)}),
    "GHSA-7rgq-gccq-qphx": ("repo", "GHSA-7rgq-gccq-qphx", "medium", {
        ("npm", "@modelcontextprotocol/server-filesystem"): (">=1.0.0,<2.0.1", ">=2025.8.21,<=2026.8.31"),
    }),
    "GHSA-7xgj-8392-5q4r": ("osv", "GHSA-7xgj-8392-5q4r", "medium", {
        ("PyPI", "fastmcp"): (">=3.0.0,<3.4.10", ">=4.0.0,<4.1.2"),
        ("PyPI", "fastmcp-slim"): (">=3.0.0,<3.4.10", ">=4.0.0,<4.1.2"),
    }),
    "GHSA-8qgq-27v6-55w3": ("repo", "GHSA-8qgq-27v6-55w3", "low", {
        ("npm", "@modelcontextprotocol/inspector"): (">=0.14.2,<=1.0.2",),
    }),
    "GHSA-9395-2g46-rj3f": ("osv", "GHSA-9395-2g46-rj3f", "high", {("PyPI", "djust"): ("<1.1.1",)}),
    "GHSA-99xm-8q53-5c8p": ("repo", "GHSA-99xm-8q53-5c8p", "medium", {
        ("PyPI", "fastmcp"): ("<3.4.9", ">=4.0.0,<4.1.0"),
    }),
    "GHSA-c3q8-4mcq-p7vg": ("repo", "GHSA-c3q8-4mcq-p7vg", "medium", {
        ("PyPI", "fastmcp"): (">=3.2.0,<3.4.8", ">=4.0.0,<4.0.11"),
    }),
    "GHSA-cg3c-5x66-h9cc": ("repo", "GHSA-cg3c-5x66-h9cc", "high", {
        ("PyPI", "fastmcp"): (">=3.1.0,<3.4.9", ">=4.0.0a1,<4.1.1"),
        ("PyPI", "fastmcp-slim"): (">=4.0.0a1,<4.1.1",),
    }),
    "GHSA-f6mc-jg3x-vq53": ("repo", "GHSA-f6mc-jg3x-vq53", "medium", {
        ("npm", "@modelcontextprotocol/inspector"): (">=1.0.0,<=1.0.2",),
    }),
    "GHSA-gpgx-58w2-xwwf": ("repo", "GHSA-gpgx-58w2-xwwf", "critical", {
        ("PyPI", "fastmcp"): (">=2.10.0,<3.4.8", ">=4.0.0a1,<4.0.11"),
    }),
    "GHSA-hhwq-wxfx-cj7g": ("repo", "GHSA-hhwq-wxfx-cj7g", "low", {
        ("npm", "@modelcontextprotocol/server-filesystem"): (">=1.0.0,<2.0.1", ">=2025.7.1,<=2026.8.31"),
    }),
    "GHSA-m2xc-hx3h-rjf6": ("repo", "GHSA-m2xc-hx3h-rjf6", "medium", {("PyPI", "fastmcp"): (">=2.5.0,<3.4.8",)}),
    "GHSA-m5pj-3536-3xcp": ("repo", "GHSA-m5pj-3536-3xcp", "medium", {
        ("npm", "@modelcontextprotocol/inspector"): (">=0.21.2,<=1.0.2", ">=2.0.0,<=2.11.0"),
    }),
    "GHSA-mhwm-p596-p7q4": ("repo", "GHSA-mhwm-p596-p7q4", "high", {
        ("PyPI", "fastmcp"): (">=3.0.0b1,<3.4.8", ">=4.0.0a1,<4.0.11"),
    }),
    "GHSA-p8g9-xjch-9mxg": ("repo", "GHSA-p8g9-xjch-9mxg", "high", {
        ("PyPI", "fastmcp"): (">=2.6.0,<3.4.9", ">=4.0.0a1,<4.1.0"),
    }),
    "GHSA-pwp3-fpg3-p53c": ("repo", "GHSA-pwp3-fpg3-p53c", "low", {
        ("PyPI", "fastmcp"): (">=3.0.0b1,<3.4.9", ">=4.0.0b1,<4.1.0"),
    }),
    "GHSA-q978-78c7-phqw": ("nvd", "CVE-2026-119025", "high", {
        ("npm", "@modelcontextprotocol/inspector"): (">=2.0.0,<2.12.0",),
    }),
    "GHSA-qvjc-pw7p-hvg5": ("repo", "GHSA-qvjc-pw7p-hvg5", "medium", {
        ("PyPI", "fastmcp"): ("<3.4.8", ">=4.0.0,<4.0.11"),
    }),
    "GHSA-vcc9-3xgm-p9v4": ("repo", "GHSA-vcc9-3xgm-p9v4", "high", {
        ("npm", "@modelcontextprotocol/inspector"): (">=2.0.0,<=2.11.0",),
    }),
    "GHSA-vcvr-r3jv-pc5j": ("osv", "GHSA-vcvr-r3jv-pc5j", "critical", {("npm", "next"): (">=16.2.0,<16.3.6",)}),
    "GHSA-vqqp-x5qm-5qp4": ("osv", "GHSA-vqqp-x5qm-5qp4", "medium", {
        ("PyPI", "fastmcp"): (">=4.0.0a1,<4.1.2",),
        ("PyPI", "fastmcp-slim"): (">=4.0.0a1,<4.1.2",),
    }),
    "GHSA-wmjf-2m46-2352": ("repo", "GHSA-wmjf-2m46-2352", "high", {
        ("npm", "@modelcontextprotocol/inspector"): (">=0.14.1,<=1.0.2",),
    }),
}
#: The watcher's lane that lists each record when this section is left out, as the dry runs read it
#: (the keyword search, OSV, a reviewed repository or NVD's package records), and in OSV's lane the
#: record it reads: GitHub's advisory, or PyPI's record of the same flaw.
WATCH: dict[str, tuple[str, str | None]] = {
    _cve(12770): ("osv", "PYSEC-2026-4068"),
    _cve(12771): ("osv", "PYSEC-2026-4075"),
    _cve(12772): ("osv", "PYSEC-2026-4073"),
    _cve(12795): ("osv", "PYSEC-2026-4071"),
    _cve(12796): ("osv", "PYSEC-2026-4076"),
    _cve(12797): ("osv", "PYSEC-2026-4074"),
    _cve(12799): ("osv", "PYSEC-2026-4072"),
    _cve(12958): ("osv", "GHSA-6v3r-4p5c-mrp5"),
    _cve(37004): ("osv", "PYSEC-2026-3861"),
    _cve(50125): ("keyword", None),
    _cve(54450): ("keyword", None),
    _cve(54547): ("keyword", None),
    _cve(54561): ("keyword", None),
    _cve(54688): ("keyword", None),
    _cve(54689): ("keyword", None),
    _cve(55571): ("osv", "PYSEC-2026-3829"),
    _cve(57441): ("keyword", None),
    _cve(57442): ("keyword", None),
    _cve(58196): ("keyword", None),
    _cve(58485): ("keyword", None),
    _cve(59823): ("osv", "GHSA-hx8v-g79f-8w5f"),
    _cve(61588): ("osv", "GHSA-pvg3-6q9j-mj3x"),
    _cve(61589): ("osv", "GHSA-v9rj-xjfv-xj9r"),
    _cve(61590): ("osv", "GHSA-8g2f-g3gq-5rjv"),
    _cve(61591): ("osv", "GHSA-c67v-vqrp-m5wj"),
    _cve(61592): ("osv", "GHSA-f795-p5jw-j6g2"),
    _cve(61593): ("osv", "GHSA-pg97-jvmf-qfvc"),
    _cve(61594): ("osv", "GHSA-xhhm-f6hp-2qwj"),
    _cve(61595): ("osv", "GHSA-3492-cvg7-9mr2"),
    _cve(61596): ("osv", "GHSA-c7c5-5j6r-q957"),
    _cve(61597): ("osv", "GHSA-4mf4-73j6-mvrw"),
    _cve(61598): ("osv", "GHSA-cc7c-9jff-58wj"),
    _cve(61599): ("osv", "GHSA-7prp-2623-8g45"),
    _cve(61647): ("keyword", None),
    _cve(61742): ("keyword", None),
    _cve(61788): ("keyword", None),
    _cve(63128): ("keyword", None),
    _cve(64684): ("keyword", None),
    _cve(75604): ("osv", "GHSA-p293-qw3h-jr36"),
    _cve(77247): ("keyword", None),
    _cve(77249): ("keyword", None),
    _cve(77251): ("keyword", None),
    _cve(77257): ("keyword", None),
    _cve(77260): ("keyword", None),
    _cve(77267): ("keyword", None),
    _cve(77271): ("keyword", None),
    _cve(77274): ("keyword", None),
    _cve(84377): ("osv", "GHSA-3cv6-jpf6-8222"),
    _cve(85661): ("nvd", None),
    _cve(89032): ("osv", "GHSA-237m-2qxv-ww7c"),
    _cve(90474): ("nvd", None),
    _cve(92972): ("nvd", None),
    _cve(93688): ("nvd", None),
    _cve(93838): ("nvd", None),
    _cve(94047): ("nvd", None),
    _cve(94483): ("osv", "GHSA-cjq9-62q9-8jv4"),
    _cve(94543): ("osv", "GHSA-4jqv-mc3x-m676"),
    _cve(94544): ("osv", "GHSA-3w37-wq28-93x7"),
    _cve(100647): ("keyword", None),
    _cve(102634): ("nvd", None),
    _cve(103004): ("osv", "GHSA-h694-7cp9-m8p3"),
    _cve(107286): ("osv", "GHSA-6fqq-452j-qhrp"),
    _cve(107287): ("osv", "GHSA-v36g-jcw9-x7cw"),
    _cve(107289): ("osv", "GHSA-vmxc-h2x2-jmf3"),
    _cve(107290): ("osv", "GHSA-fpf4-vwcp-v4hp"),
    _cve(107291): ("osv", "GHSA-4x9p-g9wm-8q7f"),
    _cve(107292): ("osv", "GHSA-q2xc-rrxj-58x9"),
    _cve(107293): ("osv", "GHSA-3gh4-cghq-f8v4"),
    _cve(107294): ("osv", "GHSA-v2xh-2vp8-57h8"),
    _cve(107295): ("osv", "GHSA-h4xc-3qfq-jf93"),
    _cve(109225): ("nvd", None),
    _cve(109226): ("nvd", None),
    _cve(109227): ("nvd", None),
    _cve(109228): ("nvd", None),
    _cve(109229): ("nvd", None),
    _cve(109330): ("nvd", None),
    _cve(111391): ("nvd", None),
    _cve(112266): ("nvd", None),
    _cve(112267): ("nvd", None),
    _cve(112269): ("nvd", None),
    _cve(112270): ("nvd", None),
    _cve(114386): ("osv", "GHSA-3589-pxp7-3gj8"),
    _cve(125112): ("osv", "GHSA-xjw9-38cr-6372"),
    "GHSA-2qh8-g8rv-3mx5": ("repo", None),
    "GHSA-2rq8-f55p-j2jp": ("repo", None),
    "GHSA-2xp9-vwfh-vxw4": ("osv", "GHSA-2xp9-vwfh-vxw4"),
    "GHSA-4fc4-wcmh-4g86": ("repo", None),
    "GHSA-4gxg-m5jx-9j57": ("repo", None),
    "GHSA-53mr-w429-c597": ("repo", None),
    "GHSA-57vm-5fr9-3r5x": ("repo", None),
    "GHSA-63pr-7fpf-v477": ("repo", None),
    "GHSA-6868-q46w-rmjv": ("repo", None),
    "GHSA-6x67-4w4w-9f3w": ("repo", None),
    "GHSA-76mv-6cmh-q7fj": ("repo", None),
    "GHSA-7rgq-gccq-qphx": ("repo", None),
    "GHSA-7xgj-8392-5q4r": ("repo", None),
    "GHSA-8qgq-27v6-55w3": ("repo", None),
    "GHSA-9395-2g46-rj3f": ("osv", "GHSA-9395-2g46-rj3f"),
    "GHSA-99xm-8q53-5c8p": ("repo", None),
    "GHSA-c3q8-4mcq-p7vg": ("repo", None),
    "GHSA-cg3c-5x66-h9cc": ("repo", None),
    "GHSA-f6mc-jg3x-vq53": ("repo", None),
    "GHSA-gpgx-58w2-xwwf": ("repo", None),
    "GHSA-hhwq-wxfx-cj7g": ("repo", None),
    "GHSA-m2xc-hx3h-rjf6": ("repo", None),
    "GHSA-m5pj-3536-3xcp": ("repo", None),
    "GHSA-mhwm-p596-p7q4": ("repo", None),
    "GHSA-p8g9-xjch-9mxg": ("repo", None),
    "GHSA-pwp3-fpg3-p53c": ("repo", None),
    "GHSA-q978-78c7-phqw": ("repo", None),
    "GHSA-qvjc-pw7p-hvg5": ("repo", None),
    "GHSA-vcc9-3xgm-p9v4": ("repo", None),
    "GHSA-vcvr-r3jv-pc5j": ("osv", "GHSA-vcvr-r3jv-pc5j"),
    "GHSA-vqqp-x5qm-5qp4": ("repo", None),
    "GHSA-wmjf-2m46-2352": ("repo", None),
}
#: The CNA of each NVD record.
CNAS: dict[str, tuple[str, ...]] = {
    "cna@vuldb.com": (
        _cve(12770), _cve(12771), _cve(12772), _cve(12795), _cve(12796), _cve(12797), _cve(12799), _cve(94047),
    ),
    "cve@mitre.org": (
        _cve(37004),
    ),
    "disclosure@vulncheck.com": (
        _cve(85661), _cve(89032), _cve(90474), _cve(92972), _cve(93688), _cve(93838), _cve(100647), _cve(102634),
        _cve(109225), _cve(109226), _cve(109227), _cve(109228), _cve(109229), _cve(109330), _cve(111391), _cve(112266),
        _cve(112267), _cve(112269), _cve(112270), _cve(114386),
    ),
    "ff89ba41-3aa1-4d27-914a-91399e9639e5": (
        _cve(12958),
    ),
    "security-advisories@github.com": (
        _cve(50125), _cve(54450), _cve(54547), _cve(54561), _cve(54688), _cve(54689), _cve(55571), _cve(57441),
        _cve(57442), _cve(58196), _cve(58485), _cve(59823), _cve(61588), _cve(61589), _cve(61590), _cve(61591),
        _cve(61592), _cve(61593), _cve(61594), _cve(61595), _cve(61596), _cve(61597), _cve(61598), _cve(61599),
        _cve(61647), _cve(61742), _cve(61788), _cve(63128), _cve(64684), _cve(75604), _cve(77247), _cve(77249), _cve(77251), _cve(77257), _cve(77260), _cve(77267), _cve(77271),
        _cve(77274), _cve(84377), _cve(94483), _cve(94543), _cve(94544), _cve(103004), _cve(107286), _cve(107287),
        _cve(107289), _cve(107290), _cve(107291), _cve(107292), _cve(107293), _cve(107294), _cve(107295), _cve(125112),
    ),
}
#: The releases measured: for each record the highest and lowest its ranges list and each fix, or the
#: next release past a range that ends on its last affected one (the next final release too, where the
#: next is a pre-release).
RELEASES: dict[tuple[str, str], tuple[str, ...]] = {
    ("Go", "github.com/StacklokLabs/mkp"): ("0.0.1", "0.4.0", "0.4.1"),
    ("Go", "github.com/stacklok/toolhive"): ("0.0.1", "0.29.0", "0.29.1", "0.30.1", "0.31.0"),
    ("PyPI", "djust"): ("0.1.0", "1.0.3", "1.0.4", "1.0.6", "1.0.7", "1.0.9", "1.0.10", "1.1.0", "1.1.1", "1.1.2"),
    ("PyPI", "excel-mcp-server"): ("0.1.1", "0.1.8", "1.0.0"),
    ("PyPI", "fastmcp"): ("0.1.0", "2.5.0", "2.6.0", "2.10.0", "3.0.0b1", "3.0.0b2", "3.0.0", "3.1.0", "3.2.0",
                          "3.4.3", "3.4.7", "3.4.8", "3.4.9", "3.4.10", "4.0.0a1", "4.0.0b1", "4.0.0b3", "4.0.0b4",
                          "4.0.0", "4.0.10", "4.0.11", "4.1.0", "4.1.1", "4.1.2"),
    ("PyPI", "fastmcp-slim"): ("3.3.0b1", "3.3.0", "3.4.9", "3.4.10", "4.0.0a1", "4.0.0", "4.1.0", "4.1.1", "4.1.2"),
    ("PyPI", "litellm"): ("0.1.0", "1.63.0", "1.63.2", "1.82.2", "1.82.3", "1.82.5", "1.82.6", "1.83.6", "1.83.7",
                          "1.83.8", "1.83.9", "1.88.5", "1.88.6", "1.89.0", "1.89.6", "1.89.7", "1.90.0rc1",
                          "1.90.0", "1.90.6", "1.90.7", "1.91.0", "1.91.4", "1.91.5", "1.92.0", "1.92.1", "1.92.2",
                          "1.93.0", "1.93.1", "1.93.2", "1.94.0", "1.94.2", "1.94.3", "1.95.0", "1.95.1", "1.96.0",
                          "1.96.2", "1.100.5", "1.101.0"),
    ("PyPI", "mcp-atlassian"): ("0.1.1", "0.21.1", "0.22.0"),
    ("PyPI", "meta-ads-mcp"): ("0.1.0", "1.0.113", "1.0.115"),
    ("PyPI", "pydantic-ai"): ("0.3.4", "1.34.0", "1.56.0", "1.77.0", "1.107.1", "1.107.2", "1.107.4", "1.107.5",
                              "1.107.6", "1.107.7", "2.0.0b1", "2.0.0", "2.10.0", "2.23.0", "2.24.0", "2.27.0",
                              "2.27.1", "2.28.0", "2.29.0", "2.30.0", "2.43.0", "2.44.0", "2.51.0", "2.52.0",
                              "2.53.0"),
    ("PyPI", "pydantic-ai-harness"): ("0.1.1", "0.58.0", "0.59.0"),
    ("PyPI", "pydantic-ai-slim"): ("0.3.4", "1.34.0", "1.56.0", "1.77.0", "1.107.1", "1.107.2", "1.107.4", "1.107.5",
                                   "1.107.6", "1.107.7", "2.0.0b1", "2.0.0", "2.10.0", "2.23.0", "2.24.0", "2.27.0",
                                   "2.27.1", "2.28.0", "2.29.0", "2.30.0", "2.43.0", "2.44.0", "2.51.0", "2.52.0",
                                   "2.53.0"),
    ("PyPI", "sglang"): ("0.1.3", "0.5.10", "0.5.19", "0.5.20", "0.5.21", "0.5.22", "0.5.23"),
    ("PyPI", "vllm"): ("0.0.1", "0.28.0", "0.29.0"),
    ("crates.io", "rmcp"): ("0.1.1", "1.8.0", "2.0.0", "2.1.0"),
    ("npm", "@aws/lsp-codewhisperer"): ("0.0.3", "0.0.116", "0.0.117"),
    ("npm", "@bitbonsai/mcpvault"): ("0.8.2", "0.11.3", "0.11.4", "0.11.5"),
    ("npm", "@bytebase/dbhub"): ("0.0.1-20250312.929c614", "0.22.4", "0.22.5", "0.22.6"),
    ("npm", "@modelcontextprotocol/inspector"): ("0.13.0", "0.14.1", "0.14.2", "0.20.0", "0.21.2", "1.0.0", "1.0.2",
                                                 "1.0.3", "2.0.0", "2.11.0", "2.12.0"),
    ("npm", "@modelcontextprotocol/server-filesystem"): ("0.2.0", "1.0.0", "2.0.0", "2.0.1", "2025.1.14", "2025.7.1",
                                                         "2025.8.21", "2026.8.31"),
    ("npm", "@roomi-fields/notebooklm-mcp"): ("1.6.0", "2.0.2", "2.0.3"),
    ("npm", "@samanhappy/mcphub"): ("0.0.1", "1.0.0", "1.0.31", "1.0.32", "1.0.33"),
    ("npm", "mcp-memory-keeper"): ("0.10.0", "0.12.2", "0.13.0"),
    ("npm", "mcp-searxng"): ("0.2.0", "1.2.0", "1.2.1", "1.7.0", "1.7.1"),
    ("npm", "network-ai"): ("5.0.0", "5.15.1", "5.15.2"),
    ("npm", "next"): ("10.0.0", "13.4.0", "15.0.0", "15.5.23", "15.5.24", "15.5.26", "15.5.27", "16.0.0", "16.2.0",
                      "16.3.0", "16.3.2", "16.3.3", "16.3.5", "16.3.6", "16.3.7", "16.3.8"),
}

#: The records the watcher titles `pin floor stale`, with the pin it names: none.
STALE: dict[str, str] = {}

#: The records of each feed source: NVD's, OSV's by their OSV ids, and the repositories' by page.
NVD_LANE = tuple(i for i, (feed, _f, _l, _p) in ROWS.items() if feed == "nvd" and i not in VIA)
OSV_LANE = {i: osv for i, (feed, osv, _l, _p) in ROWS.items() if feed == "osv" and osv is not None}
REPO_LANE = tuple(i for i, (feed, _f, _l, _p) in ROWS.items() if feed == "repo")
CVE_ROWS = tuple(i for i in ROWS if i.startswith("CVE-"))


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
    return [e for ecosystem in ("npm", "PyPI", "Go", "crates.io")
            for e in advisory_feed.advisory_entries(_osv(ident), ecosystem)]


def _pysec(ident: str) -> tuple[str, ...]:
    """PyPI's own records of a row's flaw, which GitHub's advisory names; OSV serves both."""
    return tuple(a for a in _osv(OSV_LANE[ident]).get("aliases", []) if a.startswith("PYSEC-"))


def _go(ident: str) -> tuple[str, ...]:
    """Go's own records of a row's flaw, which GitHub's advisory names; OSV serves both."""
    return tuple(a for a in _osv(OSV_LANE[ident]).get("aliases", []) if a.startswith("GO-"))


def _page(repo: str) -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / f"{PAGES[repo]}.json").read_text(encoding="utf-8"))
    return data


def _advisory(ghsa: str) -> tuple[str, dict[str, Any]]:
    ((repo, advisory),) = [(r, a) for r in PAGES for a in _page(r) if a["ghsa_id"] == ghsa]
    return repo, advisory


def _repo_entries(ghsa: str | None = None) -> list[dict[str, Any]]:
    rows = advisory_feed.load_repo_sources()
    return [e for repo in PAGES for a in _page(repo) if ghsa in (None, a["ghsa_id"])
            for e in advisory_feed.repo_advisory_entries(a, repo, rows)]


def _purls(cve: str) -> set[str | None]:
    return {d.get("packageURL") for a in _nvd(cve).get("affected", []) for d in a.get("affectedData", [])}


def _project(root: Path, ecosystem: str, name: str, version: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    if ecosystem == "Go":
        (root / "go.mod").write_text(f"module example.invalid/demo\n\ngo 1.24\n\nrequire {name} v{version}\n",
                                     encoding="utf-8")
    elif ecosystem == "crates.io":
        (root / "Cargo.lock").write_text(
            f'version = 3\n\n[[package]]\nname = "demo"\nversion = "0.1.0"\ndependencies = [\n "{name}",\n]\n\n'
            f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n', encoding="utf-8")
    elif ecosystem == "npm":
        (root / "package.json").write_text(
            json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}}), encoding="utf-8")
    else:
        (root / "requirements.txt").write_text(f"{name}=={version}\n", encoding="utf-8")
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
    return sorted((_range(s) for s in specs if not s.startswith("==")), key=lambda r: sorted(r.items()))


def _sorted(ranges: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted(ranges, key=lambda r: sorted(r.items()))


def _got(entries: list[dict[str, Any]]) -> dict[tuple[str, str], tuple[list[dict[str, str]], list[str]]]:
    """Each entry's package, with its ranges and its exact versions."""
    got = {(e["ecosystem"], e["name"]): (_sorted(e["ranges"]), sorted(e.get("versions") or [])) for e in entries}
    assert len(got) == len(entries)
    return got


def _want(specs: tuple[str, ...]) -> tuple[list[dict[str, str]], list[str]]:
    return _ranges(specs), sorted(s[2:] for s in specs if s.startswith("=="))


# ---- the saved records ----------------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    """VulnCheck's records name each package by its URL, but one, which names LiteLLM's repository;
    VulDB's, MITRE's, Amazon's and GitHub's name none."""
    assert sorted(i for ids in CNAS.values() for i in ids) == sorted(CVE_ROWS)
    for cna, ids in CNAS.items():
        for cve in ids:
            record = _nvd(cve)
            assert (record["id"], record["sourceIdentifier"]) == (cve, cna), cve
            purls = _purls(cve)
            if cve == _cve(89032):
                assert purls == {"pkg:github/BerriAI/litellm"}
            elif cna == "disclosure@vulncheck.com":
                assert purls == {f"pkg:{'pypi' if e == 'PyPI' else 'npm'}/{n.replace('@', '%40')}"
                                 for e, n in ROWS[cve][3]}, cve
            else:
                assert purls <= {None}, cve
    days = {cve: _nvd(cve)["published"][:10] for cve in CVE_ROWS}
    assert min(days.values()) == "2026-06-21" and max(days.values()) == "2026-11-09"
    for cve, (_product, cna, words) in OUT_OF_SCOPE.items():
        assert _nvd(cve)["sourceIdentifier"] == cna and words in _text(cve), cve
        assert _entries(cve) == [], cve


def test_what_the_records_say() -> None:
    for cve, words in (
        (_cve(12770), ("BerriAI litellm up to 1.63.1", "key_management")),
        (_cve(37004), ("BerriAI litellm <=1.82.4", "Server-Side Template Injection")),
        (_cve(89032), ("before 1.101.0-rc.1", "semantic cache")),
        (_cve(12958), ("Language Servers for AWS", "symlink")),
        (_cve(55571), ("djust", "Prior to 1.0.4")),
        (_cve(61594), ("Prior to version 1.0.7", "WebSocket")),
        (_cve(125112), ("Prior to versions 1.0.10 and 1.1.2", "djust")),
        (_cve(75604), ("From 13.4.0 until 15.5.24 and 16.3.3", "Next.js")),
        (_cve(103004), ("from 16.3.0 to 16.3.7", "use cache")),
        (_cve(77247), ("MCP Atlassian", "Prior to 0.22.0")),
        (_cve(92972), ("SGLang through 0.5.19", "PUT /route")),
        (_cve(111391), ("SGLang 0.5.10 through 0.5.22", "eval()")),
        (_cve(112270), ("SGLang through 0.5.22", "handle_staging_rsp()")),
        (_cve(107286), ("Pydantic AI", "From 2.10.0 until 2.53.0")),
        (_cve(107291), ("From 0.3.4 until 1.107.6 and 2.44.0", "OpenTelemetry")),
        (_cve(114386), ("Pydantic AI Harness before 0.59.0", "tool_calls_limit")),
        (_cve(85661), ("excel-mcp-server 0.1.8", "EXCEL_FILES_PATH")),
        (_cve(90474), ("MCPHub before 1.0.32", "OAuth 2.0")),
        (_cve(94047), ("samanhappy MCPHub up to 1.0.32", "importTemplate")),
        (_cve(100647), ("vLLM versions before 0.29.0", "cache_salt")),
        (_cve(109330), ("Network-AI 5.0.0 before 5.15.2", "WebSocket")),
        (_cve(50125), ("MKP is a Model Context Protocol server for Kubernetes", "Prior to 0.4.1")),
        (_cve(54450), ("ToolHive", "Prior to 0.29.1")),
        (_cve(58196), ("ToolHive", "Prior to 0.31.0")),
        (_cve(63128), ("official Rust SDK for the Model Context Protocol", "Prior to 2.0.0")),
        (_cve(64684), ("rmcp crate", "Prior to 2.1.0")),
        (_cve(54547), ("Meta Ads MCP", "Prior to version 1.0.115")),
        (_cve(54561), ("MCP Memory Keeper", "Prior to 0.13.0")),
        (_cve(54688), ("mcp-searxng", "Prior to 1.2.0")),
        (_cve(57441), ("MCPVault", "Prior to 0.11.4")),
        (_cve(61647), ("NotebookLM MCP", "Versions 1.6.0 through")),
        (_cve(61742), ("DBHub", "Versions prior to 0.22.5")),
    ):
        for word in words:
            assert word in _text(cve), (cve, word)


def test_what_nvd_maps() -> None:
    """The records the feed reads from NVD map to the ranges above: VulnCheck's by their package URLs,
    VulDB's MCPHub record by a reviewed row, as the releases it lists. None maps to an image."""
    for cve in NVD_LANE:
        entries = _entries(cve)
        assert _got(entries) == {p: _want(s) for p, s in ROWS[cve][3].items()}, cve
    for cve in CVE_ROWS:
        assert [e for e in _entries(cve) if e["ecosystem"] == advisory_feed.LAUNCH] == [], cve


def test_vulncheck_s_record_cites_the_inspector_advisory() -> None:
    """VulnCheck's record of the flaw names three packages and cites the inspector's advisory, which
    has no CVE id; the feed reads the advisory from it on the inspector, by the range above."""
    ((ghsa, cve),) = VIA.items()
    entries = {(e["ecosystem"], e["name"]): e for e in _entries(cve)}
    assert sorted(entries) == [("npm", "@modelcontextprotocol/inspector"), ("npm", "open"), ("npm", "opencode-ai")]
    for entry in entries.values():
        assert entry["advisories"] == [ghsa]
    ((package, specs),) = ROWS[ghsa][3].items()
    assert _sorted(entries[package]["ranges"]) == _ranges(specs)
    _repo, advisory = _advisory(ghsa)
    assert advisory["cve_id"] is None


def test_the_osv_records() -> None:
    """GitHub's advisories, as OSV served them, each with the CVE id of its row where it has one, and
    the ranges above on each package they name."""
    for ident, osv in OSV_LANE.items():
        record = _osv(osv)
        assert (record["id"], record.get("withdrawn")) == (osv, None), ident
        cves = [a for a in record.get("aliases", []) if a.startswith("CVE-")]
        assert (ident in cves) if ident.startswith("CVE-") else (cves == [] and ident == osv), ident
        assert _got(_osv_entries(osv)) == {p: _want(s) for p, s in ROWS[ident][3].items()}, ident
    published = sorted(_osv(osv)["published"][:10] for osv in OSV_LANE.values())
    assert (published[0], published[-1]) == ("2026-06-18", "2026-10-23")


def test_pypi_s_twins() -> None:
    """PyPI's records name the same flaw on the same package, by the row's CVE id and GitHub's
    advisory. The watcher reads nine of them, which OSV published inside the dry runs' 119 days where
    it published GitHub's before them."""
    pysec = {ident: _pysec(ident) for ident in OSV_LANE}
    assert sum(len(ids) for ids in pysec.values()) == 50
    for ident, ids in pysec.items():
        for pid in ids:
            record = _osv(pid)
            assert (record["id"], record.get("withdrawn")) == (pid, None), pid
            assert {ident, OSV_LANE[ident]} <= set(record["aliases"]), pid
            assert set(_got(_osv_entries(pid))) <= set(ROWS[ident][3]), pid
    read = {ident: pid for ident, (lane, pid) in WATCH.items() if pid and pid.startswith("PYSEC-")}
    assert len(read) == 9
    for ident, pid in read.items():
        assert pid in pysec[ident], ident


def test_go_s_twins() -> None:
    """Go's records name MKP's and ToolHive's three flaws on the same module, with the same ranges, by
    the row's CVE id and GitHub's advisory; rmcp's two have none. The feed above reads both copies."""
    go = {ident: _go(ident) for ident in OSV_LANE if _go(ident)}
    assert sorted(go) == [_cve(50125), _cve(54450), _cve(58196)] and all(len(ids) == 1 for ids in go.values())
    for ident, (gid,) in go.items():
        record = _osv(gid)
        assert (record["id"], record.get("withdrawn")) == (gid, None), gid
        assert {ident, OSV_LANE[ident]} <= set(record["aliases"]), gid
        assert _got(_osv_entries(gid)) == {p: _want(s) for p, s in ROWS[ident][3].items()}, gid


def test_the_canned_pages() -> None:
    """Each page holds the advisories its repository published for these records, published and not
    withdrawn, none with a CVE id. The feed reads 26 from the pages; GitHub's two FastMCP advisories
    that OSV serves, and the inspector's that VulnCheck's record cites, drop out as twins."""
    by_id = {a["ghsa_id"]: (repo, a) for repo in PAGES for a in _page(repo)}
    assert sorted(by_id) == sorted(i for i, (lane, _w) in WATCH.items() if lane == "repo")
    for ghsa, (_repo, advisory) in by_id.items():
        assert (advisory["state"], advisory["withdrawn_at"], advisory["cve_id"]) == ("published", None, None), ghsa
    for ghsa in REPO_LANE:
        assert _got(_repo_entries(ghsa)) == {p: _want(s) for p, s in ROWS[ghsa][3].items()}, ghsa
    osv, nvd = _all_entries()
    kept, dropped = advisory_feed.without_twins([*osv, *nvd], _repo_entries())
    assert sorted({e["id"] for e in kept}) == sorted(REPO_LANE)
    twins = {e["id"] for e in _repo_entries()} - {e["id"] for e in kept}
    assert twins == {i for i in by_id if i in OSV_LANE} | set(VIA) and len(twins) == 3
    assert dropped == len(_repo_entries()) - len(kept)


def test_nvd_s_entries_for_osv_s_records_drop_out_as_twins() -> None:
    """Where NVD maps a record OSV also serves (VulnCheck's, by its package URL), the feed keeps OSV's
    entry and drops NVD's; it drops no entry the feed reads from NVD."""
    osv, nvd = _all_entries()
    kept, dropped = advisory_feed.without_osv_twins(osv, nvd)
    twins = [e for e in nvd if e["id"] in OSV_LANE]
    assert twins and dropped == len(twins)
    assert sorted(e["id"] for e in kept) == sorted(e["id"] for e in nvd if e["id"] not in OSV_LANE)


# ---- the feed -------------------------------------------------------------------------------


def _refresh() -> Any:
    spec = importlib.util.spec_from_file_location("refresh_bundled_batch_1226h",
                                                  REPO / "scripts" / "refresh_bundled_advisories.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _all_entries() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    osv = [e for ident, osv in OSV_LANE.items() for record in (osv, *_pysec(ident), *_go(ident))
           for e in _osv_entries(record)]
    nvd = [e for cve in (*CVE_ROWS, *VIA.values()) for e in _entries(cve)]
    return osv, nvd


def _feed_document() -> dict[str, Any]:
    """A bundled feed holding only what these records give, read as the refresh reads them and kept
    to the bundle's lane: NVD's entries from the saved records, OSV's from GitHub's advisories and
    PyPI's records, and the repository rows from the saved pages."""
    lane = _refresh().bundle_lane
    osv, nvd = _all_entries()
    return {"generated_at": "2026-12-26T12:00:00Z", "source": "test",
            "entries": [e for e in osv if lane(e["ecosystem"], e["name"]) is not None],
            "nvd": [e for e in nvd if lane(e["ecosystem"], e["name"]) is not None], "launch": [],
            "repo_advisories": [e for e in _repo_entries() if lane(e["ecosystem"], e["name"]) is not None]}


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
    lane = _refresh().bundle_lane
    osv, nvd = _all_entries()
    assert [e["id"] for e in (*osv, *nvd, *_repo_entries()) if lane(e["ecosystem"], e["name"]) is None] == []
    for ecosystem, name in RELEASES:
        assert lane(ecosystem, name) is not None, name


def _table(ecosystem: str, name: str) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Each record the feed names a package's releases by, under the id a finding names it by, with
    its level and ranges."""
    return {VIA.get(i, i): (level, packages[(ecosystem, name)]) for i, (_feed, _f, level, packages) in ROWS.items()
            if (ecosystem, name) in packages}


_CASES = [(ecosystem, name, version) for (ecosystem, name), versions in RELEASES.items() for version in versions]


@pytest.mark.parametrize(("ecosystem", "name", "version"), _CASES)
def test_the_feed_names_each_record_on_the_releases_its_range_lists(
        tmp_path: Path, built_feed: Path, ecosystem: str, name: str, version: str) -> None:
    """On each release measured, AAK-KNOWN-VULN-001 names exactly the records whose ranges list it,
    each at its level, and none on a fix. The inspector advisory VulnCheck's record cites is named
    under that record only: its repository copy drops out as a twin."""
    table = _table(ecosystem, name)
    named = _named(_project(tmp_path, ecosystem, name, version))
    assert {i: level for i, level in named.items() if i in table} == {
        i: level for i, (level, specs) in table.items() if _lists(ecosystem, version, specs)}
    assert not set(named) & set(VIA), named


def test_each_record_has_a_release_named_and_one_not() -> None:
    """The releases measured hold, for every record, one its ranges list, one they do not, and each
    fix it names."""
    for (ecosystem, name), versions in RELEASES.items():
        for ident, (_level, specs) in _table(ecosystem, name).items():
            assert any(_lists(ecosystem, v, specs) for v in versions), (name, ident)
            assert any(not _lists(ecosystem, v, specs) for v in versions), (name, ident)
            for spec in specs:
                if "<" in spec and "<=" not in spec:
                    assert spec.rpartition("<")[2] in versions, (name, ident, spec)


# ---- the rules beside them ------------------------------------------------------------------


def test_no_rule_cites_these_records() -> None:
    for ident in (*ROWS, *OSV_LANE.values(), *OUT_OF_SCOPE):
        assert not [r for r, d in RULES.items() if ident in (*d.cve_references, *d.incident_references)], ident


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1226h", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 200   # measures the dedup, not the cap
    return module


#: The dry runs' 119 days.
_WINDOW = 24 * 119
#: The records NVD's keyword search listed in the dry runs; the other lanes list the rest first.
_KEYWORD_ROWS = (*(cve for cve in CVE_ROWS if WATCH[cve][0] == "keyword"), *OUT_OF_SCOPE)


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
    return [{"cve": _nvd(cve)} for cve in _KEYWORD_ROWS if word.lower() in _text(cve).lower()]


def _repo_http(url: str, _token: str) -> object:
    return next((_page(repo) for repo in PAGES if f"/repos/{repo}/security-advisories" in url), [])


def _github_score(ghsa: str) -> dict[str, Any] | None:
    data = json.loads((GITHUB / f"{ghsa}.json").read_text(encoding="utf-8"))
    assert (data["ghsa_id"], data["cve_id"]) == (ghsa, None)
    picked: dict[str, Any] | None = _watcher().pick_github_cvss(data["cvss_severities"], "GitHub advisory database")
    return picked


def _lane(entry: dict[str, Any]) -> tuple[str, str | None]:
    """The lane that listed a watcher record, read from the source it names."""
    source = str(entry.get("source") or "")
    if source.startswith("OSV "):
        return "osv", source.split()[1]
    if source.startswith("GitHub repository advisory ("):
        return "repo", None
    if source.startswith("NVD CNA record from "):
        return "nvd", None
    assert source == "", source
    return "keyword", None


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    package = [{"cve": _nvd(cve)} for cve in CVE_ROWS]
    packages = [p for p in w.pinned_packages() if p in {p for i in ROWS for p in ROWS[i][3]}]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None, fetcher=_keyword,
        osv_source=lambda suppressed: w.osv_records(
            suppressed, packages=packages, window_hours=_WINDOW, http=_osv_http, scorer=lambda _cve: None,
            ghsa_scorer=lambda ghsa: _github_score(ghsa) if (GITHUB / f"{ghsa}.json").exists() else None, now=NOW),
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": package}], window_hours=_WINDOW, now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo in PAGES],
            http=_repo_http, token="t", window_hours=_WINDOW, now=NOW),
    )
    return sorted(found, key=lambda entry: str(entry["id"]))


_HEADING = re.compile(r"\n## 2026-12-26 \((?:h, unreleased|v\d+\.\d+\.\d+, h)\): 119 records ")
_LABEL = re.compile(r"\((?:h, unreleased|v\d+\.\d+\.\d+, h)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|PYSEC-\d{4}-\d+)\b")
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
    assert {*ROWS, *OUT_OF_SCOPE} <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_all_119(tmp_path: Path) -> None:
    """Every record here, the four out of scope included, which the keyword search finds; none comes
    titled as a stale floor."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert [entry["id"] for entry in found] == sorted({*ROWS, *OUT_OF_SCOPE})
    assert {entry["id"]: _lane(entry) for entry in found} == {**WATCH, **dict.fromkeys(OUT_OF_SCOPE, ("keyword", None))}
    stale = {entry["id"]: entry["title"].split(": ", 1)[1].split(", ")[0]
             for entry in found if entry.get("title", "").startswith("pin floor stale: ")}
    assert stale == STALE


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines()
            if line.startswith(("| CVE-", "| GHSA-"))}


def _cvss(row: str) -> float:
    cell = row.split(" | ")[1].split(" ")[0]
    return -1.0 if cell == "n/a" else float(cell)


def _cell(ident: str) -> str:
    """A row's CVSS cell: the score the watcher would file a record with, marked when it is CVSS 4.0,
    or n/a when there is none: NVD's (`pick_cvss`) for a CVE, the page's for an advisory a reviewed
    repository published (which the watcher reads there, OSV's two copies included), and GitHub's
    (`pick_github_cvss`) for the other advisories with no CVE id."""
    w = _watcher()
    if ident.startswith("CVE-"):
        picked = w.pick_cvss(_nvd(ident)["metrics"])
    elif WATCH[ident][0] == "repo":
        repo, advisory = _advisory(ident)
        picked = w.pick_github_cvss(advisory["cvss_severities"], f"GitHub repository advisory ({repo})")
    else:
        picked = _github_score(ident)
    if picked is None:
        return "n/a"
    return f"{picked['score']:.1f}" + (" (4.0)" if picked["version"] == "4.0" else "")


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
    assert set(rows) == {*ROWS, *OUT_OF_SCOPE} and len(rows) == 119
    scores = [_cvss(row) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for ident, row in rows.items():
        assert row.rstrip().endswith("| not filed |"), row
        assert row.split(" | ")[1] == _cell(ident), ident
        assert ("out of scope" in row.lower()) is (ident in OUT_OF_SCOPE), ident
        assert ("**Advisory feed**" in row) is (ident not in OUT_OF_SCOPE), ident
    for ident, (_feed, _osv, level, packages) in ROWS.items():
        assert f" at {level.upper()}" in rows[ident], ident
        for (ecosystem, _name), specs in packages.items():
            listed = len(specs) >= 3 and all(s.startswith("==") for s in specs)
            for spec in () if listed else specs:
                assert _range_words(spec) in rows[ident], (ident, spec)
    for ident, osv in OSV_LANE.items():
        if ident in OLDER_ADVISORY:
            assert osv not in rows[ident] and "an older section names" in rows[ident], ident
        else:
            assert f"({osv})" in rows[ident] or ident == osv, ident
    for ghsa, cve in VIA.items():
        assert cve not in rows[ghsa] and "an older section answers" in rows[ghsa], ghsa
    for cve, (product, _cna, _words) in OUT_OF_SCOPE.items():
        assert f"| {product} | **Out of scope**" in rows[cve], cve


def test_the_heading_counts_match_the_rows() -> None:
    rows = _rows()
    heading = _section().splitlines()[1]
    assert _LABEL.sub("(LABEL)", heading, count=1) == (
        f"## 2026-12-26 (LABEL): {len(rows)} records the watcher has not filed, {len(ROWS)} left to the "
        f"advisory feed, {len(OUT_OF_SCOPE)} out of scope")


def test_the_section_names_no_record_another_section_names() -> None:
    """VulnCheck's record of the inspector's flaw, and GitHub's advisory of DBHub's, are named in words:
    an id written here would stop their sections' tests from seeing the watcher file them without
    them. So are PyPI's records, which no section names."""
    named = set(_IDS.findall(_section()))
    assert named == {*ROWS, *OUT_OF_SCOPE, *(osv for ident, osv in OSV_LANE.items() if ident not in OLDER_ADVISORY)}
    assert not named & set(_IDS.findall(_without_section()))


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-26" for m in _SECTION_DATE.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1226h", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_rows() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in CVE_ROWS:
        assert cve in shipped and cve not in out_of_scope, cve
        assert shipped[cve][0].isoformat() == "2026-12-26", cve
    for cve in OUT_OF_SCOPE:
        assert cve in out_of_scope, cve


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in (*CVE_ROWS, *OUT_OF_SCOPE):
        assert published[cve] == _nvd(cve)["published"], cve

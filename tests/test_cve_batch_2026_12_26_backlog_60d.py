"""The 26 Dec 2026 (c) ledger section, in CHANGELOG.cves.md: the records of 22 to 60 days back.

A lifted-cap watcher dry run over 60 days printed 66 records older than the 21 days the (b) section
answers, which the watcher, reading 7 days back, never filed. This section answers 61 of them: n8n's
eleven VulnCheck records and nine repository advisories, mcp-server-git's fourteen advisories and
server-filesystem's three, the MCP Inspector's nine, FastMCP's five, and one record each of LiteLLM,
NocoDB, SGLang, Pydantic Deep, DBHub and the CKAN MCP server and two of Network-AI, each left to the
advisory feed only where a feed built here from the saved records names it on the releases its range
lists and on no fix; and two WordPress plugins, out of scope. The batch PR lists the other five,
which the feed does not report.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-26 (n8n's nine older records as an older batch saved them); GitHub's advisories for DBHub and
the CKAN MCP server, as OSV served them, under tests/fixtures/osv; the repository advisories, trimmed,
under tests/fixtures/repo_advisories. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from packaging.specifiers import SpecifierSet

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
NOW = datetime(2026, 12, 26, 9, 30, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"


def _cve(n: int) -> str:
    return f"CVE-2026-{n}"


# Each record with the level the feed names it at (the band of its CVSS 3 score where it has one,
# else GitHub's label) and the ranges it names, as written in the record.
_N8N_SEVEN = ("<1.123.85", ">=2.0.0,<2.43.5", ">=2.44.0,<2.44.1")
_N8N_GATEWAY = ("<2.41.4", ">=2.42.0,<2.42.1")
#: VulnCheck's n8n records of 28 and 30 October.
N8N_NVD: dict[str, tuple[str, tuple[str, ...]]] = {
    _cve(118640): ("medium", _N8N_SEVEN), _cve(118641): ("high", _N8N_SEVEN),
    _cve(118642): ("high", _N8N_SEVEN), _cve(118646): ("medium", _N8N_SEVEN),
    _cve(118648): ("high", _N8N_SEVEN), _cve(118675): ("high", _N8N_SEVEN),
    _cve(118676): ("high", _N8N_SEVEN), _cve(118677): ("medium", _N8N_GATEWAY),
    _cve(118678): ("high", _N8N_GATEWAY),
    _cve(118679): ("high", ("<1.123.83", ">=2.0.0,<2.41.4", ">=2.42.0,<2.42.1")),
    _cve(119557): ("medium", (">=2.14.0,<2.47.6", ">=2.48.0,<2.48.3")),
}
_TO_2_46 = ("<1.123.89", ">=2.0.0,<2.45.5", ">=2.46.0,<2.46.1", ">=3.0.0,<3.0.1")
_TO_2_46_ALL = ("<2.45.5", ">=2.46.0,<2.46.1", ">=3.0.0,<3.0.1")
#: n8n's advisories of 28 Oct, which have no CVE id on GitHub, each with VulnCheck's record of the
#: same flaw, which cites it and which an older section answers, the level the feed names that record
#: at, and the ranges the advisory names, read one per release line, as the record writes them.
N8N_TWINS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "GHSA-9p7v-45m2-wxgj": (_cve(119408), "high", ("<2.42.6", ">=2.43.0,<2.43.3", ">=3.0.0,<3.0.1")),
    "GHSA-f2cw-9483-7vcp": (_cve(126384), "high", _TO_2_46),
    "GHSA-pwj5-wwm6-g83j": (_cve(126389), "medium", _TO_2_46),
    "GHSA-4v22-g448-h4rg": (_cve(126383), "high", _TO_2_46),
    "GHSA-426f-xmcv-g8pg": (_cve(126385), "high", _TO_2_46_ALL),
    "GHSA-mx4r-96jx-v278": (_cve(126382), "medium", ("<2.38.0", ">=3.0.0,<3.0.1")),
    "GHSA-2x68-96jw-5r6c": (_cve(126381), "medium", ("<2.43.5", ">=2.44.0,<2.44.1", ">=3.0.0,<3.0.1")),
    "GHSA-prmc-fg87-r4gh": (_cve(126388), "low", _TO_2_46_ALL),
    "GHSA-jmcg-c7p5-q69g": (_cve(126390), "low", _TO_2_46),
}
GIT: dict[str, tuple[str, tuple[str, ...]]] = {
    "GHSA-6hqx-gqrx-c5r2": ("high", ("<2026.11.11",)),
    "GHSA-q74p-4wrc-q7w6": ("medium", (">=2026.10.28,<2026.11.11",)),
    "GHSA-87qg-cmw8-jc5m": ("high", ("<2026.11.18",)),
    "GHSA-pm7p-vphh-2cg7": ("high", ("<2026.11.18",)),
    "GHSA-r2q8-f657-4r56": ("medium", ("<2026.11.18",)),
    "GHSA-8wv7-r664-7594": ("high", ("<2026.11.18",)),
    "GHSA-h2g3-rwxm-xfm3": ("high", (">=2026.11.4,<2026.11.18",)),
    "GHSA-9vjp-x34c-xg6v": ("high", (">=2026.11.4,<2026.11.18",)),
    "GHSA-5pwg-5xfw-x322": ("medium", ("<2026.11.27",)),
    "GHSA-3whj-m8jj-x97q": ("medium", ("<2026.11.27",)),
    "GHSA-6663-fm5v-gqm5": ("high", ("<2026.11.27",)),
    "GHSA-f33v-89w7-f9vc": ("medium", ("<2026.11.27",)),
    "GHSA-qf89-h82f-h5r5": ("low", (">=2026.11.4,<2026.11.27",)),
    "GHSA-wvv2-676g-r57j": ("medium", (">=2026.11.4,<2026.11.27",)),
}
_DATED = ">=2025.1.14,<=2026.8.31"
FS: dict[str, tuple[str, tuple[str, ...]]] = {
    "GHSA-7m4x-rv66-mxhh": ("medium", ("<2.3.0", _DATED)),
    "GHSA-p9cv-8g75-4xcg": ("medium", ("<2.3.0", _DATED)),
    "GHSA-rq2p-q7c4-6g27": ("low", ("<2.4.0", _DATED)),
}
INSPECTOR: dict[str, tuple[str, tuple[str, ...]]] = {
    "GHSA-2fw8-7jmw-r937": ("medium", ("<=1.0.3", ">=2.0.0,<=2.13.0")),
    "GHSA-h9j8-vj8g-v3gg": ("medium", (">=2.0.0,<=2.13.0",)),
    "GHSA-rwv7-mh2c-ff2p": ("medium", (">=2.0.0,<=2.13.0",)),
    "GHSA-fvg8-f358-w2c8": ("low", ("<=1.0.4", ">=2.0.0,<=2.14.0")),
    "GHSA-pp85-586h-2m95": ("low", ("==2.14.0",)),
    "GHSA-5572-x678-xmv8": ("medium", (">=2.10.0,<=2.14.0",)),
    "GHSA-9w48-x22j-rrm7": ("medium", (">=2.0.0,<=2.14.0",)),
    "GHSA-3xgv-mvj6-g78r": ("medium", ("<=1.0.5", ">=2.7.0,<=2.15.0")),
    "GHSA-v2gx-m79c-pvxj": ("low", ("<=1.0.6", ">=2.0.0,<=2.16.0")),
}
FASTMCP: dict[str, tuple[str, tuple[str, ...]]] = {
    "GHSA-78c8-3jhx-5mg7": ("medium", (">=2.13.0,<=4.2.3",)),
    "GHSA-j2vv-4fhq-qj77": ("medium", (">=3.0.0,<3.4.12", ">=4.0.0a1,<4.2.1")),
    "GHSA-cj55-7cfm-qvf5": ("medium", (">=3.0.0rc1,<3.4.12", ">=4.0.0a1,<4.2.1")),
    "GHSA-cvvj-vqcj-pr6v": ("medium", (">=2.11.0,<3.4.12", ">=4.0.0a1,<4.2.1")),
    "GHSA-53cj-f5h2-r9x2": ("medium", (">=3.0.0,<3.4.13", ">=4.0.0,<4.2.7")),
}
_SLIM_FROM_3_3 = (">=3.3.0b1,<3.4.12", ">=4.0.0a1,<4.2.1")
FASTMCP_SLIM: dict[str, tuple[str, tuple[str, ...]]] = {
    "GHSA-j2vv-4fhq-qj77": ("medium", _SLIM_FROM_3_3),
    "GHSA-cj55-7cfm-qvf5": ("medium", _SLIM_FROM_3_3),
    "GHSA-cvvj-vqcj-pr6v": ("medium", _SLIM_FROM_3_3),
    "GHSA-53cj-f5h2-r9x2": ("medium", (">=3.3.0,<3.4.13", ">=4.0.0,<4.2.7")),
}
LITELLM = _cve(93355)
LITELLM_ADVISORY = "GHSA-w5h5-479w-p5hx"
NETWORK_AI: dict[str, tuple[str, tuple[str, ...]]] = {
    _cve(120313): ("high", ("<5.15.5",)), _cve(120314): ("high", (">=5.14.0,<5.15.5",))}
NOCODB, SGLANG, PYDANTIC_DEEP = _cve(121736), _cve(127222), _cve(137954)
DBHUB, CKAN = _cve(61789), _cve(76894)
#: GitHub's advisories OSV serves for the two records whose NVD copies name no package.
OSV_ADVISORIES = {DBHUB: "GHSA-j656-3hf2-fvjc", CKAN: "GHSA-vqff-r82h-9crc"}
AI_PUFFER, DOKAN = _cve(130121), _cve(119220)
WORDPRESS = (AI_PUFFER, DOKAN)

#: The records NVD's package lane reads (the watcher's NVD source) and those its keyword search finds.
NVD_PACKAGE = (*N8N_NVD, *NETWORK_AI, NOCODB, SGLANG, PYDANTIC_DEEP)
KEYWORD = (DBHUB, CKAN, AI_PUFFER, DOKAN)
NVD_RECORDS = (*NVD_PACKAGE, *KEYWORD, LITELLM)
#: The older records of n8n's nine flaws, which this batch reads and an older section answers.
TWIN_RECORDS = tuple(cve for cve, _level, _ranges in N8N_TWINS.values())
ROWS = (*N8N_NVD, *N8N_TWINS, *GIT, *FS, *INSPECTOR, *FASTMCP, LITELLM, *NETWORK_AI, NOCODB, SGLANG,
        PYDANTIC_DEEP, DBHUB, CKAN, *WORDPRESS)

#: The saved pages, by the repository row that reads each.
PAGES = {"n8n-io/n8n": "n8n-io_n8n_2026-10-28",
         "modelcontextprotocol/servers": "modelcontextprotocol_servers_2026-11-11_to_11-27",
         "modelcontextprotocol/inspector": "modelcontextprotocol_inspector_2026-11-04_to_11-27",
         "PrefectHQ/fastmcp": "PrefectHQ_fastmcp_2026-11-21_to_12-04",
         "BerriAI/litellm": "BerriAI_litellm_2026-11-24"}

# Pins whose floors these records run past, by id only here, in code: four ids embed their own
# records, which older sections answer.
GIT_PIN = "AAK-MCP-SERVERGIT-CVE-2026-134465-001"
N8N_MCP_PIN = "AAK-MCP-N8N-CVE-2026-72768-001"
N8N_AGENTS_PIN = "AAK-N8N-CVE-2026-142024-001"
NOCODB_PIN = "AAK-MCP-NOCODB-CVE-2026-47388-001"
LITELLM_PIN = "AAK-MCP-LITELLM-PROXY-ADVISORIES-2026-12-001"


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    record: dict[str, Any] = vuln["cve"]
    return record


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["descriptions"] if d["lang"] == "en"]
    return " ".join(text.split())


def _score(cve: str, metric: str) -> float:
    (row,) = _nvd(cve)["metrics"][metric]
    return float(row["cvssData"]["baseScore"])


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _osv(ghsa: str) -> dict[str, Any]:
    record: dict[str, Any] = json.loads((OSV / f"{ghsa}.json").read_text(encoding="utf-8"))
    return record


def _page(name: str) -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / f"{name}.json").read_text(encoding="utf-8"))
    return data


def _write(root: Path, name: str, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _project(root: Path, registry: str, name: str, version: str) -> Path:
    if registry == "npm":
        return _write(root, "package.json",
                      json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}}))
    return _write(root, "requirements.txt", f"{name}=={version}\n")


def _named(root: Path) -> dict[str, str]:
    """Each id AAK-KNOWN-VULN-001 names in a scan of `root`, at the level the finding carries for the
    advisory that names it. One finding names every advisory of a release, at the highest of them."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root, rules=[KNOWN]).findings:
        for text, level in advisories(f):
            for ident in evidence_ids(text):
                named[ident] = level.value
    return named


def _lists(version: str, ranges: tuple[str, ...]) -> bool:
    return any(SpecifierSet(r).contains(version, prereleases=True) for r in ranges)




def _range(spec: str) -> dict[str, str]:
    """One of the specifier strings above as the feed writes a range."""
    low, _, high = spec.rpartition(",")
    if high.startswith("=="):
        return {"introduced": high[2:], "last_affected": high[2:]}
    introduced = low[2:] if low else "0"
    return {"introduced": introduced, "last_affected": high[2:]} if high.startswith("<=") else \
        {"introduced": introduced, "fixed": high[1:]}


def _ranges(specs: tuple[str, ...]) -> list[dict[str, str]]:
    return sorted((_range(s) for s in specs), key=lambda r: sorted(r.items()))


# ---- the saved records ----------------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    expect = {
        **{cve: ("2026-10-28", "disclosure@vulncheck.com", "pkg:npm/n8n") for cve in N8N_NVD},
        _cve(119557): ("2026-10-30", "disclosure@vulncheck.com", "pkg:npm/n8n"),
        _cve(120313): ("2026-11-02", "disclosure@vulncheck.com", "pkg:npm/network-ai"),
        _cve(120314): ("2026-11-02", "disclosure@vulncheck.com", "pkg:npm/network-ai"),
        NOCODB: ("2026-11-03", "disclosure@vulncheck.com", "pkg:npm/nocodb"),
        SGLANG: ("2026-11-18", "disclosure@vulncheck.com", "pkg:pypi/sglang"),
        PYDANTIC_DEEP: ("2026-11-27", "disclosure@vulncheck.com", "pkg:pypi/pydantic-deep"),
        LITELLM: ("2026-09-28", "disclosure@vulncheck.com", "pkg:github/BerriAI/litellm"),
        DBHUB: ("2026-10-30", "security-advisories@github.com", None),
        CKAN: ("2026-11-03", "security-advisories@github.com", None),
        AI_PUFFER: ("2026-11-18", "security@wordfence.com", None),
        DOKAN: ("2026-11-18", "security@wordfence.com", None),
    }
    assert set(expect) == set(NVD_RECORDS)
    for cve, (day, source, purl) in expect.items():
        record = _nvd(cve)
        assert (record["id"], record["published"][:10], record["sourceIdentifier"]) == (cve, day, source)
        assert {d.get("packageURL") for a in record.get("affected", []) for d in a.get("affectedData", [])} == {
            purl}, cve
        assert not record.get("configurations"), cve


#: Each record's CVSS 3.1 score (the ledger's CVSS cell); DBHub's record has a CVSS 4.0 score only.
SCORES = {_cve(118640): 5.4, _cve(118641): 7.5, _cve(118642): 7.1, _cve(118646): 6.5, _cve(118648): 7.3,
          _cve(118675): 7.1, _cve(118676): 7.1, _cve(118677): 5.9, _cve(118678): 7.1, _cve(118679): 7.5,
          _cve(119557): 5.9, _cve(120313): 7.5, _cve(120314): 7.3, NOCODB: 5.3, SGLANG: 7.5, PYDANTIC_DEEP: 7.5,
          LITELLM: 8.1, CKAN: 3.1, AI_PUFFER: 7.2, DOKAN: 7.5}


def test_the_scores() -> None:
    for cve, score in SCORES.items():
        assert _score(cve, "cvssMetricV31") == score, cve
    assert list(_nvd(DBHUB)["metrics"]) == ["cvssMetricV40", "ssvcV203"]
    assert _score(DBHUB, "cvssMetricV40") == 6.1
    assert _score(LITELLM, "cvssMetricV40") == 7.6


def test_what_the_records_say() -> None:
    for cve, words in (
        (_cve(118640), ("n8n before 1.123.85, 2.43.5, and 2.44.1", "Chat Hub")),
        (_cve(118677), ("n8n before 2.41.4 and 2.42.x before 2.42.1", "Local Gateway")),
        (_cve(118679), ("n8n before 1.123.83, 2.41.4, and 2.42.1", "Slack Trigger")),
        (_cve(119557), ("n8n 2.14.0 before 2.47.6, 2.48.x before 2.48.3", "Databricks node")),
        (_cve(120313), ("Network-AI before 5.15.5", "InputSanitizer.sanitizePath()")),
        (_cve(120314), ("Network-AI from 5.14.0 before 5.15.5", "A2AServer")),
        (NOCODB, ("NocoDB 0.300.0 before 2026.08.0", "unbounded ownerless authorization code records")),
        (SGLANG, ("SGLang 0.5.8 before 0.5.22, fixed in commit 3fb7219", "/load_lora_adapter_from_tensors")),
        (PYDANTIC_DEEP, ("Pydantic Deep 0.2.18 before 0.4.0", "export_report")),
        (LITELLM, ("email-based fallback lookup", "email_verified")),
        (DBHUB, ("Prior to 0.22.6", "MySQL and MariaDB")),
        (CKAN, ("Prior to 0.4.112", "event.origin")),
        (AI_PUFFER, ("plugin for WordPress", "up to, and including, 2.5.28")),
        (DOKAN, ("plugin for WordPress", "up to, and including, 5.3.3", "matches_mcp_endpoint()")),
    ):
        for word in words:
            assert word in _text(cve), (cve, word)


def test_what_nvd_maps() -> None:
    """The eleven n8n records, Network-AI's, NocoDB's, SGLang's and Pydantic Deep's carry a
    packageURL and map by it; LiteLLM's names the GitHub repository and a commit, and the others name
    a product, and nothing maps them."""
    package = {**{cve: ("npm", "n8n", level, ranges) for cve, (level, ranges) in N8N_NVD.items()},
               **{cve: ("npm", "network-ai", level, ranges) for cve, (level, ranges) in NETWORK_AI.items()},
               NOCODB: ("npm", "nocodb", "medium", (">=0.300.0,<2026.08.0",)),
               SGLANG: ("PyPI", "sglang", "high", (">=0.5.8,<0.5.22",)),
               PYDANTIC_DEEP: ("PyPI", "pydantic-deep", "high", (">=0.2.18,<0.4.0",))}
    for cve, (ecosystem, name, _level, specs) in package.items():
        (entry,) = _entries(cve)
        assert (entry["ecosystem"], entry["name"]) == (ecosystem, name), cve
        assert sorted(entry["ranges"], key=lambda r: sorted(r.items())) == _ranges(specs), cve
        assert entry.get("versions", []) == (["0.5.22"] if cve == SGLANG else []), cve
    for cve in (*KEYWORD, LITELLM):
        assert _entries(cve) == [], cve


def test_n8n_s_nine_older_records_cite_the_nine_advisories() -> None:
    """VulnCheck's records of the nine flaws, which older sections answer, cite n8n's advisories and
    give the ranges the advisories name, read one per release line."""
    for ghsa, (cve, _level, specs) in N8N_TWINS.items():
        (entry,) = _entries(cve)
        assert (entry["name"], entry["advisories"]) == ("n8n", [ghsa]), cve
        assert sorted(entry["ranges"], key=lambda r: sorted(r.items())) == _ranges(specs), cve


def test_the_osv_records() -> None:
    for cve, ghsa in OSV_ADVISORIES.items():
        (entry,) = advisory_feed.advisory_entries(_osv(ghsa), "npm")
        assert cve in entry["aliases"], ghsa
    (dbhub,) = advisory_feed.advisory_entries(_osv(OSV_ADVISORIES[DBHUB]), "npm")
    assert (dbhub["name"], dbhub["ranges"]) == ("@bytebase/dbhub", [{"introduced": "0", "fixed": "0.22.6"}])
    (ckan,) = advisory_feed.advisory_entries(_osv(OSV_ADVISORIES[CKAN]), "npm")
    assert (ckan["name"], ckan["ranges"]) == ("@aborruso/ckan-mcp-server", [{"introduced": "0", "fixed": "0.4.112"}])


def _spec(written: str) -> str:
    """A range as an advisory writes it (`>= 2.0.0, <= 2.13.0`, `= 2.14.0`) as a specifier string."""
    text = written.replace(" ", "")
    return "==" + text[1:] if text.startswith("=") and not text.startswith("==") else text


def test_the_canned_pages() -> None:
    """The five pages hold the 41 advisories, none withdrawn, only LiteLLM's with a CVE id, published
    on the days the section gives, each range as the tables above write it."""
    held = {a["ghsa_id"]: (repo, a) for repo, name in PAGES.items() for a in _page(name)}
    assert set(held) == {*N8N_TWINS, *GIT, *FS, *INSPECTOR, *FASTMCP, LITELLM_ADVISORY}
    for ghsa, (_repo, a) in held.items():
        assert (a["state"], a["withdrawn_at"]) == ("published", None), ghsa
        assert a["cve_id"] == (LITELLM if ghsa == LITELLM_ADVISORY else None), ghsa
    days = {repo: sorted({a["published_at"][:10] for r, a in held.values() if r == repo}) for repo in PAGES}
    assert days == {"n8n-io/n8n": ["2026-10-28"],
                    "modelcontextprotocol/servers": ["2026-11-11", "2026-11-18", "2026-11-27"],
                    "modelcontextprotocol/inspector": ["2026-11-04", "2026-11-05", "2026-11-12", "2026-11-18",
                                                       "2026-11-27"],
                    "PrefectHQ/fastmcp": ["2026-11-21", "2026-12-02", "2026-12-04"],
                    "BerriAI/litellm": ["2026-11-24"]}
    tables: dict[str, dict[str, tuple[str, tuple[str, ...]]]] = {
        "mcp-server-git": GIT, "@modelcontextprotocol/server-filesystem": FS,
        "@modelcontextprotocol/inspector": INSPECTOR, "fastmcp": FASTMCP, "fastmcp-slim": FASTMCP_SLIM,
        "litellm": {LITELLM_ADVISORY: ("high", ("<1.108.34", ">=1.109.0,<1.111.0"))}}
    written: dict[tuple[str, str], set[str]] = {}
    for ghsa, (_repo, a) in held.items():
        for v in a["vulnerabilities"]:
            written.setdefault((v["package"]["name"], ghsa), set()).add(_spec(v["vulnerable_version_range"]))
    for name, table in tables.items():
        for ghsa, (_level, specs) in table.items():
            assert written[(name, ghsa)] == set(specs), (name, ghsa)
    # The inspector's server package, which three advisories also name, and no other.
    others = {name for name, _ghsa in written} - set(tables) - {"n8n"}
    assert others == {"@modelcontextprotocol/inspector-server"}
    assert not {("npm", name) for name in others} & {(r.ecosystem, r.name) for r in advisory_feed.load_repo_sources()}


# ---- the feed -------------------------------------------------------------------------------


def _feed_document() -> dict[str, Any]:
    """A bundled feed holding only what these records give, read as the refresh reads them: the
    repository rows from the saved pages (with the saved CVE record of an advisory whose start the
    feed would otherwise guess, `advisory_feed.release_line_record`), NVD's entries from the saved
    records, n8n's nine older ones included, and OSV's from GitHub's two advisories."""
    rows = advisory_feed.load_repo_sources()

    def record(advisory: dict[str, Any], repo: str) -> dict[str, list[Any]] | None:
        cve = advisory_feed.release_line_record(advisory, repo, rows)
        return nvd_feed.repo_record_ranges(_nvd(cve), repo, advisory_feed.ADVISORY_ECOSYSTEMS) if cve else None

    repo = [e for r, name in PAGES.items() for a in _page(name)
            for e in advisory_feed.repo_advisory_entries(a, r, rows, record(a, r))]
    nvd = [e for cve in (*NVD_RECORDS, *TWIN_RECORDS) for e in _entries(cve)]
    osv = [e for ghsa in OSV_ADVISORIES.values() for e in advisory_feed.advisory_entries(_osv(ghsa), "npm")]
    return {"generated_at": "2026-12-26T09:30:00Z", "source": "test", "entries": osv, "nvd": nvd, "launch": [],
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


def test_the_feed_reads_n8n_s_nine_advisories_from_the_older_records() -> None:
    """n8n's row reads the nine advisories, and each drops out as the twin of the record that cites
    it, so the feed reads each flaw once, under that record's CVE id."""
    rows = advisory_feed.load_repo_sources()
    repo = [e for a in _page(PAGES["n8n-io/n8n"]) for e in advisory_feed.repo_advisory_entries(a, "n8n-io/n8n", rows)]
    assert sorted(e["id"] for e in repo) == sorted(N8N_TWINS)
    assert advisory_feed.without_twins([e for cve in TWIN_RECORDS for e in _entries(cve)], repo) == ([], 9)


def _n8n() -> dict[str, tuple[str, tuple[str, ...]]]:
    return {**N8N_NVD, **{cve: (level, specs) for cve, level, specs in N8N_TWINS.values()}}


#: Each package's records, with their levels and ranges, and the releases measured.
PACKAGES: dict[tuple[str, str], tuple[dict[str, tuple[str, tuple[str, ...]]], tuple[str, ...]]] = {
    ("npm", "n8n"): (_n8n(), (
        "1.123.82", "1.123.83", "1.123.84", "1.123.85", "1.123.88", "1.123.89", "2.0.0", "2.13.4", "2.14.0",
        "2.37.11", "2.38.0", "2.41.3", "2.41.4", "2.42.0", "2.42.1", "2.42.5", "2.42.6", "2.43.0", "2.43.2",
        "2.43.3", "2.43.4", "2.43.5", "2.44.0", "2.44.1", "2.45.4", "2.45.5", "2.46.0", "2.46.1", "2.47.5",
        "2.47.6", "2.48.0", "2.48.2", "2.48.3", "2.50.20")),
    ("pypi", "mcp-server-git"): (GIT, (
        "2026.10.19", "2026.10.28", "2026.11.4", "2026.11.11", "2026.11.18", "2026.11.27", "2026.12.5")),
    ("npm", "@modelcontextprotocol/server-filesystem"): (FS, (
        "0.6.2", "1.0.0", "2.2.0", "2.3.0", "2.4.0", "2.4.2", "2025.1.14", "2025.7.1", "2026.8.31")),
    ("npm", "@modelcontextprotocol/inspector"): (INSPECTOR, (
        "0.20.0", "1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.10", "2.0.0-rc.1", "2.0.0", "2.6.0",
        "2.7.0", "2.9.0", "2.10.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "2.21.0")),
    ("pypi", "fastmcp"): (FASTMCP, (
        "2.10.6", "2.11.0", "2.12.5", "2.13.0", "3.0.0rc1", "3.0.0", "3.4.11", "3.4.12", "3.4.13", "4.0.0a1",
        "4.0.0", "4.2.0", "4.2.1", "4.2.3", "4.2.4", "4.2.6", "4.2.7")),
    ("pypi", "fastmcp-slim"): (FASTMCP_SLIM, (
        "3.3.0b1", "3.3.0", "3.4.11", "3.4.12", "3.4.13", "4.2.0", "4.2.1", "4.2.3", "4.2.6", "4.2.7")),
    ("pypi", "litellm"): ({LITELLM: ("high", ("<1.108.34", ">=1.109.0,<1.111.0"))}, (
        "1.108.20", "1.108.33", "1.108.34", "1.109.0", "1.110.0", "1.111.0")),
    ("npm", "network-ai"): (NETWORK_AI, ("4.0.0", "5.13.4", "5.14.0", "5.15.4", "5.15.5")),
    ("npm", "nocodb"): ({NOCODB: ("medium", (">=0.300.0,<2026.08.0",))}, (
        "0.265.1", "0.300.0", "0.301.3", "2026.08.0")),
    ("pypi", "sglang"): ({SGLANG: ("high", (">=0.5.8,<0.5.22", "==0.5.22"))}, (
        "0.5.7", "0.5.8", "0.5.21", "0.5.22", "0.5.23")),
    ("pypi", "pydantic-deep"): ({PYDANTIC_DEEP: ("high", (">=0.2.18,<0.4.0",))}, (
        "0.2.17", "0.2.18", "0.3.9", "0.4.0")),
    ("npm", "@bytebase/dbhub"): ({DBHUB: ("medium", ("<0.22.6",))}, ("0.5.0", "0.22.5", "0.22.6")),
    ("npm", "@aborruso/ckan-mcp-server"): ({CKAN: ("low", ("<0.4.112",))}, ("0.4.108", "0.4.112")),
}
_CASES = [(registry, name, version) for (registry, name), (_t, versions) in PACKAGES.items() for version in versions]


@pytest.mark.parametrize(("registry", "name", "version"), _CASES)
def test_the_feed_names_each_record_on_the_releases_its_range_lists(
        tmp_path: Path, built_feed: Path, registry: str, name: str, version: str) -> None:
    """On each release measured, AAK-KNOWN-VULN-001 names exactly the records whose ranges, as
    written, list it, each at its level, and none on a fix. n8n's nine advisories are named by the
    CVE id of the record that cites each, never by their own id."""
    table, _versions = PACKAGES[(registry, name)]
    named = _named(_project(tmp_path, registry, name, version))
    assert {i: level for i, level in named.items() if i in table} == {
        i: level for i, (level, specs) in table.items() if _lists(version, specs)}
    assert not set(named) & set(N8N_TWINS)


def test_each_package_has_a_release_named_and_one_not(built_feed: Path) -> None:
    """The releases measured hold, for every record, one its range lists and one past its fix."""
    for (_registry, name), (table, versions) in PACKAGES.items():
        for ident, (_level, specs) in table.items():
            assert any(_lists(v, specs) for v in versions), (name, ident)
            assert any(not _lists(v, specs) for v in versions), (name, ident)


@pytest.mark.parametrize("version", ["1.0.3", "1.0.6"])
def test_the_inspector_server_package_is_not_reported(tmp_path: Path, built_feed: Path, version: str) -> None:
    named = _named(_project(tmp_path, "npm", "@modelcontextprotocol/inspector-server", version))
    assert not set(named) & set(INSPECTOR)



@pytest.mark.parametrize("tag", ["0.300.0", "0.301.5", "2026.04.0"])
def test_nocodb_s_image_is_not_read_for_its_record(tmp_path: Path, built_feed: Path, tag: str) -> None:
    """The record names npm's `nocodb`; the `nocodb/nocodb` image, tagged past npm's last release,
    is read by the image pins alone, so the record is not named on an image in its range."""
    compose = f"services:\n  nocodb:\n    image: nocodb/nocodb:{tag}\n"
    root = _write(tmp_path, "docker-compose.yml", compose)
    assert NOCODB not in _named(root)
    assert NOCODB_PIN in {f.rule_id for f in run_scan(project_root=root).findings}

# ---- the pins beside them -------------------------------------------------------------------


def test_no_pin_moves_and_no_rule_names_them() -> None:
    """The watcher titles 26 of these records `pin floor stale` against five pins. Each pin's floor is
    its own records' fix and these are other flaws, so every floor stays, and no rule cites them."""
    rows = {p.rule_id: (p.floor, p.introduced) for p in mcp_cve_pins_2026_07._PINS}
    assert rows[GIT_PIN][0] == (2026, 10, 28)
    assert rows[N8N_MCP_PIN][0] == (2, 41, 4)
    assert rows[N8N_AGENTS_PIN] == ((2, 50, 6), (2, 50, 0))
    assert rows[NOCODB_PIN] == ((2026, 5, 1), (0, 263, 2))
    assert rows[LITELLM_PIN][0] == (1, 108, 33)
    for ident in (*ROWS, LITELLM_ADVISORY, *OSV_ADVISORIES.values()):
        assert not [r for r, d in RULES.items() if ident in (*d.cve_references, *d.incident_references)], ident


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1226c", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


#: The dry runs' 60 days, which reach n8n's records and advisories of 28 October.
_WINDOW = 24 * 60


def _repo_http(url: str, _token: str) -> object:
    for repo, name in PAGES.items():
        if f"/repos/{repo}/security-advisories" in url:
            return _page(name)
    return []


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    package = [{"cve": _nvd(cve)} for cve in NVD_PACKAGE]
    keyword = [{"cve": _nvd(cve)} for cve in KEYWORD]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: keyword,
        osv_source=lambda _suppressed: [],
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": package}], window_hours=_WINDOW, now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo in PAGES],
            http=_repo_http, token="t", window_hours=_WINDOW, now=NOW),
    )
    return sorted(found, key=lambda entry: str(entry["id"]))


_HEADING = re.compile(r"\n## 2026-12-26 \((?:c, unreleased|v\d+\.\d+\.\d+, c)\): 61 records ")
_LABEL = re.compile(r"\((?:c, unreleased|v\d+\.\d+\.\d+, c)\)")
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


def test_without_this_section_the_watcher_files_all_61(tmp_path: Path) -> None:
    """Every record here, LiteLLM's advisory under its CVE id. 26 come titled as a stale floor, against
    pins whose floors are their own records' fixes."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert [entry["id"] for entry in found] == sorted(ROWS)
    stale = {entry["id"]: entry["title"].split(": ", 1)[1].split(", ")[0]
             for entry in found if entry.get("title", "").startswith("pin floor stale: ")}
    assert stale == {**{i: GIT_PIN for i in GIT}, **{i: N8N_AGENTS_PIN for i in N8N_TWINS},
                     _cve(119557): N8N_MCP_PIN, NOCODB: NOCODB_PIN, LITELLM: LITELLM_PIN}


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines()
            if line.startswith(("| CVE-", "| GHSA-"))}


def _cvss(row: str) -> float:
    cell = row.split(" | ")[1].split(" ")[0]
    return -1.0 if cell == "n/a" else float(cell)


def _advisory_cell(ghsa: str) -> str:
    """An advisory's CVSS cell: its CVSS 3 score, else its 4.0 score marked so, else n/a."""
    (advisory,) = [a for name in PAGES.values() for a in _page(name) if a["ghsa_id"] == ghsa]
    scores = advisory["cvss_severities"]
    if scores["cvss_v3"]["score"]:
        return f"{float(scores['cvss_v3']['score']):.1f}"
    return f"{float(scores['cvss_v4']['score']):.1f} (4.0)" if scores["cvss_v4"]["score"] else "n/a"


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert set(rows) == set(ROWS) and len(rows) == 61
    scores = [_cvss(row) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for ident, row in rows.items():
        assert row.rstrip().endswith("| not filed |"), row
        assert ("out of scope" in row.lower()) is (ident in WORDPRESS), ident
        assert ("**Advisory feed**" in row) is (ident not in WORDPRESS), ident
        cell = row.split(" | ")[1]
        if ident.startswith("GHSA-"):
            assert cell == _advisory_cell(ident), ident
        else:
            assert cell == ("6.1 (4.0)" if ident == DBHUB else f"{SCORES[ident]:.1f}"), ident
    for ghsa, (cve, level, _specs) in N8N_TWINS.items():
        assert f"at {level.upper()} under VulnCheck's record of the same flaw" in rows[ghsa], ghsa
        assert cve not in rows[ghsa], ghsa
    for cve, ghsa in OSV_ADVISORIES.items():
        assert f"GitHub's advisory ({ghsa})" in rows[cve], cve
    assert f"repository's advisory ({LITELLM_ADVISORY})" in rows[LITELLM]


def test_each_row_states_the_level_the_feed_reports() -> None:
    rows = _rows()
    tables: dict[str, tuple[str, tuple[str, ...]]] = {
        **N8N_NVD, **GIT, **FS, **INSPECTOR, **FASTMCP, **NETWORK_AI,
        LITELLM: ("high", ()), NOCODB: ("medium", ()), SGLANG: ("high", ()), PYDANTIC_DEEP: ("high", ()),
        DBHUB: ("medium", ()), CKAN: ("low", ())}
    for ident, (level, _specs) in tables.items():
        assert f" at {level.upper()}" in rows[ident], ident


def test_the_heading_counts_match_the_rows() -> None:
    rows = _rows()
    feed = [i for i, r in rows.items() if "**Advisory feed**" in r]
    out = [i for i, r in rows.items() if "**Out of scope**" in r]
    assert len(feed) + len(out) == len(rows)
    heading = _section().splitlines()[1]
    assert _LABEL.sub("(LABEL)", heading, count=1) == (
        f"## 2026-12-26 (LABEL): {len(rows)} records the watcher has not filed, {len(feed)} left to the "
        f"advisory feed, {len(out)} out of scope")


def test_the_section_names_no_record_another_section_names() -> None:
    """n8n's nine older records, and the pins whose ids embed older records, are named in words: an id
    written here would stop those sections' tests from seeing the watcher file them without them."""
    named = set(_IDS.findall(_section()))
    assert named == {*ROWS, LITELLM_ADVISORY, *OSV_ADVISORIES.values()}
    assert not named & set(_IDS.findall(_without_section()))
    for rule_id in (GIT_PIN, N8N_MCP_PIN, N8N_AGENTS_PIN, NOCODB_PIN):
        assert rule_id not in _section(), rule_id
    assert not set(TWIN_RECORDS) & named


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for words in ("Dry runs of the watcher on `main` (6863c4c7a)",
                  "printed the same 68 records",
                  "two advisories the MCP Inspector's repository published at 07:14 and 07:16 UTC that day",
                  "The batch PR lists the other five, which the feed does not report",
                  "drops the repository's copy as its twin",
                  "npm lists no 3.x release",
                  "the releases numbered by date, 2025.1.14 to 2026.8.31",
                  "no row of the feed names that package",
                  "npm's `nocodb` stops at 0.301.3",
                  "lists 0.5.22 as affected too",
                  "with this section it lists none of the 61"):
        assert words in section, words
    assert not re.search(r"\{[a-z_]+\}", _section())


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-26" for m in _SECTION_DATE.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1226c", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_rows() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in NVD_RECORDS:
        if cve in WORDPRESS:
            assert cve in out_of_scope and cve not in shipped, cve
            continue
        assert cve in shipped and cve not in out_of_scope, cve
        assert shipped[cve][0].isoformat() == "2026-12-26", cve


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in NVD_RECORDS:
        assert published[cve] == _nvd(cve)["published"], cve

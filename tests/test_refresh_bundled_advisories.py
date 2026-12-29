"""`scripts/refresh_bundled_advisories.py`: the release cut's rebuild of the bundled advisory feed.

Through 0.6.39 the advisory feed in the wheel held five OSV records and fifteen
NVD entries picked by hand, and nothing refreshed it. The script rebuilds it from
the OSV exports and NVD's CNA records `aak update` reads, keeping only packages
in the agent lane and the packages earlier bundles named, within a size budget.
Every download here is stubbed; a test that reached the network would fail.
"""

from __future__ import annotations

import http.client
import importlib.util
import io
import json
import shutil
import socket
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from _feed_parts import advisories
from agent_audit_kit import advisory_feed, malicious_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.scanners.known_vulns import evidence_ids

REPO = Path(__file__).resolve().parent.parent
FROZEN = REPO / "tests" / "fixtures" / "feeds" / "advisories-frozen.json"
NVD_FIXTURES = REPO / "tests" / "fixtures" / "nvd_cna"
NOW = datetime(2026, 12, 6, 9, 0, tzinfo=timezone.utc)


def _module():
    spec = importlib.util.spec_from_file_location(
        "refresh_bundled_advisories", REPO / "scripts" / "refresh_bundled_advisories.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


script = _module()


def _record(ident: str, packages: list[tuple[str, str]], severity: str = "HIGH", fixed: str = "2.0.0") -> dict[str, Any]:
    return {"id": ident, "aliases": [], "modified": "2026-12-01T00:00:00Z",
            "database_specific": {"severity": severity},
            "affected": [{"package": {"ecosystem": eco, "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}
                         for eco, name in packages]}


#: One export per registry: a lane package by token, one by the pin tables, one by
#: the extras list, one by the MCP SDK scope, packages outside the lane, a record
#: naming one of each, and a malware record, which belongs to the other feed.
EXPORTS: dict[str, dict[str, dict[str, Any]]] = {
    "PyPI": {
        "GHSA-0000-lane-tokn": _record("GHSA-0000-lane-tokn", [("PyPI", "mcp-server-fetch")]),
        "GHSA-0000-lane-pins": _record("GHSA-0000-lane-pins", [("PyPI", "langflow")], "CRITICAL"),
        "GHSA-0000-lane-xtra": _record("GHSA-0000-lane-xtra", [("PyPI", "mlflow")], "MEDIUM"),
        "GHSA-0000-not-lane1": _record("GHSA-0000-not-lane1", [("PyPI", "requests")]),
        "GHSA-0000-mixedpair": _record("GHSA-0000-mixedpair", [("PyPI", "django"), ("PyPI", "langchain-core")]),
        "MAL-2026-0001": {"id": "MAL-2026-0001", "affected": [
            {"package": {"ecosystem": "PyPI", "name": "mcp-evil"}, "versions": ["1.0.0"]}]},
    },
    "npm": {
        "GHSA-0000-mcp-scope": _record("GHSA-0000-mcp-scope", [("npm", "@modelcontextprotocol/sdk")]),
        "GHSA-0000-not-lane2": _record("GHSA-0000-not-lane2", [("npm", "lodash")], "MEDIUM"),
    },
    "crates.io": {"GHSA-0000-surrealdb": _record("GHSA-0000-surrealdb", [("crates.io", "surrealdb")])},
    "Go": {},
    # The MCP Java SDK's group and Semantic Kernel's NuGet ids are kept by `EXTRA_SCOPES`, a
    # Maven coordinate holding a lane token (`spring-ai-mcp`) by `agent_lane`, which splits
    # on `:`; log4j and Newtonsoft.Json are outside the lane.
    "Maven": {
        "GHSA-0000-mcp-javasdk": _record("GHSA-0000-mcp-javasdk", [("Maven", "io.modelcontextprotocol.sdk:mcp-core")]),
        "GHSA-0000-spring-mcp": _record("GHSA-0000-spring-mcp", [("Maven", "com.example:spring-ai-mcp")]),
        "GHSA-0000-not-lane3": _record("GHSA-0000-not-lane3", [("Maven", "org.apache.logging.log4j:log4j-core")]),
    },
    "NuGet": {
        "GHSA-0000-sk-dotnet": _record("GHSA-0000-sk-dotnet", [("NuGet", "Microsoft.SemanticKernel.Core")]),
        "GHSA-0000-not-lane4": _record("GHSA-0000-not-lane4", [("NuGet", "Newtonsoft.Json")]),
    },
    # The Ruby SDK's gem (`mcp`) and the PHP SDK's package (`mcp/sdk`) hold the lane's token;
    # the Swift SDK's repository holds none (`modelcontextprotocol`), so `EXTRA_SCOPES` keeps it.
    # rack, laravel/framework and swift-nio are outside the lane.
    "RubyGems": {
        "GHSA-0000-ruby-mcp": _record("GHSA-0000-ruby-mcp", [("RubyGems", "mcp")]),
        "GHSA-0000-not-lane5": _record("GHSA-0000-not-lane5", [("RubyGems", "rack")]),
    },
    "Packagist": {
        "GHSA-0000-php-mcp": _record("GHSA-0000-php-mcp", [("Packagist", "mcp/sdk")]),
        "GHSA-0000-not-lane6": _record("GHSA-0000-not-lane6", [("Packagist", "laravel/framework")]),
    },
    "SwiftURL": {
        "GHSA-0000-swift-mcp": _record("GHSA-0000-swift-mcp", [("SwiftURL", "github.com/modelcontextprotocol/swift-sdk")]),
        "GHSA-0000-not-lane7": _record("GHSA-0000-not-lane7", [("SwiftURL", "github.com/apple/swift-nio")]),
    },
}
KEPT = {"GHSA-0000-lane-tokn", "GHSA-0000-lane-pins", "GHSA-0000-lane-xtra", "GHSA-0000-mixedpair",
        "GHSA-0000-mcp-scope", "GHSA-0000-surrealdb", "GHSA-0000-mcp-javasdk", "GHSA-0000-spring-mcp",
        "GHSA-0000-sk-dotnet", "GHSA-0000-ruby-mcp", "GHSA-0000-php-mcp", "GHSA-0000-swift-mcp"}


def _export(records: dict[str, dict[str, Any]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, record in records.items():
            archive.writestr(f"{name}.json", json.dumps(record))
    return buffer.getvalue()


class _Response(io.BytesIO):
    headers: dict[str, str] = {"Link": ""}


def _osv_opener(calls: list[str]):
    def opener(request: urllib.request.Request, timeout: float | None = None) -> _Response:
        calls.append(request.full_url)
        for ecosystem, records in EXPORTS.items():
            if request.full_url == malicious_feed.OSV_EXPORT.format(ecosystem=ecosystem):
                return _Response(_export(records))
        raise AssertionError(f"unexpected request {request.full_url}")

    return opener


@pytest.fixture
def feed(tmp_path: Path) -> Path:
    """A copy of the 0.6.39 bundle to rebuild, so the shipped file is never written."""
    path = tmp_path / "advisories.json"
    shutil.copyfile(FROZEN, path)
    return path


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise OSError("the test reached the network")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", refuse)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)


def _written(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


# ---- the lane ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ecosystem, name, reason",
    [
        ("PyPI", "mcp-server-fetch", "mcp (AGENT_LANE_TOKENS)"),
        ("PyPI", "langflow", "a package the pin tables name"),
        ("PyPI", "MLflow", "EXTRA_PACKAGES"),
        ("npm", "@modelcontextprotocol/inspector", "EXTRA_SCOPES"),
        ("Go", "github.com/diillson/chatcli", "EXTRA_PACKAGES"),
        ("npm", "@enclave-vm/core", "EXTRA_PACKAGES"),
        ("npm", "enclave-vm", "EXTRA_PACKAGES"),
        ("npm", "@opena2a/aim-sdk", "EXTRA_PACKAGES"),
        ("PyPI", "code_review_graph", "EXTRA_PACKAGES"),   # named by the 24 Dec order, CVE-2026-158880
        ("Packagist", "Aimeos/Aimeos", "EXTRA_PACKAGES"),   # named by the 24 Dec order, CVE-2026-158882
        ("crates.io", "codewhale-tui", "EXTRA_PACKAGES"),   # the crate deepseek-tui became
        ("Go", "github.com/modelcontextprotocol/go-sdk", "AGENT_PACKAGES"),
        ("crates.io", "rmcp", "AGENT_PACKAGES"),
        ("PyPI", "langgraph", "AGENT_PACKAGES"),
        ("PyPI", "LightRAG_HKU", "AGENT_PACKAGES"),
        ("npm", "flowise-components", "AGENT_PACKAGES"),
        ("Maven", "org.apache.camel:camel-spring-ai-tools", "AGENT_PACKAGES"),
        ("Packagist", "Neuron-Core/neuron-ai", "AGENT_PACKAGES"),
        ("npm", "supergateway", "AGENT_PACKAGES"),   # an MCP gateway; NVD alone publishes its records
        ("PyPI", "aegra-cli", "AGENT_PACKAGES"),   # an agent server that also serves /mcp; NVD alone
        ("npm", "ccglass", "AGENT_PACKAGES"),   # logs a coding agent's model traffic, with MCP tools; NVD alone
        ("Go", "github.com/charmbracelet/crush", "AGENT_PACKAGES"),   # the Crush coding agent; NVD alone, too
        ("npm", "@charmland/crush", None),   # its npm launcher, which the record does not name
        ("PyPI", "chromadb", None),   # a vector store: `aak update` reads it
        ("Go", "github.com/coder/coder/v2", None),   # a general tool with an MCP mode
        ("npm", "@circleci/mcp-server-circleci", "mcp (AGENT_LANE_TOKENS)"),
        ("npm", "@enclave-vm/ast", None),   # another package of agentfront/enclave, which no reviewed row maps
        ("PyPI", "requests", None),
        ("npm", "@modelcontextprotocolx/sdk", None),   # a look-alike scope is not the SDK's
    ],
)
def test_the_lane_names_why_it_keeps_a_package(ecosystem: str, name: str, reason: str | None) -> None:
    assert script.bundle_lane(ecosystem, name) == reason


def test_every_package_the_0_6_39_bundle_named_is_in_the_lane() -> None:
    """The rebuilt file covers everything the hand-picked one did."""
    data = json.loads(FROZEN.read_text(encoding="utf-8"))
    feed = advisory_feed.parse_feed(data, "bundled", FROZEN)
    named = [(eco, name) for eco in advisory_feed.ADVISORY_ECOSYSTEMS for name in feed.names(eco)]
    assert len(named) == 14
    assert [pair for pair in named if script.bundle_lane(*pair) is None] == []


# ---- the rebuild ----------------------------------------------------------------------------------


@pytest.mark.usefixtures("no_network")
def test_the_rebuild_keeps_the_lane_and_the_bundled_nvd_entries(feed: Path) -> None:
    calls: list[str] = []
    before = _written(feed)
    out = script.refresh_bundled(feed, opener=_osv_opener(calls), nvd_days=0, now=NOW)
    assert sorted(calls) == sorted(malicious_feed.OSV_EXPORT.format(ecosystem=e) for e in EXPORTS)
    data = _written(feed)
    assert {e["id"] for e in data["entries"]} == KEPT
    assert [e["name"] for e in data["entries"] if e["id"] == "GHSA-0000-mixedpair"] == ["langchain-core"]
    assert (data["generated_at"], data["bundled_lane"], data["severity_floor"]) == ("2026-12-06T09:00:00Z", "agent", "")
    assert "kept only for packages in the agent lane" in data["source"] and "on 2026-12-06" in data["source"]
    # --nvd-days 0 keeps the bundle's NVD and launch entries; every one is in the lane.
    assert sorted((e["name"], e["id"]) for e in data["nvd"]) == sorted((e["name"], e["id"]) for e in before["nvd"])
    assert {e["id"] for e in data["launch"]} == {e["id"] for e in before["launch"]}
    feed_read = advisory_feed.parse_feed(data, "bundled", feed)
    assert "GHSA-0000-lane-pins" in {a.id for a in feed_read.match("PyPI", "langflow", "1.0.0")}
    assert "GHSA-0000-mcp-javasdk" in {a.id for a in feed_read.match("Maven", "io.modelcontextprotocol.sdk:mcp-core",
                                                                     "1.0")}
    assert "GHSA-0000-sk-dotnet" in {a.id for a in feed_read.match("NuGet", "microsoft.semantickernel.core", "1.0")}
    assert "GHSA-0000-swift-mcp" in {a.id for a in feed_read.match(
        "SwiftURL", "https://github.com/modelcontextprotocol/swift-sdk.git", "1.0.0")}
    assert (out.written, out.packages, out.nvd, out.launch) == (True, 12, 12, 3)
    assert out.counts == {"PyPI": 4, "npm": 1, "crates.io": 1, "Go": 0, "Maven": 2, "NuGet": 1, "RubyGems": 1,
                          "Packagist": 1, "SwiftURL": 1}


@pytest.mark.usefixtures("no_network")
def test_the_file_is_one_entry_a_line(feed: Path) -> None:
    script.refresh_bundled(feed, opener=_osv_opener([]), nvd_days=0, now=NOW)
    text = feed.read_text(encoding="utf-8")
    assert script.bundled_layout(json.loads(text)).decode("utf-8") == text
    entry_lines = [line for line in text.splitlines() if line.startswith('    {"id":"GHSA-0000-')]
    assert len(entry_lines) == len(KEPT)


@pytest.mark.usefixtures("no_network")
def test_nvd_entries_outside_the_lane_are_dropped(feed: Path) -> None:
    """NVD's record of prefab-ui (an extras package) is kept; the same record naming
    `requests` is not, and every launch entry is kept."""
    prefab = json.loads((NVD_FIXTURES / "CVE-2026-120338.json").read_text(encoding="utf-8"))["vulnerabilities"][0]
    other = json.loads(json.dumps(prefab))
    other["cve"]["id"] = "CVE-2026-99999"
    data = other["cve"]["affected"][0]["affectedData"][0]
    data.update(collectionURL="https://pypi.org/project/requests/", packageName="requests", product="requests")
    moling = json.loads((NVD_FIXTURES / "CVE-2026-62863.json").read_text(encoding="utf-8"))["vulnerabilities"][0]
    page = {"resultsPerPage": 3, "startIndex": 0, "totalResults": 3, "format": "NVD_CVE", "version": "2.0",
            "vulnerabilities": [prefab, other, moling]}
    requests: list[str] = []

    def nvd(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        requests.append(request.full_url)
        return io.BytesIO(json.dumps(page).encode("utf-8"))

    script.refresh_bundled(feed, opener=_osv_opener([]), nvd_opener=nvd, nvd_days=30, now=NOW)
    written = _written(feed)
    assert [(e["name"], e["id"]) for e in written["nvd"]] == [("prefab-ui", "CVE-2026-120338")]
    assert [e["id"] for e in written["launch"]] == ["CVE-2026-62863"]
    assert len(requests) == 1 and requests[0].startswith(script.nvd_feed.NVD_API)
    assert "modified 2026-11-06 to 2026-12-06" in written["source"]


#: VulnCheck's record of Supergateway's crash, as NVD's API returned it on 2026-12-26: from 4.2.0 to 4.2.2 a
#: session id such as `toString` crashed the stdio-to-SSE gateway. OSV has no record for the package.
SUPERGATEWAY = "CVE-2026-131857"


def _supergateway_nvd(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
    return io.BytesIO((NVD_FIXTURES / f"{SUPERGATEWAY}.json").read_bytes())


def _named(root: Path) -> dict[str, str]:
    """Each id AAK-KNOWN-VULN-001 names in a scan of `root`, at the level its finding gives the advisory."""
    return {ident: level.value for f in run_scan(project_root=root, rules=["AAK-KNOWN-VULN-001"]).findings
            for text, level in advisories(f) for ident in evidence_ids(text)}


@pytest.mark.usefixtures("no_network")
def test_a_refresh_that_reads_nvd_bundles_an_admitted_name_s_nvd_only_record(
        feed: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The lane admits `supergateway` through AGENT_PACKAGES, so a refresh that reads NVD keeps VulnCheck's entry,
    and AAK-KNOWN-VULN-001 reports 4.2.0 and 4.2.2 at HIGH and nothing on 4.1.0 or 4.2.3."""
    (vuln,) = json.loads((NVD_FIXTURES / f"{SUPERGATEWAY}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    assert [(d["packageURL"], d["versions"]) for a in vuln["cve"]["affected"] for d in a["affectedData"]] == [
        ("pkg:npm/supergateway",
         [{"version": "4.2.0", "lessThanOrEqual": "4.2.2", "versionType": "semver", "status": "affected"}])]
    script.refresh_bundled(feed, opener=_osv_opener([]), nvd_opener=_supergateway_nvd, nvd_days=30, now=NOW)
    (entry,) = [e for e in _written(feed)["nvd"] if e["name"] == "supergateway"]
    assert (entry["id"], entry["ecosystem"], entry["ranges"], entry["severity"]) == (
        SUPERGATEWAY, "npm", [{"introduced": "4.2.0", "last_affected": "4.2.2"}], "HIGH")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", feed)
    for version, level in (("4.1.0", None), ("4.2.0", "high"), ("4.2.2", "high"), ("4.2.3", None)):
        root = tmp_path / version
        root.mkdir()
        (root / "package.json").write_text(
            json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {"supergateway": version}}), encoding="utf-8")
        assert _named(root).get(SUPERGATEWAY) == level, version


#: VulnCheck's record of the Crush coding agent's `git grep` auto-approval, as NVD's API returned it on 2026-12-27.
CRUSH = "CVE-2026-160396"
CRUSH_MODULE = "github.com/charmbracelet/crush"


@pytest.mark.usefixtures("no_network")
def test_a_refresh_that_reads_nvd_bundles_crush_and_a_go_mod_reports_it(
        feed: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A go.mod that requires v1.1.0 is reported at HIGH and v1.2.0 is not. The record names the Go module only,
    so a package.json that names the npm package `@charmland/crush` still gets nothing."""
    (vuln,) = json.loads((NVD_FIXTURES / f"{CRUSH}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    assert [(d["packageURL"], d["versions"]) for a in vuln["cve"]["affected"] for d in a["affectedData"]] == [
        (f"pkg:golang/{CRUSH_MODULE}",
         [{"version": "0", "lessThan": "1.2.0", "versionType": "semver", "status": "affected"}])]

    def nvd(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        return io.BytesIO((NVD_FIXTURES / f"{CRUSH}.json").read_bytes())

    script.refresh_bundled(feed, opener=_osv_opener([]), nvd_opener=nvd, nvd_days=30, now=NOW)
    (entry,) = [e for e in _written(feed)["nvd"] if e["name"] == CRUSH_MODULE]
    assert (entry["id"], entry["ecosystem"], entry["severity"]) == (CRUSH, "Go", "HIGH")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", feed)
    for version, level in (("v1.1.0", "high"), ("v1.2.0", None)):
        root = tmp_path / version
        root.mkdir()
        (root / "go.mod").write_text(
            f"module example.invalid/demo\n\ngo 1.24\n\nrequire {CRUSH_MODULE} {version}\n", encoding="utf-8")
        assert _named(root).get(CRUSH) == level, version
    root = tmp_path / "npm"
    root.mkdir()
    (root / "package.json").write_text(
        json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {"@charmland/crush": "1.1.0"}}), encoding="utf-8")
    assert CRUSH not in _named(root)


@pytest.mark.usefixtures("no_network")
def test_at_nvd_days_0_an_admitted_name_gets_no_nvd_only_record(feed: Path) -> None:
    """`--nvd-days 0` carries the NVD half over from the previous copy, which never held the name, and reads no
    NVD window, so a record only NVD publishes waits for the next refresh that reads NVD: the release cut's."""

    def refuse(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        raise AssertionError(f"--nvd-days 0 read NVD: {request.full_url}")

    script.refresh_bundled(feed, opener=_osv_opener([]), nvd_opener=refuse, nvd_days=0, now=NOW)
    written = _written(feed)
    assert written["nvd"] and not [e for key in ("entries", "nvd") for e in written[key] if e["name"] == "supergateway"]


@pytest.mark.usefixtures("no_network")
def test_over_the_budget_it_keeps_high_and_critical(feed: Path) -> None:
    full = script.refresh_bundled(feed, opener=_osv_opener([]), nvd_days=0, now=NOW, dry_run=True)
    cut = script.refresh_bundled(feed, opener=_osv_opener([]), nvd_days=0, now=NOW, limit=full.size - 1)
    data = _written(feed)
    assert cut.severity_floor == data["severity_floor"] == "HIGH" and cut.full_size == full.size
    assert {e["id"] for e in data["entries"]} == KEPT - {"GHSA-0000-lane-xtra"}  # the MEDIUM one
    assert all(e["severity"] in ("HIGH", "CRITICAL") for e in data["nvd"] + data["launch"])
    assert f"the full feed being {full.size:,} bytes" in data["source"]
    advisory_feed.parse_feed(data, "bundled", feed)


@pytest.mark.usefixtures("no_network")
def test_still_over_the_budget_nothing_is_written(feed: Path) -> None:
    before = feed.read_bytes()
    with pytest.raises(script.RefreshError, match="over the 100-byte budget"):
        script.refresh_bundled(feed, opener=_osv_opener([]), nvd_days=0, now=NOW, limit=100)
    assert feed.read_bytes() == before


@pytest.mark.usefixtures("no_network")
def test_a_dry_run_writes_nothing(feed: Path) -> None:
    before = feed.read_bytes()
    out = script.refresh_bundled(feed, opener=_osv_opener([]), nvd_days=0, now=NOW, dry_run=True)
    assert not out.written and feed.read_bytes() == before


@pytest.mark.usefixtures("no_network")
def test_without_a_stub_the_refresh_fails_and_writes_nothing(feed: Path) -> None:
    """With the network refused, the default opener's first download fails: the file
    is left as it was and the error says which half failed."""
    before = feed.read_bytes()
    with pytest.raises(script.RefreshError, match="^OSV exports: OSError: the test reached the network"):
        script.refresh_bundled(feed, nvd_days=0, now=NOW)
    assert feed.read_bytes() == before


@pytest.mark.usefixtures("no_network")
def test_a_failed_nvd_read_writes_nothing(feed: Path) -> None:
    def down(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        raise OSError("NVD is down")

    before = feed.read_bytes()
    with pytest.raises(script.RefreshError, match="^NVD: OSError: NVD is down"):
        script.refresh_bundled(feed, opener=_osv_opener([]), nvd_opener=down, nvd_days=30, now=NOW)
    assert feed.read_bytes() == before


class _GitHubPage:
    def __init__(self, body: bytes) -> None:
        self._body, self.headers = body, {"Link": ""}

    def read(self, _size: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> _GitHubPage:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


@pytest.mark.usefixtures("no_network")
def test_with_a_token_the_rebuild_reads_the_records_of_guessed_starts_even_at_nvd_days_0(feed: Path) -> None:
    """n8n's `< 3.2.2` for CVE-2026-130167 is read from 3.0.0 without its record, and from the
    record's 2.49.0 with it; NVD is asked for that record and CVE-2026-130166's, nothing else."""
    n8n_page = (REPO / "tests" / "fixtures" / "repo_advisories" / "n8n-io_n8n_2026-11-13_and_12-10.json").read_bytes()
    asked: list[str] = []

    def github(request: urllib.request.Request, timeout: float | None = None) -> _GitHubPage:
        return _GitHubPage(n8n_page if "/repos/n8n-io/n8n/" in request.full_url else b"[]")

    def nvd(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        asked.append(request.full_url)
        cve = request.full_url.rsplit("cveId=", 1)[1]
        return io.BytesIO((NVD_FIXTURES / f"{cve}.json").read_bytes())

    out = script.refresh_bundled(feed, opener=_osv_opener([]), nvd_opener=nvd, nvd_days=0, now=NOW,
                                 github_token="t0", repo_opener=github)
    assert asked == [f"{script.nvd_feed.NVD_API}?cveId=CVE-2026-130167", f"{script.nvd_feed.NVD_API}?cveId=CVE-2026-130166"]
    ranges = {e["id"]: e["ranges"] for e in _written(feed)["repo_advisories"]}
    assert ranges["GHSA-q8rc-7m84-mfvj"][2] == {"introduced": "2.49.0", "fixed": "3.2.2"}
    assert ranges["GHSA-m7qq-gm3x-v79g"][1] == {"introduced": "2.0.0-rc.0", "fixed": "2.14.0"}
    assert (out.repo, out.repo_note) == (10, "read")


@pytest.mark.usefixtures("no_network")
def test_a_record_nvd_cannot_serve_writes_nothing(feed: Path) -> None:
    n8n_page = (REPO / "tests" / "fixtures" / "repo_advisories" / "n8n-io_n8n_2026-11-13_and_12-10.json").read_bytes()

    def github(request: urllib.request.Request, timeout: float | None = None) -> _GitHubPage:
        return _GitHubPage(n8n_page if "/repos/n8n-io/n8n/" in request.full_url else b"[]")

    def down(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        raise OSError("NVD is down")

    before = feed.read_bytes()
    with pytest.raises(script.RefreshError, match="^NVD's record of CVE-2026-130167: OSError: NVD is down"):
        script.refresh_bundled(feed, opener=_osv_opener([]), nvd_opener=down, nvd_days=0, now=NOW,
                               github_token="t0", repo_opener=github)
    assert feed.read_bytes() == before


@pytest.mark.usefixtures("no_network")
def test_the_maintainers_own_cache_is_untouched(feed: Path) -> None:
    """The downloads and the malicious-release copy `refresh` writes go to a
    temporary HOME, which is removed; HOME is restored."""
    import os

    home = os.environ["HOME"]
    script.refresh_bundled(feed, opener=_osv_opener([]), nvd_days=0, now=NOW)
    assert os.environ["HOME"] == home
    assert not malicious_feed.cache_path().exists() and not advisory_feed.cache_path().exists()


def test_the_cli_refuses_an_nvd_window_past_nvds(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        script.main(["--nvd-days", "121"])
    assert "--nvd-days must be 0 to 120" in capsys.readouterr().err

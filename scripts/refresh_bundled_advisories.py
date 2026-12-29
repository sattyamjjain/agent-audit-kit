"""Rebuild the bundled advisory feed for a release: every OSV and NVD advisory for
the packages in the agent lane, within a size budget.

`agent_audit_kit/data/advisories.json` is the advisory feed AAK-KNOWN-VULN-001,
-002 and -003 read when `agent-audit-kit update` has not built a cached copy:
every fresh install, and every GitHub Action run with `update-feeds: 'false'`.
Through 0.6.39 it held five OSV records, twelve NVD entries and three launch
entries, hand-picked during CVE batches, and nothing refreshed it: 0.6.39 shipped
with a copy generated 22 days before its tag. The release cut now runs this
script (`make bundled-feeds`), and `release.yml` refuses a tag more than two days
after the copy it ships (`scripts/check_bundled_feeds.py`).

What it does:

1. Reads OSV's PyPI, npm, crates.io, Go, Maven, NuGet, RubyGems, Packagist and SwiftURL
   exports (about 300 MB) through
   `malicious_feed.refresh(on_record=...)`, the walk `aak update` makes, with HOME
   pointed at a temporary directory, so the downloads and the malicious-release
   copy `refresh` writes land there and the maintainer's own cache is untouched.
2. Keeps an advisory entry only for a package in the lane (`bundle_lane`): what
   `scripts/refresh_bundled_malicious.py`'s `agent_lane` admits, the rule the daily
   malicious-release bundle uses (a whole name token such as `mcp`, `agent`,
   `langchain`, `openai`, `gradio` or `vllm`, a compound such as `mcpserver` or
   `agentdock`, a typosquat of an agent-host dependency, or a package the
   scanner's pin tables name), the npm scope of the MCP SDK and Inspector, the MCP
   Java and Kotlin SDKs' Maven group and the C# SDK's NuGet ids, the Swift SDK's
   repository, Spring AI's Maven group and Semantic Kernel's NuGet ids (`EXTRA_SCOPES`;
   the Ruby SDK's `mcp` gem and the PHP SDK's `mcp/sdk` hold the lane's token), and the
   packages in `EXTRA_PACKAGES`: those the 0.6.39 bundle
   named, which CVE batches picked by hand and `agent_lane` does not admit (MLflow,
   SurrealDB, lmdeploy, ...), so the rebuilt file covers everything the old one
   did. A package a CVE batch bundles by hand goes in that list too, or the next
   refresh drops it (`tests/test_shipped_advisory_feed.py` fails first). It keeps the
   agent, MCP and LLM packages of `AGENT_PACKAGES`, whose names hold no token, and
   the packages `agent_audit_kit/data/repo_advisory_sources.json` lists as well
   (`REPO_LANE`), langgraph-checkpoint and open-webui among them, so that their OSV
   records are in the bundle to drop a repository advisory OSV carries. AAK's
   users scan agent projects, and the lane keeps the wheel small while covering
   the packages AAK's own rules name. Outside the lane it keeps every advisory
   entry CISA's Known Exploited Vulnerabilities catalog lists (`bundle_lane`'s
   reason "KEV"), read from `agent_audit_kit/data/kev.json`, which
   `scripts/refresh_bundled_kev.py` writes first in `make bundled-feeds`: a flaw
   attackers already use is reported offline in every registry the feed reads. It
   keeps those entries, not every advisory of their packages: one pass over the
   exports cannot know in advance which packages a KEV record names, and a second
   would download them twice. On 0.7.3 a vite 8.3.6 lockfile gave no vite finding
   offline though CISA had listed Vite's CVE-2026-140097 the day before. On
   2026-12-12 the KEV lane added 299 OSV and 5 NVD entries in 210 packages,
   143,167 bytes, to a file of 1,890,565.
3. Reads NVD's records of CNA version data modified in the last `--nvd-days` days
   (`nvd_feed.fetch`, 120 by default, NVD's window; about 20 minutes without
   `NVD_API_KEY`), keeping the package entries in the lane and every launch entry
   (each comes from a reviewed launch row), and the package entries the KEV catalog
   lists, or whose record NVD marks with `cisaExploitAdd`. With `--nvd-days 0` the
   bundled file's current NVD and launch entries are kept instead, lane-filtered the
   same way.
4. Reads the security advisories each repository of
   `agent_audit_kit/data/repo_advisory_sources.json` publishes on GitHub
   (`fetch_repo_advisories`: GitHub's REST API, every published one, 100 to a page,
   with `GITHUB_TOKEN`), and keeps, converted by
   `advisory_feed.repo_advisory_entries`, those that name a package a row lists, as
   the `repo_advisories` list, each dropped when an OSV or NVD entry for the same
   package names its GHSA id or its CVE. LiteLLM published 27 advisories between 16
   and 18 Dec 2026 with no CVE id on any, which neither source above carried. Without
   a token it makes no call and keeps the list the file already has, and says so.
   For an advisory with a CVE id whose ranges the feed starts at a release line it
   infers (`advisory_feed.release_line_record`), it reads NVD's record of the CVE
   (`nvd_feed.fetch_record`, one request each, paced as the NVD read is, with
   `--nvd-days 0` too), and a lower start the record states for the repository wins
   (`nvd_feed.repo_record_ranges`): n8n's CVE-2026-130167 starts its `< 3.2.2` range
   at 2.49.0, where the inferred line was 3.0.0. On 2026-12-26 that was 65 of the 751
   advisories the rows' repositories had published, all but one n8n's.
5. Writes the file in the cached form (`entries`, `nvd`, `launch`, `repo_advisories`)
   that `advisory_feed.parse_feed` reads, one entry a line so a refresh reviews as a
   diff, with `generated_at`, a `source` naming the lane rule and the date, and
   `"bundled_lane": "agent"`, and the KEV catalog it read as `kev_catalog`. It prints
   how many entries and bytes the KEV lane adds. Over `BUNDLED_ADVISORY_MAX_BYTES` it
   keeps HIGH and CRITICAL entries and every KEV-listed one, and sets
   `severity_floor: "HIGH"`, as `aak update` does for its cache at 60 MB; still over
   the budget, nothing is written.

Network: OSV's export bucket, NVD's CVE API and GitHub's REST API, through the
openers the caller passes (`refresh_bundled(opener=..., nvd_opener=...,
repo_opener=...)`), so the tests stub all of it.

Usage:
    python scripts/refresh_bundled_advisories.py [--nvd-days N] [--dry-run] [--feed PATH] [--kev PATH]

Exit status: 0 when the file was written (or, with --dry-run, would have been),
2 when a download, the NVD read, a repository's advisories, the KEV catalog, the
budget or the write failed (nothing written).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.parse
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, Iterable, Iterator, Mapping, NamedTuple, Sequence

# The checkout's own package, not whatever an editable install points at.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from agent_audit_kit import advisory_feed, malicious_feed, nvd_feed  # noqa: E402
from agent_audit_kit.malicious_feed import Range, canonical_name  # noqa: E402

Opener = Callable[..., Any]

#: The most bytes the bundled advisory file may take in the wheel.
BUNDLED_ADVISORY_MAX_BYTES = 2_500_000
#: The lane the file keeps, as its `bundled_lane` key names it.
LANE = "agent"
#: Name prefixes the bundle keeps whatever the rest of the name: the MCP SDK
#: (`@modelcontextprotocol/sdk`) and Inspector, whose names hold no lane token; the MCP
#: Java and Kotlin SDKs (Maven groups `io.modelcontextprotocol` and
#: `io.modelcontextprotocol.sdk`) and the C# SDK (NuGet `ModelContextProtocol`,
#: `ModelContextProtocol.AspNetCore`, ...); and the JVM and .NET agent frameworks whose
#: names hold no lane token either, Spring AI (`org.springframework.ai`) and Semantic
#: Kernel (`Microsoft.SemanticKernel*`); and the Swift SDK's repository
#: (`github.com/modelcontextprotocol/swift-sdk`), whose tokens hold none. The Ruby SDK's
#: gem (`mcp`) and the PHP SDK's package (`mcp/sdk`) hold `mcp` and need no prefix.
#: Canonical names: a Maven coordinate as written, a NuGet id lower case, a Swift
#: repository as `malicious_feed.swift_url_name` writes it.
EXTRA_SCOPES = (
    ("npm", "@modelcontextprotocol/"),
    ("Maven", "io.modelcontextprotocol:"), ("Maven", "io.modelcontextprotocol.sdk:"),
    ("Maven", "org.springframework.ai:"),
    ("NuGet", "modelcontextprotocol"), ("NuGet", "microsoft.semantickernel"),
    ("SwiftURL", "github.com/modelcontextprotocol/"),
)
#: Packages the bundle keeps beyond `agent_lane`: every one the 0.6.39 bundle named
#: that the lane does not admit, each added by hand in a CVE batch (anyio, MLflow and
#: OpenTelemetry's GHSA records; NVD's records of lmdeploy, prefab-ui, open,
#: opencode-ai, SurrealDB and chatcli). Add a package here when a CVE batch bundles it.
#: On 11 Dec 2026 also the agent packages whose GitHub records name only a repository
#: and map through a reviewed row of `data/cna_package_map.json`, with no lane token in
#: their names: agentfront/enclave's code sandbox, npm `@enclave-vm/core` and its
#: earlier name `enclave-vm`, and OpenA2A's agent identity SDK, `@opena2a/aim-sdk`.
EXTRA_PACKAGES = (
    ("PyPI", "anyio"), ("PyPI", "lmdeploy"), ("PyPI", "mlflow"), ("PyPI", "opentelemetry-api"),
    ("PyPI", "prefab-ui"), ("npm", "open"), ("npm", "opencode-ai"), ("crates.io", "surrealdb"),
    ("Go", "github.com/diillson/chatcli"), ("npm", "@enclave-vm/core"), ("npm", "enclave-vm"),
    ("npm", "@opena2a/aim-sdk"), ("PyPI", "code-review-graph"), ("Packagist", "aimeos/aimeos"),
    ("crates.io", "codewhale-tui"),
)
#: Agent, MCP and LLM packages whose names hold no lane token, by registry: agents and
#: agent frameworks, MCP servers and SDKs, and the programs that serve or front a model.
#: Found on 26 Dec 2026 in OSV's exports three ways: beside a package the lane admits in
#: one advisory (Flowise's `flowise-components`), by an advisory text that speaks of MCP,
#: agents or LLMs, and by a list of well-known names. Each had a live advisory the bundle
#: left out. The stdio-to-SSE gateway `supergateway`, the Crush coding agent, the agent
#: server `aegra-cli` and the coding-agent traffic logger `ccglass` came from CVE records
#: that only NVD publishes, which a rebuild at `--nvd-days 0` does not read.
#: A general tool with an MCP or chat mode (coder, kubeshark, glances), a vector
#: store or a machine-learning library (chromadb, milvus, ray, bentoml) stays out: `aak
#: update` reads those, and `BUNDLED_ADVISORY_MAX_BYTES` bounds what the wheel carries.
AGENT_PACKAGES: dict[str, tuple[str, ...]] = {
    "npm": (
        "@boxlite-ai/boxlite", "@clawdbot/voice-call", "@cloudflare/workers-oauth-provider",
        "@executeautomation/database-server", "@gitlawb/openclaude", "@grackle-ai/auth",
        "@grackle-ai/plugin-core", "@kozou/api", "@kozou/core", "@lobehub/chat", "@lobehub/lobehub",
        "@merill/lokka", "@n8n/task-runner", "@paperclipai/server", "@prompty/core", "@theia/ai-chat",
        "@theia/ai-chat-ui", "@theia/ai-code-completion", "@theia/ai-core", "@theia/ai-editor", "@theia/ai-ide",
        "@utcp/http", "ai", "automagik-genie", "browser-use", "ccglass", "clawdbot", "engramx", "flowise-components",
        "flowise-embed", "flowise-ui", "hyperterse", "kozou", "langsmith", "mem0ai", "moltbot",
        "n8n-nodes-base", "n8n-workflow", "obsidian-local-rest-api", "omniroute", "open-websearch",
        "open-webui", "openclaude", "openlore", "paperclipai", "supergateway", "taskflow-ai",
    ),
    "PyPI": (
        "aegra-cli", "ag2", "agentos-taskweaver", "agixt", "agno", "aider-chat", "arize-phoenix", "autogen", "backpropagate",
        "banks", "boxlite", "browser-use", "cai-framework", "chainlit", "chuanhuchatgpt", "cognee", "composio",
        "composio-core", "composio-julep", "crawl4ai", "crewai-tools", "dbgpt", "decepticon", "decepticon-core",
        "decepticon-sdk", "dspy", "embedchain", "flexible-graphrag", "google-adk", "gpt-pilot", "gptcache",
        "graphifyy", "graphiti-core", "guardrails-ai", "haystack-ai", "headroom-ai", "khoj", "langgraph",
        "langroid", "langsmith", "lfx-docling", "lightrag-hku", "lollms", "mem0ai", "metagpt", "mlflow-skinny",
        "ms-swift", "msmcp-azure", "openchatbi", "openhands-ai", "ouroboros-ai", "pandasai", "phantom-audio",
        "plotai", "pptagent", "praisonai-platform", "pyspur", "smolagents", "terminal-controller",
        "text-generation", "upsonic", "utcp-cli", "utcp-http", "vanna", "vibe-trading-ai", "xgrammar",
        "xinference",
    ),
    "crates.io": (
        "boxlite", "boxlite-cli", "mistralrs-server-core", "nono-cli", "rmcp", "rtk",
    ),
    "Go": (
        "github.com/charmbracelet/crush", "github.com/eat-pray-ai/yutu", "github.com/envoyproxy/ai-gateway",
        "github.com/getaxonflow/axonflow",
        "github.com/googleapis/genai-toolbox", "github.com/k8sgpt-ai/k8sgpt",
        "github.com/modelcontextprotocol/go-sdk", "github.com/modelcontextprotocol/registry",
        "github.com/mudler/LocalAI", "github.com/obot-platform/obot", "github.com/pgEdge/pgedge-rag-server",
        "github.com/QuantumNous/new-api", "github.com/stacklok/toolhive", "github.com/StacklokLabs/mkp",
        "github.com/Tencent/WeKnora", "github.com/vshulcz/deja-vu", "github.com/zzet/gortex",
    ),
    "Maven": (
        "org.apache.camel:camel-spring-ai-tools",
    ),
    "Packagist": (
        "neuron-core/neuron-ai",
    ),
}
_EXTRA = frozenset((ecosystem, canonical_name(ecosystem, name)) for ecosystem, name in EXTRA_PACKAGES)
_AGENT = frozenset((ecosystem, canonical_name(ecosystem, name))
                   for ecosystem, names in AGENT_PACKAGES.items() for name in names)
#: The packages the reviewed rows of data/repo_advisory_sources.json name, which the lane keeps.
_REPO_SOURCED = frozenset((row.ecosystem, canonical_name(row.ecosystem, row.name))
                          for row in advisory_feed.load_repo_sources())
REPO_LANE = "data/repo_advisory_sources.json"
DEFAULT_NVD_DAYS = nvd_feed.MAX_WINDOW_DAYS
#: A repository's published security advisories, newest first, 100 to a page.
GITHUB_REPO_ADVISORIES = (
    "https://api.github.com/repos/{repo}/security-advisories"
    "?state=published&sort=published&direction=desc&per_page=100"
)
#: The most pages read for one repository, and the most bytes one page may take.
REPO_MAX_PAGES = 20
REPO_MAX_PAGE_BYTES = 20_000_000
#: Seconds one page may take.
REPO_TIMEOUT = 60
_NEXT_RE = re.compile(r'<([^<>]+)>\s*;\s*rel="next"')


class RefreshError(RuntimeError):
    """A failure that leaves the bundled feed as it was."""


class Outcome(NamedTuple):
    """What a refresh built."""

    path: Path
    written: bool
    generated_at: str
    counts: dict[str, int]  # entries per registry
    packages: int
    nvd: int
    launch: int
    size: int
    full_size: int
    severity_floor: str
    kev_catalog: str = ""   # the catalog version the KEV lane read
    kev_osv: int = 0        # OSV entries written only because the catalog lists them
    kev_nvd: int = 0        # NVD entries written only because the catalog or NVD marks them
    kev_bytes: int = 0      # bytes those entries add to the file
    repo: int = 0           # repository advisory entries written
    repo_note: str = ""     # where they came from: read now, or kept without a token


_LANE_MODULE: ModuleType | None = None


def _lane_module() -> ModuleType:
    """`scripts/refresh_bundled_malicious.py`, loaded by path, for `agent_lane`."""
    global _LANE_MODULE
    if _LANE_MODULE is None:
        path = Path(__file__).resolve().parent / "refresh_bundled_malicious.py"
        spec = importlib.util.spec_from_file_location("_aak_refresh_bundled_malicious", path)
        if spec is None or spec.loader is None:
            raise RefreshError(f"cannot load {path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _LANE_MODULE = module
    return _LANE_MODULE


#: Why the bundle keeps an entry that only CISA's KEV catalog admits (`bundle_lane`).
KEV_LANE = "KEV"


def bundle_lane(ecosystem: str, name: str, ids: Iterable[str] = (),
                kev: advisory_feed.KevCatalog | None = None) -> str | None:
    """Why the bundle keeps a package's advisories, or None when it does not: a
    listed package or scope, else the reason `agent_lane` admits it, else
    `REPO_LANE` for a package a reviewed row of
    `agent_audit_kit/data/repo_advisory_sources.json` names (so that its OSV records,
    which drop its repository advisories once they carry one, are in the bundle
    too), else "KEV" when `kev` lists one of `ids` (an advisory's id and aliases),
    for that advisory alone."""
    canonical = canonical_name(ecosystem, name)
    if (ecosystem, canonical) in _EXTRA:
        return "EXTRA_PACKAGES"
    if (ecosystem, canonical) in _AGENT:
        return "AGENT_PACKAGES"
    if any(ecosystem == e and canonical.startswith(scope) for e, scope in EXTRA_SCOPES):
        return "EXTRA_SCOPES"
    match = _lane_module().agent_lane(ecosystem, name)
    if match is not None:
        return match.describe()
    if (ecosystem, canonical) in _REPO_SOURCED:
        return REPO_LANE
    if kev is not None and kev.entry_for(ids) is not None:
        return KEV_LANE
    return None


class LaneCollector(advisory_feed.Collector):
    """An `advisory_feed.Collector` that keeps only entries for packages in the lane.

    `add` is the `on_record` hook of `malicious_feed.refresh`: it looks at the
    package names a record names before converting it, so the hundreds of
    thousands of records outside the lane cost a name check each.
    """

    def __init__(self, in_lane: Callable[[str, str], bool] | None = None,
                 kev: advisory_feed.KevCatalog | None = None) -> None:
        super().__init__()
        self._in_lane = in_lane or (lambda ecosystem, name: bundle_lane(ecosystem, name) is not None)
        self._decided: dict[tuple[str, str], bool] = {}
        self.kev = kev
        #: (list, id, registry, canonical name) of each entry kept only because the KEV catalog lists it.
        self.kev_only: set[tuple[str, str, str, str]] = set()

    def _kev_admits(self, entry: dict[str, Any], kind: str) -> bool:
        """Keep an entry outside the lane that the catalog, or NVD's own dates, mark."""
        if not self.kev_listed(entry):
            return False
        self.kev_only.add((kind, str(entry.get("id")), str(entry.get("ecosystem")),
                           canonical_name(str(entry.get("ecosystem")), str(entry.get("name")))))
        return True

    def admits(self, ecosystem: str, name: str) -> bool:
        key = (ecosystem, canonical_name(ecosystem, name))
        decided = self._decided.get(key)
        if decided is None:
            decided = self._decided[key] = bool(self._in_lane(ecosystem, name))
        return decided

    def add(self, ecosystem: str, record: dict[str, Any]) -> None:
        if not isinstance(record, dict) or str(record.get("id") or "").startswith("MAL-"):
            return
        names = {
            package["name"]
            for affected in record.get("affected") or ()
            if isinstance(affected, dict)
            for package in (affected.get("package"),)
            if isinstance(package, dict) and package.get("ecosystem") == ecosystem
            and isinstance(package.get("name"), str) and package["name"].strip()
        }
        ids = [record.get("id"), *(record.get("aliases") if isinstance(record.get("aliases"), list) else ())]
        listed = self.kev is not None and self.kev.entry_for(i for i in ids if isinstance(i, str)) is not None
        if not listed and not any(self.admits(ecosystem, name) for name in names):
            return
        self.entries.extend(e for e in advisory_feed.advisory_entries(record, ecosystem)
                            if self.admits(ecosystem, e["name"]) or self._kev_admits(e, "osv"))

    def lane_nvd(self, entries: list[dict[str, Any]], window: dict[str, Any] | None, note: str) -> None:
        """The NVD half: package entries in the lane and every launch entry."""
        kept = [e for e in entries if isinstance(e, dict) and (
            "match" in e or (isinstance(e.get("ecosystem"), str) and isinstance(e.get("name"), str)
                             and (self.admits(e["ecosystem"], e["name"]) or self._kev_admits(e, "nvd"))))]
        self.add_nvd(kept, window)
        self.nvd_note = note


def bundled_layout(document: dict[str, Any]) -> bytes:
    """The bundled file's bytes: a top-level key a line, and each list entry on its
    own line, so a release's refresh reads as a diff of added and removed advisories.
    An entry has no space between its fields: on 26 Dec 2026 those were 7% of the file."""
    lines = ["{"]
    items = list(document.items())
    for index, (key, value) in enumerate(items):
        comma = "," if index < len(items) - 1 else ""
        if isinstance(value, list) and value:
            lines.append(f"  {json.dumps(key)}: [")
            lines.extend(f"    {json.dumps(item, ensure_ascii=False, separators=(',', ':'))}{',' if i < len(value) - 1 else ''}"
                         for i, item in enumerate(value))
            lines.append(f"  ]{comma}")
        else:
            lines.append(f"  {json.dumps(key)}: {json.dumps(value, ensure_ascii=False)}{comma}")
    lines.append("}")
    return ("\n".join(lines) + "\n").encode("utf-8")


@contextmanager
def _scratch_home() -> Iterator[Path]:
    """HOME (and USERPROFILE) at a new empty directory, removed afterwards, with
    AAK_HOME unset: the feed caches follow AAK_HOME when it is set, so without
    this the run would read and write the developer's own."""
    home = Path(tempfile.mkdtemp(prefix="aak-bundle-home-"))
    saved = {name: os.environ.get(name) for name in ("HOME", "USERPROFILE", "AAK_HOME")}
    os.environ["HOME"] = os.environ["USERPROFILE"] = str(home)
    os.environ.pop("AAK_HOME", None)
    try:
        yield home
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        shutil.rmtree(home, ignore_errors=True)


def _next_page(link: object) -> str | None:
    """The `rel="next"` URL of a GitHub `Link` header, when it is GitHub's API over
    https; None otherwise, so a header can never send the token elsewhere."""
    found = _NEXT_RE.search(link) if isinstance(link, str) else None
    if found is None:
        return None
    parts = urllib.parse.urlsplit(found.group(1))
    return found.group(1) if parts.scheme == "https" and parts.netloc == "api.github.com" else None


def nvd_record_ranges(
    *, api_key: str | None = None, opener: Opener | None = None, sleep: Callable[[float], None] | None = None
) -> Callable[[str, str], dict[str, list[Range]]]:
    """A reader of the ranges NVD's record of a CVE states for a repository, by
    ecosystem (`nvd_feed.fetch_record`, `nvd_feed.repo_record_ranges`), pausing between
    two reads as NVD asks; nothing for a CVE NVD holds no record of.

    Raises (from the reader):
        RefreshError: NVD could not be read: an entry built without the record could
            start a range too high and ship as complete.
    """
    reads = 0

    def read(cve: str, repo: str) -> dict[str, list[Range]]:
        nonlocal reads
        if reads:
            (sleep or nvd_feed._default_sleep)(nvd_feed._request_interval(api_key))
        reads += 1
        try:
            record = nvd_feed.fetch_record(cve, api_key=api_key, opener=opener, sleep=sleep)
        except nvd_feed.NvdUpdateError as exc:
            raise RefreshError(f"NVD's record of {cve}: {exc}") from exc
        return nvd_feed.repo_record_ranges(record, repo, advisory_feed.ADVISORY_ECOSYSTEMS) if record else {}

    return read


def fetch_repo_advisories(
    sources: Iterable[advisory_feed.RepoSource],
    token: str,
    *,
    opener: Opener | None = None,
    record_ranges: Callable[[str, str], Mapping[str, Sequence[Range]]] | None = None,
) -> list[dict[str, Any]]:
    """Every published advisory of each repository the rows name, converted to feed
    entries for the packages the rows list (`advisory_feed.repo_advisory_entries`), with
    `record_ranges(cve, repo)` read for each advisory whose ranges start at a line the
    feed infers (`advisory_feed.release_line_record`).

    Raises:
        RefreshError: A page could not be read or parsed, or a repository has more
            than `REPO_MAX_PAGES` pages: a bundle missing some would ship as complete.
            `record_ranges` raises it too.
    """
    rows = tuple(sources)
    open_url = opener or urllib.request.urlopen
    out: list[dict[str, Any]] = []
    for repo in sorted({row.repo for row in rows}):
        url: str | None = GITHUB_REPO_ADVISORIES.format(repo=repo)
        pages = 0
        while url is not None:
            pages += 1
            if pages > REPO_MAX_PAGES:
                raise RefreshError(f"{repo} lists more than {REPO_MAX_PAGES} pages of advisories")
            request = urllib.request.Request(url, headers={
                "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                "User-Agent": "agent-audit-kit refresh-bundled-advisories"})
            try:
                with open_url(request, timeout=REPO_TIMEOUT) as response:
                    body = response.read(REPO_MAX_PAGE_BYTES + 1)
                    link = response.headers.get("Link") if response.headers is not None else None
                if len(body) > REPO_MAX_PAGE_BYTES:
                    raise RefreshError(f"a page of {repo}'s advisories is over {REPO_MAX_PAGE_BYTES:,} bytes")
                page = json.loads(body.decode("utf-8"))
            except RefreshError:
                raise
            except (OSError, ValueError) as exc:
                raise RefreshError(f"{repo}'s advisories: {type(exc).__name__}: {exc}") from exc
            if not isinstance(page, list):
                raise RefreshError(f"{repo}'s advisories: not a list")
            for advisory in page:
                cve = advisory_feed.release_line_record(advisory, repo, rows) if record_ranges else None
                record = record_ranges(cve, repo) if record_ranges and cve else None
                out.extend(advisory_feed.repo_advisory_entries(advisory, repo, rows, record))
            url = _next_page(link)
    return out


def _kept_repo(feed: Path) -> list[dict[str, Any]]:
    """The `repo_advisories` list `feed` holds now; none when it holds none or does not parse."""
    try:
        current = json.loads(feed.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    rows = current.get("repo_advisories") if isinstance(current, dict) else None
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _source(now: datetime, nvd_days: int, window: str, kept_nvd: bool, repo: str = "") -> str:
    exports = ", ".join(malicious_feed.OSV_EXPORT.format(ecosystem=e) for e in malicious_feed.ECOSYSTEMS)
    if kept_nvd:
        nvd = "the NVD and launch entries of the previous bundled copy (--nvd-days 0)"
    else:
        nvd = (f"entries converted from NVD's records of CNA version data modified {window or f'in the last {nvd_days} days'}"
               ", where OSV has no record of the CVE, and every launch entry a reviewed row maps")
    return (
        f"Bundled with agent-audit-kit by scripts/refresh_bundled_advisories.py on {now:%Y-%m-%d}: OSV advisory "
        f"records, every one but MAL- and withdrawn ones ({exports}), and {nvd}, kept only for packages in the "
        "agent lane: a name refresh_bundled_malicious.agent_lane admits (a whole token such as mcp, agent, "
        "langchain, gradio or vllm, a compound such as mcpserver, a typosquat of an agent-host dependency), a "
        "package the scanner's pin tables name, the @modelcontextprotocol npm scope, the MCP SDKs' Maven groups, "
        "NuGet ids and Swift repository, Spring AI's Maven group and Semantic Kernel's NuGet ids (EXTRA_SCOPES), "
        "a package "
        "earlier CVE batches bundled by hand (EXTRA_PACKAGES), an agent, MCP or LLM package whose "
        "name holds no token (AGENT_PACKAGES), or a package data/repo_advisory_sources.json lists; "
        "and, for any package, every entry CISA's Known "
        "Exploited Vulnerabilities catalog lists (KEV)"
        + (f"; and {repo}" if repo else "")
        + ". `agent-audit-kit update` replaces the OSV and NVD halves with every advisory OSV exports and NVD's "
        "CNA records of the last 120 days."
    )


def refresh_bundled(
    feed: Path = advisory_feed.BUNDLED_FEED,
    *,
    opener: Opener | None = None,
    nvd_opener: Opener | None = None,
    nvd_days: int = DEFAULT_NVD_DAYS,
    nvd_api_key: str | None = None,
    now: datetime | None = None,
    limit: int = BUNDLED_ADVISORY_MAX_BYTES,
    dry_run: bool = False,
    in_lane: Callable[[str, str], bool] | None = None,
    progress: Callable[[str], None] | None = None,
    kev: Path | None = None,
    github_token: str | None = None,
    repo_opener: Opener | None = None,
    repo_sources: Path | None = None,
) -> Outcome:
    """Rebuild `feed` from OSV, NVD and the reviewed repositories' advisories, keeping
    the lane and the records the KEV catalog at `kev` (`advisory_feed.BUNDLED_KEV`)
    lists; see the module docstring.

    Raises:
        RefreshError: A download, the NVD read, a repository's advisories, the KEV
            catalog or the write failed, or the lane is over `limit` even at HIGH and
            CRITICAL. Nothing was written.
    """
    say = progress or (lambda _line: None)
    now = now or datetime.now(timezone.utc)
    kev_path = kev or advisory_feed.BUNDLED_KEV
    try:
        catalog = advisory_feed.parse_kev(json.loads(kev_path.read_text(encoding="utf-8")), "bundled", kev_path)
    except (OSError, ValueError) as exc:
        raise RefreshError(f"reading the KEV catalog {kev_path} (scripts/refresh_bundled_kev.py writes it): "
                           f"{type(exc).__name__}: {exc}") from exc
    collector = LaneCollector(in_lane, catalog)
    sources = advisory_feed.load_repo_sources(repo_sources)
    if github_token:
        say(f"Reading the security advisories of {len({row.repo for row in sources})} repositories on GitHub...")
        collector.repo = fetch_repo_advisories(
            sources, github_token, opener=repo_opener,
            record_ranges=nvd_record_ranges(api_key=nvd_api_key, opener=nvd_opener))
        repo_note = (f"the security advisories the repositories of data/repo_advisory_sources.json published for "
                     f"the packages it lists, read from GitHub's REST API on {now:%Y-%m-%d}, where neither OSV nor "
                     "NVD names the advisory")
    else:
        collector.repo = _kept_repo(feed)
        say(f"No GITHUB_TOKEN: keeping the {len(collector.repo)} repository advisory entries {feed.name} lists now.")
        repo_note = ("the repository advisory entries of the previous bundled copy, kept as no GITHUB_TOKEN was "
                     "given")
    kept_nvd = nvd_days == 0
    with _scratch_home():
        say(f"Reading OSV's {', '.join(malicious_feed.ECOSYSTEMS)} exports "
            f"(about {malicious_feed.download_mb()} MB)...")
        try:
            malicious_feed.refresh(opener=opener, now=now, on_record=collector.add)
        except malicious_feed.FeedUpdateError as exc:
            raise RefreshError(f"OSV exports: {exc}") from exc
        if kept_nvd:
            try:
                current = json.loads(feed.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise RefreshError(f"reading {feed} for its NVD entries: {type(exc).__name__}: {exc}") from exc
            current = current if isinstance(current, dict) else {}
            listed = [e for key in ("nvd", "launch") for e in current.get(key) or () if isinstance(e, dict)]
            window = current.get("nvd_window")
            collector.lane_nvd(listed, window if isinstance(window, dict) else None, "")
        else:
            say(f"Reading NVD's records modified in the last {nvd_days} days...")
            try:
                fetched = nvd_feed.fetch(nvd_days, api_key=nvd_api_key, opener=nvd_opener, now=now)
            except nvd_feed.NvdUpdateError as exc:
                raise RefreshError(f"NVD: {exc}") from exc
            collector.lane_nvd(fetched.entries, fetched.window, "")
    window = advisory_feed._window_text(collector.nvd_window)
    try:
        built = collector.build(now, limit, source=_source(now, nvd_days, window, kept_nvd, repo_note),
                                extra={"bundled_lane": LANE}, render=bundled_layout)
    except ValueError as exc:
        raise RefreshError(f"the rebuilt feed does not parse: {exc}") from exc
    if len(built.body) > limit:
        raise RefreshError(f"the lane is {len(built.body):,} bytes even at HIGH and CRITICAL and the KEV-listed "
                           f"records, over the {limit:,}-byte budget; {feed} unchanged")
    if not dry_run:
        temporary = feed.with_name(feed.name + ".tmp")
        try:
            temporary.write_bytes(built.body)
            os.replace(temporary, feed)
        except OSError as exc:
            temporary.unlink(missing_ok=True)
            raise RefreshError(f"writing {feed}: {exc}") from exc
    entries = built.document["entries"]
    counts = {e: sum(1 for row in entries if row["ecosystem"] == e) for e in advisory_feed.ADVISORY_ECOSYSTEMS}
    packages = len({(row["ecosystem"], canonical_name(row["ecosystem"], row["name"])) for row in entries})
    kev_osv, kev_nvd, kev_bytes = _kev_share(collector, built.document)
    return Outcome(feed, not dry_run, built.document["generated_at"], counts, packages,
                   len(built.document["nvd"]), len(built.document["launch"]), len(built.body),
                   built.full_size, built.document["severity_floor"], catalog.catalog_version,
                   kev_osv, kev_nvd, kev_bytes, len(built.document.get("repo_advisories") or ()),
                   "read" if github_token else "kept")


def _kev_share(collector: LaneCollector, document: dict[str, Any]) -> tuple[int, int, int]:
    """(OSV entries, NVD entries, bytes) the written document holds only because the KEV
    catalog, or NVD's own dates, list them: the file's bytes less its bytes without them."""

    def only_kev(kind: str, row: dict[str, Any]) -> bool:
        key = (kind, str(row.get("id")), str(row.get("ecosystem")),
               canonical_name(str(row.get("ecosystem")), str(row.get("name"))))
        return key in collector.kev_only

    osv = [row for row in document["entries"] if not only_kev("osv", row)]
    nvd = [row for row in document["nvd"] if not only_kev("nvd", row)]
    without = bundled_layout({**document, "entries": osv, "nvd": nvd})
    return (len(document["entries"]) - len(osv), len(document["nvd"]) - len(nvd),
            len(bundled_layout(document)) - len(without))


def _github_token() -> str | None:
    """The token the repository advisories are read with: `GITHUB_TOKEN`, if set."""
    return os.environ.get("GITHUB_TOKEN") or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--nvd-days", type=int, default=DEFAULT_NVD_DAYS,
                        help=f"read NVD's records modified in the last N days (default {DEFAULT_NVD_DAYS}); "
                             "0 keeps the bundled file's current NVD and launch entries")
    parser.add_argument("--feed", type=Path, default=advisory_feed.BUNDLED_FEED, help="the bundled feed file to rebuild")
    parser.add_argument("--dry-run", action="store_true", help="build and report, write nothing")
    parser.add_argument("--kev", type=Path, default=advisory_feed.BUNDLED_KEV,
                        help="the KEV catalog whose records the bundle keeps (scripts/refresh_bundled_kev.py writes it)")
    args = parser.parse_args(argv)
    if not 0 <= args.nvd_days <= nvd_feed.MAX_WINDOW_DAYS:
        parser.error(f"--nvd-days must be 0 to {nvd_feed.MAX_WINDOW_DAYS}")
    try:
        out = refresh_bundled(args.feed, nvd_days=args.nvd_days, nvd_api_key=os.environ.get("NVD_API_KEY") or None,
                              dry_run=args.dry_run, progress=print, kev=args.kev,
                              github_token=_github_token())
    except RefreshError as exc:
        print(f"refresh failed, {args.feed} unchanged: {exc}", file=sys.stderr)
        return 2
    per_registry = ", ".join(f"{registry} {n:,}" for registry, n in out.counts.items())
    state = "written" if out.written else "not written (--dry-run)"
    print(f"{sum(out.counts.values()):,} OSV entries for {out.packages:,} packages ({per_registry}), "
          f"{out.nvd:,} NVD and {out.launch:,} launch entries, {out.size:,} bytes "
          f"(budget {BUNDLED_ADVISORY_MAX_BYTES:,}), generated {out.generated_at}; {out.path.name} {state}.")
    print(f"KEV lane (catalog {out.kev_catalog}): {out.kev_osv:,} OSV and {out.kev_nvd:,} NVD entries outside the "
          f"agent lane, kept because CISA lists them as known exploited, {out.kev_bytes:,} bytes.")
    print(f"Repository advisories: {out.repo:,} entries no OSV or NVD entry names, "
          + ("read from GitHub." if out.repo_note == "read" else "kept from the file (no GITHUB_TOKEN)."))
    if out.severity_floor:
        print(f"The lane was {out.full_size:,} bytes, over the budget, so the file keeps HIGH and CRITICAL "
              "advisories and every KEV-listed one only.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

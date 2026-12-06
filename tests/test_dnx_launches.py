""".NET 10 `dnx` launches of NuGet packages in MCP configs.

`dnx Package@version --yes` is how NuGet.org tells a user to start an MCP server
published there (tests/fixtures/ecosystems/dnx/README.md cites the docs and the
dotnet/sdk sources the grammar comes from). A dnx launch is read by the launcher
grammar in `_launchers` as `Launched.ecosystem == "nuget"`, so it reaches
AAK-MALICIOUS-RELEASE-001 and -002, AAK-KNOWN-VULN-001 and -003 and AAK-SUPPLY-001,
and the engine stands AAK-SUPPLY-001 down where -002 or -003 reports the same launch.

The follow-ups: AAK-MCP-006 no longer reads `dnx` or `dotnet` as a relative command,
AAK-MCP-005 and -007 read a `dnx` command as they read npx (and -007 stands down for
AAK-SUPPLY-001 on it), an MCP Registry `server.json` NuGet package is the dnx launch
a client builds, which both feeds judge, and the skill install rules read a dnx run.

The feed rules are driven by the frozen NuGet records of `_ecosystem_feeds`, installed
as the cached copies under the test's empty home; nothing reads the network.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import _ecosystem_feeds as feeds
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners import _mcp_dialects, mcp_cve_pins_2026_07, skill_install_names
from agent_audit_kit.scanners._launchers import Launched, invocation_packages

FIXTURES = Path(__file__).parent / "fixtures" / "ecosystems" / "dnx"
LIMITATIONS = Path(__file__).parent / "fixtures" / "limitations"
SUPPLY = "AAK-SUPPLY-001"
MALICIOUS = "AAK-MALICIOUS-RELEASE-001"
MALICIOUS_LAUNCH = "AAK-MALICIOUS-RELEASE-002"
KNOWN = "AAK-KNOWN-VULN-001"
KNOWN_LAUNCH = "AAK-KNOWN-VULN-003"
LAUNCH_RULES = (SUPPLY, MALICIOUS, MALICIOUS_LAUNCH, KNOWN, KNOWN_LAUNCH)
MCP_FETCH = "AAK-MCP-005"
MCP_RELATIVE = "AAK-MCP-006"
MCP_UNPINNED = "AAK-MCP-007"
SKILL_MALICIOUS = "AAK-SKILL-INSTALL-MALICIOUS-001"
SKILL_UNPINNED = "AAK-SKILL-INSTALL-UNPINNED-002"


@pytest.fixture(autouse=True)
def feed() -> None:
    feeds.install()


def _server(finding: Finding) -> str:
    """The server a launch finding names: its `Server '<name>'` head, else the
    package in its quoted declaration."""
    evidence = finding.evidence
    if evidence.startswith("Server '"):
        return evidence[len("Server '"):evidence.index("'", len("Server '"))]
    return evidence[1:evidence.index("`", 1)]


def _launches(root: Path, rules: list[str] | None = None) -> list[tuple[str, str, str]]:
    findings = run_scan(project_root=root, rules=rules).findings
    return sorted((f.rule_id, _server(f), f.severity.value) for f in findings if f.rule_id in LAUNCH_RULES)


def test_each_listed_package_launched_by_dnx_is_reported_once() -> None:
    assert _launches(FIXTURES / "vulnerable") == [
        (KNOWN, "dnx Microsoft.SemanticKernel.Core@1.70.0", "critical"),
        (KNOWN, "dotnet tool exec Newtonsoft.Json@12.0.3", "high"),
        (KNOWN_LAUNCH, "kernel", "medium"),
        (MALICIOUS, "dnx Modernial.UI.WinForm --version 3.8.0.7", "critical"),
        (MALICIOUS_LAUNCH, "winforms", "high"),
    ]


def test_supply_001_reports_the_unpinned_launches_the_feed_rules_stand_it_down_on() -> None:
    """Both rules fire on the unpinned launches: AAK-SUPPLY-001 alone reports them,
    and the full scan keeps only the finding that says which releases to avoid."""
    assert _launches(FIXTURES / "vulnerable", [SUPPLY]) == [
        (SUPPLY, "kernel", "medium"),
        (SUPPLY, "winforms", "medium"),
    ]
    assert not [row for row in _launches(FIXTURES / "vulnerable") if row[0] == SUPPLY]


def test_the_evidence_names_the_launch_and_the_nuget_fix() -> None:
    findings = {f.rule_id: f for f in run_scan(project_root=FIXTURES / "vulnerable").findings}
    known = findings[KNOWN_LAUNCH].evidence
    assert known.startswith("Server 'kernel' arg: Microsoft.SemanticKernel.Core is launched by "
                            "`dnx Microsoft.SemanticKernel.Core` in mcp.json with no version pinned")
    assert "`dnx Microsoft.SemanticKernel.Core@1.71.0` or later" in known
    assert "npx's and uv's" not in known and "dotnet nuget locals global-packages --list" in known
    malicious = findings[MALICIOUS_LAUNCH].evidence
    assert malicious.startswith("Server 'winforms' arg: Modernial.UI.WinForm is launched by ")
    assert "MAL-2024-11509 lists Modernial.UI.WinForm 3.8.0.7" in malicious
    assert "npx's and uv's" not in malicious


def test_dnx_launches_pinned_outside_the_lists_are_quiet() -> None:
    """`@3.8.0.8`, `@[1.71.0]`, `--version 1.71.0` and `@13.0.1` pin a release no entry
    lists; a launch that names a version both ways is refused by dnx and runs nothing."""
    assert _launches(FIXTURES / "negative") == []
    assert _launches(FIXTURES / "negative", [SUPPLY]) == []


def test_what_the_rules_state_they_do_not_read() -> None:
    """A NuGet range is not read, so one that admits no listed release is still
    reported; a versionless launch is reported although `.config/dotnet-tools.json`
    pins the package, which dnx would run; AAK-SUPPLY-001 does not read `dotnet tool exec`."""
    root = FIXTURES / "limitation"
    assert _launches(root) == [
        (KNOWN_LAUNCH, "json-tool-exec", "medium"),
        (KNOWN_LAUNCH, "kernel-manifest", "medium"),
        (KNOWN_LAUNCH, "kernel-range", "medium"),
        (MALICIOUS_LAUNCH, "winforms-range", "high"),
    ]
    assert _launches(root, [SUPPLY]) == [
        (SUPPLY, "kernel-manifest", "medium"),
        (SUPPLY, "kernel-range", "medium"),
        (SUPPLY, "winforms-range", "medium"),
    ]
    assert json.loads((root / ".config" / "dotnet-tools.json").read_text(encoding="utf-8"))["tools"]


def test_the_nuget_packages_folder_is_not_read(tmp_path: Path) -> None:
    """`--include-user-config` reads npx's and uv's caches, not the folder dnx runs a
    tool from, so a listed release there is not reported."""
    folder = Path.home() / ".nuget" / "packages" / "modernial.ui.winform" / "3.8.0.7"
    folder.mkdir(parents=True)
    (folder / "modernial.ui.winform.nuspec").write_text(
        '<package><metadata><id>Modernial.UI.WinForm</id><version>3.8.0.7</version></metadata></package>',
        encoding="utf-8")
    findings = run_scan(project_root=tmp_path, include_user_config=True).findings
    assert not [f for f in findings if f.rule_id in LAUNCH_RULES]


def test_a_dnx_launch_is_not_judged_by_a_pypi_or_npm_pin(tmp_path: Path) -> None:
    """The CVE pin table names PyPI and npm packages; a NuGet package of the same
    name is another package."""
    def pins(command: str, args: list[str]) -> list[str]:
        config = {"mcpServers": {"x": {"command": command, "args": args}}}
        (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
        return [f.rule_id for f in mcp_cve_pins_2026_07.scan(tmp_path)[0]]

    assert "AAK-MCP-N8N-CVE-2026-59207-001" in pins("npx", ["-y", "n8n@2.0.0"])
    assert pins("dnx", ["n8n@2.0.0", "--yes"]) == []
    assert pins("dnx", ["n8n", "--yes"]) == []


# ---- AAK-MCP-005, -006 and -007 ------------------------------------------------------------------


def _rule(root: Path, rule: str) -> list[tuple[str, str]]:
    """`(server, evidence)` for each finding of `rule` alone on `root`."""
    return sorted((_server(f), f.evidence) for f in run_scan(project_root=root, rules=[rule]).findings
                  if f.rule_id == rule)


def test_dnx_and_dotnet_are_programs_found_on_path_not_relative_paths() -> None:
    """dnx ships with the .NET 10 SDK and dotnet is its driver, both found through PATH
    as npx and node are, so AAK-MCP-006 reported every NuGet.org config, and every
    `dotnet run --project` server, as a relative command."""
    for root in (FIXTURES / "mcp-rules-negative", FIXTURES / "mcp-rules-vulnerable", FIXTURES / "vulnerable",
                 FIXTURES / "negative", FIXTURES / "limitation"):
        assert _rule(root, MCP_RELATIVE) == [], root


def test_a_dnx_command_is_a_runtime_fetch_like_npx() -> None:
    """AAK-MCP-005 fires on dnx as the command, pinned or not, as it does on npx: the
    package is downloaded when the client starts. A `dotnet run` of the project's own
    code fetches no package."""
    assert [server for server, _ in _rule(FIXTURES / "mcp-rules-negative", MCP_FETCH)] == [
        "weather", "weather-exact-range", "weather-option"]
    assert [server for server, _ in _rule(FIXTURES / "mcp-rules-vulnerable", MCP_FETCH)] == [
        "weather", "weather-floating", "weather-range"]


def test_mcp_007_judges_a_dnx_spec_as_supply_001_does() -> None:
    """No version, a NuGet range and a floating `--version` are not pins; `@1.4.2`,
    `@[1.4.2]` and `--version 1.4.2` are. Both rules build the same evidence."""
    unpinned = _rule(FIXTURES / "mcp-rules-vulnerable", MCP_UNPINNED)
    assert unpinned == [
        ("weather", "Server 'weather' arg: Contoso.WeatherTools (no version pin)"),
        ("weather-floating", "Server 'weather-floating' arg: Contoso.WeatherTools "
                             "(floating version `1.*` given to `--version`)"),
        ("weather-range", "Server 'weather-range' arg: Contoso.WeatherTools@[1.0,2.0) (version range)"),
    ]
    assert _rule(FIXTURES / "mcp-rules-vulnerable", SUPPLY) == unpinned
    assert _rule(FIXTURES / "mcp-rules-negative", MCP_UNPINNED) == []


def test_mcp_007_stands_down_for_supply_001_on_the_same_dnx_launch() -> None:
    """Both rules fire on each unpinned launch when run alone; the full scan keeps
    AAK-SUPPLY-001's finding, as it does on an npx launch."""
    findings = run_scan(project_root=FIXTURES / "mcp-rules-vulnerable").findings
    assert not [f for f in findings if f.rule_id == MCP_UNPINNED]
    assert sorted(_server(f) for f in findings if f.rule_id == SUPPLY) == [
        "weather", "weather-floating", "weather-range"]


def test_mcp_007_stands_down_for_the_feed_rules_on_a_dnx_launch() -> None:
    """On the unpinned launches of listed packages, AAK-MALICIOUS-RELEASE-002 and
    AAK-KNOWN-VULN-003 report the launch, and AAK-MCP-007 stands down for them too."""
    alone = _rule(FIXTURES / "vulnerable", MCP_UNPINNED)
    assert [server for server, _ in alone] == ["kernel", "winforms"]
    assert not [f for f in run_scan(project_root=FIXTURES / "vulnerable").findings if f.rule_id == MCP_UNPINNED]


def test_mcp_005_and_007_key_on_the_command_word() -> None:
    """`dotnet dnx` and `dotnet tool exec` run the same fetch with `dotnet` as the
    command, which neither rule reads (the AAK-MCP-005 and -007 limitation fixtures
    carry the pair too)."""
    for rule in (MCP_FETCH, MCP_UNPINNED):
        blind = LIMITATIONS / rule / "blind_spot"
        assert not [f for f in run_scan(project_root=blind, rules=[rule]).findings
                    if "dotnet" in f.evidence or "Acme.McpTools" in f.evidence], rule
    assert _rule(FIXTURES / "limitation", MCP_UNPINNED) == [
        ("kernel-manifest", "Server 'kernel-manifest' arg: Microsoft.SemanticKernel.Core (no version pin)"),
        ("kernel-range", "Server 'kernel-range' arg: Microsoft.SemanticKernel.Core@[2.0,3.0) (version range)"),
        ("winforms-range", "Server 'winforms-range' arg: Modernial.UI.WinForm@[4.0,5.0) (version range)"),
    ]


# ---- an MCP Registry server.json NuGet package ------------------------------------------------


def test_a_registry_nuget_package_is_the_dnx_launch_a_client_builds(tmp_path: Path) -> None:
    """`registryType` "nuget" (the Registry schema's `Package`) starts as VS Code starts
    one: `dnx Id@version --yes`, with `--` before the package's own arguments, so an
    argument that looks like a dnx option stays the tool's."""
    text = (FIXTURES / "registry-negative" / ".mcp" / "server.json").read_text(encoding="utf-8")
    (smap,) = _mcp_dialects.read_server_maps(text, tmp_path / "server.json", "registry-server-json")
    servers = smap.servers
    assert servers["io.github.example/dnx-registry#pkg0"] == {
        "command": "dnx", "args": ["Modernial.UI.WinForm@3.8.0.8", "--yes"], "type": "stdio"}
    built = servers["io.github.example/dnx-registry#pkg1"]
    assert built["args"] == ["Newtonsoft.Json@13.0.1", "--yes", "--", "--version", "12.0.3"]
    assert invocation_packages([built["command"], *built["args"]]) == [
        Launched("nuget", "Newtonsoft.Json@13.0.1", "dnx")]


def test_the_nuget_feeds_judge_a_registry_package_at_its_version() -> None:
    """The .NET template writes `.mcp/server.json`; its NuGet packages reach both feeds,
    each finding on the package's identifier line. Before, a package without a
    `runtimeHint` built no launch, and one with `dnx` launched no version."""
    findings = run_scan(project_root=FIXTURES / "registry-vulnerable").findings
    assert sorted((f.rule_id, f.severity.value, f.file_path, f.line_number) for f in findings
                  if f.rule_id in LAUNCH_RULES) == [
        (KNOWN, "high", ".mcp/server.json", 21),
        (MALICIOUS, "critical", ".mcp/server.json", 10),
    ]
    assert not [f for f in findings if f.rule_id in (MCP_RELATIVE, MCP_UNPINNED)]
    assert [f.rule_id for f in run_scan(project_root=FIXTURES / "registry-negative").findings
            if f.rule_id in LAUNCH_RULES] == []


# ---- AAK-SKILL-INSTALL-MALICIOUS-001 and -UNPINNED-002 ---------------------------------------


def _skill(root: Path) -> list[tuple[str, str, int | None, str]]:
    """`(rule, severity, line, the command quoted)` for each finding, each of which
    names the package as a NuGet one."""
    findings = skill_install_names.scan(root)[0]
    assert all(" NuGet Modernial.UI.WinForm" in f.evidence or " NuGet Contoso.WeatherTools" in f.evidence
               for f in findings)
    return [(f.rule_id, f.severity.value, f.line_number, f.evidence.split("`")[3]) for f in findings]


def test_a_skill_dnx_run_is_matched_against_the_nuget_lane() -> None:
    """A pin to the listed release, by `@` or by `--version`, is CRITICAL; an unpinned
    run of a package with listed releases is HIGH; an unpinned run of any other
    package is AAK-SKILL-INSTALL-UNPINNED-002."""
    assert _skill(FIXTURES / "skill-vulnerable") == [
        (SKILL_MALICIOUS, "critical", 11, "dnx Modernial.UI.WinForm@3.8.0.7 --yes"),
        (SKILL_MALICIOUS, "critical", 14, "dotnet tool exec Modernial.UI.WinForm --version 3.8.0.7 --yes"),
        (SKILL_MALICIOUS, "high", 18, "dnx Modernial.UI.WinForm --yes"),
        (SKILL_UNPINNED, "medium", 20, "dnx Contoso.WeatherTools --yes"),
    ]


def test_skill_dnx_runs_pinned_outside_the_list_are_quiet() -> None:
    assert _skill(FIXTURES / "skill-negative") == []


def test_what_the_skill_rules_state_they_do_not_read() -> None:
    """No NuGet install command is read, and a NuGet range is not read, so one that
    admits no listed release is still reported."""
    assert _skill(FIXTURES / "skill-limitation") == [
        (SKILL_MALICIOUS, "high", 20, "dnx 'Modernial.UI.WinForm@[4.0,5.0)' --yes"),
    ]
    assert skill_install_names.packages("dotnet tool install --global Modernial.UI.WinForm --version 3.8.0.7") == []
    assert skill_install_names.packages("dotnet add package Modernial.UI.WinForm --version 3.8.0.7") == []


def test_a_skill_reads_a_dnx_version_from_either_place() -> None:
    read = [(p.declaration.name, p.declaration.version, p.declaration.ecosystem)
            for p in skill_install_names.packages("dnx A --yes && dnx --yes B --version 2.0.0 && npx -y c@1.0.0")]
    assert read == [("A", "", "nuget"), ("B", "2.0.0", "nuget"), ("c", "1.0.0", "js")]

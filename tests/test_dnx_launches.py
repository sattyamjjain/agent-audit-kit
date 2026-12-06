""".NET 10 `dnx` launches of NuGet packages in MCP configs.

`dnx Package@version --yes` is how NuGet.org tells a user to start an MCP server
published there (tests/fixtures/ecosystems/dnx/README.md cites the docs and the
dotnet/sdk sources the grammar comes from). A dnx launch is read by the launcher
grammar in `_launchers` as `Launched.ecosystem == "nuget"`, so it reaches
AAK-MALICIOUS-RELEASE-001 and -002, AAK-KNOWN-VULN-001 and -003 and AAK-SUPPLY-001,
and the engine stands AAK-SUPPLY-001 down where -002 or -003 reports the same launch.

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
from agent_audit_kit.scanners import mcp_cve_pins_2026_07, skill_install_names

FIXTURES = Path(__file__).parent / "fixtures" / "ecosystems" / "dnx"
SUPPLY = "AAK-SUPPLY-001"
MALICIOUS = "AAK-MALICIOUS-RELEASE-001"
MALICIOUS_LAUNCH = "AAK-MALICIOUS-RELEASE-002"
KNOWN = "AAK-KNOWN-VULN-001"
KNOWN_LAUNCH = "AAK-KNOWN-VULN-003"
LAUNCH_RULES = (SUPPLY, MALICIOUS, MALICIOUS_LAUNCH, KNOWN, KNOWN_LAUNCH)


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


def test_skill_install_rules_leave_dnx_launches_alone() -> None:
    """AAK-SKILL-INSTALL-* read PyPI and npm packages; a dnx run in a skill is not
    matched (and used to reach a registry lookup with no NuGet entry)."""
    assert skill_install_names.packages("dnx Modernial.UI.WinForm --yes") == []
    assert [p.declaration.name for p in skill_install_names.packages("dnx A --yes && npx -y b@1.0.0")] == ["b"]

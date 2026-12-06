"""Maven and NuGet files: the readers in `_ecosystem_deps`, and AAK-KNOWN-VULN-001 and
AAK-MALICIOUS-RELEASE-001 on them.

The rules are driven by a small frozen feed of real OSV records (`_ecosystem_feeds`),
installed as the cached copies under the test's empty home; nothing reads the
network. Each kind of file has a vulnerable, a negative and, where a limitation is
stated, a limitation fixture under tests/fixtures/ecosystems/.
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import _ecosystem_feeds as feeds
from agent_audit_kit import advisory_feed, malicious_feed
from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import _ecosystem_deps as deps
from agent_audit_kit.scanners import jvm_mcp_sdk_pins, known_vulns, malicious_releases

KNOWN = "AAK-KNOWN-VULN-001"
MALICIOUS = "AAK-MALICIOUS-RELEASE-001"
MCP_CORE = "io.modelcontextprotocol.sdk:mcp-core"
SCRIBE = "io.github.leetcrunch:scribejava-core"
LOG4J = "org.apache.logging.log4j:log4j-core"
WANTED = frozenset({MCP_CORE, SCRIBE, LOG4J, "newtonsoft.json", "microsoft.semantickernel.core",
                    "modernial.ui.winform"})


@pytest.fixture
def feed() -> None:
    feeds.install()


def _findings(root: Path) -> list[Finding]:
    return sorted(known_vulns.scan(root)[0] + malicious_releases.scan(root)[0],
                  key=lambda f: (f.file_path, f.line_number or 0, f.rule_id))


def _rows(root: Path) -> list[tuple[str, str, int | None, str]]:
    return [(f.rule_id, f.file_path, f.line_number, f.severity.value) for f in _findings(root)]


def _entries(text: str, reader: str) -> dict[str, list[tuple[int, str]]]:
    return deps.entries(text, reader, WANTED)


# ---- which files ------------------------------------------------------------------------------


@pytest.mark.parametrize("name, parent, expected", [
    ("gradle.lockfile", "", ("Maven", "gradle.lockfile")),
    ("compileClasspath.lockfile", "dependency-locks", ("Maven", "gradle.lockfile")),
    ("compileClasspath.lockfile", "gradle", None),
    ("packages.lock.json", "", ("NuGet", "packages.lock.json")),
    ("pom.xml", "", ("Maven", "pom.xml")),
    ("build.gradle", "", ("Maven", "build.gradle")),
    ("build.gradle.kts", "", ("Maven", "build.gradle")),
    ("libs.versions.toml", "gradle", ("Maven", "libs.versions.toml")),
    ("Server.csproj", "", ("NuGet", "csproj")),
    ("Lib.fsproj", "", ("NuGet", "csproj")),
    ("Lib.vbproj", "", ("NuGet", "csproj")),
    ("Directory.Packages.props", "", ("NuGet", "directory.packages.props")),
    ("Directory.Build.props", "", None),
    ("packages.config", "", ("NuGet", "packages.config")),
    ("settings.gradle", "", None),
])
def test_dependency_file_names_the_maven_and_nuget_files(name: str, parent: str, expected: object) -> None:
    assert deps.dependency_file(name, parent) == expected


def test_lockfiles_resolve_and_manifests_require() -> None:
    assert [deps.verb(r) for r in ("gradle.lockfile", "packages.lock.json", "uv.lock")] == ["resolves"] * 3
    assert [deps.verb(r) for r in ("go.mod", "pom.xml", "build.gradle", "csproj", "packages.config")] == ["requires"] * 5
    assert deps.read_limit("pom.xml") == 2_000_000 and deps.read_limit("gradle.lockfile") == 32 * 1024 * 1024


# ---- pom.xml ------------------------------------------------------------------------------------


def _pom(dependencies: str, properties: str = "", head: str = "") -> str:
    return (f"<project>\n<groupId>com.example</groupId>\n<artifactId>app</artifactId>\n<version>2.0.0</version>\n"
            f"{head}<properties>\n{properties}</properties>\n<dependencies>\n{dependencies}</dependencies>\n</project>\n")


def _dependency(group: str, artifact: str, version: str | None) -> str:
    line = f"<version>{version}</version>" if version is not None else ""
    return f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>{line}</dependency>\n"


def test_a_pom_dependency_is_read_with_its_line() -> None:
    text = _pom(_dependency("org.apache.logging.log4j", "log4j-core", "2.14.1"))
    assert _entries(text, "pom.xml") == {LOG4J: [(8, "2.14.1")]}


def test_a_pom_property_resolves_through_eight_levels_and_no_more() -> None:
    chain = "".join(f"<p{i}>${{p{i + 1}}}</p{i}>\n" for i in range(1, 9)) + "<p9>2.14.1</p9>\n"
    eight = _pom(_dependency("org.apache.logging.log4j", "log4j-core", "${p2}"), chain)
    nine = _pom(_dependency("org.apache.logging.log4j", "log4j-core", "${p1}"), chain)
    assert _entries(eight, "pom.xml") == {LOG4J: [(17, "2.14.1")]}
    assert _entries(nine, "pom.xml") == {LOG4J: [(17, "")]}


def test_project_version_and_group_resolve_and_a_parent_stands_in() -> None:
    text = _pom(_dependency("${project.groupId}", "log4j-core", "${project.version}"))
    assert _entries(text.replace("com.example", "org.apache.logging.log4j"), "pom.xml") == {LOG4J: [(8, "2.0.0")]}
    inherited = ("<project>\n<parent><groupId>org.apache.logging.log4j</groupId><artifactId>p</artifactId>"
                 "<version>2.14.1</version></parent>\n<dependencies>\n"
                 + _dependency("${project.groupId}", "log4j-core", "${project.version}")
                 + "</dependencies>\n</project>\n")
    assert _entries(inherited, "pom.xml") == {LOG4J: [(4, "2.14.1")]}


def test_a_pom_range_a_versionless_and_an_unknown_property_are_not_judged() -> None:
    """Each comes back without a version: the advisory rule skips it, and only a
    malicious-release entry listing every release matches it."""
    text = _pom("".join(_dependency("org.apache.logging.log4j", "log4j-core", v)
                        for v in ("[2.0,2.15)", None, "${from.parent}", "&log4j;", "LATEST")))
    assert _entries(text, "pom.xml") == {LOG4J: [(line, "") for line in range(8, 13)]}


def test_a_pom_comment_an_exclusion_and_profile_properties_are_not_read() -> None:
    excluded = ("<dependency><groupId>a</groupId><artifactId>b</artifactId><version>1.0</version><exclusions>"
                "<exclusion><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>"
                "</exclusion></exclusions></dependency>\n")
    profile = ("<profiles><profile><properties><v>2.14.1</v></properties></profile></profiles>\n")
    text = _pom("<!-- " + _dependency("org.apache.logging.log4j", "log4j-core", "2.14.1") + " -->\n" + excluded
                + _dependency("org.apache.logging.log4j", "log4j-core", "${v}"), head=profile)
    assert _entries(text, "pom.xml") == {LOG4J: [(12, "")]}


def test_a_plugin_without_a_group_is_maven_s_own() -> None:
    text = ("<project><build><plugins><plugin><artifactId>maven-shade-plugin</artifactId><version>3.0.0</version>"
            "</plugin></plugins></build></project>")
    assert deps.entries(text, "pom.xml", {"org.apache.maven.plugins:maven-shade-plugin"}) == {
        "org.apache.maven.plugins:maven-shade-plugin": [(1, "3.0.0")]}


def test_an_unclosed_dependency_is_closed_by_the_element_around_it() -> None:
    text = _pom("<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>"
                "<version>2.14.1</version>\n")
    assert _entries(text, "pom.xml") == {LOG4J: [(8, "2.14.1")]}


# ---- Gradle ----------------------------------------------------------------------------------


def test_gradle_string_map_and_variable_notations_are_read() -> None:
    text = ("ext.log4j = '2.14.1'\nval scribe = \"8.3.5\"\n"
            "dependencies {\n"
            "  implementation \"org.apache.logging.log4j:log4j-core:$log4j\"\n"
            "  implementation(\"io.github.leetcrunch:scribejava-core:${scribe}\")\n"
            "  implementation group: 'io.modelcontextprotocol.sdk', name: 'mcp-core', version: '1.0.0'\n"
            "  runtimeOnly 'org.apache.logging.log4j:log4j-core:2.0-beta9:sources@jar'\n"
            "}\n")
    assert _entries(text, "build.gradle") == {
        LOG4J: [(4, "2.14.1"), (7, "2.0-beta9")], SCRIBE: [(5, "8.3.5")], MCP_CORE: [(6, "1.0.0")]}


def test_a_dynamic_or_unset_gradle_version_and_a_comment_are_not_judged() -> None:
    text = ("dependencies {\n  implementation 'org.apache.logging.log4j:log4j-core:2.+'\n"
            "  implementation 'org.apache.logging.log4j:log4j-core:latest.release'\n"
            "  implementation \"org.apache.logging.log4j:log4j-core:$fromProperties\"\n"
            "  // implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n"
            "  /* implementation 'org.apache.logging.log4j:log4j-core:2.14.1' */\n}\n")
    assert _entries(text, "build.gradle") == {LOG4J: [(2, ""), (3, ""), (4, "")]}


def test_a_version_catalog_reads_modules_groups_and_refs_wherever_versions_is() -> None:
    text = ("[libraries]\n# a = \"org.apache.logging.log4j:log4j-core:2.14.1\"\n"
            "log4j = { module = \"org.apache.logging.log4j:log4j-core\", version.ref = \"log4j\" }\n"
            "mcp = { group = \"io.modelcontextprotocol.sdk\", name = \"mcp-core\", version = \"1.0.0\" }\n"
            "scribe = \"io.github.leetcrunch:scribejava-core:8.3.5\"\n"
            "[versions]\nlog4j = \"2.14.1\"\n")
    assert _entries(text, "libs.versions.toml") == {
        LOG4J: [(3, "2.14.1")], MCP_CORE: [(4, "1.0.0")], SCRIBE: [(5, "8.3.5")]}


def test_a_gradle_lockfile_reads_each_resolved_module() -> None:
    text = ("# generated\norg.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\r\n"
            "empty=annotationProcessor\nio.modelcontextprotocol.sdk:mcp-core:1.0.0\n")
    assert _entries(text, "gradle.lockfile") == {LOG4J: [(2, "2.14.1")], MCP_CORE: [(4, "1.0.0")]}


def test_jvm_pins_read_assignments_through_the_shared_table() -> None:
    assert jvm_mcp_sdk_pins._versions_table is deps._versions_table
    assert deps._gradle_lookup("val mcp = \"0.12.0\"\next.k = '1.0'\n") == {
        "mcp": "0.12.0", "ext.k": "1.0", "k": "1.0"}


# ---- NuGet -----------------------------------------------------------------------------------


def test_a_package_reference_reads_attribute_child_and_override() -> None:
    text = ('<Project>\n<ItemGroup>\n<PackageReference Include="Newtonsoft.Json" Version="12.0.3" />\n'
            '<PackageReference Include="Microsoft.SemanticKernel.Core"><Version>1.70.0</Version></PackageReference>\n'
            '<PackageReference include="Modernial.UI.WinForm" version="3.8.0.7" VersionOverride="3.8.0.8" />\n'
            '</ItemGroup>\n</Project>\n')
    assert _entries(text, "csproj") == {
        "newtonsoft.json": [(3, "12.0.3")], "microsoft.semantickernel.core": [(4, "1.70.0")],
        "modernial.ui.winform": [(5, "3.8.0.8")]}


def test_a_nuget_range_floating_version_or_property_is_not_judged() -> None:
    text = "".join(f'<PackageReference Include="Newtonsoft.Json" Version="{v}" />\n'
                   for v in ("[12.0.1,13.0.0)", "[12.0.3]", "12.*", "$(V)", ""))
    assert _entries(text, "csproj") == {"newtonsoft.json": [(line, "") for line in range(1, 6)]}


def test_central_versions_and_packages_config_are_read() -> None:
    props = ('<Project><ItemGroup>\n<PackageVersion Include="Newtonsoft.Json" Version="12.0.3" />\n'
             '<GlobalPackageReference Include="Modernial.UI.WinForm" Version="3.8.0.7" />\n</ItemGroup></Project>\n')
    config = '<packages>\n<package id="Newtonsoft.Json" version="12.0.3" targetFramework="net48" />\n</packages>\n'
    assert _entries(props, "directory.packages.props") == {
        "newtonsoft.json": [(2, "12.0.3")], "modernial.ui.winform": [(3, "3.8.0.7")]}
    assert _entries(config, "packages.config") == {"newtonsoft.json": [(2, "12.0.3")]}


def test_packages_lock_json_reads_each_framework_and_skips_project_references() -> None:
    text = (FIXTURES / "packages-lock" / "vulnerable" / "packages.lock.json").read_text()
    assert _entries(text, "packages.lock.json") == {
        "microsoft.semantickernel.core": [(5, "1.70.0")], "modernial.ui.winform": [(15, "3.8.0.7")],
        "newtonsoft.json": [(21, "12.0.3"), (34, "12.0.3")]}


def test_another_lockfile_goes_to_the_pin_table_reader() -> None:
    text = '[[package]]\nname = "vllm"\nversion = "0.31.1"\n'
    assert deps.entries(text, "uv.lock", {"vllm"}) == {"vllm": [(2, "0.31.1")]}


def test_nothing_wanted_reads_nothing() -> None:
    assert deps.entries(_pom(_dependency("org.apache.logging.log4j", "log4j-core", "2.14.1")), "pom.xml", set()) == {}


# ---- the fixtures through both rules ---------------------------------------------------------

FIXTURES = feeds.FIXTURES
MEDIUM, HIGH, CRITICAL = Severity.MEDIUM.value, Severity.HIGH.value, Severity.CRITICAL.value

EXPECTED: dict[str, list[tuple[str, str, int | None, str]]] = {
    "pom/vulnerable": [(KNOWN, "pom.xml", 18, MEDIUM), (MALICIOUS, "pom.xml", 31, CRITICAL)],
    "pom/negative": [],
    "pom/limitation": [],
    "gradle/vulnerable": [(KNOWN, "build.gradle", 8, MEDIUM), (MALICIOUS, "build.gradle", 9, CRITICAL),
                          (KNOWN, "server/build.gradle.kts", 8, MEDIUM)],
    "gradle/negative": [],
    "gradle/limitation": [(KNOWN, "gradle.lockfile", 4, MEDIUM)],
    "gradle-lockfile/vulnerable": [(MALICIOUS, "gradle.lockfile", 5, CRITICAL), (KNOWN, "gradle.lockfile", 6, MEDIUM),
                                   (KNOWN, "legacy/gradle/dependency-locks/compileClasspath.lockfile", 4, MEDIUM)],
    "gradle-lockfile/negative": [],
    "catalog/vulnerable": [(KNOWN, "gradle/libs.versions.toml", 2, MEDIUM),
                           (MALICIOUS, "gradle/libs.versions.toml", 3, CRITICAL)],
    "catalog/negative": [],
    "csproj/vulnerable": [(KNOWN, "WeatherServer.csproj", 10, HIGH), (KNOWN, "WeatherServer.csproj", 11, CRITICAL),
                          (MALICIOUS, "WeatherServer.csproj", 14, CRITICAL)],
    "csproj/negative": [],
    "csproj/limitation": [],
    "props/vulnerable": [(KNOWN, "Directory.Packages.props", 7, CRITICAL),
                         (MALICIOUS, "Directory.Packages.props", 11, CRITICAL)],
    "props/negative": [],
    "packages-lock/vulnerable": [(KNOWN, "packages.lock.json", 5, CRITICAL),
                                 (MALICIOUS, "packages.lock.json", 15, CRITICAL),
                                 (KNOWN, "packages.lock.json", 21, HIGH)],
    "packages-lock/negative": [],
    "packages-config/vulnerable": [(KNOWN, "packages.config", 3, HIGH), (MALICIOUS, "packages.config", 4, CRITICAL)],
    "packages-config/negative": [],
}


def test_every_fixture_directory_has_an_expectation() -> None:
    found = sorted(f"{kind.name}/{case.name}" for kind in FIXTURES.iterdir() if kind.is_dir() and kind.name != "osv"
                   for case in kind.iterdir() if case.is_dir())
    assert found == sorted(EXPECTED)


@pytest.mark.parametrize("case", sorted(EXPECTED))
def test_each_fixture_reports_what_it_should(feed: None, case: str) -> None:
    rows = sorted(_rows(FIXTURES / case), key=lambda r: (r[1], r[2] or 0, r[0]))
    assert rows == sorted(EXPECTED[case], key=lambda r: (r[1], r[2] or 0, r[0]))


def test_the_evidence_says_what_the_file_does_and_names_the_advisory(feed: None) -> None:
    by_file = {(f.file_path, f.rule_id): f.evidence for f in _findings(FIXTURES / "gradle-lockfile" / "vulnerable")}
    known = by_file[("gradle.lockfile", KNOWN)]
    assert known.startswith(f"gradle.lockfile resolves {MCP_CORE} 1.1.0, which GHSA-hv2w-8mjj-jw22 (CVE-2026-34237")
    assert "fixed in 1.1.1" in known
    malicious = by_file[("gradle.lockfile", MALICIOUS)]
    assert malicious.startswith(f"gradle.lockfile resolves {SCRIBE} 8.3.5, a malicious release: MAL-2025-2552")
    pom = {f.rule_id: f.evidence for f in _findings(FIXTURES / "pom" / "vulnerable")}
    assert pom[KNOWN].startswith(f"pom.xml requires {MCP_CORE} 1.0.0, which GHSA-hv2w-8mjj-jw22")


def test_a_four_part_nuget_version_matches_only_itself(feed: None, tmp_path: Path) -> None:
    for version, hits in (("3.8.0.7", 1), ("3.8.0.07", 1), ("3.8.0", 0), ("3.8.0.8", 0)):
        (tmp_path / "packages.config").write_text(f'<packages><package id="modernial.ui.winform" version="{version}" /></packages>')
        assert len([f for f in malicious_releases.scan(tmp_path)[0] if f.rule_id == MALICIOUS]) == hits, version


@pytest.mark.parametrize("version, affected", [
    ("2.0-beta9", True), ("2.0-rc1", True), ("2.0", True), ("2.3.0", True), ("2.3.1", False), ("2.11.2", True),
    ("2.12.2", False), ("2.14.1", True), ("2.15.0-rc1", True), ("2.15.0", False), ("2.17.1", False),
    ("2.0-alpha1", False),
])
def test_log4shell_s_ranges_are_read_in_maven_order(feed: None, tmp_path: Path, version: str, affected: bool) -> None:
    (tmp_path / "gradle.lockfile").write_text(f"{LOG4J}:{version}=runtimeClasspath\n")
    found = [f for f in known_vulns.scan(tmp_path)[0] if f.rule_id == KNOWN]
    assert bool(found) is affected
    if affected:
        assert found[0].severity is Severity.CRITICAL and "CVE-2021-44228" in found[0].evidence


def test_the_engine_reports_the_fixture_once_per_finding(feed: None) -> None:
    result = run_scan(project_root=FIXTURES / "csproj" / "vulnerable", rules=[KNOWN, MALICIOUS])
    assert sorted((f.rule_id, f.line_number) for f in result.findings) == [(KNOWN, 10), (KNOWN, 11), (MALICIOUS, 14)]


def test_without_the_feed_entries_the_bundled_copies_know_none_of_these(tmp_path: Path) -> None:
    """The frozen bundled feeds hold no Maven or NuGet entries, so the fixtures are quiet."""
    assert _findings(FIXTURES / "csproj" / "vulnerable") == []


def test_a_manifest_over_2_mb_is_not_read(feed: None, tmp_path: Path) -> None:
    padding = "<!-- " + "x" * 2_000_000 + " -->\n"
    (tmp_path / "pom.xml").write_text(_pom(_dependency("io.modelcontextprotocol.sdk", "mcp-core", "1.0.0"), head=padding))
    assert _findings(tmp_path) == []
    (tmp_path / "pom.xml").write_text(_pom(_dependency("io.modelcontextprotocol.sdk", "mcp-core", "1.0.0")))
    assert [f.rule_id for f in _findings(tmp_path)] == [KNOWN]


# ---- the feeds ------------------------------------------------------------------------------------


def test_the_feeds_read_maven_and_nuget_records_as_update_converts_them() -> None:
    advisories = advisory_feed.parse_feed(feeds.advisory_document(), "cached", Path("a.json"))
    malicious = malicious_feed.parse_feed(feeds.malicious_document(), "cached", Path("m.json"))
    assert MCP_CORE in advisories.names("Maven") and "newtonsoft.json" in advisories.names("NuGet")
    assert [r.id for r in malicious.match("Maven", SCRIBE, None)] == ["MAL-2025-2552"]
    assert [r.id for r in malicious.match("NuGet", "Modernial.UI.WinForm", "3.8.0.7")] == ["MAL-2024-11509"]


def test_a_maven_package_from_another_repository_is_not_matched() -> None:
    """OSV names a package outside Maven Central with a repository after the ecosystem
    (`Maven:https://maven.google.com`); the feeds read the `Maven` ecosystem only."""
    record = json.loads((feeds.OSV / "GHSA-hv2w-8mjj-jw22.json").read_text())
    for affected in record["affected"]:
        affected["package"]["ecosystem"] = "Maven:https://maven.google.com"
    assert advisory_feed.advisory_entries(record, "Maven") == []


def test_a_mal_record_s_ecosystem_range_is_kept_for_maven_and_nuget() -> None:
    record = {"id": "MAL-2026-1", "affected": [{"package": {"ecosystem": "NuGet", "name": "Evil.Pkg"},
                                                "ranges": [{"type": "ECOSYSTEM", "events": [
                                                    {"introduced": "1.0.0"}, {"fixed": "1.0.0.5"}]}]}]}
    (entry,) = malicious_feed.osv_entries(record, "NuGet")
    assert entry["ranges"] == [{"introduced": "1.0.0", "fixed": "1.0.0.5"}]
    feed = malicious_feed.parse_feed({"entries": [entry]}, "cached", Path("m.json"))
    assert [bool(feed.match("NuGet", "evil.pkg", v)) for v in ("1.0.0.4", "1.0.0.5", "0.9")] == [True, False, False]


def test_github_malware_advisories_for_maven_and_nuget_are_read() -> None:
    advisory = {"ghsa_id": "GHSA-xxxx-xxxx-xxxx", "vulnerabilities": [
        {"package": {"ecosystem": "maven", "name": "com.evil:lib"}, "vulnerable_version_range": ">= 1.0, < 1.2"},
        {"package": {"ecosystem": "nuget", "name": "Evil.Lib"}, "vulnerable_version_range": "= 2.0.0.1"}]}
    rows = malicious_feed.github_entries([advisory])
    assert [(r["ecosystem"], r["name"], r.get("ranges"), r["versions"]) for r in rows] == [
        ("Maven", "com.evil:lib", [{"introduced": "1.0", "fixed": "1.2"}], []),
        ("NuGet", "Evil.Lib", None, ["2.0.0.1"])]


def test_maven_names_compare_as_written_and_nuget_ids_without_case() -> None:
    assert malicious_feed.canonical_name("Maven", " Org.Example:Lib ") == "Org.Example:Lib"
    assert malicious_feed.canonical_name("NuGet", "Newtonsoft.Json") == "newtonsoft.json"


def test_the_rules_name_the_new_files() -> None:
    for rule_id in (KNOWN, MALICIOUS):
        text = " ".join((RULES[rule_id].description, RULES[rule_id].limitations))
        for name in ("pom.xml", "gradle.lockfile", "packages.lock.json", ".csproj", "Directory.Packages.props",
                     "Maven", "NuGet"):
            assert name in text, (rule_id, name)


# ---- a dependency with no version it can judge -------------------------------------------------


def test_a_versionless_or_ranged_dependency_matches_only_an_every_release_entry(feed: None, tmp_path: Path) -> None:
    """MAL-2025-2552 lists every release of scribejava-core, so a pom or Gradle file that
    names it reports whatever version, or none, it gives; GHSA-hv2w-8mjj-jw22 lists only
    some releases of mcp-core, so a versionless one is not judged."""
    (tmp_path / "pom.xml").write_text(_pom(
        _dependency("io.github.leetcrunch", "scribejava-core", None)
        + _dependency("io.modelcontextprotocol.sdk", "mcp-core", None)))
    (tmp_path / "build.gradle").write_text(
        "dependencies {\n  implementation platform('com.example:bom:1.0')\n"
        "  implementation 'io.github.leetcrunch:scribejava-core'\n"
        "  implementation 'io.github.leetcrunch:scribejava-core:8.+'\n}\n")
    rows = [(f.rule_id, f.file_path, f.line_number) for f in _findings(tmp_path)]
    assert rows == [(MALICIOUS, "build.gradle", 3), (MALICIOUS, "pom.xml", 8)]
    evidence = {f.file_path: f.evidence for f in _findings(tmp_path)}
    assert evidence["pom.xml"].startswith(f"pom.xml requires {SCRIBE}, a malicious release: MAL-2025-2552")


# ---- aak update --ecosystems ---------------------------------------------------------------------


def _export(records: list[dict[str, Any]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for record in records:
            archive.writestr(f"{record['id']}.json", json.dumps(record))
    return buffer.getvalue()


class _Response(io.BytesIO):
    headers: dict[str, str] = {"Link": ""}


@pytest.fixture
def update(monkeypatch: pytest.MonkeyPatch) -> Any:
    """`aak update` with every OSV export served from the vendored records, by registry."""
    from agent_audit_kit import vuln_db

    monkeypatch.setattr(vuln_db, "update_database", lambda: 7)
    for name in ("GITHUB_TOKEN", "GH_TOKEN", "NVD_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    by_registry: dict[str, list[dict[str, Any]]] = {}
    for record in feeds.records():
        for affected in record["affected"]:
            by_registry.setdefault(affected["package"]["ecosystem"], []).append(record)

    def run(*args: str) -> Any:
        calls: list[str] = []

        def opener(request: Any, timeout: float | None = None) -> _Response:
            calls.append(request.full_url)
            registry = request.full_url.rsplit("/", 2)[-2]
            return _Response(_export(list({r["id"]: r for r in by_registry.get(registry, [])}.values())))

        monkeypatch.setattr(malicious_feed.urllib.request, "urlopen", opener)
        result = CliRunner().invoke(cli, ["update", "--nvd-days", "0", *args])
        result.calls = calls  # type: ignore[attr-defined]
        return result

    return run


def test_update_reads_maven_and_nuget_and_counts_them(update: Any) -> None:
    result = update()
    assert result.exit_code == 0, result.output
    assert "OSV's PyPI, npm, crates.io, Go, Maven and NuGet exports (about 290 MB)" in result.output
    assert "Maven 6, NuGet 2" in result.output and "OSV Maven 1, OSV NuGet 1" in result.output
    assert len(result.calls) == 6
    feed = advisory_feed.load_feed()
    assert feed.origin == "cached" and feed.match("Maven", MCP_CORE, "1.0.0")
    assert malicious_feed.load_feed().match("NuGet", "Modernial.UI.WinForm", "3.8.0.7")


def test_update_ecosystems_downloads_only_the_registries_named(update: Any) -> None:
    result = update("--ecosystems", "maven, NUGET")
    assert result.exit_code == 0, result.output
    assert sorted(result.calls) == sorted(malicious_feed.OSV_EXPORT.format(ecosystem=e) for e in ("Maven", "NuGet"))
    assert "OSV's Maven and NuGet exports (about 10 MB)" in result.output
    assert "Not downloaded (--ecosystems): PyPI, npm, crates.io, Go." in result.output
    data = json.loads(advisory_feed.cache_path().read_text())
    assert "Maven/all.zip" in data["source"] and "PyPI/all.zip" not in data["source"]
    assert "for PyPI, npm, crates.io, Go, the entries bundled with agent-audit-kit" in data["source"]
    # A registry left out keeps what the bundled copy knew about it.
    bundled = advisory_feed.parse_feed(json.loads(advisory_feed.BUNDLED_FEED.read_text()), "bundled", Path("b"))
    cached = advisory_feed.load_feed()
    assert cached.names("PyPI") == bundled.names("PyPI") and cached.names("Maven")


def test_update_ecosystems_refuses_a_registry_it_does_not_know(update: Any) -> None:
    result = update("--ecosystems", "PyPI,rubygems")
    assert result.exit_code == 2 and "'rubygems' is not one of PyPI, npm, crates.io, Go, Maven, NuGet" in result.output
    assert result.calls == []


def test_update_ecosystems_accepts_the_other_names_a_registry_goes_by(update: Any) -> None:
    result = update("--ecosystems", "pip,cargo,golang")
    assert result.exit_code == 0, result.output
    assert sorted(result.calls) == sorted(malicious_feed.OSV_EXPORT.format(ecosystem=e) for e in ("PyPI", "crates.io", "Go"))


def test_github_malware_pages_only_the_registries_read() -> None:
    pages: list[str] = []

    def opener(request: Any, timeout: float | None = None) -> _Response:
        pages.append(request.full_url)
        return _Response(b"[]")

    list(malicious_feed._github_advisories("token", opener, 1.0, ("Maven", "NuGet")))
    assert [url.split("ecosystem=")[1].split("&")[0] for url in pages] == ["maven", "nuget"]

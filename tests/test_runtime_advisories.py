"""runtime_advisories: declared runtimes and bundled codecs against the advisory file.

The fixtures are version strings only: Dockerfile `FROM` lines, version files, an
`engines` range, an MCP launcher path and lockfile entries. They pin each verdict
the order asked for (PHP2Shell's fixed releases and KEV dates, Node.js's three
fixed lines and its unfixed ones, Brotli and brotlicffi on PyPI), the floating
tags that cannot be judged, and what the scanner leaves alone.
"""

from __future__ import annotations

import json
import tracemalloc
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import ScanResult, Severity
from agent_audit_kit.output.sarif import format_results
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import runtime_advisories as ra
from agent_audit_kit.scanners._versions import TOP

FIXTURES = Path(__file__).parent / "fixtures" / "runtime_advisories"
ADV_001, ADV_002, ADV_003 = "AAK-RUNTIME-ADV-001", "AAK-RUNTIME-ADV-002", "AAK-RUNTIME-ADV-003"
ADV_004 = "AAK-RUNTIME-ADV-004"
RULE_IDS = (ADV_001, ADV_002, ADV_003)


def _found(root: Path) -> list[tuple[str, str, int | None]]:
    findings, _ = ra.scan(root)
    return sorted((f.rule_id, f.file_path, f.line_number) for f in findings)


def _evidence(root: Path) -> str:
    findings, _ = ra.scan(root)
    assert len(findings) == 1, [f.evidence for f in findings]
    return findings[0].evidence


# ---- the fixtures the order lists -------------------------------------------------------


@pytest.mark.parametrize(
    "case, expected",
    [
        ("node-24-22-0-slim", [(ADV_001, "Dockerfile", 1)]),
        # At the October fix (24.22.1) and below November's (24.22.3): the November entry alone.
        ("node-24-22-1", [(ADV_001, "Dockerfile", 1)]),
        ("node-24-22-3", [(ADV_001, "Dockerfile", 1)]),  # the 9 Dec row moved it: below 24.24.0
        ("node-20-19-0", [(ADV_001, "Dockerfile", 1)]),
        ("php-8-4-26-fpm", [(ADV_001, "Dockerfile", 1)]),
        ("php-8-4-27-fpm", []),
        ("nvmrc-22-23-3", [(ADV_001, ".nvmrc", 1)]),
        ("tool-versions-26-12-1", [(ADV_001, ".tool-versions", 1)]),
        ("tool-versions-26-13-1", [(ADV_001, ".tool-versions", 1)]),  # the 9 Dec row moved it: below 26.15.0
        ("node-floating", [(ADV_002, "Dockerfile", 1)]),
        ("lockfiles", [(ADV_003, "uv.lock", 5)]),
        ("mcp-nvm-launcher", [(ADV_001, ".mcp.json", 4)]),
    ],
)
def test_each_fixture_gives_its_verdict(case: str, expected: list) -> None:
    assert _found(FIXTURES / case) == expected


def test_a_node_release_below_its_lines_fix_names_the_fix_and_kev() -> None:
    evidence = _evidence(FIXTURES / "node-24-22-0-slim")
    assert "Node.js 24.22.0 is below 24.22.1, the fixed release on its line, for CVE-2026-111497" in evidence
    assert "CISA KEV, added 2026-10-27, due 2026-11-10" in evidence


def test_a_line_without_a_fix_says_so_and_when_it_ended() -> None:
    evidence = _evidence(FIXTURES / "node-20-19-0")
    assert "Node.js 20.19.0 is on a line with no fixed release for CVE-2026-111497" in evidence
    assert "the 20 line reached end of life on 2026-04-30" in evidence


@pytest.mark.parametrize(
    ("version", "fires"), [("22.23.4", True), ("22.23.5", False), ("24.22.2", True), ("24.22.3", False),
                           ("26.13.0", True), ("26.13.1", False)],
)
def test_the_november_2026_release_moves_every_lines_floor(tmp_path: Path, version: str, fires: bool) -> None:
    """Node.js's 11 Nov 2026 security release (16 CVEs, the highest rated high) fixed
    22.23.5, 24.22.3 and 26.13.1. A release at October's fix (22.23.4) now fires, for the
    November entry alone, with no KEV, at HIGH."""
    (tmp_path / ".nvmrc").write_text(version + "\n")
    findings, _ = ra.scan(tmp_path)
    if not fires:
        # The 9 Dec row moved it: November's fixed releases are below December's, so
        # they now fire for NODEJS-SEC-2026-12-09; November's entry stays out.
        assert all("NODEJS-SEC-2026-11-11" not in f.evidence for f in findings)
        return
    (finding,) = findings
    assert finding.rule_id == ADV_001 and finding.severity is Severity.HIGH
    assert "NODEJS-SEC-2026-11-11 (Node.js security release of 11 Nov 2026" in finding.evidence
    assert "CVE-2026-111497" not in finding.evidence and "CISA KEV" not in finding.evidence


def test_an_end_of_life_release_before_brotli_names_only_the_november_release(tmp_path: Path) -> None:
    """8.17.0 predates Node.js's bundled Brotli, so CVE-2026-111497 still does not name it;
    the November release's page says end-of-life versions are always affected."""
    (tmp_path / "Dockerfile").write_text("FROM node:8.17.0\n")
    evidence = _evidence(tmp_path)
    assert "on a line with no fixed release for NODEJS-SEC-2026-11-11" in evidence
    assert "CVE-2026-111497" not in evidence


def test_php2shell_reports_both_cves_with_their_kev_dates() -> None:
    evidence = _evidence(FIXTURES / "php-8-4-26-fpm")
    for cve in ("CVE-2026-109618", "CVE-2026-109619"):
        assert f"below 8.4.27, the fixed release on its line, for {cve}" in evidence
    assert evidence.count("CISA KEV, added 2026-10-26, due 2026-10-29") == 2


def test_brotli_below_its_fix_fires_and_brotlicffi_at_its_fix_does_not() -> None:
    evidence = _evidence(FIXTURES / "lockfiles")
    assert "uv.lock resolves brotli 1.2.0" in evidence and "below 1.2.1" in evidence
    assert "brotlicffi" not in evidence


def test_kev_entries_are_critical_and_the_floating_rule_is_info() -> None:
    findings, _ = ra.scan(FIXTURES / "php-8-4-26-fpm")
    assert findings[0].severity is Severity.CRITICAL
    assert RULES[ADV_001].severity is Severity.CRITICAL
    assert RULES[ADV_002].severity is Severity.INFO
    assert RULES[ADV_003].severity is Severity.CRITICAL


def test_sarif_round_trip_places_every_rule_on_a_line() -> None:
    findings: list = []
    for case in ("node-24-22-0-slim", "node-floating", "lockfiles"):
        findings.extend(f for f in run_scan(project_root=FIXTURES / case).findings if f.rule_id in RULE_IDS)
    sarif = json.loads(format_results(ScanResult(findings=findings), min_severity=Severity.INFO))
    placed = {
        r["ruleId"]: r["locations"][0]["physicalLocation"]["region"]["startLine"]
        for r in sarif["runs"][0]["results"]
    }
    assert set(placed) == set(RULE_IDS)
    assert all(isinstance(line, int) and line >= 1 for line in placed.values())
    levels = {r["ruleId"]: r["level"] for r in sarif["runs"][0]["results"]}
    assert levels[ADV_001] == "error" and levels[ADV_002] == "note"


# ---- how a declaration is read --------------------------------------------------------------


@pytest.mark.parametrize(
    "line, rule",
    [
        ("FROM node:24.22.0-bookworm-slim", ADV_001),
        ("FROM docker.io/library/node:22.23.3-alpine3.20", ADV_001),
        ("FROM --platform=linux/amd64 node:26.12.0 AS build", ADV_001),
        ("FROM node:20", ADV_001),             # every 20.x: no fixed release on the line
        ("FROM php:8.1-fpm", ADV_001),         # end of life, no fix
        ("FROM php:7.4", ADV_001),
        ("FROM node:24-alpine", ADV_002),      # a fixed line, floating
        ("FROM node:lts", ADV_002),
        ("FROM node", ADV_002),                # no tag: latest
        ("FROM php:8", ADV_002),               # floats across lines
        ("FROM node:26.12.1", ADV_001),        # the October fix, below November's 26.13.1
        ("FROM node:26.13.1", ADV_001),        # the 9 Dec row moved it: below 26.15.0
        ("FROM node:26.15.0", None),
        ("FROM node:27.0.0", None),            # a newer line than any fix carries it
        ("FROM node:8.17.0", ADV_001),         # end of life: "always affected" by the November release
        ("FROM php:5.3.29", None),             # before either flaw
        ("FROM python:3.12.7-slim", None),     # no advisory names Python
        ("FROM node@sha256:" + "a" * 64, None),
        ("FROM bitnami/node:24.22.0", None),   # not the official image
    ],
)
def test_from_lines(tmp_path: Path, line: str, rule: str | None) -> None:
    (tmp_path / "Dockerfile").write_text(f"{line}\n")
    assert [r for r, _, _ in _found(tmp_path)] == ([rule] if rule else [])


def test_a_from_through_a_global_arg_and_a_stage_name(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "ARG NODE_VERSION=24.22.0\nFROM node:${NODE_VERSION}-slim AS build\nFROM build AS final\n"
        "FROM node:${UNSET}\n"
    )
    assert _found(tmp_path) == [(ADV_001, "Dockerfile", 2)]


def test_tool_versions_reads_every_listed_version(tmp_path: Path) -> None:
    # The 9 Dec row moved it: 24.22.3 now fires, so the release that stays silent is 24.24.0.
    (tmp_path / ".tool-versions").write_text("nodejs 24.24.0 20.19.0\nphp 8.4.26\npython 3.12.7\n")
    assert _found(tmp_path) == [(ADV_001, ".tool-versions", 1), (ADV_001, ".tool-versions", 2)]


def test_engines_node_is_judged_at_the_lowest_release_it_admits(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps({"engines": {"node": ">=18"}}, indent=2))
    evidence = _evidence(tmp_path)
    assert "Node.js 18.0.0" in evidence and "lowest release `>=18` admits" in evidence
    # The 9 Dec row moved it: a range from November's fixes now fires, one from December's does not.
    (tmp_path / "package.json").write_text(json.dumps({"engines": {"node": ">=22.24.0 <23 || >=24.24.0"}}))
    assert _found(tmp_path) == []


def _engines(root: Path, spec: str):  # type: ignore[no-untyped-def]
    return _only(_write(root, {"package.json": json.dumps({"name": "app", "engines": {"node": spec}}, indent=2)}))


class TestEnginesRange:
    """`engines` says which Node.js releases a package accepts, not which one runs.
    Judged at its lowest release, `>=20` read as "Node.js 20.0.0" and failed builds
    at CRITICAL although it admits every fixed release. An advisory keeps its
    severity only where it reaches every release the range admits; a range that
    also admits a release carrying the fix is a floor, reported LOW."""

    @pytest.mark.parametrize("spec", [
        ">=20", ">=18", ">=20.18.1", ">=22.13", ">= 22.11.0", ">=22.22",
        "^20.19.0 || >=22.12.0", "^20.19.0 || ^22.13.0 || >= 24.0.0", "^20.19.0 || ^22.12.0 || >=23",
        "^26.0.0", "24.x", "^22.12.0",
    ])
    def test_a_range_that_admits_a_fixed_release_is_a_floor_reported_low(self, tmp_path: Path, spec: str) -> None:
        finding = _engines(tmp_path, spec)
        assert finding.rule_id == ADV_001 and finding.severity is Severity.LOW
        assert "so it is a floor that admits affected releases, not an affected runtime the project pins, and " \
               "is reported LOW" in finding.evidence
        assert "Every release the range admits" not in finding.evidence

    def test_the_floor_names_the_fixed_releases_it_admits(self, tmp_path: Path) -> None:
        evidence = _engines(tmp_path, ">=20").evidence
        assert "Node.js 20.0.0 is on a line with no fixed release for CVE-2026-111497" in evidence
        assert ("The range also admits releases that carry the fix (22.23.4, 24.22.1 and 26.12.1 for "
                "CVE-2026-111497; 22.23.5, 24.22.3 and 26.13.1 for NODEJS-SEC-2026-11-11; 22.24.0, 24.24.0 "
                "and 26.15.0 for NODEJS-SEC-2026-12-09)") in evidence
        # Only the lines the range admits: `24.x` names the 24 line's fixes alone.
        evidence = _engines(tmp_path, "24.x").evidence
        assert "(24.22.1 for CVE-2026-111497; 24.22.3 for NODEJS-SEC-2026-11-11; 24.24.0 for " \
               "NODEJS-SEC-2026-12-09)" in evidence
        assert "22.23.4" not in evidence and "26.12.1" not in evidence

    @pytest.mark.parametrize("spec", ["^20.19.0 || >=27", ">=24.0.0 <24.22.1 || >=27"])
    def test_a_floor_whose_newer_releases_admit_no_fixed_one_names_the_first_it_does_not_reach(
            self, tmp_path: Path, spec: str) -> None:
        # 20 is end of life, a range ending at 24.22.1 stops below that fix, and 27 is newer
        # than every fixed line: no fixed release lies in the range.
        evidence = _engines(tmp_path, spec).evidence
        assert "(27.0.0 for CVE-2026-111497; 27.0.0 for NODEJS-SEC-2026-11-11; 27.0.0 for " \
               "NODEJS-SEC-2026-12-09)" in evidence

    def test_the_release_named_is_where_the_advisory_stops_reaching_not_where_the_span_starts(
            self, tmp_path: Path) -> None:
        # Brotli reached Node.js 10.16.0 but the 11 line only from 11.7.0: 11.0.0 is clear of it,
        # though the span starts at 10.17.0. Both security releases reach every release here.
        finding = _engines(tmp_path, ">=10.17.0 <11.1.0")
        assert finding.severity is Severity.HIGH
        assert "it also admits releases that carry the fix for the rest (11.0.0 for CVE-2026-111497)" in \
            finding.evidence

    @pytest.mark.parametrize(("spec", "severity", "ids"), [
        # An exact version: the one release the package accepts carries the KEV flaw.
        ("20.19.0", Severity.CRITICAL, "CVE-2026-111497, NODEJS-SEC-2026-11-11 and NODEJS-SEC-2026-12-09"),
        ("22.23.3", Severity.CRITICAL, "CVE-2026-111497, NODEJS-SEC-2026-11-11 and NODEJS-SEC-2026-12-09"),
        # Upper-bounded, and wholly on an end-of-life line or below the fix.
        ("^20.19.0", Severity.CRITICAL, "CVE-2026-111497, NODEJS-SEC-2026-11-11 and NODEJS-SEC-2026-12-09"),
        (">=24.0.0 <24.22.1", Severity.CRITICAL, "CVE-2026-111497, NODEJS-SEC-2026-11-11 and NODEJS-SEC-2026-12-09"),
        # Below 22.15: every release is affected by both security releases; Brotli did not
        # reach the lowest, 0.0.0, so it is not named.
        ("<22.15", Severity.HIGH, "NODEJS-SEC-2026-11-11 and NODEJS-SEC-2026-12-09"),
    ])
    def test_a_range_every_release_of_which_is_affected_keeps_the_advisorys_severity(
            self, tmp_path: Path, spec: str, severity: Severity, ids: str) -> None:
        finding = _engines(tmp_path, spec)
        assert finding.rule_id == ADV_001 and finding.severity is severity
        assert f"Every release the range admits is affected by {ids}, so no runtime the package accepts" in \
            finding.evidence
        assert "reported LOW" not in finding.evidence

    def test_an_advisory_reaching_every_release_sets_the_severity_beside_one_that_does_not(
            self, tmp_path: Path) -> None:
        # 22.23.4 has Brotli's fix; November's arrives in 22.23.5, inside the range; December's is past it.
        finding = _engines(tmp_path, ">=22.23.4 <22.24.0")
        assert finding.severity is Severity.HIGH
        assert ("Every release the range admits is affected by NODEJS-SEC-2026-12-09, so no runtime the package "
                "accepts carries its fix; it also admits releases that carry the fix for the rest (22.23.5 for "
                "NODEJS-SEC-2026-11-11), which alone would be reported LOW") in finding.evidence
        assert "CVE-2026-111497" not in finding.evidence

    @pytest.mark.parametrize("spec", [">=22.24.0", ">=24.24.0", "^22.24.0 || ^24.24.0 || >=26.15.0"])
    def test_a_range_whose_lowest_release_is_fixed_is_not_reported(self, tmp_path: Path, spec: str) -> None:
        # `>=22.24.0` still admits 24.0.0, which December's release reaches: a stated limitation.
        root = _write(tmp_path, {"package.json": json.dumps({"engines": {"node": spec}})})
        assert _found(root) == []

    def test_a_pinned_runtime_beside_a_floor_keeps_its_severity(self, tmp_path: Path) -> None:
        """The floor is LOW; the release the project runs, named in `.nvmrc` and the image,
        keeps the advisory's severity, as it always has."""
        _write(tmp_path, {"package.json": json.dumps({"engines": {"node": ">=20"}}, indent=2),
                          ".nvmrc": "20.19.0\n", "Dockerfile": "FROM node:22.23.4-slim\n"})
        findings, _ = ra.scan(tmp_path)
        by_file = {f.file_path: f.severity for f in findings if f.rule_id == ADV_001}
        assert by_file == {"package.json": Severity.LOW, ".nvmrc": Severity.CRITICAL, "Dockerfile": Severity.HIGH}

    def test_the_rule_reads_no_other_runtime_range(self, tmp_path: Path) -> None:
        """`volta.node`, `devEngines.runtime`, composer.json's `require.php` and
        `requires-python` are not read, as the limitation says."""
        _write(tmp_path, {
            "package.json": json.dumps({"volta": {"node": "20.19.0"},
                                        "devEngines": {"runtime": {"name": "node", "version": "20.19.0"}}}),
            "composer.json": json.dumps({"require": {"php": "8.4.26"}}),
            "pyproject.toml": '[project]\nname = "x"\nrequires-python = "==3.8.10"\n',
        })
        assert _found(tmp_path) == []

    def test_the_pq_runtime_reader_sees_the_same_declaration(self, tmp_path: Path) -> None:
        """pq_runtime reads `engines.node` through `_engines_declared`; the spans this rule
        adds change nothing it reads."""
        path = _write(tmp_path, {"package.json": json.dumps({"engines": {"node": "^20.19.0 || >=22.12.0"}})})
        (declared,) = ra._engines_declared(path / "package.json", (path / "package.json").read_text())
        assert declared.version == (20, 19, 0)
        assert declared.note == "the lowest release `^20.19.0 || >=22.12.0` admits; engines says what the " \
                                "package supports, not what runs"
        assert declared.spans == (((20, 19, 0), (21, 0, 0)), ((22, 12, 0), TOP))


@pytest.mark.parametrize(
    "file, text, rule",
    [
        ("app.yaml", "runtime: nodejs20\n", ADV_001),
        ("app.yaml", "runtime: nodejs22\n", ADV_002),
        ("app.yaml", "runtime: php81\n", ADV_001),
        ("serverless.yml", "provider:\n  name: aws\n  runtime: nodejs24.x\n", ADV_002),
        ("serverless.yml", "functions:\n  a:\n    runtime: nodejs18.x\n", ADV_001),
        ("app.yaml", "runtime: python312\n", None),
    ],
)
def test_managed_runtimes(tmp_path: Path, file: str, text: str, rule: str | None) -> None:
    (tmp_path / file).write_text(text)
    assert [r for r, _, _ in _found(tmp_path)] == ([rule] if rule else [])


@pytest.mark.parametrize(
    "command, rule",
    [
        ("~/.nvm/versions/node/v24.22.0/bin/node", ADV_001),
        ("/Users/x/.local/share/mise/installs/node/22.23.4/bin/node", ADV_001),
        ("/Users/x/.local/share/mise/installs/node/22.23.5/bin/node", ADV_001),  # the 9 Dec row moved it
        ("/Users/x/.local/share/mise/installs/node/22.24.0/bin/node", None),
        ("/opt/homebrew/Cellar/node/24.21.0_1/bin/node", ADV_001),
        ("C:\\Users\\x\\.volta\\tools\\image\\node\\20.19.0\\node.exe", ADV_001),
        ("/home/x/.asdf/installs/php/8.3.35/bin/php", ADV_001),
        ("node", None),
    ],
)
def test_mcp_launcher_paths(tmp_path: Path, command: str, rule: str | None) -> None:
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"s": {"command": command, "args": ["x.js"]}}}))
    assert [r for r, _, _ in _found(tmp_path)] == ([rule] if rule else [])


def test_exact_pins_and_four_part_versions(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("brotlicffi==1.2.0.2\nBrotli>=1.0\n")
    assert _found(tmp_path) == [(ADV_003, "requirements.txt", 1)]


def test_a_python_project_with_no_advisory_reports_nothing(tmp_path: Path) -> None:
    (tmp_path / ".python-version").write_text("3.9.0\n")
    (tmp_path / "Dockerfile").write_text("FROM python:3.9\n")
    assert _found(tmp_path) == []


# ---- the advisory file ---------------------------------------------------------------------------


def test_the_bundled_file_holds_what_the_advisories_published() -> None:
    data = json.loads(ra.BUNDLED.read_text())
    by_key = {(a["id"], a["subject"]): a for a in data["advisories"]}
    php = by_key[("CVE-2026-109618", "php")]
    assert php["fixed_by_line"] == {"8.2": "8.2.35", "8.3": "8.3.36", "8.4": "8.4.27", "8.5": "8.5.12"}
    assert (php["kev_added"], php["kev_due"], php["affected_from"]) == ("2026-10-26", "2026-10-29", "7.3.0")
    assert by_key[("CVE-2026-109619", "php")]["affected_from"] == "5.4.0"
    node = by_key[("CVE-2026-111497", "node")]
    assert node["fixed_by_line"] == {"22": "22.23.4", "24": "24.22.1", "26": "26.12.1"}
    assert node["kev_added"] == "2026-10-27"
    assert by_key[("CVE-2026-111497", "pypi:Brotli")]["fixed_by_line"] == {"1.2": "1.2.1"}
    assert by_key[("CVE-2026-111497", "pypi:brotlicffi")]["fixed_by_line"] == {"1.2": "1.2.1.0"}
    november = by_key[("NODEJS-SEC-2026-11-11", "node")]
    assert november["fixed_by_line"] == {"22": "22.23.5", "24": "24.22.3", "26": "26.13.1"}
    assert (november["severity"], november["kev_added"], november["unfixed_lines_affected"]) == ("HIGH", None, True)
    assert len(november["aliases"]) == 16 and all(a.startswith("CVE-2026-") for a in november["aliases"])
    assert november["url"] == "https://nodejs.org/en/blog/vulnerability/november-2026-security-releases"
    # The 9 Dec row moved it: the December, uv and pnpm entries were read on 2026-12-11, and
    # uv's second advisory on 2026-12-12.
    read_at = {"NODEJS-SEC-2026-11-11": "2026-11-12", "NODEJS-SEC-2026-12-09": "2026-12-11",
               "GHSA-hq85-5cpj-mr62": "2026-12-11", "GHSA-jg5c-8mvg-5wph": "2026-12-11",
               "GHSA-vjvj-3m3f-fgmm": "2026-12-12"}
    assert all(a["read_at"] == read_at.get(a["id"], "2026-10-28") and a["url"] for a in data["advisories"])
    assert data["eol"]["node"]["lines"]["20"] == "2026-04-30"
    assert data["eol"]["php"]["lines"]["8.1"] == "2025-12-31"


def test_a_local_copy_is_read_first_and_a_broken_one_is_skipped(tmp_path: Path) -> None:
    cache = ra.cache_path()
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps({"generated_at": "t", "source": "local", "advisories": [
        {"id": "CVE-TEST-1", "subject": "node", "severity": "high", "fixed_by_line": {"24": "24.99.0"}}]}))
    (tmp_path / ".nvmrc").write_text("24.24.0\n")  # the 9 Dec row moved it: 24.22.3 fires from the bundled file
    findings, _ = ra.scan(tmp_path)
    assert [(f.rule_id, f.severity) for f in findings] == [(ADV_001, Severity.HIGH)]
    cache.write_text("{ not json")
    assert ra.load_advisories().origin == "bundled"
    assert _found(tmp_path) == []


def test_reports_name_the_advisory_file_and_its_age() -> None:
    result = run_scan(project_root=FIXTURES / "node-24-22-1")
    feed = result.data_feeds["runtimeAdvisories"]
    assert feed["origin"] == "bundled" and feed["generatedAt"]


# ---- crafted input -------------------------------------------------------------------------


def test_a_repeated_value_or_lockfile_row_is_reported_once(tmp_path: Path) -> None:
    """One finding per release a line or a lockfile names, at its first mention: a
    `.tool-versions` repeating one value 140,000 times made 140,000 findings."""
    (tmp_path / ".tool-versions").write_text("nodejs 22.0.0 22.0.0 22.0.0\n")
    (tmp_path / "uv.lock").write_text('[[package]]\nname = "brotli"\nversion = "1.0.9"\n' * 3)
    findings, _ = ra.scan(tmp_path)
    assert sorted((f.rule_id, f.file_path, f.line_number) for f in findings) == [
        (ADV_001, ".tool-versions", 1), (ADV_003, "uv.lock", 2)]


def test_an_engines_range_is_judged_per_piece_not_per_span(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Whether an advisory reaches every release an `engines.node` range admits is
    asked once per piece the advisory's fixes and line starts cut the releases
    into, whatever the number of spans: a range of 10,000 alternatives calls
    `judge` as often as one of 10. A check per span would call it 10,000 times."""
    calls: list[int] = []
    real = ra.judge
    monkeypatch.setattr(ra, "judge", lambda *args: calls.append(1) or real(*args))
    counts = []
    for k in (10, 10_000):
        calls.clear()
        spec = " || ".join(f"20.0.{2 * i}" for i in range(k)) + " || >=26.15.0"
        finding = _engines(tmp_path / str(k), spec)
        assert finding.severity is Severity.LOW and "26.15.0 for NODEJS-SEC-2026-12-09" in finding.evidence
        counts.append(len(calls))
    assert counts[0] == counts[1] < 100, counts


def test_an_arg_expansion_past_any_image_reference_is_not_read(tmp_path: Path) -> None:
    """`FROM ${X}${X}...` of an ARG as long expanded to the square of the file: 100 KB
    took 800 MB. No image reference runs past 1,024 characters, so the expansion stops
    there and the FROM is not judged."""
    k = 6_000
    (tmp_path / "Dockerfile").write_text('ARG ["X=' + "a" * k + '"]\nFROM ["' + "${X}" * k + '"]\n')
    tracemalloc.start()
    try:
        findings, scanned = ra.scan(tmp_path)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert findings == [] and scanned == {"Dockerfile"}
    assert peak < 16_000_000, peak
    (tmp_path / "Dockerfile").write_text("ARG V=22.0.0\nFROM node:${V}\n")  # an ordinary ARG still expands
    assert [f.rule_id for f in ra.scan(tmp_path)[0]] == [ADV_001]


# ---- shared by the tool tests ------------------------------------------------------------


def _write(root: Path, files: dict[str, str]) -> Path:
    """Write each file as bytes, so a line count or an offset is the same on Windows."""
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
    return root


def _only(root: Path):  # type: ignore[no-untyped-def]
    findings, _ = ra.scan(root)
    assert len(findings) == 1, [(f.rule_id, f.evidence) for f in findings]
    return findings[0]


def _workflow(step: str, env: str = "") -> str:
    """A workflow whose setup step is on line 8 and its first input on line 10."""
    return ("name: ci\non: [push]\n" + env + "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@v4\n" + step + "      - run: uv sync --locked\n")


def _setup_uv(*inputs: str) -> str:
    return "      - uses: astral-sh/setup-uv@v7\n" + (
        "        with:\n" + "".join(f"          {line}\n" for line in inputs) if inputs else "")


def _setup_pnpm(*inputs: str) -> str:
    return "      - uses: pnpm/action-setup@v6\n" + (
        "        with:\n" + "".join(f"          {line}\n" for line in inputs) if inputs else "")


def _package(**fields: object) -> str:
    return json.dumps({"name": "app", "private": True, **fields}, indent=2) + "\n"


COPY_UV = "FROM python:3.12-slim\nCOPY --from=ghcr.io/astral-sh/uv:0.13.3 /uv /uvx /bin/\n"


# ---- the 9 Dec 2026 Node.js release -------------------------------------------------------


class TestNodeDecember:
    """NODEJS-SEC-2026-12-09, Node.js's security release of 9 Dec 2026 (17 CVEs, four
    rated high), fixed in 22.24.0, 24.24.0 and 26.15.0: one entry, as for November."""

    @pytest.mark.parametrize(
        "case, expected",
        [
            ("node_dec_nvmrc_26_14_0", [(ADV_001, ".nvmrc", 1)]),
            ("node_dec_from_24_23_0_slim", [(ADV_001, "Dockerfile", 1)]),
            ("node_dec_engines_22_24_0", []),
            ("node_dec_floating_26", [(ADV_002, "Dockerfile", 1)]),
            # December's fixed releases stay silent.
            ("node_dec_24_24_0", []),
            ("node_dec_tool_versions_26_15_0", []),
        ],
    )
    def test_each_fixture_gives_its_verdict(self, case: str, expected: list) -> None:
        assert _found(FIXTURES / case) == expected

    @pytest.mark.parametrize(("version", "fix"), [("22.23.9", "22.24.0"), ("24.23.0", "24.24.0"),
                                                  ("26.14.0", "26.15.0")])
    def test_a_release_above_novembers_fix_fires_for_december_alone(
            self, tmp_path: Path, version: str, fix: str) -> None:
        finding = _only(_write(tmp_path, {".nvmrc": version + "\n"}))
        assert finding.rule_id == ADV_001 and finding.severity is Severity.HIGH
        assert (f"Node.js {version} is below {fix}, the fixed release on its line, for NODEJS-SEC-2026-12-09 "
                "(Node.js security release of 9 Dec 2026") in finding.evidence
        assert "NODEJS-SEC-2026-11-11" not in finding.evidence and "CISA KEV" not in finding.evidence

    @pytest.mark.parametrize("version", ["22.24.0", "24.24.0", "26.15.0", "27.0.0"])
    def test_a_december_fix_or_a_newer_line_is_silent(self, tmp_path: Path, version: str) -> None:
        assert _found(_write(tmp_path, {".nvmrc": version + "\n"})) == []

    def test_a_floating_tag_names_the_december_fix(self) -> None:
        evidence = _evidence(FIXTURES / "node_dec_floating_26")
        assert "26.15.0 for NODEJS-SEC-2026-12-09" in evidence and "26.13.1 for NODEJS-SEC-2026-11-11" in evidence

    def test_an_end_of_life_line_names_december_too(self, tmp_path: Path) -> None:
        evidence = _evidence(_write(tmp_path, {"Dockerfile": "FROM node:20.19.0\n"}))
        assert "on a line with no fixed release for NODEJS-SEC-2026-12-09" in evidence

    def test_the_bundled_entry_holds_what_the_release_page_published(self) -> None:
        data = json.loads(ra.BUNDLED.read_text())
        (december,) = [a for a in data["advisories"] if a["id"] == "NODEJS-SEC-2026-12-09"]
        assert december["subject"] == "node"
        assert december["fixed_by_line"] == {"22": "22.24.0", "24": "24.24.0", "26": "26.15.0"}
        assert (december["severity"], december["kev_added"], december["unfixed_lines_affected"]) == ("HIGH", None, True)
        assert "affected_from" not in december  # "End-of-Life versions are always affected"
        assert len(set(december["aliases"])) == len(december["aliases"]) == 17
        assert all(a.startswith("CVE-2026-") for a in december["aliases"])
        assert december["url"] == "https://nodejs.org/en/blog/vulnerability/december-2026-security-releases"
        assert december["read_at"] == "2026-12-11"
        # uv's second advisory, read on 2026-12-12, moved the file's date.
        assert data["generated_at"].startswith("2026-12-12") and "9 Dec 2026" in data["source"]
        for rule in (ADV_001, ADV_002):
            assert set(december["aliases"]) <= set(RULES[rule].cve_references), rule


# ---- uv -----------------------------------------------------------------------------------


UV_SHAPES = {
    "tool-versions": {".tool-versions": "python 3.12.7\nuv {v}\n"},
    "mise": {"mise.toml": '[tools]\npython = "3.12"\nuv = "{v}"\n'},
    "mise-table": {".mise.toml": '[tools]\nuv = {{ version = "{v}" }}\n'},
    "uv.toml": {"uv.toml": 'required-version = "=={v}"\n'},
    "pyproject": {"pyproject.toml": '[project]\nname = "app"\n\n[tool.uv]\nrequired-version = "=={v}"\n'},
    "from": {"Dockerfile": "FROM ghcr.io/astral-sh/uv:{v}-python3.12-trixie-slim\n"},
    "copy-from": {"Dockerfile": "FROM python:3.12-slim\nCOPY --from=ghcr.io/astral-sh/uv:{v} /uv /uvx /bin/\n"},
    "mount-from": {"Dockerfile": "FROM python:3.12-slim\n"
                                 "RUN --mount=from=ghcr.io/astral-sh/uv:{v},source=/uv,target=/bin/uv uv sync\n"},
    "pip": {"Dockerfile": "FROM python:3.12-slim\nRUN pip install --no-cache-dir uv=={v} && uv sync\n"},
    "installer": {"Dockerfile": "FROM python:3.12-slim\nADD https://astral.sh/uv/{v}/install.sh /uv-installer.sh\n"
                                "RUN sh /uv-installer.sh\n"},
    "setup-uv": {".github/workflows/ci.yml": _workflow(_setup_uv('version: "{v}"'))},
}


class TestUv:
    """GHSA-hq85-5cpj-mr62 (CVE-2026-119327): uv before 0.13.4 trusts emSign ECC Root
    CA - G3 in its bundled roots. AAK-RUNTIME-ADV-004, CRITICAL, MEDIUM where uv is set
    to verify against another store. GHSA-vjvj-3m3f-fgmm (CVE-2026-149508): uv from
    0.1.29 below 0.13.10 extracts a ZIP member past the size Python's zipfile reads,
    HIGH whatever the settings; a release below both fixes gets one finding naming both."""

    @pytest.mark.parametrize(
        "case, expected",
        [
            ("uv_tool_versions_0_13_3", [(ADV_004, ".tool-versions", 2)]),
            ("uv_tool_versions_0_13_4", [(ADV_004, ".tool-versions", 2)]),  # the ZIP advisory alone
            ("uv_tool_versions_0_13_9", [(ADV_004, ".tool-versions", 2)]),
            ("uv_tool_versions_0_13_10", []),
            ("uv_dockerfile_0_13_3", [(ADV_004, "Dockerfile", 2)]),
            ("uv_dockerfile_0_13_4", [(ADV_004, "Dockerfile", 2)]),
            ("uv_dockerfile_0_13_9", [(ADV_004, "Dockerfile", 2)]),
            ("uv_dockerfile_0_13_10", []),
            ("uv_setup_uv_no_version", [(ADV_002, ".github/workflows/ci.yml", 8)]),
            ("uv_required_version_0_13", [(ADV_004, "uv.toml", 1)]),
            ("uv_system_certs", [(ADV_004, "uv.toml", 1)]),
        ],
    )
    def test_each_fixture_gives_its_verdict(self, case: str, expected: list) -> None:
        assert _found(FIXTURES / case) == expected

    @pytest.mark.parametrize("case", ["uv_tool_versions_0_13_9", "uv_dockerfile_0_13_9"])
    def test_0_13_9_names_the_zip_advisory_alone_at_high(self, case: str) -> None:
        finding = _only(FIXTURES / case)
        assert (finding.rule_id, finding.severity) == (ADV_004, Severity.HIGH), finding.evidence
        assert ("uv 0.13.9 is below 0.13.10, the fixed release on its line, for GHSA-vjvj-3m3f-fgmm "
                "(CVE-2026-149508; uv extracts a ZIP member") in finding.evidence
        assert "GHSA-hq85-5cpj-mr62" not in finding.evidence

    @pytest.mark.parametrize("case", ["uv_tool_versions_0_13_3", "uv_dockerfile_0_13_3"])
    def test_0_13_3_names_both_uv_advisories(self, case: str) -> None:
        finding = _only(FIXTURES / case)
        assert (finding.rule_id, finding.severity) == (ADV_004, Severity.CRITICAL), finding.evidence
        assert ("uv 0.13.3 is below 0.13.4, the fixed release on its line, for GHSA-hq85-5cpj-mr62 "
                "(CVE-2026-119327;") in finding.evidence
        assert ("; and below 0.13.10, the fixed release on its line, for GHSA-vjvj-3m3f-fgmm "
                "(CVE-2026-149508;") in finding.evidence

    @pytest.mark.parametrize("shape", sorted(UV_SHAPES))
    def test_each_shape_fires_below_each_fix_and_not_at_the_last(self, tmp_path: Path, shape: str) -> None:
        below = _write(tmp_path / "below", {k: v.format(v="0.13.3") for k, v in UV_SHAPES[shape].items()})
        finding = _only(below)
        assert (finding.rule_id, finding.severity) == (ADV_004, Severity.CRITICAL), finding.evidence
        assert "uv 0.13.3 is below 0.13.4, the fixed release on its line, for GHSA-hq85-5cpj-mr62 (CVE-2026-119327;" \
            in finding.evidence
        between = _write(tmp_path / "between", {k: v.format(v="0.13.4") for k, v in UV_SHAPES[shape].items()})
        finding = _only(between)
        assert (finding.rule_id, finding.severity) == (ADV_004, Severity.HIGH), finding.evidence
        assert "uv 0.13.4 is below 0.13.10, the fixed release on its line, for GHSA-vjvj-3m3f-fgmm" in finding.evidence
        assert "GHSA-hq85-5cpj-mr62" not in finding.evidence
        at = _write(tmp_path / "at", {k: v.format(v="0.13.10") for k, v in UV_SHAPES[shape].items()})
        assert _found(at) == []

    @pytest.mark.parametrize(("version", "names"), [
        ("0.1.28", ("GHSA-hq85-5cpj-mr62",)), ("0.1.29", ("GHSA-hq85-5cpj-mr62", "GHSA-vjvj-3m3f-fgmm")),
        ("0.12.9", ("GHSA-hq85-5cpj-mr62", "GHSA-vjvj-3m3f-fgmm")), ("0.13.9", ("GHSA-vjvj-3m3f-fgmm",)),
        ("0.13.10", ()), ("0.14.0", ())])
    def test_where_the_zip_advisory_starts_and_ends(self, tmp_path: Path, version: str, names: tuple[str, ...]) -> None:
        """From 0.1.29, where the advisory and NVD start it, on every line below 0.13, which has no fix."""
        findings = [f for f in ra.scan(_write(tmp_path, {".tool-versions": f"uv {version}\n"}))[0]]
        named = tuple(i for i in ("GHSA-hq85-5cpj-mr62", "GHSA-vjvj-3m3f-fgmm") if any(i in f.evidence for f in findings))
        assert named == names and len(findings) == (1 if names else 0)

    def test_required_version_is_judged_at_its_lowest_release(self) -> None:
        finding = _only(FIXTURES / "uv_required_version_0_13")
        assert "uv 0.13.0 is below 0.13.4" in finding.evidence
        assert "the lowest release `>=0.13` admits" in finding.evidence

    @pytest.mark.parametrize(
        "files, rule",
        [
            ({"Dockerfile": "FROM python:3.12\nCOPY --from=ghcr.io/astral-sh/uv:0.13 /uv /bin/\n"}, ADV_002),
            ({"Dockerfile": "FROM python:3.12\nCOPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/\n"}, ADV_002),
            ({"Dockerfile": "FROM ghcr.io/astral-sh/uv:python3.12-alpine\n"}, ADV_002),
            ({"Dockerfile": "FROM ghcr.io/astral-sh/uv:debian\n"}, ADV_002),
            ({"Dockerfile": "FROM ghcr.io/astral-sh/uv:0.12-alpine\n"}, ADV_004),  # an older line: no fix on it
            ({"Dockerfile": "FROM python:3.12\nCOPY --from=ghcr.io/astral-sh/uv:sha-3e4f1c2 /uv /bin/\n"}, None),
            ({"Dockerfile": "FROM python:3.12\nCOPY --from=ghcr.io/astral-sh/uv@sha256:" + "a" * 64 + " /uv /bin/\n"},
             None),
            ({"Dockerfile": "FROM python:3.12\nRUN curl -LsSf https://astral.sh/uv/install.sh | sh\n"}, ADV_002),
            # another host whose name ends in astral.sh: not uv's installer
            ({"Dockerfile": "FROM python:3.12\nRUN curl -LsSf https://evilastral.sh/uv/0.13.3/install.sh | sh\n"},
             None),
            ({"Dockerfile": "FROM python:3.12\nRUN curl -LsSf https://cdn.astral.sh/uv/0.13.3/install.sh | sh\n"},
             None),
            ({"Dockerfile": "ARG UV=0.13.3\nFROM python:3.12\nCOPY --from=ghcr.io/astral-sh/uv:${UV} /uv /bin/\n"},
             ADV_004),
            ({"Dockerfile": "FROM python:3.12\nRUN python -m pip install 'uv==0.13.3'\n"}, ADV_004),
            ({"Dockerfile": "FROM python:3.12\nRUN pipx install uv==0.13\n"}, ADV_004),  # PEP 440: 0.13.0
            ({"Dockerfile": "FROM python:3.12\nRUN pip install 'uv>=0.13'\n"}, None),  # a range: not a release
            ({"Dockerfile": "FROM python:3.12\nRUN echo uv==0.13.3\n"}, None),  # not an install
            ({"Dockerfile": "FROM python:3.12\nRUN npm install uv==0.13.3\n"}, None),  # not pip
            ({".tool-versions": "uv 0.13\n"}, ADV_002),
            ({".tool-versions": "uv 0.14.0\n"}, None),  # a newer line carries the fix
            ({"uv.toml": 'required-version = ">=0.13.4"\n'}, ADV_004),  # 0.13.4 is below the ZIP fix
            ({"uv.toml": 'required-version = ">=0.13.10"\n'}, None),
            ({"pyproject.toml": '[tool.uv]\nrequired-version = "~=0.13.2"\n'}, ADV_004),
        ],
    )
    def test_how_each_declaration_is_read(self, tmp_path: Path, files: dict[str, str], rule: str | None) -> None:
        assert [r for r, _, _ in _found(_write(tmp_path, files))] == ([rule] if rule else [])

    @pytest.mark.parametrize(
        "inputs, expected",
        [
            (('version: "0.13.3"',), (ADV_004, 10)),
            (("version: 0.13.3",), (ADV_004, 10)),
            (('version: "latest"',), (ADV_002, 10)),
            (('version: "latest-known"',), (ADV_002, 10)),
            (('version: ">=0.13"',), (ADV_002, 10)),  # resolved to its newest match when the job runs
            (('version: ">=0.13.10"',), None),  # no release it admits is affected
            (('version: ">=0.13.4"',), (ADV_002, 10)),  # 0.13.4 to 0.13.9 are below the ZIP fix, its newest is not
            (('version: "0.13.x"', "resolution-strategy: lowest"), (ADV_004, 10)),
            (('version: "0.13.x"',), (ADV_002, 10)),  # its newest match carries the fix
            (('version: ">=0.4.25,<0.5"',), (ADV_004, 10)),  # every 0.4 release: a line with no fix
            (('version: "<0.13.4"',), (ADV_004, 10)),  # every release before the fix, across lines
            (('version: "<0.13"',), (ADV_004, 10)),  # every line below 0.13: none has a fix
            (('version: ">=0.12,<0.13.2"',), (ADV_004, 10)),
            (('version: "<0.14"',), (ADV_002, 10)),  # its newest match carries the fix
            (("version-file: .uv-version",), None),
            (("version: ${{ env.UV_VERSION }}",), None),
            (("version: 0.13.${{ matrix.patch }}",), None),  # an expression: not read
            ((), (ADV_002, 8)),  # no version: required-version, else the newest release
        ],
    )
    def test_setup_uv(self, tmp_path: Path, inputs: tuple[str, ...], expected: tuple[str, int] | None) -> None:
        found = _found(_write(tmp_path, {".github/workflows/ci.yml": _workflow(_setup_uv(*inputs))}))
        assert found == ([(expected[0], ".github/workflows/ci.yml", expected[1])] if expected else [])

    @pytest.mark.parametrize(
        "table, floor, ceiling, reach",
        [
            # where the flaw arrived, inside a line with no fix
            ({"affected_from": "0.4.5"}, (0, 4, 0), (0, 4, 9), "some"),
            # the line after a fixed one, below a newer fixed line
            ({"fixed_by_line": {"0.13": "0.13.4", "0.15": "0.15.2"}}, (0, 13, 5), (0, 14, 5), "some"),
            ({"fixed_by_line": {"0.13": "0.13.4", "0.15": "0.15.2"}}, (0, 13, 5), (0, 14, 0), None),
            # one line's own start of the flaw, and that line's first release
            ({"affected_from_by_line": {"0.5": "0.5.3"}}, (0, 5, 0), (0, 6, 0), "some"),
            ({"affected_from": "0.9.0", "affected_from_by_line": {"0.5": "0.0.0"}}, (0, 2, 0), (0, 6, 0), "some"),
            # a fixed line's first release, with lines without a fix unaffected
            ({"fixed_by_line": {"12": "12.10.0"}, "unfixed_lines_affected": False, "subject": "pnpm"},
             (11, 5, 0), (12, 5, 0), "some"),
            ({"fixed_by_line": {"12": "12.10.0"}, "unfixed_lines_affected": False, "subject": "pnpm"},
             (12, 1, 0), (12, 10, 0), "all"),
            ({}, (0, 1, 0), (0, 13, 4), "all"),
            ({}, (0, 1, 0), (0, 13, 5), "some"),
            ({}, (0, 13, 4), (9, 0, 0), None),
            # a line key shorter than the subject's lines (a hand-edited copy) is no line start
            ({"fixed_by_line": {"1": "1.0.4"}}, (0, 1, 0), (0, 2, 0), "all"),
        ],
    )
    def test_a_range_is_judged_at_every_point_an_advisory_changes_its_answer(
        self, table: dict[str, object], floor: tuple[int, ...], ceiling: tuple[int, ...], reach: str | None,
    ) -> None:
        subject = str(table.get("subject", "uv"))
        advisory = ra.Advisory(
            id="GHSA-test", aliases=(), subject=subject, title="a test flaw",
            fixed_by_line=dict(table.get("fixed_by_line", {"0.13": "0.13.4"})),  # type: ignore[call-overload]
            unfixed_lines_affected=bool(table.get("unfixed_lines_affected", True)),
            affected_from=table.get("affected_from"),  # type: ignore[arg-type]
            affected_from_by_line=dict(table.get("affected_from_by_line", {})),  # type: ignore[call-overload]
            kev_added=None, kev_due=None, severity=Severity.CRITICAL, url="https://example.invalid/",
        )
        got = ra._range_reach(advisory, subject, floor, ceiling)
        assert ("all" if isinstance(got, tuple) else got) == reach

    def test_setup_uv_with_no_version_is_info_and_says_what_it_installs(self) -> None:
        finding = _only(FIXTURES / "uv_setup_uv_no_version")
        assert finding.severity is Severity.INFO
        assert "with no `version` or `version-file`" in finding.evidence and "set `version:` to a full release" \
            in finding.evidence

    @pytest.mark.parametrize(
        "files, condition",
        [
            ({"uv.toml": 'required-version = "==0.13.3"\nsystem-certs = true\n'}, "uv.toml sets `system-certs = true`"),
            ({"uv.toml": 'required-version = "==0.13.3"\nnative-tls = true\n'}, "uv.toml sets `native-tls = true`"),
            ({"Dockerfile": COPY_UV + "ENV UV_SYSTEM_CERTS=1\n"}, "the file sets `UV_SYSTEM_CERTS=1`"),
            ({"Dockerfile": "FROM python:3.12-slim AS base\nENV UV_NATIVE_TLS=true\nFROM base\n"
                            "COPY --from=ghcr.io/astral-sh/uv:0.13.3 /uv /bin/\n"},
             "the file sets `UV_NATIVE_TLS=true`"),  # a stage built on one that sets it
            ({"Dockerfile": COPY_UV + "ENV SSL_CERT_FILE=/etc/ssl/certs/corp.pem\n"},
             "the file sets `SSL_CERT_FILE`, which replaces the bundled roots"),
            ({".github/workflows/ci.yml": _workflow(_setup_uv("version: 0.13.3"), env="env:\n  UV_SYSTEM_CERTS: true\n")},
             "the file sets `UV_SYSTEM_CERTS=true`"),
            ({"tools/.tool-versions": "uv 0.13.3\n", "uv.toml": "system-certs = true\n"},
             "uv.toml sets `system-certs = true`"),  # found from the declaring folder up
        ],
    )
    def test_another_certificate_store_makes_it_medium_with_the_condition(
            self, tmp_path: Path, files: dict[str, str], condition: str) -> None:
        """0.13.3 is below the ZIP fix too, which no setting lowers, so the finding stays HIGH."""
        finding = _only(_write(tmp_path, files))
        assert (finding.rule_id, finding.severity) == (ADV_004, Severity.HIGH)
        assert (f"(GHSA-hq85-5cpj-mr62 is reported MEDIUM: {condition}" in finding.evidence
                and "so uv does not verify against the bundled roots" in finding.evidence), finding.evidence
        assert "GHSA-vjvj-3m3f-fgmm is reported" not in finding.evidence

    def test_below_the_zip_advisory_s_start_another_store_makes_the_finding_medium(self, tmp_path: Path) -> None:
        finding = _only(_write(tmp_path, {"uv.toml": 'required-version = "==0.1.28"\nsystem-certs = true\n'}))
        assert (finding.rule_id, finding.severity) == (ADV_004, Severity.MEDIUM), finding.evidence
        assert "GHSA-vjvj-3m3f-fgmm" not in finding.evidence

    @pytest.mark.parametrize(
        "files",
        [
            # `system-certs` set, even false, decides; `native-tls` is read only without it.
            {"uv.toml": 'required-version = "==0.13.3"\nnative-tls = true\nsystem-certs = false\n'},
            {"Dockerfile": "FROM python:3.12-slim\nENV UV_SYSTEM_CERTS=0 UV_NATIVE_TLS=1\n"
                           "COPY --from=ghcr.io/astral-sh/uv:0.13.3 /uv /bin/\n"},
            # Another stage's ENV is not this image's.
            {"Dockerfile": "FROM python:3.12-slim AS other\nENV UV_SYSTEM_CERTS=1\n" + COPY_UV},
            # The nearer pyproject.toml with [tool.uv] ends uv's search before the root uv.toml.
            {"pkg/pyproject.toml": '[tool.uv]\nrequired-version = "==0.13.3"\n', "uv.toml": "system-certs = true\n"},
            # pyproject.toml cannot set them: they are uv.toml settings only.
            {"pyproject.toml": '[tool.uv]\nrequired-version = "==0.13.3"\nnative-tls = true\n'},
            # A uv.toml beside a pyproject.toml is the one uv reads.
            {"uv.toml": 'required-version = "==0.13.3"\n', "pyproject.toml": "[tool.uv]\nsystem-certs = true\n"},
            # A sibling folder's uv.toml is not on the way up.
            {"a/.tool-versions": "uv 0.13.3\n", "b/uv.toml": "system-certs = true\n"},
        ],
    )
    def test_settings_uv_does_not_read_leave_it_critical(self, tmp_path: Path, files: dict[str, str]) -> None:
        finding = _only(_write(tmp_path, files))
        assert (finding.rule_id, finding.severity) == (ADV_004, Severity.CRITICAL), finding.evidence
        assert "is reported MEDIUM" not in finding.evidence

    def test_a_setting_above_the_scan_root_is_not_read(self, tmp_path: Path) -> None:
        _write(tmp_path, {"uv.toml": "system-certs = true\n", "pnpm-workspace.yaml": "virtualStoreType: global\n",
                          "app/.tool-versions": "uv 0.13.3\npnpm 12.9.0\n"})
        findings, scanned = ra.scan(tmp_path / "app")
        assert sorted(("uv" if "uv 0.13.3 is below" in f.evidence else "pnpm", f.severity) for f in findings) == [
            ("pnpm", Severity.MEDIUM), ("uv", Severity.CRITICAL)]
        assert scanned == {".tool-versions"}
        settings = ra._Settings(tmp_path / "app")
        assert (settings.uv_certs(tmp_path), settings.pnpm_store(tmp_path)) == ("", "")  # outside the root

    @pytest.mark.parametrize("rel", ["ci/workflows/ci.yml", ".github/workflows/old/ci.yml", "workflows/ci.yml"])
    def test_only_a_file_github_runs_as_a_workflow_is_read(self, tmp_path: Path, rel: str) -> None:
        _write(tmp_path, {rel: _workflow(_setup_uv("version: 0.13.3"))})
        assert _found(tmp_path) == []

    @pytest.mark.parametrize(("files", "line"), [
        ({"mise.toml": '[env]\nuv = "x"\n\n[tools]\nuv = "0.13.3"\n'}, 5),
        ({"pyproject.toml": '[project]\nrequired-version = "x"\n[tool.uv]\nrequired-version = "==0.13.3"\n'}, 4),
        ({"pyproject.toml": '[tool . "uv"]\nrequired-version = "==0.13.3"\n'}, 2),
    ])
    def test_a_toml_key_is_placed_in_its_own_table(self, tmp_path: Path, files: dict[str, str], line: int) -> None:
        ((rule, _rel, found_line),) = _found(_write(tmp_path, files))
        assert (rule, found_line) == (ADV_004, line)

    def test_the_files_read_for_a_setting_are_counted_as_scanned(self, tmp_path: Path) -> None:
        _write(tmp_path, {"tools/.tool-versions": "uv 0.13.3\n", "uv.toml": "system-certs = true\n"})
        _, scanned = ra.scan(tmp_path)
        assert scanned == {"tools/.tool-versions", "uv.toml"}

    def test_an_exact_pin_in_a_manifest_is_the_advisory_feeds(self, tmp_path: Path) -> None:
        """`uv==0.13.3` in requirements, pyproject or a lockfile is AAK-KNOWN-VULN-001's
        after `aak update`, so this module reports it under no rule: no double report."""
        _write(tmp_path, {
            "requirements.txt": "uv==0.13.3\n",
            "pyproject.toml": '[project]\nname = "app"\ndependencies = ["uv==0.13.3"]\n',
            "uv.lock": 'version = 1\n\n[[package]]\nname = "uv"\nversion = "0.13.3"\n',
        })
        assert _found(tmp_path) == []

    def test_the_bundled_entry_holds_what_the_advisory_published(self) -> None:
        data = json.loads(ra.BUNDLED.read_text())
        (uv,) = [a for a in data["advisories"] if a["id"] == "GHSA-hq85-5cpj-mr62"]
        assert uv["subject"] == "uv"  # never pypi:uv, which AAK-RUNTIME-ADV-003 and the feed read
        assert uv["aliases"] == ["CVE-2026-119327", "PYSEC-2026-4321"]
        assert (uv["fixed_by_line"], uv["unfixed_lines_affected"], uv["severity"]) == ({"0.13": "0.13.4"}, True,
                                                                                       "CRITICAL")
        assert uv["url"] == "https://github.com/advisories/GHSA-hq85-5cpj-mr62" and uv["read_at"] == "2026-12-11"

    def test_the_bundled_zip_entry_holds_what_the_advisory_and_nvd_published(self) -> None:
        """uv's repository advisory GHSA-vjvj-3m3f-fgmm (>= 0.1.29, <= 0.13.9, upgrade to 0.13.10,
        rated low with no score) and NVD's CVE-2026-149508 (VulnCheck: pkg:pypi/uv 0.1.29
        through 0.13.9, CVSS 3.1 8.8 and CVSS 4.0 8.6, HIGH), read on 2026-12-12."""
        data = json.loads(ra.BUNDLED.read_text())
        (uv,) = [a for a in data["advisories"] if a["id"] == "GHSA-vjvj-3m3f-fgmm"]
        assert (uv["subject"], uv["aliases"]) == ("uv", ["CVE-2026-149508"])
        assert (uv["fixed_by_line"], uv["unfixed_lines_affected"], uv["affected_from"]) == (
            {"0.13": "0.13.10"}, True, "0.1.29")
        assert (uv["severity"], uv["kev_added"], uv["kev_due"]) == ("HIGH", None, None)
        assert uv["cvss"].startswith("CVSS 3.1 8.8 (AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H) and CVSS 4.0 8.6 from VulnCheck")
        assert "GitHub's advisory rates it low and gives no score" in uv["cvss"]
        assert uv["url"] == "https://github.com/astral-sh/uv/security/advisories/GHSA-vjvj-3m3f-fgmm"
        assert uv["read_at"] == "2026-12-12"
        ids = [a["id"] for a in data["advisories"] if a["subject"] == "uv"]
        assert ids == ["GHSA-hq85-5cpj-mr62", "GHSA-vjvj-3m3f-fgmm"]  # the order the evidence names them

    def test_the_rule_is_critical_and_says_what_it_reads(self) -> None:
        rule = RULES[ADV_004]
        assert rule.severity is Severity.CRITICAL
        assert set(rule.cve_references) == {"CVE-2026-119327", "CVE-2026-149508", "CVE-2026-145650"}
        assert "GHSA-vjvj-3m3f-fgmm, CVE-2026-149508" in rule.description
        assert rule.remediation.startswith("Move uv to 0.13.10 or later")
        assert "uv's ZIP advisory is HIGH, NVD's CNA's level" in rule.limitations
        for phrase in ("`COPY --from=`", "`RUN --mount=from=`", "`pip install uv==X`", "`required-version`",
                       "`astral-sh/setup-uv`", "`sha-<hex>`", "AAK-KNOWN-VULN-001", "A file over 1 MB is not read."):
            assert phrase in rule.limitations, phrase


# ---- pnpm ---------------------------------------------------------------------------------


PNPM_SHAPES = {
    "packageManager": {"package.json": _package(packageManager="pnpm@{v}")},
    "packageManager-hash": {"package.json": _package(packageManager="pnpm@{v}+sha512.abc123")},
    "devEngines": {"package.json": _package(devEngines={"packageManager": {"name": "pnpm", "version": "{v}"}})},
    "volta": {"package.json": _package(volta={"node": "24.24.0", "pnpm": "{v}"})},
    "tool-versions": {".tool-versions": "pnpm {v}\n"},
    "mise": {"mise.toml": '[tools]\npnpm = "{v}"\n'},
    "action-setup": {".github/workflows/ci.yml": _workflow(_setup_pnpm("version: {v}"))},
}


class TestPnpm:
    """GHSA-jg5c-8mvg-5wph (CVE-2026-145650): pnpm 12.0.0 to below 12.10.0 writes outside
    the global virtual store. AAK-RUNTIME-ADV-004, HIGH where that store is on, MEDIUM
    where nothing read turns it on."""

    @pytest.mark.parametrize(
        "case, expected, severity",
        [
            ("pnpm_12_9_0_global_store", [(ADV_004, "package.json", 4)], Severity.HIGH),
            ("pnpm_12_9_0", [(ADV_004, "package.json", 4)], Severity.MEDIUM),
            ("pnpm_12_10_0_sha512", [], None),
            ("pnpm_engines_11", [], None),
        ],
    )
    def test_each_fixture_gives_its_verdict(self, case: str, expected: list, severity: Severity | None) -> None:
        assert _found(FIXTURES / case) == expected
        if severity is not None:
            assert _only(FIXTURES / case).severity is severity

    @pytest.mark.parametrize("shape", sorted(PNPM_SHAPES))
    def test_each_shape_fires_below_the_fix_and_not_at_it(self, tmp_path: Path, shape: str) -> None:
        below = _write(tmp_path / "below", {k: v.replace("{v}", "12.9.0") for k, v in PNPM_SHAPES[shape].items()})
        finding = _only(below)
        assert (finding.rule_id, finding.severity) == (ADV_004, Severity.MEDIUM), finding.evidence
        assert ("pnpm 12.9.0 is below 12.10.0, the fixed release on its line, for GHSA-jg5c-8mvg-5wph "
                "(CVE-2026-145650;") in finding.evidence
        for silent in ("12.10.0", "11.9.0", "13.0.0"):  # the fix, before the flaw, a newer line
            at = _write(tmp_path / silent, {k: v.replace("{v}", silent) for k, v in PNPM_SHAPES[shape].items()})
            assert _found(at) == [], silent

    @pytest.mark.parametrize(
        "files, condition",
        [
            ({"pnpm-workspace.yaml": "virtualStoreType: global\n"}, "pnpm-workspace.yaml sets `virtualStoreType: global`"),
            ({"pnpm-workspace.yaml": "enableGlobalVirtualStore: true\n"},
             "pnpm-workspace.yaml sets `enableGlobalVirtualStore: true`"),
            ({".npmrc": "enable-global-virtual-store=true\n"}, ".npmrc sets `enable-global-virtual-store=true`"),
        ],
    )
    def test_the_global_virtual_store_makes_it_high(self, tmp_path: Path, files: dict[str, str],
                                                    condition: str) -> None:
        finding = _only(_write(tmp_path, {"web/package.json": _package(packageManager="pnpm@12.9.0"), **files}))
        assert (finding.rule_id, finding.severity, finding.file_path) == (ADV_004, Severity.HIGH, "web/package.json")
        assert (f"(GHSA-jg5c-8mvg-5wph is reported HIGH: {condition}, which turns on the global virtual store "
                "the flaw needs.)") in finding.evidence

    def test_the_store_setting_in_a_workflow_env_makes_it_high(self, tmp_path: Path) -> None:
        _write(tmp_path, {".github/workflows/ci.yml": _workflow(
            _setup_pnpm("version: 12.9.0"), env="env:\n  PNPM_CONFIG_VIRTUAL_STORE_TYPE: global\n")})
        finding = _only(tmp_path)
        assert finding.severity is Severity.HIGH and "`PNPM_CONFIG_VIRTUAL_STORE_TYPE=global`" in finding.evidence

    @pytest.mark.parametrize(
        "files",
        [
            {},
            {"pnpm-workspace.yaml": "virtualStoreType: project\n"},
            # virtualStoreType wins over the older setting when both are set.
            {"pnpm-workspace.yaml": "enableGlobalVirtualStore: true\nvirtualStoreType: project\n"},
            {"pnpm-workspace.yaml": "enableGlobalVirtualStore: false\n"},
            {".npmrc": "enable-global-virtual-store=false\n"},
            # A sibling folder's workspace file is not on the way up.
            {"other/pnpm-workspace.yaml": "virtualStoreType: global\n"},
        ],
    )
    def test_without_the_store_it_is_medium(self, tmp_path: Path, files: dict[str, str]) -> None:
        finding = _only(_write(tmp_path, {"web/package.json": _package(packageManager="pnpm@12.9.0"), **files}))
        assert (finding.rule_id, finding.severity) == (ADV_004, Severity.MEDIUM)
        assert ("(GHSA-jg5c-8mvg-5wph is reported MEDIUM: nothing read turns on the global virtual store the flaw "
                "needs, and it is off by default for project installs.)") in finding.evidence

    @pytest.mark.parametrize(
        "files, rule",
        [
            ({"package.json": _package(engines={"pnpm": ">=11"})}, None),  # lowest 11.0.0: before the flaw
            ({"package.json": _package(engines={"pnpm": ">=12"})}, ADV_004),  # lowest 12.0.0
            ({"package.json": _package(engines={"pnpm": ">=12.10.0"})}, None),
            ({"package.json": _package(packageManager="yarn@4.5.0")}, None),
            ({"package.json": _package(packageManager="yarn@12.9.0")}, None),  # another manager
            ({"package.json": _package(devEngines={"packageManager": {"name": "npm", "version": "12.9.0"}})},
             None),
            ({"package.json": _package(devDependencies={"pnpm": "12.9.0"})}, None),  # the advisory feed's
            ({".tool-versions": "pnpm 12\n"}, ADV_002),
            ({".github/workflows/ci.yml": _workflow(_setup_pnpm())}, None),  # packageManager decides
            ({".github/workflows/ci.yml": _workflow(_setup_pnpm("version: 12"))}, ADV_002),
            # YAML reads `12.10` as the number 12.1, which GitHub passes the action: every
            # 12.1 release is below 12.10.0.
            ({".github/workflows/ci.yml": _workflow(_setup_pnpm("version: 12.10"))}, ADV_004),
            ({".github/workflows/ci.yml": _workflow(_setup_pnpm('version: "12.10"'))}, None),  # every 12.10 release
            ({".github/workflows/ci.yml": _workflow(_setup_pnpm("version: 12.1"))}, ADV_004),
            ({".github/workflows/ci.yml": _workflow(_setup_pnpm("version: 12.10.0"))}, None),
            # A range resolves to its newest match: reported when every release it admits
            # is below the fix, noted when only some are, silent when none is.
            ({".github/workflows/ci.yml": _workflow(_setup_pnpm('version: ">=12.0.0 <12.10.0"'))}, ADV_004),
            ({".github/workflows/ci.yml": _workflow(_setup_pnpm('version: "<12.5"'))}, ADV_002),
            ({".github/workflows/ci.yml": _workflow(_setup_pnpm('version: "^11.0.0"'))}, None),
            ({".github/workflows/ci.yml": _workflow(_setup_pnpm('version: ">=12.10.0"'))}, None),
        ],
    )
    def test_how_each_declaration_is_read(self, tmp_path: Path, files: dict[str, str], rule: str | None) -> None:
        assert [r for r, _, _ in _found(_write(tmp_path, files))] == ([rule] if rule else [])

    def test_the_bundled_entry_holds_what_the_advisory_published(self) -> None:
        data = json.loads(ra.BUNDLED.read_text())
        (pnpm,) = [a for a in data["advisories"] if a["id"] == "GHSA-jg5c-8mvg-5wph"]
        assert pnpm["subject"] == "pnpm" and pnpm["aliases"] == ["CVE-2026-145650"]
        assert (pnpm["fixed_by_line"], pnpm["affected_from"], pnpm["unfixed_lines_affected"]) == (
            {"12": "12.10.0"}, "12.0.0", False)
        assert pnpm["severity"] == "HIGH" and "10.0" in pnpm["cvss"]
        assert pnpm["url"] == "https://github.com/pnpm/pnpm/security/advisories/GHSA-jg5c-8mvg-5wph"
        assert pnpm["read_at"] == "2026-12-11"

    def test_the_rule_says_why_it_reports_below_the_published_score(self) -> None:
        text = RULES[ADV_004].limitations
        assert "VulnCheck" in text and "10.0" in text and "off by default for project installs" in text
        assert "HIGH where the project turns that store on" in text and "MEDIUM where nothing read does" in text

    def test_an_unquoted_version_is_judged_as_the_number_the_step_gets(self, tmp_path: Path) -> None:
        _write(tmp_path, {".github/workflows/ci.yml": _workflow(_setup_pnpm("version: 12.10"))})
        finding = _only(tmp_path)
        assert (finding.rule_id, finding.severity, finding.line_number) == (ADV_004, Severity.MEDIUM, 10)
        assert finding.evidence.startswith("`version: 12.1` (`pnpm/action-setup@v6` step, a range it resolves to "
                                           "its newest match when the job runs): every pnpm release from 12.1.0 "
                                           "below 12.2.0 is below 12.10.0, the fixed release on its line, for "
                                           "GHSA-jg5c-8mvg-5wph"), finding.evidence
        assert ("(YAML reads the unquoted `12.10` as the number 12.1, which is what the step gets; quote it.)"
                in finding.evidence)

    @pytest.mark.parametrize(("filler", "line", "noted"), [(58, 68, True), (59, 8, False)])
    def test_the_version_line_is_looked_for_in_the_60_lines_after_uses(
            self, tmp_path: Path, filler: int, line: int, noted: bool) -> None:
        """`version:` on line 68 is the 60th after `uses:` and is found; on line 69 it is
        not, so the finding sits on the `uses:` line, without the note on the number."""
        assert ra._STEP_WINDOW == 60
        step = _setup_pnpm(*(["# a note"] * filler), "version: 12.10")
        _write(tmp_path, {".github/workflows/ci.yml": _workflow(step)})
        finding = _only(tmp_path)
        assert (finding.rule_id, finding.line_number) == (ADV_004, line)
        assert ("YAML reads the unquoted `12.10`" in finding.evidence) is noted

    @pytest.mark.parametrize(("filler", "line"), [(58, 68), (59, 8)])
    def test_past_the_window_a_release_is_still_judged_on_the_uses_line(
            self, tmp_path: Path, filler: int, line: int) -> None:
        step = _setup_uv(*(["# a note"] * filler), 'version: "0.13.3"')
        _write(tmp_path, {".github/workflows/ci.yml": _workflow(step)})
        assert _found(tmp_path) == [(ADV_004, ".github/workflows/ci.yml", line)]

    def test_a_steps_version_line_is_never_taken_from_the_next_step(self, tmp_path: Path) -> None:
        """A flow-style `with:` has no `version:` line of its own; the next step's is not it."""
        step = ("      - uses: pnpm/action-setup@v6\n        with: {version: 12.10}\n"
                "      - uses: pnpm/action-setup@v6\n        with:\n          version: 12.10.0\n")
        _write(tmp_path, {".github/workflows/ci.yml": _workflow(step)})
        finding = _only(tmp_path)
        assert (finding.rule_id, finding.line_number) == (ADV_004, 8)
        assert "YAML reads" not in finding.evidence

    def test_reported_through_the_engine_with_its_severity(self) -> None:
        result = run_scan(project_root=FIXTURES / "pnpm_12_9_0_global_store")
        (finding,) = [f for f in result.findings if f.rule_id == ADV_004]
        assert finding.severity is Severity.HIGH and finding.line_number == 4


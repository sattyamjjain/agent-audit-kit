"""The installed LM Studio's release under `aak scan --machine` (host_versions).

AAK-LMSTUDIO-CVE-2026-133995-001 (CRITICAL, fixed in 0.4.16),
AAK-LMSTUDIO-CVE-2026-119979-001 (HIGH, fixed in 0.4.22+1) and
AAK-MCP-HOST-VERSION-001 (INFO, LM Studio found, version not read). The fake homes
are under tests/fixtures/host_versions/; each test points HOME (and USERPROFILE,
which Windows reads) at one, and `surfaces._SYSTEM_ROOT` stands in for `/`.
"""

from __future__ import annotations

import json
import plistlib
import re
import struct
from pathlib import Path

import pytest

from agent_audit_kit import surfaces
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import host_versions
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, collecting_refusals

FIXTURES = Path(__file__).parent / "fixtures" / "host_versions"
CRITICAL_RULE = "AAK-LMSTUDIO-CVE-2026-133995-001"
HIGH_RULE = "AAK-LMSTUDIO-CVE-2026-119979-001"
INFO_RULE = host_versions.NOT_READ_RULE
HOST_RULES = {CRITICAL_RULE, HIGH_RULE, INFO_RULE}
BUNDLE = Path("Applications", "LM Studio.app", "Contents", "Info.plist")
HISTORY = Path(".lmstudio", ".internal", "historical-version-info.json")
LEDGER = Path(__file__).parent.parent / "CHANGELOG.cves.md"


@pytest.fixture
def home_at(monkeypatch: pytest.MonkeyPatch):
    """Make `home` this user's home directory, as Path.home() reads it on every OS."""
    def point(home: Path) -> Path:
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        assert Path.home() == home
        return home
    return point


def _machine(home: Path) -> list:
    findings, _files = host_versions.scan(home, surface_scope="machine")
    return findings


def _rules(findings: list) -> set[str]:
    return {f.rule_id for f in findings}


def _plist(version: str, extra: str = "") -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n'
        f"{extra}\t<key>CFBundleShortVersionString</key>\n\t<string>{version}</string>\n</dict>\n</plist>\n"
    ).encode()


def _write(path: Path, data: bytes) -> Path:
    # Bytes, never text: `write_text` turns each "\n" into "\r\n" on Windows, and the
    # size tests below pin a file at the cap to the byte.
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _history(doc: object) -> bytes:
    return json.dumps(doc, indent=2).encode()


# ---------------------------------------------------------------------------
# The fake homes the order names
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("home", "expected"), [
    ("bundle-0.4.12", {CRITICAL_RULE, HIGH_RULE}),
    ("bundle-0.4.16", {HIGH_RULE}),
    ("bundle-0.4.22-build1", set()),
    ("bundle-0.4.30", set()),
    ("bundle-0.4.22-nobuild", {HIGH_RULE}),
    ("history-0.4.21", {HIGH_RULE}),
    ("history-legacy-0.3.37", {CRITICAL_RULE, HIGH_RULE}),
    ("history-daemon-only", {INFO_RULE}),
    ("bundle-unread", {INFO_RULE}),
    ("mcp-only", {INFO_RULE}),
])
def test_each_fake_home_under_machine(home_at, home: str, expected: set[str]) -> None:
    findings = _machine(home_at(FIXTURES / home))
    assert _rules(findings) == expected
    assert len(findings) == len(expected), "one finding per rule"


def test_severities_follow_the_registry(home_at) -> None:
    findings = _machine(home_at(FIXTURES / "bundle-0.4.12"))
    assert {f.rule_id: f.severity for f in findings} == {
        CRITICAL_RULE: Severity.CRITICAL, HIGH_RULE: Severity.HIGH,
    }


def test_a_finding_names_the_file_the_version_and_the_fix(home_at) -> None:
    findings = {f.rule_id: f for f in _machine(home_at(FIXTURES / "bundle-0.4.12"))}
    critical = findings[CRITICAL_RULE]
    assert critical.file_path == BUNDLE.as_posix()
    assert critical.line_number == 9, "the line of CFBundleShortVersionString"
    assert critical.evidence == (
        "LM Studio 0.4.12+1 (CFBundleShortVersionString in ~/Applications/LM Studio.app/Contents/Info.plist). "
        "CVE-2026-133995: fixed in 0.4.16"
    )
    assert findings[HIGH_RULE].evidence.endswith("CVE-2026-119979: fixed in 0.4.22+1")


def test_a_022_with_no_build_number_is_judged_affected_and_says_so(home_at) -> None:
    (finding,) = _machine(home_at(FIXTURES / "bundle-0.4.22-nobuild"))
    assert finding.rule_id == HIGH_RULE
    assert "LM Studio 0.4.22 (" in finding.evidence
    assert finding.evidence.endswith(
        "CVE-2026-119979: fixed in 0.4.22+1; no build number of 0.4.22 was read, so it is judged affected"
    )


def test_mcp_json_alone_is_found_and_not_read(home_at) -> None:
    (finding,) = _machine(home_at(FIXTURES / "mcp-only"))
    assert finding.rule_id == INFO_RULE
    assert finding.severity == Severity.INFO
    assert finding.file_path == ".lmstudio/mcp.json"
    assert finding.evidence.startswith("LM Studio found (~/.lmstudio/mcp.json), version not read: ")
    assert "Not judged against CVE-2026-133995, CVE-2026-119979" in finding.evidence


def test_a_launch_record_says_it_may_be_older_than_the_install(home_at) -> None:
    (finding,) = _machine(home_at(FIXTURES / "history-0.4.21"))
    assert finding.file_path == HISTORY.as_posix()
    assert finding.evidence.startswith(
        "LM Studio 0.4.21+2 (recorded when LM Studio last ran, in "
        "~/.lmstudio/.internal/historical-version-info.json; a release installed since is not seen)"
    )


def test_an_older_line_has_no_fix_and_says_so(home_at) -> None:
    findings = {f.rule_id: f for f in _machine(home_at(FIXTURES / "history-legacy-0.3.37"))}
    assert findings[CRITICAL_RULE].evidence.endswith(
        "CVE-2026-133995: no fixed release on the 0.3 line; fixed in 0.4.16"
    )


@pytest.mark.parametrize("home", sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()))
def test_the_same_tree_scanned_as_a_project_stays_silent(home_at, home: str) -> None:
    """A project scan reads none of these files, even when the project is laid out as
    a home and is this user's home: without `--include-user-config` or `--machine`,
    they say nothing about the machine that scans them."""
    tree = home_at(FIXTURES / home)
    assert host_versions.scan(tree) == ([], set())
    result = run_scan(project_root=tree)
    assert not _rules(result.findings) & HOST_RULES


# ---------------------------------------------------------------------------
# Scope: --include-user-config reads the user's copy, --machine the machine's too
# ---------------------------------------------------------------------------


def test_include_user_config_reads_the_users_bundle(home_at, tmp_path: Path) -> None:
    home_at(FIXTURES / "bundle-0.4.16")
    findings, files = host_versions.scan(tmp_path, include_user_config=True)
    assert _rules(findings) == {HIGH_RULE}
    assert findings[0].file_path == (FIXTURES / "bundle-0.4.16" / BUNDLE).as_posix(), "absolute outside the root"
    assert files == {(FIXTURES / "bundle-0.4.16" / BUNDLE).as_posix()}


def test_the_machine_wide_bundle_is_read_under_machine_only(
    home_at, monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = home_at(FIXTURES / "mcp-only")
    monkeypatch.setattr(surfaces, "_SYSTEM_ROOT", FIXTURES / "system-0.4.12")
    machine = _machine(home)
    assert _rules(machine) == {CRITICAL_RULE, HIGH_RULE}
    assert machine[0].file_path == (FIXTURES / "system-0.4.12" / BUNDLE).as_posix()
    user_only, _files = host_versions.scan(home, include_user_config=True)
    assert _rules(user_only) == {INFO_RULE}, "/Applications is machine-wide: --include-user-config leaves it"


def test_every_bundle_found_is_judged(home_at, monkeypatch: pytest.MonkeyPatch) -> None:
    home_at(FIXTURES / "bundle-0.4.30")
    monkeypatch.setattr(surfaces, "_SYSTEM_ROOT", FIXTURES / "system-0.4.12")
    findings = _machine(Path.home())
    assert _rules(findings) == {CRITICAL_RULE, HIGH_RULE}
    assert {f.file_path for f in findings} == {(FIXTURES / "system-0.4.12" / BUNDLE).as_posix()}


def test_a_bundle_version_wins_over_the_launch_record(home_at, tmp_path: Path) -> None:
    home = home_at(tmp_path)
    _write(home / BUNDLE, _plist("0.4.30+2"))
    _write(home / HISTORY, _history({"targetHistories": [
        {"target": "lmstudio", "lastRecordedAppVersion": "0.4.12", "lastRecordedAppBuildVersion": "1"}]}))
    assert _machine(home) == []


def test_the_launch_record_is_read_when_the_bundle_is_not(home_at, tmp_path: Path) -> None:
    home = home_at(tmp_path)
    _write(home / BUNDLE, b"not a plist")
    _write(home / HISTORY, _history({"targetHistories": [
        {"target": "lmstudio", "lastRecordedAppVersion": "0.4.16", "lastRecordedAppBuildVersion": "3"}]}))
    findings = _machine(home)
    assert _rules(findings) == {HIGH_RULE}
    assert findings[0].file_path == HISTORY.as_posix()


def test_the_engine_runs_it_under_machine_with_absolute_paths(home_at) -> None:
    home = home_at(FIXTURES / "bundle-0.4.12")
    result = run_scan(project_root=Path("unused"), scope="machine")
    host = [f for f in result.findings if f.rule_id in HOST_RULES]
    assert {f.rule_id for f in host} == {CRITICAL_RULE, HIGH_RULE}
    assert {f.file_path for f in host} == {(home / BUNDLE).as_posix()}
    assert result.rules_evaluated >= 3


def test_the_cli_machine_scan_fails_on_the_critical(home_at) -> None:
    from click.testing import CliRunner

    from agent_audit_kit.cli import cli

    home_at(FIXTURES / "bundle-0.4.12")
    result = CliRunner().invoke(cli, ["scan", "--machine", "--format", "json", "--rules", CRITICAL_RULE])
    assert result.exit_code == 1, result.output
    assert CRITICAL_RULE in result.output


# ---------------------------------------------------------------------------
# What is read, and what is not (the rules' limitations)
# ---------------------------------------------------------------------------


def test_a_binary_plist_is_read(home_at, tmp_path: Path) -> None:
    home = home_at(tmp_path)
    _write(home / BUNDLE, plistlib.dumps({"CFBundleShortVersionString": "0.4.16+1"}, fmt=plistlib.FMT_BINARY))
    (finding,) = _machine(home)
    assert finding.rule_id == HIGH_RULE
    assert finding.line_number is None


@pytest.mark.parametrize(("data", "reason"), [
    (b"<plist><dict><key>CFBundleShortVersionString</key><string>0.4.12", "not a property list AAK could parse"),
    (b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY v "0.4.12+1">]><plist version="1.0"><dict>'
     b"<key>CFBundleShortVersionString</key><string>&v;</string></dict></plist>",
     "not a property list AAK could parse"),
    (_plist("0.4.12+1").replace(b"CFBundleShortVersionString", b"CFBundleVersion"),
     "has no CFBundleShortVersionString string"),
    (b'<?xml version="1.0"?><plist version="1.0"><array><string>0.4.12</string></array></plist>',
     "has no CFBundleShortVersionString string"),
    (_plist("0.4.22-beta"), 'gives CFBundleShortVersionString "0.4.22-beta", not a release number AAK reads'),
    (_plist("v0.4.12"), 'gives CFBundleShortVersionString "v0.4.12", not a release number AAK reads'),
])
def test_a_bundle_whose_version_is_not_read_is_reported_as_such(
    home_at, tmp_path: Path, data: bytes, reason: str,
) -> None:
    home = home_at(tmp_path)
    _write(home / BUNDLE, data)
    (finding,) = _machine(home)
    assert finding.rule_id == INFO_RULE
    assert reason in finding.evidence


def test_a_bundle_with_no_info_plist_is_found(home_at, tmp_path: Path) -> None:
    home = home_at(tmp_path)
    (home / BUNDLE.parent.parent).mkdir(parents=True)
    (finding,) = _machine(home)
    assert finding.rule_id == INFO_RULE
    assert finding.evidence.startswith("LM Studio found (~/Applications/LM Studio.app), version not read: ")
    assert "has no Contents/Info.plist" in finding.evidence


def test_the_line_is_the_version_keys_own(home_at, tmp_path: Path) -> None:
    home = home_at(tmp_path)
    _write(home / BUNDLE, _plist("0.4.12+1", "\t<key>CFBundleShortVersionStringLegacy</key>\n\t<string>x</string>\n"))
    assert {f.line_number for f in _machine(home)} == {6}


def test_a_long_version_string_is_quoted_short(home_at, tmp_path: Path) -> None:
    home = home_at(tmp_path)
    _write(home / BUNDLE, _plist("9" * 5_000))
    (finding,) = _machine(home)
    assert finding.rule_id == INFO_RULE
    assert '"' + "9" * 60 + '..."' in finding.evidence
    assert "9" * 61 not in finding.evidence


def test_the_cap_is_one_megabyte_to_the_byte(home_at, tmp_path: Path) -> None:
    home = home_at(tmp_path)
    body = _plist("0.4.12+1")
    at_cap = body.replace(b"<dict>", b"<dict>" + b" " * (CONFIG_MAX_BYTES - len(body)), 1)
    assert len(at_cap) == CONFIG_MAX_BYTES
    _write(home / BUNDLE, at_cap)
    assert _rules(_machine(home)) == {CRITICAL_RULE, HIGH_RULE}
    _write(home / BUNDLE, at_cap.replace(b"<dict>", b"<dict> ", 1))
    (finding,) = _machine(home)
    assert finding.rule_id == INFO_RULE
    assert "was not read (larger than 1,000,000 bytes)" in finding.evidence


def test_a_long_integer_is_refused_before_it_is_parsed(home_at, tmp_path: Path) -> None:
    home = home_at(tmp_path)
    plist = _write(home / BUNDLE, _plist("0.4.12+1", "\t<key>n</key>\n\t<integer>" + "9" * 65 + "</integer>\n"))
    with collecting_refusals() as refused:
        (finding,) = _machine(home)
    assert finding.rule_id == INFO_RULE
    assert refused == {str(plist): "an <integer> longer than 64 characters"}
    _write(home / BUNDLE, _plist("0.4.12+1", "\t<key>n</key>\n\t<integer>" + "9" * 64 + "</integer>\n"))
    assert _rules(_machine(home)) == {CRITICAL_RULE, HIGH_RULE}


def _nested_binary_plist(depth: int) -> bytes:
    """A binary plist of `depth` arrays, each holding the next: plistlib reads it recursively."""
    objects = [b"\xa1" + struct.pack(">H", i + 1) for i in range(depth)] + [b"\x08"]
    offsets, body = [], b"bplist00"
    for obj in objects:
        offsets.append(len(body))
        body += obj
    table = len(body)
    body += b"".join(struct.pack(">I", o) for o in offsets)
    return body + b"\x00" * 6 + struct.pack(">BBQQQ", 4, 2, len(objects), 0, table)


def test_a_plist_nested_too_deep_is_refused(home_at, tmp_path: Path) -> None:
    home = home_at(tmp_path)
    plist = _write(home / BUNDLE, _nested_binary_plist(20_000))
    with collecting_refusals() as refused:
        (finding,) = _machine(home)
    assert finding.rule_id == INFO_RULE
    assert "nested too deep" in finding.evidence
    assert set(refused) == {str(plist)}


@pytest.mark.parametrize(("doc", "shown"), [
    ({"targetHistories": [{"target": "lmstudio", "lastRecordedAppVersion": "0.4.21", "lastRecordedAppBuildVersion": 2}]},
     "0.4.21+2"),
    ({"targetHistories": [{"target": "lmstudio", "lastRecordedAppVersion": "0.4.21+2"}]}, "0.4.21+2"),
    ({"targetHistories": [{"target": "lmstudio", "lastRecordedAppVersion": "0.4.21-2",
                           "lastRecordedAppBuildVersion": "9"}]}, "0.4.21-2"),
    ({"targetHistories": [{"target": "daemon", "lastRecordedAppVersion": "0.4.30"}],
      "lastRecorderdAppVersion": "0.4.21", "lastRecordedAppBuildVersion": "2"}, "0.4.21+2"),
    ({"targetHistories": [{"target": "lmstudio", "lastRecordedAppVersion": "0.4.21", "lastRecordedAppBuildVersion": "2"}],
      "lastRecorderdAppVersion": "0.4.30", "lastRecordedAppBuildVersion": "1"}, "0.4.21+2"),
])
def test_the_launch_record_shapes(home_at, tmp_path: Path, doc: object, shown: str) -> None:
    home = home_at(tmp_path)
    _write(home / HISTORY, _history(doc))
    (finding,) = _machine(home)
    assert finding.rule_id == HIGH_RULE
    assert finding.evidence.startswith(f"LM Studio {shown} (recorded when")


def test_a_launch_record_with_a_byte_order_mark_is_read(home_at, tmp_path: Path) -> None:
    home = home_at(tmp_path)
    _write(home / HISTORY, b"\xef\xbb\xbf" + _history({"lastRecorderdAppVersion": "0.4.21", "lastRecordedAppBuildVersion": "2"}))
    assert _rules(_machine(home)) == {HIGH_RULE}


@pytest.mark.parametrize(("data", "reason"), [
    (b"{", "was not read (not JSON AAK could parse)"),
    (b"[]", "records no lmstudio version"),
    (_history({"targetHistories": [{"target": "lmstudio", "lastRecordedAppVersion": 4}]}), "records no lmstudio version"),
    (_history({"targetHistories": [{"target": "lmstudio", "lastRecordedAppVersion": "0.4.x",
                                    "lastRecordedAppBuildVersion": "2"}]}), 'records "0.4.x+2", not a release number'),
    (_history({"targetHistories": [{"target": "lmstudio", "lastRecordedAppVersion": "0.4.21",
                                    "lastRecordedAppBuildVersion": "two"}]}), None),
    (_history({"targetHistories": [{"target": "lmstudio", "lastRecordedAppVersion": "0.4.21",
                                    "lastRecordedAppBuildVersion": True}]}), None),
    (_history({"targetHistories": [{"target": "lmstudio", "lastRecordedAppVersion": "0.4.21",
                                    "lastRecordedAppBuildVersion": "1" * 10}]}), None),
])
def test_a_launch_record_not_read(home_at, tmp_path: Path, data: bytes, reason: str | None) -> None:
    home = home_at(tmp_path)
    _write(home / HISTORY, data)
    (finding,) = _machine(home)
    if reason is None:
        # A build number that is no number is left off: 0.4.21 is below 0.4.22 whatever its build.
        assert finding.rule_id == HIGH_RULE
        assert finding.evidence.startswith("LM Studio 0.4.21 (")
        return
    assert finding.rule_id == INFO_RULE
    assert reason in finding.evidence


def test_what_the_reader_does_not_follow(home_at, tmp_path: Path) -> None:
    """A bundle outside the two Applications folders, an AppImage, a home moved through
    `~/.lmstudio-home-pointer` and `app-install-location.json` are not read."""
    home = home_at(tmp_path)
    _write(home / "Downloads" / "LM Studio.app" / "Contents" / "Info.plist", _plist("0.4.12+1"))
    _write(home / "Applications" / "LM-Studio-0.4.12-1-x64.AppImage", b"\x7fELF")
    _write(home / ".lmstudio-home-pointer", str(home / "moved").encode())
    _write(home / "moved" / "mcp.json", b'{"mcpServers": {}}')
    _write(home / "moved" / HISTORY.relative_to(".lmstudio"),
           _history({"lastRecorderdAppVersion": "0.4.12", "lastRecordedAppBuildVersion": "1"}))
    assert _machine(home) == []
    _write(home / ".lmstudio" / ".internal" / "app-install-location.json",
           json.dumps({"path": str(home / "Downloads" / "LM Studio.app")}).encode())
    assert _machine(home) == [], "the install location is not followed, and is no sign of an install alone"


def test_a_home_with_no_lm_studio_is_silent(home_at, tmp_path: Path) -> None:
    assert _machine(home_at(tmp_path)) == []


# ---------------------------------------------------------------------------
# The judgement and the data file
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("version", "expected"), [
    ("0.3.17", {"CVE-2026-133995", "CVE-2026-119979"}),
    ("0.4.12+1", {"CVE-2026-133995", "CVE-2026-119979"}),
    ("0.4.15+9", {"CVE-2026-133995", "CVE-2026-119979"}),
    ("0.4.16", {"CVE-2026-119979"}),
    ("0.4.16+1", {"CVE-2026-119979"}),
    ("0.4.21-2", {"CVE-2026-119979"}),
    ("0.4.22+0", {"CVE-2026-119979"}),
    ("0.4.22", {"CVE-2026-119979"}),
    ("0.4.22+1", set()),
    ("0.4.22-1", set()),
    ("0.4.22+2", set()),
    ("0.4.30+2", set()),
    ("0.5.0", set()),
    ("1.0.0", set()),
])
def test_judge(version: str, expected: set[str]) -> None:
    parsed = host_versions.parse_version(version)
    assert parsed is not None
    got = {a.id for a in host_versions.load_advisories() if host_versions.judge(a, *parsed)}
    assert got == expected


@pytest.mark.parametrize("text", ["0.4", "0.4.12.1", "v0.4.12", "0.4.12+", "0.4.12+b1", "0.4.12 ", "1234567890.0.0"])
def test_shapes_not_read(text: str) -> None:
    assert host_versions.parse_version(text) is None


def test_a_row_for_another_host_or_rule_is_not_loaded(tmp_path: Path) -> None:
    row = {"id": "CVE-0000-0001", "subject": "lm-studio", "rule": host_versions.ADVISORY_RULES[0],
           "fixed_by_line": {"0.4": "0.4.16"}, "unfixed_lines_affected": True}
    data = _write(tmp_path / "rows.json", json.dumps({"advisories": [
        row, {**row, "subject": "other-host"}, {**row, "rule": "AAK-MCP-001"}]}).encode())
    assert [a.rule for a in host_versions.load_advisories(data)] == [host_versions.ADVISORY_RULES[0]]


def test_every_advisory_row_names_a_registered_rule_at_its_severity() -> None:
    raw = json.loads((Path(host_versions.__file__).parent.parent / "data" / "host_advisories.json").read_text("utf-8"))
    rows = raw["advisories"]
    assert sorted(row["rule"] for row in rows) == sorted(host_versions.ADVISORY_RULES)
    for row in rows:
        rule = RULES[row["rule"]]
        assert rule.severity.name == row["severity"], row["id"]
        assert rule.cve_references == [row["id"]], row["id"]
        assert row["subject"] == host_versions.SUBJECT
        assert row["read_at"] and row["url"].startswith("https://")
    assert [a.rule for a in host_versions.load_advisories()] == [row["rule"] for row in rows]


@pytest.mark.parametrize(("cve", "fixed", "score"), [
    ("CVE-2026-133995", "0.4.16", "CVSS 3.0 9.8"),
    ("CVE-2026-119979", "0.4.22+1", "CVSS 3.1 8.8"),
])
def test_each_row_states_what_nvds_record_states(cve: str, fixed: str, score: str) -> None:
    """NVD's records, read from its API on 2026-12-11 and saved unedited under
    tests/fixtures/nvd_cna: the score and severity, and the fixed release where
    the record names one (ZDI's record leaves it to the advisory)."""
    record = json.loads((Path(__file__).parent / "fixtures" / "nvd_cna" / f"{cve}.json").read_text("utf-8"))
    nvd = record["vulnerabilities"][0]["cve"]
    metrics = [m for rows in nvd["metrics"].values() for m in rows if "cvssData" in m]
    stated = {f"CVSS {m['cvssData']['version']} {m['cvssData']['baseScore']}" for m in metrics}
    severities = {m["cvssData"].get("baseSeverity") for m in metrics} - {None}
    rows = {row["id"]: row for row in json.loads(
        (Path(host_versions.__file__).parent.parent / "data" / "host_advisories.json").read_text("utf-8"))["advisories"]}
    assert score in stated and score in rows[cve]["cvss"]
    assert severities == {rows[cve]["severity"]}
    assert list(rows[cve]["fixed_by_line"].values()) == [fixed]
    if cve == "CVE-2026-119979":
        assert nvd["descriptions"][0]["value"].startswith(f"LM Studio before {fixed} ")
    assert nvd["id"] in RULES[rows[cve]["rule"]].title


def test_the_watcher_files_neither_record_again() -> None:
    """The ledger names both, so `cve_watcher` (which dedups on every id the ledger
    holds) files no issue for either."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("_watcher", Path(__file__).parent.parent / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    watcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(watcher)
    watcher.CHANGELOG_PATH = Path(__file__).parent.parent / "CHANGELOG.cves.md"
    assert {"CVE-2026-133995", "CVE-2026-119979"} <= watcher._already_tracked()


def test_the_info_rule_names_the_advisory_rules_it_could_not_judge() -> None:
    """By their family: a CVE id in the rule's text would ask rule lint for a
    `cve_references` entry, which would count the INFO rule as covering records it
    never judges. The finding names each record (test_mcp_json_alone_is_found_and_not_read)."""
    assert "`AAK-LMSTUDIO-CVE-*`" in RULES[INFO_RULE].description
    assert not RULES[INFO_RULE].cve_references
    for advisory in host_versions.load_advisories():
        assert advisory.rule.startswith("AAK-LMSTUDIO-CVE-")


_SECTION = re.compile(r"\n## 2026-12-11 \((?:unreleased|v\d+\.\d+\.\d+)\): LM Studio's two records")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def test_the_ledger_section_rows_are_these_two_records() -> None:
    """One row each, under the issue label the watcher and the latency page read."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _SECTION.search(text)
    assert match
    end = _DATED.search(text, match.end())
    rows = [line for line in text[match.start():end.start() if end else len(text)].splitlines()
            if line.startswith("| CVE-")]
    expected = [("CVE-2026-133995", CRITICAL_RULE, "not filed"), ("CVE-2026-119979", HIGH_RULE, "#1154")]
    assert len(rows) == len(expected)
    for row, (cve, rule, issue) in zip(rows, expected):
        assert row.startswith(f"| {cve} | ") and f"`{rule}`" in row and row.rstrip().endswith(f"| {issue} |")


def test_the_ledger_section_sits_at_the_top() -> None:
    """Any section above it is dated 2026-12-11 or later."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _SECTION.search(text)
    assert match
    assert all(m.group(1) >= "2026-12-11" for m in _DATED.finditer(text) if m.start() < match.start())
    first_older = next(m for m in _DATED.finditer(text) if m.group(1) < "2026-12-11")
    assert match.start() < first_older.start()

"""`auditor-index.md` in an evidence bundle: the bundle sorted by the five records an auditor asks for.

NSA's MCP guidance, the Five Eyes agentic AI guidance and CERT-In's AI security
auditing guidelines ask for the same five records. These tests hold the index to
what the order asked of it: it is in every bundle and listed in the manifest, two
bundles of one tree under one SOURCE_DATE_EPOCH carry the same bytes, it covers
all five records, it says for each what no file can show and which run-time layer
holds the rest, and its counts are the scan's. The manifest's `auditorIndex` is an
added key within evidence-v1, so a manifest without it still validates.
"""

from __future__ import annotations

import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from _sigstore_fake import install
from click.testing import CliRunner

from agent_audit_kit import malicious_feed
from agent_audit_kit.cli import cli
from agent_audit_kit.models import ScanResult
from agent_audit_kit.output import auditor_index
from agent_audit_kit.rules import tiers
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners._helpers import make_finding

REPO = Path(__file__).resolve().parent.parent
EPOCH = "1765000000"

_MCP = {"mcpServers": {
    "search": {"command": "npx", "args": ["-y", "@acme/search"]},
    "files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/"]},
}}
_SETTINGS = {"permissions": {"allow": ["Bash"]}, "defaultMode": "bypassPermissions"}

_HEADINGS = (
    "## 1. Inventory of agents, tools and servers",
    "## 2. Least-privilege evidence",
    "## 3. Human-approval gates",
    "## 4. Per-tool-call logs",
    "## 5. Change control",
)
_KEYS = ("inventory", "least-privilege", "approval-gates", "tool-call-logs", "change-control")


@pytest.fixture(autouse=True)
def _pinned_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", EPOCH)
    monkeypatch.setattr(malicious_feed, "_utc_now", lambda: datetime(2026, 12, 7, tzinfo=timezone.utc))


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    """Findings under three of the five records: an unpinned launch, a filesystem-root grant, bypass mode."""
    root = tmp_path / "proj"
    (root / ".claude").mkdir(parents=True)
    (root / ".mcp.json").write_text(json.dumps(_MCP), encoding="utf-8")
    (root / ".claude" / "settings.json").write_text(json.dumps(_SETTINGS), encoding="utf-8")
    return root


def _create(*args: str) -> Any:
    return CliRunner().invoke(cli, ["evidence", "create", *args])


def _members(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {info.filename: archive.read(info) for info in archive.infolist()}


def _bundle(project: Path, out: Path, *extra: str) -> dict[str, bytes]:
    result = _create(str(project), "-o", str(out), *extra)
    assert result.exit_code == 0, result.output
    return _members(out)


def _sections(index: str) -> dict[str, str]:
    """Each record's section of the page, by heading."""
    starts = [index.index(heading) for heading in _HEADINGS] + [index.index("## Checking this bundle")]
    return {heading: index[starts[i]:starts[i + 1]] for i, heading in enumerate(_HEADINGS)}


# ---- in the bundle, and byte-deterministic -------------------------------------------------


def test_every_bundle_files_the_index_and_lists_it_in_the_manifest(project: Path, tmp_path: Path) -> None:
    members = _bundle(project, tmp_path / "evidence.zip")
    assert auditor_index.INDEX_NAME == "auditor-index.md"
    manifest = json.loads(members["manifest.json"])
    listed = {row["path"] for row in manifest["files"]}
    assert "auditor-index.md" in listed
    assert manifest["auditorIndex"]["path"] == "auditor-index.md"
    assert set(manifest["auditorIndex"]["artefacts"]) == set(_KEYS)
    assert "auditor-index.md" in members["README.txt"].decode()


def test_two_bundles_of_one_tree_carry_the_same_index_and_the_same_bytes(project: Path, tmp_path: Path) -> None:
    first = (tmp_path / "a.zip", tmp_path / "b.zip")
    one, two = (_bundle(project, path) for path in first)
    assert one["auditor-index.md"] == two["auditor-index.md"]
    assert first[0].read_bytes() == first[1].read_bytes()


def test_the_index_holds_no_time_and_no_path(project: Path, tmp_path: Path) -> None:
    """Nothing in the page moves with the clock or the directory, so SOURCE_DATE_EPOCH is enough."""
    index = _bundle(project, tmp_path / "evidence.zip")["auditor-index.md"].decode()
    assert str(tmp_path) not in index and str(tmp_path.resolve()) not in index
    assert "2025-12-06" not in index and "2026-12-07" not in index


# ---- the five records, and what no file can show -------------------------------------------


def test_the_index_covers_the_five_records_in_order(project: Path, tmp_path: Path) -> None:
    index = _bundle(project, tmp_path / "evidence.zip")["auditor-index.md"].decode()
    positions = [index.index(heading) for heading in _HEADINGS]
    assert positions == sorted(positions)
    assert [a.key for a in auditor_index.ARTEFACTS] == list(_KEYS)
    for heading, section in _sections(index).items():
        for part in ("Asked for by:", "NSA MCP CSI", "Five Eyes", "CERT-In s.", "Rules that read it:",
                     "Findings in this scan from those rules:", "What no file here can show:",
                     "Held at run time by:"):
            assert part in section, (heading, part)


def test_the_index_says_what_a_scan_cannot_evidence(project: Path, tmp_path: Path) -> None:
    """The order's own two: that a log was written, and that an approval was given, at run time."""
    index = _bundle(project, tmp_path / "evidence.zip")["auditor-index.md"].decode()
    sections = _sections(index)
    assert "That any tool call was logged" in sections["## 4. Per-tool-call logs"]
    assert "That a person approved, or refused, any action at run time." in sections["## 3. Human-approval gates"]
    assert "operating effectiveness" in sections["## 2. Least-privilege evidence"]
    assert "CERT-In s.7.5" in index and "A mapping is not an audit opinion" in index
    for artefact in auditor_index.ARTEFACTS:
        assert artefact.not_evidenced and artefact.runtime, artefact.key


def test_each_record_names_the_runtime_layer_that_holds_the_rest() -> None:
    runtime = {a.key: a.runtime for a in auditor_index.ARTEFACTS}
    assert "MCP gateway" in runtime["inventory"]
    assert "policy enforcement point" in runtime["least-privilege"]
    assert "approval records" in runtime["approval-gates"]
    assert "audit log" in runtime["tool-call-logs"] and "aak proxy" in runtime["tool-call-logs"]
    assert "change-management system" in runtime["change-control"]


# ---- the counts are the scan's ---------------------------------------------------------------


def test_the_counts_are_the_scan_findings_of_each_records_rules(project: Path, tmp_path: Path) -> None:
    members = _bundle(project, tmp_path / "evidence.zip")
    findings = json.loads(members["scan.json"])["findings"]
    summary = json.loads(members["manifest.json"])["auditorIndex"]["artefacts"]
    index = members["auditor-index.md"].decode()
    for artefact in auditor_index.ARTEFACTS:
        hits = [f["ruleId"] for f in findings if f["ruleId"] in artefact.rules]
        assert summary[artefact.key]["openFindings"] == len(hits), artefact.key
        assert summary[artefact.key]["rules"] == len(artefact.rules)
    # The fixture fires a rule under three records, so no count is vacuously zero.
    assert {k for k, v in summary.items() if v["openFindings"]} >= {"least-privilege", "approval-gates",
                                                                     "change-control"}
    assert "AAK-MCP-010: 1" in index and "AAK-AGENT-TRUST-003: 1" in index


def test_a_suppressed_finding_is_counted_as_accepted_not_open() -> None:
    open_one = make_finding("AAK-TRUST-003", ".claude/settings.json", "Bash", 1)
    waived = make_finding("AAK-TRUST-004", ".claude/settings.json", "allow", 1)
    result = ScanResult(findings=[open_one], suppressed=[waived])
    page = auditor_index.render(result, {"scan.json"}, "0.0.0")
    assert "1 open (AAK-TRUST-003: 1); 1 accepted by a waiver, comment or baseline" in page
    summary = auditor_index.summary(result, {"scan.json"})["artefacts"]["least-privilege"]
    assert summary == {"files": ["scan.json"], "rules": len(auditor_index.LEAST_PRIVILEGE_RULES),
                       "assessed": True, "openFindings": 1, "suppressed": 1}


def test_every_listed_rule_is_registered_and_none_is_hidden_by_the_advisory_tier() -> None:
    """An advisory-tier rule's findings leave the scan unless `include-advisory`, so the
    index would count it as clean; none of these rules may be one."""
    for artefact in auditor_index.ARTEFACTS:
        assert set(artefact.rules) <= set(RULES), (artefact.key, set(artefact.rules) - set(RULES))
        assert not set(artefact.rules) & set(tiers.ADVISORY), artefact.key
        assert len(set(artefact.rules)) == len(artefact.rules), artefact.key


# ---- only the files this bundle holds --------------------------------------------------------


def test_files_the_bundle_does_not_hold_are_named_as_missing(project: Path, tmp_path: Path) -> None:
    change = _sections(_bundle(project, tmp_path / "evidence.zip")["auditor-index.md"].decode())["## 5. Change control"]
    assert "no pin file in the project" in change
    assert "not signed" in change
    assert CliRunner().invoke(cli, ["pin", str(project)]).exit_code == 0
    pinned = _sections(_bundle(project, tmp_path / "pinned.zip")["auditor-index.md"].decode())["## 5. Change control"]
    assert "pins/tool-pins.json, pins/verify.json: the tool definitions pinned at approval" in pinned


def test_a_signed_bundle_lists_its_signature(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    install(monkeypatch).token = "ci-token"
    members = _bundle(project, tmp_path / "signed.zip", "--sign")
    assert "manifest.json.sigstore.json: the Sigstore signature over manifest.json" in members[
        "auditor-index.md"].decode()
    files = json.loads(members["manifest.json"])["auditorIndex"]["artefacts"]["change-control"]["files"]
    assert "manifest.json.sigstore.json" in files


def test_the_inventory_says_whether_an_approved_list_existed() -> None:
    bare = auditor_index.render(ScanResult(), {"scan.json"}, "0.0.0")
    assert "the scan ran under no org policy" in bare
    policy = {"name": "acme-baseline", "source": "policy.yml", "sha256": "ab" * 32, "clamps": "0", "overrides": "0"}
    named = auditor_index.render(ScanResult(policy=policy), {"scan.json"}, "0.0.0")
    assert "the org policy `acme-baseline` (sha256 abababababab...)" in named
    assert "policy.yml" not in named


# ---- the manifest's schema grows, it does not change ------------------------------------------


def test_the_manifest_validates_with_and_without_the_new_key(project: Path, tmp_path: Path) -> None:
    """`auditorIndex` is added within evidence-v1: a bundle made before it still validates."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((REPO / "schema" / "evidence-v1.schema.json").read_text(encoding="utf-8"))
    manifest = json.loads(_bundle(project, tmp_path / "evidence.zip")["manifest.json"])
    validator = jsonschema.Draft202012Validator(schema)
    validator.validate(manifest)
    older = {k: v for k, v in manifest.items() if k != "auditorIndex"}
    older["files"] = [row for row in older["files"] if row["path"] != "auditor-index.md"]
    validator.validate(older)
    assert "auditorIndex" not in schema["required"]
    assert manifest["schemaVersion"] == "evidence-v1"


# ---- the auditors' page keeps up with the index and the framework table -----------------------


def test_the_auditors_page_names_every_record_and_every_framework() -> None:
    from agent_audit_kit.output.frameworks import FRAMEWORKS

    page = (REPO / "docs" / "for" / "auditors.md").read_text(encoding="utf-8")
    for artefact in auditor_index.ARTEFACTS:
        assert f"| {artefact.title} |" in page, artefact.title
    for key in FRAMEWORKS:
        assert f"`{key}`" in page, key
    assert "auditor-index.md" in page and "aak evidence verify" in page
    assert "derived" in page and "s.7.5" in page

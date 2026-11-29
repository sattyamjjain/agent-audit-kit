"""2026-11-29 intake: six agent records of 26 to 28 Nov 2026.

CVE-2026-136638 (Pydantic AI Harness's browser egress policy, #1293), CVE-2026-137953 (the
DeepResearch app inside `pydantic-deep`) and CVE-2026-137681 (DB-GPT's `dbgpt-app`) are PyPI
pins; CVE-2026-137469 (SiYuan's AI agent chat panel) is an image pin on `b3log/siyuan`.
CVE-2026-137681 and CVE-2026-138077 (AgentDock) name their projects by CPE alone, so each gets a
reviewed launch row for AAK-KNOWN-VULN-002 that matches the tagged images. CVE-2026-138034
(bigcommerce-api-mcp) gets no launch row: nothing a project can write both starts it and names
it in a form a row reads. Ranges were read in the wheels, at the release tags and in the image
tags; NVD's records are saved unedited under tests/fixtures/nvd_cna as the API returned them,
and `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07

HARNESS_PIN = "AAK-PYDANTICAI-HARNESS-CVE-2026-136638-001"
HARNESS_ANSI_PIN = "AAK-PYDANTICAI-HARNESS-CVE-2026-133161-001"
SIYUAN_PIN = "AAK-SIYUAN-CVE-2026-137469-001"
SIYUAN_OTHER_PINS = {"AAK-MCP-SIYUAN-CVE-2026-116168-001", "AAK-MCP-SIYUAN-CVE-2026-123492-001",
                     "AAK-MCP-SIYUAN-CVE-2026-126393-001"}
DEEP_PIN = "AAK-PYDANTICDEEP-CVE-2026-137953-001"
DBGPT_PIN = "AAK-DBGPT-CVE-2026-137681-001"
KNOWN, KNOWN_LAUNCH = "AAK-KNOWN-VULN-001", "AAK-KNOWN-VULN-002"
HARNESS, SIYUAN, DEEP, DBGPT, AGENTDOCK, BIGCOMMERCE = (
    "CVE-2026-136638", "CVE-2026-137469", "CVE-2026-137953", "CVE-2026-137681", "CVE-2026-138077",
    "CVE-2026-138034")

HERE = Path(__file__).parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = HERE.parent / "CHANGELOG.cves.md"

PIN_RULES: dict[str, tuple[str, Severity, str, list[str]]] = {
    HARNESS_PIN: (HARNESS, Severity.MEDIUM, "cve-2026-136638-pydantic-ai-harness", ["ASI02", "ASI04"]),
    SIYUAN_PIN: (SIYUAN, Severity.HIGH, "cve-2026-137469-siyuan", ["ASI05", "ASI04"]),
    DEEP_PIN: (DEEP, Severity.HIGH, "cve-2026-137953-pydantic-deep", ["ASI03", "ASI04"]),
    DBGPT_PIN: (DBGPT, Severity.MEDIUM, "cve-2026-137681-dbgpt", ["ASI03", "ASI04"]),
}


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _pin_ids(root: Path) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]]


def _image_ids(root: Path) -> set[str]:
    return {f.rule_id for f in container_image_pins.scan(root)[0]}


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _mcp(root: Path, server: dict[str, Any]) -> Path:
    return _write(root, ".mcp.json", json.dumps({"mcpServers": {"s": server}}, indent=2))


def _compose(root: Path, image: str) -> Path:
    return _write(root, "compose.yaml", f"services:\n  s:\n    image: {image}\n")


def _cache(nvd: list[dict[str, Any]], launch: list[dict[str, Any]]) -> None:
    path = advisory_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"generated_at": "t", "source": "test", "entries": [], "nvd": nvd,
                                "launch": launch}), encoding="utf-8")


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "opening"), [
    (HARNESS, "Pydantic AI Harness's PlaywrightBrowser applies an egress policy to the requests a page makes"),
    (SIYUAN, "SiYuan 3.7.0 before 3.8.11 contains a DOM-based cross-site scripting vulnerability in the AI agent"),
    (DEEP, "Pydantic Deep 0.2.18 before 0.4.0 contains a missing authentication vulnerability in the bundled"),
    (DBGPT, "A vulnerability was found in eosphoros-ai DB-GPT up to 0.8.2."),
    (AGENTDOCK, "A security flaw has been discovered in uvwt agentdock up to 1.1.1."),
    (BIGCOMMERCE, "bigcommerce-api-mcp before 1.0.1 contains a missing authentication vulnerability"),
])
def test_each_saved_nvd_record_is_the_one_read(cve: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve
    (text,) = [d["value"] for d in record["descriptions"] if d["lang"] == "en"]
    assert text.startswith(opening)


@pytest.mark.parametrize(("cve", "names"), [
    (HARNESS, {"collectionURL": "https://pypi.org", "packageName": "pydantic-ai-harness"}),
    (SIYUAN, {"packageURL": "pkg:npm/siyuan"}),
    (DEEP, {"packageURL": "pkg:pypi/pydantic-deep"}),
    (DBGPT, {"cpes": ["cpe:2.3:a:eosphoros-ai:db-gpt:*:*:*:*:*:*:*:*"]}),
    (AGENTDOCK, {"cpes": ["cpe:2.3:a:uvwt:agentdock:*:*:*:*:*:*:*:*"]}),
    (BIGCOMMERCE, {"packageURL": "pkg:github/isaacgounton/bigcommerce-api-mcp"}),
])
def test_how_each_record_names_its_software(cve: str, names: dict[str, Any]) -> None:
    (block,) = _nvd(cve)["cve"]["affected"]
    (data,) = block["affectedData"]
    assert {key: data[key] for key in names} == names


def test_the_cpe_records_list_releases_and_name_no_fix() -> None:
    """VulDB lists DB-GPT 0.8.0 to 0.8.2 (0.8.3 unaffected) and AgentDock 1.1.0 and 1.1.1,
    with no fixed release for AgentDock."""
    def listed(cve: str) -> list[tuple[str, str]]:
        (block,) = _nvd(cve)["cve"]["affected"]
        (data,) = block["affectedData"]
        return [(v["version"], v["status"]) for v in data["versions"]]
    assert listed(DBGPT) == [("0.8.0", "affected"), ("0.8.1", "affected"), ("0.8.2", "affected"),
                             ("0.8.3", "unaffected")]
    assert listed(AGENTDOCK) == [("1.1.0", "affected"), ("1.1.1", "affected")]


# ---- the rules and their fixtures -----------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(PIN_RULES))
def test_rule_metadata(rule_id: str) -> None:
    cve, severity, _fixture, agentic = PIN_RULES[rule_id]
    rule = RULES[rule_id]
    assert rule.cve_references == [cve]
    assert rule.severity is severity
    assert rule.owasp_mcp_references == []  # none of the four flaws is on an MCP surface
    assert rule.owasp_agentic_references == agentic
    assert rule.adversa_references == ["ADV-SUPPLY-04"]
    assert "STA-08" in rule.aicm_references


@pytest.mark.parametrize("rule_id", sorted(PIN_RULES))
def test_fixture_pair(rule_id: str) -> None:
    _cve, _severity, fixture, _agentic = PIN_RULES[rule_id]
    vulnerable = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == rule_id]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert rule_id not in {f.rule_id for f in run_scan(CVES / fixture / "negative").findings}


def test_the_pin_rows() -> None:
    rows = {p.rule_id: p for p in mcp_cve_pins_2026_07._PINS if p.rule_id in (HARNESS_PIN, DEEP_PIN, DBGPT_PIN)}
    assert {rid: (p.names, p.floor, p.introduced, p.requires_version, p.ecosystem) for rid, p in rows.items()} == {
        HARNESS_PIN: (("pydantic-ai-harness",), (0, 74, 0), (0, 24, 0), True, "py"),
        DEEP_PIN: (("pydantic-deep",), (0, 4, 0), (0, 2, 18), True, "py"),
        DBGPT_PIN: (("dbgpt-app",), (0, 8, 3), None, False, "py"),
    }


# ---- Pydantic AI Harness, CVE-2026-136638 (#1293) -------------------------------------------


@pytest.mark.parametrize(("line", "ids"), [
    ("pydantic-ai-harness==0.23.0", [HARNESS_ANSI_PIN]),                # no playwright capability yet
    ("pydantic-ai-harness==0.24.0", [HARNESS_ANSI_PIN, HARNESS_PIN]),   # the capability arrives
    ("pydantic-ai-harness==0.69.0", [HARNESS_ANSI_PIN, HARNESS_PIN]),
    ("pydantic-ai-harness==0.70.0", [HARNESS_PIN]),                     # the other flaw's fix
    ("pydantic-ai-harness[playwright]==0.73.0", [HARNESS_PIN]),         # the last affected release
    ("pydantic-ai-harness==0.74.0", []),
    ("pydantic-ai-harness==0.77.0", []),                                # `latest` on 2026-11-29
    ("pydantic-ai-harness>=0.70", [HARNESS_PIN]),                       # a range that admits 0.73.0
    ("pydantic-ai-harness", []),                                        # `latest` is fixed
    ("pydantic_ai_harness==0.73.0", [HARNESS_PIN]),                     # PEP 503 name
])
def test_harness_requirements(tmp_path: Path, line: str, ids: list[str]) -> None:
    found = _pin_ids(_write(tmp_path, "requirements.txt", line + "\n"))
    assert sorted(i for i in found if i in (HARNESS_PIN, HARNESS_ANSI_PIN)) == ids


def test_harness_npm_manifest_is_not_judged(tmp_path: Path) -> None:
    """Not on npm; the pin is PyPI's."""
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"pydantic-ai-harness": "0.73.0"}}))
    assert HARNESS_PIN not in _pin_ids(root)


def test_harness_lockfile_entry_is_judged(tmp_path: Path) -> None:
    _write(tmp_path, "uv.lock", 'version = 1\n\n[[package]]\nname = "pydantic-ai-harness"\nversion = "0.73.0"\n'
           'source = { registry = "https://pypi.org/simple" }\n')
    assert HARNESS_PIN in _pin_ids(tmp_path)


# ---- Pydantic Deep, CVE-2026-137953 ---------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("pydantic-deep==0.2.17", False),        # the wheel does not ship DeepResearch yet
    ("pydantic-deep==0.2.18", True),         # the first wheel that does
    ("pydantic-deep==0.3.50", True),         # the last release before the fix
    ("pydantic-deep[web]==0.3.50", True),
    ("pydantic-deep==0.4.0", False),
    ("pydantic-deep==0.4.2", False),         # `latest` on 2026-11-29
    ("pydantic-deep>=0.3,<0.4", True),
    ("pydantic-deep", False),                # `latest` is fixed
    ("pydantic_deep==0.3.50", True),
])
def test_pydantic_deep_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (DEEP_PIN in _pin_ids(_write(tmp_path, "requirements.txt", line + "\n"))) is fires


def test_deepresearchs_own_manifest_states_no_version(tmp_path: Path) -> None:
    """apps/deepresearch/pyproject.toml takes `pydantic-deep[web]` from the checkout by path."""
    root = _write(tmp_path, "pyproject.toml",
                  '[project]\nname = "deepresearch"\nversion = "0.1.0"\ndependencies = ["pydantic-deep[web]"]\n\n'
                  '[tool.uv.sources]\npydantic-deep = { path = "..", editable = true }\n')
    assert DEEP_PIN not in _pin_ids(root)


def test_pydantic_deep_npm_manifest_is_not_judged(tmp_path: Path) -> None:
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"pydantic-deep": "0.3.50"}}))
    assert DEEP_PIN not in _pin_ids(root)


def test_pydantic_deep_lockfile_entry_is_judged(tmp_path: Path) -> None:
    _write(tmp_path, "uv.lock", 'version = 1\n\n[[package]]\nname = "pydantic-deep"\nversion = "0.3.50"\n'
           'source = { registry = "https://pypi.org/simple" }\n')
    assert DEEP_PIN in _pin_ids(tmp_path)


# ---- DB-GPT, CVE-2026-137681 ----------------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("dbgpt-app==0.8.0rc1", True),           # the first release on PyPI
    ("dbgpt-app==0.8.0", True),
    ("dbgpt-app==0.8.2", True),              # PyPI's newest on 2026-11-29
    ("dbgpt-app==0.8.3", False),             # the fix, a GitHub tag and an image only
    ("dbgpt-app", True),                     # resolves to 0.8.2, so no version is needed
    ("dbgpt-app>=0.8.2", True),
    ("dbgpt_app==0.8.1", True),
    ("dbgpt==0.8.2", False),                 # the core library, which holds no dbgpt_app
])
def test_dbgpt_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (DBGPT_PIN in _pin_ids(_write(tmp_path, "requirements.txt", line + "\n"))) is fires


def test_dbgpt_npm_manifest_is_not_judged(tmp_path: Path) -> None:
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"dbgpt-app": "0.8.2"}}))
    assert DBGPT_PIN not in _pin_ids(root)


def test_dbgpt_unversioned_evidence_says_no_version_was_read(tmp_path: Path) -> None:
    (finding,) = [f for f in mcp_cve_pins_2026_07.scan(_write(tmp_path, "requirements.txt", "dbgpt-app\n"))[0]
                  if f.rule_id == DBGPT_PIN]
    assert "states no version AAK can read" in finding.evidence and "PyPI had no 0.8.3" in finding.evidence


# ---- SiYuan, CVE-2026-137469 ----------------------------------------------------------------


def test_the_siyuan_row() -> None:
    rows = [p for p in container_image_pins._PINS if p.rule_id == SIYUAN_PIN]
    assert [(p.image, p.introduced, p.floor, p.cves, p.floating_affected) for p in rows] == [
        ("b3log/siyuan", (3, 7, 0), (3, 8, 11), (SIYUAN,), False)]


@pytest.mark.parametrize(("tag", "fires"), [
    ("v3.6.5", False),           # no agent panel
    ("v3.7.0-rc.1", True),       # AgentChat.ts ships; reads as 3.7.0
    ("v3.7.0", True),
    ("v3.8.10-rc.5", True),
    ("v3.8.10", True),           # the last affected release
    ("v3.8.11-alpha.1", False),  # pushed before 916824d3, but reads as 3.8.11
    ("v3.8.11-alpha.2", False),  # the first tag with the fix
    ("v3.8.11", False),
    ("v3.8.12", False),          # `latest` on 2026-11-29
    ("latest", False),
])
def test_siyuan_image_tags(tmp_path: Path, tag: str, fires: bool) -> None:
    assert (SIYUAN_PIN in _image_ids(_compose(tmp_path, f"b3log/siyuan:{tag}"))) is fires


def test_siyuan_untagged_and_docker_io_are_not_read(tmp_path: Path) -> None:
    assert SIYUAN_PIN not in _image_ids(_compose(tmp_path / "a", "b3log/siyuan"))
    assert SIYUAN_PIN not in _image_ids(_compose(tmp_path / "b", "docker.io/b3log/siyuan:v3.8.10"))


@pytest.mark.parametrize(("tag", "ids"), [
    ("v3.7.0", {SIYUAN_PIN, "AAK-MCP-SIYUAN-CVE-2026-116168-001", "AAK-MCP-SIYUAN-CVE-2026-126393-001"}),
    ("v3.8.9", {SIYUAN_PIN, "AAK-MCP-SIYUAN-CVE-2026-126393-001"}),
    ("v3.8.10", {SIYUAN_PIN}),
])
def test_siyuan_rules_side_by_side(tmp_path: Path, tag: str, ids: set[str]) -> None:
    assert _image_ids(_compose(tmp_path, f"b3log/siyuan:{tag}")) & (SIYUAN_OTHER_PINS | {SIYUAN_PIN}) == ids


def test_siyuan_docker_run_and_helm_values(tmp_path: Path) -> None:
    _mcp(tmp_path / "a", {"command": "docker", "args": ["run", "-d", "-p", "6806:6806", "b3log/siyuan:v3.8.10"]})
    assert SIYUAN_PIN in _image_ids(tmp_path / "a")
    _write(tmp_path / "b", "values.yaml", "image:\n  repository: b3log/siyuan\n  tag: v3.8.4\n")
    assert SIYUAN_PIN in _image_ids(tmp_path / "b")


# ---- the advisory feed ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "pin", "packages", "line"), [
    (HARNESS, HARNESS_PIN, [("PyPI", "pydantic-ai-harness", "collectionURL")], "pydantic-ai-harness==0.73.0\n"),
    (DEEP, DEEP_PIN, [("PyPI", "pydantic-deep", "packageURL")], "pydantic-deep==0.3.50\n"),
])
def test_the_advisory_feed_stands_down_for_each_pin(
    tmp_path: Path, cve: str, pin: str, packages: list[tuple[str, str, str]], line: str,
) -> None:
    """The CNA record names the PyPI package, so `aak update` carries it and AAK-KNOWN-VULN-001
    would report it; on the line the pin reports, it stands down."""
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages
    _cache(_entries(cve), [])
    root = _write(tmp_path, "requirements.txt", line)
    findings = run_scan(root).findings
    assert [f.rule_id for f in findings if f.rule_id in (pin, KNOWN)] == [pin]
    (at,) = {f.line_number for f in findings if f.rule_id == pin}
    kept = run_scan(root, rules=[KNOWN]).findings
    assert [(f.rule_id, f.line_number) for f in kept if f.rule_id in (pin, KNOWN)] == [(KNOWN, at)]


def test_the_harness_record_ends_at_its_last_affected_release() -> None:
    (entry,) = _entries(HARNESS)
    assert entry["ranges"] == [{"introduced": "0.24.0", "last_affected": "0.73.0"}] and entry["fixed"] == []


def test_the_siyuan_record_names_npms_plugin_typings() -> None:
    """The CNA's packageURL is `pkg:npm/siyuan`, the plugin API typings (siyuan-note/petal,
    1.3.0 the newest on 2026-11-29), not the app. The entry it makes is live, but no release of
    that package reaches 3.7.0, so it reports none."""
    (entry,) = _entries(SIYUAN)
    assert (entry["ecosystem"], entry["name"], entry["ranges"]) == (
        "npm", "siyuan", [{"introduced": "3.7.0", "fixed": "3.8.11"}])


@pytest.mark.parametrize(("version", "reported"), [("1.3.0", False), ("3.8.10", True)])
def test_npm_siyuan_after_a_cached_feed(tmp_path: Path, version: str, reported: bool) -> None:
    """3.8.10 is no npm release; it shows the entry would report one in its range."""
    _cache(_entries(SIYUAN), [])
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"siyuan": version}}, indent=2))
    assert (KNOWN in {f.rule_id for f in run_scan(root).findings}) is reported


# ---- the launch rows: DB-GPT and AgentDock --------------------------------------------------


def test_the_new_launch_rows() -> None:
    rows = {(r.vendor, r.product): r for r in nvd_feed.load_launch_map()}
    assert rows[("eosphoros-ai", "DB-GPT")] == nvd_feed.LaunchRow(
        "eosphoros-ai", "DB-GPT", "github.com/eosphoros-ai/db-gpt", (), (),
        ("eosphorosai/dbgpt-openai", "eosphorosai/dbgpt"), "2026-11-29")
    assert rows[("uvwt", "agentdock")] == nvd_feed.LaunchRow(
        "uvwt", "agentdock", "github.com/uvwt/agentdock", (), (),
        ("ghcr.io/uvwt/agentdock", "agentdockio/agentdock"), "2026-11-29")


@pytest.mark.parametrize(("cve", "name", "versions", "severity", "images"), [
    (DBGPT, "eosphoros-ai/DB-GPT", ["0.8.0", "0.8.1", "0.8.2"], "MEDIUM",
     ["eosphorosai/dbgpt-openai", "eosphorosai/dbgpt"]),
    (AGENTDOCK, "uvwt/agentdock", ["1.1.0", "1.1.1"], "HIGH", ["ghcr.io/uvwt/agentdock", "agentdockio/agentdock"]),
])
def test_each_cpe_record_maps_to_its_launch_row(
    cve: str, name: str, versions: list[str], severity: str, images: list[str],
) -> None:
    tally = nvd_feed.Tally()
    entries = nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), tally, nvd_feed.load_launch_map())
    assert (tally.mapped, tally.launch, tally.entries) == (1, 1, 1)
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == []
    (entry,) = entries
    assert (entry["ecosystem"], entry["name"], entry["ranges"], entry["versions"], entry["fixed"],
            entry["severity"]) == (advisory_feed.LAUNCH, name, [], versions, [], severity)
    assert entry["match"] == {"commands": [], "go_modules": [], "images": images}


def _launch_findings(tmp_path: Path, cve: str, name: str, body: Any) -> list[Any]:
    _cache([], _entries(cve))
    text = body if isinstance(body, str) else json.dumps({"mcpServers": {"s": body}}, indent=2)
    return [f for f in run_scan(_write(tmp_path, name, text)).findings if f.rule_id == KNOWN_LAUNCH]


def _compose_text(image: str) -> str:
    return f"services:\n  s:\n    image: {image}\n"


@pytest.mark.parametrize(("name", "body", "expected"), [
    ("compose.yaml", _compose_text("eosphorosai/dbgpt-openai:v0.8.2"), "launches eosphoros-ai/DB-GPT v0.8.2, which"),
    ("compose.yaml", _compose_text("eosphorosai/dbgpt-openai:v0.8.0"), "launches eosphoros-ai/DB-GPT v0.8.0, which"),
    ("compose.yaml", _compose_text("eosphorosai/dbgpt:v0.8.1"), "launches eosphoros-ai/DB-GPT v0.8.1, which"),
    ("compose.yaml", _compose_text("docker.io/eosphorosai/dbgpt:v0.8.1"), "launches eosphoros-ai/DB-GPT v0.8.1"),
    ("compose.yaml", _compose_text("eosphorosai/dbgpt-openai:v0.8.3"), None),        # the fix
    ("compose.yaml", _compose_text("eosphorosai/dbgpt-openai:v0.7.5"), None),        # not listed
    ("compose.yaml", _compose_text("eosphorosai/dbgpt-openai:latest"), "it is tagged `latest`"),
    ("compose.yaml", _compose_text("eosphorosai/dbgpt-openai"), "it names no tag"),
    ("compose.yaml", _compose_text("eosphorosai/dbgpt-openai:v0.8"), "floats over the 0.8 line"),
    (".mcp.json", {"command": "docker", "args": ["run", "--rm", "-p", "5670:5670", "eosphorosai/dbgpt-openai:v0.8.2"]},
     "launches eosphoros-ai/DB-GPT v0.8.2, which"),
])
def test_the_dbgpt_launch_row_after_a_cached_feed(tmp_path: Path, name: str, body: Any, expected: str | None) -> None:
    findings = _launch_findings(tmp_path, DBGPT, name, body)
    if expected is None:
        assert findings == []
    else:
        (finding,) = findings
        assert finding.severity is Severity.MEDIUM and expected in finding.evidence and DBGPT in finding.evidence


@pytest.mark.parametrize(("name", "body", "expected", "severity"), [
    ("compose.yaml", _compose_text("ghcr.io/uvwt/agentdock:v1.1.1"), "launches uvwt/agentdock v1.1.1, which",
     Severity.HIGH),
    ("compose.yaml", _compose_text("agentdockio/agentdock:v1.1.0"), "launches uvwt/agentdock v1.1.0, which",
     Severity.HIGH),
    ("compose.yaml", _compose_text("ghcr.io/uvwt/agentdock:v1.2.0"), None, None),       # carries 69cc02fa
    ("compose.yaml", _compose_text("agentdockio/agentdock:v1.0.1"), None, None),        # not listed by the record
    ("compose.yaml", _compose_text("agentdockio/agentdock:v1.1.0-rc.2"), None, None),   # a pre-release of 1.1.0
    ("compose.yaml", _compose_text("ghcr.io/uvwt/agentdock:latest"), "it is tagged `latest`", Severity.MEDIUM),
    ("compose.yaml", _compose_text("ghcr.io/uvwt/agentdock:browser-v1.1.1"), "is not a release", Severity.MEDIUM),
    (".mcp.json", {"command": "docker", "args": ["run", "-d", "-p", "8765:8765", "ghcr.io/uvwt/agentdock:v1.1.1"]},
     "launches uvwt/agentdock v1.1.1, which", Severity.HIGH),
    (".mcp.json", {"url": "http://127.0.0.1:8765/mcp"}, None, None),                   # the README's form
])
def test_the_agentdock_launch_row_after_a_cached_feed(
    tmp_path: Path, name: str, body: Any, expected: str | None, severity: Severity | None,
) -> None:
    findings = _launch_findings(tmp_path, AGENTDOCK, name, body)
    if expected is None:
        assert findings == []
    else:
        (finding,) = findings
        assert finding.severity is severity and expected in finding.evidence
        assert "the advisory lists no fixed release" in finding.evidence


@pytest.mark.parametrize("image", ["eosphorosai/dbgpt-openai:v0.8.2", "ghcr.io/uvwt/agentdock:v1.1.1"])
def test_without_the_cached_feed_the_launch_rows_report_nothing(tmp_path: Path, image: str) -> None:
    """The bundled feed does not carry either record: `aak update` brings them."""
    assert KNOWN_LAUNCH not in {f.rule_id for f in run_scan(_compose(tmp_path, image)).findings}


# ---- bigcommerce-api-mcp, CVE-2026-138034: no launch row ------------------------------------


def test_bigcommerce_has_no_launch_row_and_stays_unmapped() -> None:
    (block,) = _nvd(BIGCOMMERCE)["cve"]["affected"]
    (data,) = block["affectedData"]
    assert nvd_feed.map_launch(data, nvd_feed.load_launch_map()) is None
    tally = nvd_feed.Tally()
    assert nvd_feed.record_entries(_nvd(BIGCOMMERCE), nvd_feed.load_package_map(), tally,
                                   nvd_feed.load_launch_map()) == []
    assert tally.unmapped == 1


@pytest.mark.parametrize("server", [
    {"command": "node", "args": ["/opt/bigcommerce-api-mcp/mcpServer.js"]},          # the README's launch
    {"command": "docker", "args": ["run", "-i", "--rm", "bigcommerce-mcp"]},         # its local build's name
])
def test_bigcommerces_launch_forms_name_nothing_a_row_reads(tmp_path: Path, server: dict[str, Any]) -> None:
    _cache([], [e for cve in (DBGPT, AGENTDOCK) for e in _entries(cve)])
    assert KNOWN_LAUNCH not in {f.rule_id for f in run_scan(_mcp(tmp_path, server)).findings}


# ---- the ledger -----------------------------------------------------------------------------


def _section_rows() -> list[str]:
    text = LEDGER.read_text(encoding="utf-8")
    start = text.index("\n## 2026-11-29 ")
    end = text.index("\n## ", start + 1)
    return [line for line in text[start:end].splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "says", "issue"), [
    (HARNESS, HARNESS_PIN, "#1293"),
    (SIYUAN, SIYUAN_PIN, "not filed"),
    (DEEP, DEEP_PIN, "not filed"),
    (DBGPT, DBGPT_PIN, "not filed"),
    (AGENTDOCK, "**Launch row**", "not filed"),
])
def test_every_record_has_one_ledger_row(cve: str, says: str, issue: str) -> None:
    rows = [line for line in _section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |") and says in rows[0]


def test_bigcommerce_is_answered_in_prose_with_no_second_row() -> None:
    """CVE-2026-138034 was ruled out of scope on 2026-11-28 and asked about again: today's
    section answers in prose only, since a table row here would re-date it on the latency
    page. The ledger keeps its one row, yesterday's."""
    assert not [line for line in _section_rows() if line.startswith(f"| {BIGCOMMERCE} ")]
    text = LEDGER.read_text(encoding="utf-8")
    assert f"### {BIGCOMMERCE} (not filed): no launch row 2026-11-29" in text
    assert len([line for line in text.splitlines() if line.startswith(f"| {BIGCOMMERCE} ")]) == 1


def test_the_dbgpt_row_names_its_launch_row_too() -> None:
    (row,) = [line for line in _section_rows() if line.startswith(f"| {DBGPT} ")]
    assert "launch row" in row

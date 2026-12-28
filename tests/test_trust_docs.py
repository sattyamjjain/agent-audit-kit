"""The trust pages are reachable, and what they cite exists.

docs/trust/ is read by security and procurement reviewers, and every sentence
there is meant to be checkable against the repository. These tests check the
parts a test can: each page is in the site's nav, GOVERNANCE.md and SUPPORT.md
exist and point at the same private reporting route as SECURITY.md, every
repository path a page cites in backticks exists, every "`NAME` in `PATH`"
names something that file defines, the versioning page states the contracts
and exit codes the code has, and the OSPS Baseline page has one row for each
Level 1 control of the version it names.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
TRUST = REPO / "docs" / "trust"
sys.path.insert(0, str(REPO / "scripts"))

from nav_liveness import nav_sources  # noqa: E402

from agent_audit_kit.commands import _common  # noqa: E402

ADVISORY_FORM = "https://github.com/sattyamjjain/agent-audit-kit/security/advisories/new"

PAGES = (
    "index", "data-handling", "architecture", "threat-model", "support", "versioning", "osps-baseline",
    "succession", "what-runs", "privacy",
)

#: Root files a page may cite by bare name.
ROOT_FILES = frozenset({
    "SECURITY.md", "GOVERNANCE.md", "SUPPORT.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md",
    "MAINTAINERS.md", "CHANGELOG.md", "LICENSE", "pyproject.toml", "action.yml", "entrypoint.sh", "Dockerfile",
    "mkdocs.yml", "Makefile", "requirements-lock.txt", ".gitignore", ".dockerignore", "THREAT_MODEL.md",
})
_REPO_PATH_RE = re.compile(
    r"`((?:agent_audit_kit|scripts|tests|docs|schema|\.github|benchmarks|launch|research|"
    r"vscode-extension|editors)/[\w./-]*)`"
)
_BARE_RE = re.compile(r"`([\w.-]+)`")
_NAME_IN_PATH_RE = re.compile(r"`([A-Za-z_]\w*)(?:\(\))?`\s+in\s+`((?:agent_audit_kit|scripts)/[\w/.-]+\.py)`")

#: OSPS Baseline 2026.08.28, Level 1 (https://baseline.openssf.org/versions/2026-08-28).
OSPS_VERSION = "2026.08.28"
OSPS_LEVEL_1 = (
    "OSPS-AC-01.01", "OSPS-AC-02.01", "OSPS-AC-03.01", "OSPS-AC-03.02",
    "OSPS-BR-01.01", "OSPS-BR-01.03", "OSPS-BR-03.01", "OSPS-BR-03.02", "OSPS-BR-07.01",
    "OSPS-DO-01.01", "OSPS-DO-02.01", "OSPS-GV-02.01", "OSPS-GV-03.01",
    "OSPS-LE-02.01", "OSPS-LE-02.02", "OSPS-LE-03.01", "OSPS-LE-03.02",
    "OSPS-QA-01.01", "OSPS-QA-01.02", "OSPS-QA-02.01", "OSPS-QA-04.01",
    "OSPS-QA-05.01", "OSPS-QA-05.02", "OSPS-VM-02.01",
)
OSPS_STATUSES = frozenset({"Met", "Partly met", "Not met", "Owner to confirm"})


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


#: The files whose citations are checked, relative to the repository root.
CITING_FILES = tuple(f"docs/trust/{page}.md" for page in PAGES) + (
    "GOVERNANCE.md", "SUPPORT.md", "MAINTAINERS.md", "THREAT_MODEL.md",
)


def _cited_texts() -> list[tuple[str, str]]:
    return [(name, _read(REPO / name)) for name in CITING_FILES]


def test_every_trust_page_exists_and_is_in_the_nav() -> None:
    nav = set(nav_sources())
    on_disk = {p.stem for p in TRUST.glob("*.md")}
    assert on_disk == set(PAGES), f"docs/trust/ holds {sorted(on_disk)}; update PAGES and the nav"
    for page in PAGES:
        assert f"trust/{page}.md" in nav, f"docs/trust/{page}.md is not in mkdocs.yml's nav"


def test_governance_and_support_exist_and_share_the_reporting_route() -> None:
    for name in ("GOVERNANCE.md", "SUPPORT.md"):
        assert (REPO / name).is_file(), f"{name} is missing"
    assert ADVISORY_FORM in _read(REPO / "SECURITY.md")
    assert ADVISORY_FORM in _read(REPO / "SUPPORT.md")
    assert ADVISORY_FORM in _read(TRUST / "support.md")
    assert "docs/trust/support.md" in _read(REPO / "SUPPORT.md")


def _anchors(markdown: str) -> set[str]:
    """The heading anchors MkDocs and GitHub give a page whose headings are plain words."""
    return {
        re.sub(r"[^\w -]", "", m.group(1).lower()).strip().replace(" ", "-")
        for m in re.finditer(r"^#{1,6} (.+)$", markdown, re.M)
    }


def test_the_root_threat_model_points_at_every_section_it_names() -> None:
    """THREAT_MODEL.md is where a reviewer, or an agent, looks first. Lychee reads only
    README.md and docs/ (link-check.yml), so this test checks the root file's links."""
    text = _read(REPO / "THREAT_MODEL.md")
    assert "docs/trust/threat-model.md" in text
    anchors = re.findall(r"docs/trust/threat-model\.md#([\w-]+)", text)
    assert {"the-development-and-ci-environment", "what-is-not-a-vulnerability"} <= set(anchors)
    missing = set(anchors) - _anchors(_read(TRUST / "threat-model.md"))
    assert not missing, f"THREAT_MODEL.md links to sections threat-model.md lacks: {sorted(missing)}"


def test_security_policy_and_python_api_link_the_trust_pages() -> None:
    assert "docs/trust/" in _read(REPO / "SECURITY.md")
    assert "../trust/versioning.md" in _read(REPO / "docs" / "reference" / "python-api.md")


@pytest.mark.parametrize("page", CITING_FILES)
def test_every_cited_repository_path_exists(page: str) -> None:
    text = _read(REPO / page)
    missing = sorted({m for m in _REPO_PATH_RE.findall(text) if not (REPO / m).exists()})
    missing += sorted({m for m in _BARE_RE.findall(text) if m in ROOT_FILES and not (REPO / m).exists()})
    assert not missing, f"{page} cites paths that do not exist: {missing}"


@pytest.mark.parametrize("page", CITING_FILES)
def test_every_name_cited_in_a_file_is_in_that_file(page: str) -> None:
    text = _read(REPO / page)
    wrong = [f"{name} in {path}" for name, path in _NAME_IN_PATH_RE.findall(text)
             if not re.search(rf"\b{re.escape(name)}\b", _read(REPO / path))]
    assert not wrong, f"{page} names things their files do not define: {wrong}"


def test_name_in_path_check_sees_the_pages() -> None:
    """Guard the guard: the pattern must match the citations the pages make."""
    found = {name for _, text in _cited_texts() for name, _ in _NAME_IN_PATH_RE.findall(text)}
    assert {"_write_inside_project", "CONTENT_RULE_IDS", "DEFAULT_FAIL_ON", "_r"} <= found


def test_versioning_page_states_the_contracts_the_code_has() -> None:
    text = _read(TRUST / "versioning.md")
    for name in ("json-v1", "baseline-v1", "primaryLocationLineHash", "helpUri", "`### Migration`"):
        assert name in text, f"versioning.md does not name {name}"
    for constant, value in (("EXIT_PASS", 0), ("EXIT_FINDINGS", 1), ("EXIT_ERROR", 2)):
        assert getattr(_common, constant) == value
        assert constant in text
    assert f"default threshold is `{_common.DEFAULT_FAIL_ON}`" in text


def test_data_handling_names_the_action_default() -> None:
    text = _read(TRUST / "data-handling.md")
    assert "`update-feeds`" in text and "'true'" in text


def _osps_rows() -> list[list[str]]:
    rows = []
    for line in _read(TRUST / "osps-baseline.md").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and cells[0].startswith("OSPS-"):
            rows.append(cells)
    return rows


def test_osps_page_has_one_row_per_level_1_control() -> None:
    text = _read(TRUST / "osps-baseline.md")
    assert f"version {OSPS_VERSION}" in text
    ids = [row[0] for row in _osps_rows()]
    assert ids == list(OSPS_LEVEL_1), "the OSPS page's rows differ from the pinned Level 1 list"


def test_osps_rows_carry_a_status_and_evidence() -> None:
    for row in _osps_rows():
        assert len(row) == 4, row[0]
        control, _asks, status, evidence = row
        assert status in OSPS_STATUSES, f"{control}: status {status!r}"
        assert "`" in evidence or "](" in evidence or "https://" in evidence, (
            f"{control}: the evidence cites no file, page or URL"
        )


def test_supported_versions_say_latest_release_only() -> None:
    assert re.search(r"^\| Latest release( \([\d.]+x\))? \| Yes \|$", _read(REPO / "SECURITY.md"), re.M)
    assert "Only the latest release is supported" in _read(TRUST / "support.md")
    assert "Only the latest release is supported" in _read(REPO / "SUPPORT.md")


def test_pyproject_urls_are_https() -> None:
    """OSPS-BR-03.01, as the OSPS page states it."""
    from agent_audit_kit.scanners._helpers import loads_toml

    pyproject = REPO / "pyproject.toml"
    urls = loads_toml(_read(pyproject), pyproject)["project"]["urls"]
    assert urls
    assert all(str(url).startswith("https://") for url in urls.values()), urls

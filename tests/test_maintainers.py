"""The maintainer path is written down, linked, and agrees with the repository.

MAINTAINERS.md lists who maintains AgentAuditKit, the path from contributor to
maintainer and every setting release rights touch; GOVERNANCE.md says how
decisions are made; docs/trust/succession.md says what happens if the
maintainer stops. A reviewer reads them as a set, so these tests check that
the files exist and link each other, that the succession page is in the
site's nav, that the maintainer table parses, and that what the files state
can be checked against the repository: each release-rights holder owns paths
in CODEOWNERS, the "one person" wording matches the number of maintainers,
and the secrets and deployment environments the workflows read are the ones
MAINTAINERS.md lists for a handover.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

from nav_liveness import nav_sources  # noqa: E402

MAINTAINERS = REPO / "MAINTAINERS.md"
SUCCESSION = REPO / "docs" / "trust" / "succession.md"
WORKFLOWS = REPO / ".github" / "workflows"
BLOB = re.compile(r"^https://github\.com/sattyamjjain/agent-audit-kit/(?:blob|tree)/main/(.+)$")
_LINK_RE = re.compile(r"\]\(([^)\s]+)\)")
_HANDLE_RE = re.compile(r"@[A-Za-z0-9-]+")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_ONE_PERSON_RE = re.compile(r"\bone (?:person|maintainer)\b", re.IGNORECASE)

#: Each file, and the repository files it must link to.
REQUIRED_LINKS: dict[str, set[str]] = {
    "MAINTAINERS.md": {"GOVERNANCE.md", "CONTRIBUTING.md", "docs/RELEASING.md", "docs/trust/succession.md"},
    "GOVERNANCE.md": {"MAINTAINERS.md", "docs/trust/succession.md"},
    "CONTRIBUTING.md": {"MAINTAINERS.md", "GOVERNANCE.md"},
    "docs/trust/succession.md": {"MAINTAINERS.md", "GOVERNANCE.md", "docs/RELEASING.md"},
    "docs/trust/index.md": {"MAINTAINERS.md", "docs/trust/succession.md"},
    "docs/RELEASING.md": {"MAINTAINERS.md"},
}

#: Files whose every local link must resolve (RELEASING.md and the trust index
#: are older and carry links outside this item's scope).
LINK_CHECKED = ("MAINTAINERS.md", "GOVERNANCE.md", "CONTRIBUTING.md", "docs/trust/succession.md")

#: Files that state today's maintainer count in words.
ONE_PERSON_FILES = ("SECURITY.md", "SUPPORT.md", "GOVERNANCE.md", "docs/trust/support.md", "docs/trust/succession.md")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _local_links(rel: str) -> set[str]:
    """Repository-relative targets of the file's links, anchors dropped."""
    source = REPO / rel
    targets = set()
    for raw in _LINK_RE.findall(_read(source)):
        link = raw.split("#", 1)[0]
        match = BLOB.match(link)
        if match:
            targets.add(match.group(1).rstrip("/"))
        elif link and not re.match(r"^[a-z]+:", link):
            resolved = (source.parent / link).resolve()
            targets.add(resolved.relative_to(REPO).as_posix())
    return targets


def _section(text: str, heading: str) -> str:
    """The body under `heading` up to the next heading of the same or higher level."""
    level = heading.split(" ", 1)[0]
    start = text.index(heading + "\n") + len(heading) + 1
    rest = text[start:]
    stop = re.search(rf"^#{{1,{len(level)}}} ", rest, re.M)
    return rest[: stop.start()] if stop else rest


def _table(body: str) -> tuple[list[str], list[list[str]]]:
    rows = [
        [cell.strip() for cell in line.strip().strip("|").split("|")]
        for line in body.splitlines()
        if line.strip().startswith("|")
    ]
    assert len(rows) >= 2 and set("".join(rows[1])) <= set("-: "), "expected a markdown table"
    return rows[0], rows[2:]


def _maintainer_rows() -> list[dict[str, str]]:
    header, rows = _table(_section(_read(MAINTAINERS), "## Current maintainers"))
    return [dict(zip(header, row)) for row in rows]


def test_the_maintainer_files_exist() -> None:
    for rel in ("MAINTAINERS.md", "GOVERNANCE.md", "CONTRIBUTING.md", "docs/trust/succession.md"):
        assert (REPO / rel).is_file(), f"{rel} is missing"


def test_succession_page_is_in_the_nav() -> None:
    assert "trust/succession.md" in nav_sources()


def test_the_files_link_each_other() -> None:
    for rel, required in REQUIRED_LINKS.items():
        missing = required - _local_links(rel)
        assert not missing, f"{rel} does not link {sorted(missing)}"


def test_every_local_link_resolves() -> None:
    for rel in LINK_CHECKED:
        broken = sorted(t for t in _local_links(rel) if not (REPO / t).exists())
        assert not broken, f"{rel} links files that do not exist: {broken}"


def test_maintainer_table_parses() -> None:
    header, _ = _table(_section(_read(MAINTAINERS), "## Current maintainers"))
    assert header == ["Handle", "Role", "Areas", "Release rights", "Since"]
    rows = _maintainer_rows()
    assert rows, "MAINTAINERS.md lists no maintainer"
    for row in rows:
        assert len(_HANDLE_RE.findall(row["Handle"])) == 1, row["Handle"]
        assert row["Release rights"] in {"Yes", "No"}, row
        assert _DATE_RE.fullmatch(row["Since"]), row


def test_release_rights_holders_are_code_owners() -> None:
    owners = set(_HANDLE_RE.findall(_read(REPO / ".github" / "CODEOWNERS")))
    holders = {_HANDLE_RE.findall(r["Handle"])[0] for r in _maintainer_rows() if r["Release rights"] == "Yes"}
    assert holders, "nobody has release rights"
    assert holders <= owners, f"release-rights holders missing from CODEOWNERS: {sorted(holders - owners)}"


def test_one_person_wording_matches_the_maintainer_count() -> None:
    count = len(_maintainer_rows())
    for rel in ONE_PERSON_FILES:
        says_one = bool(_ONE_PERSON_RE.search(re.sub(r"\s+", " ", _read(REPO / rel))))
        assert says_one == (count == 1), (
            f"MAINTAINERS.md lists {count} maintainer(s) but {rel} "
            f"{'says' if says_one else 'does not say'} one person or one maintainer"
        )


def _workflow_secrets() -> dict[str, set[str]]:
    used: dict[str, set[str]] = {}
    for wf in sorted(WORKFLOWS.glob("*.yml")):
        for name in re.findall(r"secrets\.([A-Z][A-Z0-9_]*)", _read(wf)):
            if name != "GITHUB_TOKEN":
                used.setdefault(name, set()).add(wf.relative_to(REPO).as_posix())
    return used


def test_secrets_inventory_matches_the_workflows() -> None:
    _, rows = _table(_section(_read(MAINTAINERS), "### Secrets inventory"))
    listed = {row[0].strip("`"): set(re.findall(r"`(\.github/workflows/[\w.-]+)`", row[1])) for row in rows}
    used = _workflow_secrets()
    assert used, "found no secrets in the workflows; the pattern is wrong"
    assert set(listed) == set(used), (
        f"not listed: {sorted(set(used) - set(listed))}; listed but read by no workflow: "
        f"{sorted(set(listed) - set(used))}"
    )
    for name, files in used.items():
        assert listed[name] == files, f"{name} is read by {sorted(files)}, MAINTAINERS.md says {sorted(listed[name])}"


def test_every_deployment_environment_is_in_the_release_rights() -> None:
    names = set()
    for wf in WORKFLOWS.glob("*.yml"):
        for job in (yaml.safe_load(_read(wf)).get("jobs") or {}).values():
            env = job.get("environment") if isinstance(job, dict) else None
            if env:
                names.add(env["name"] if isinstance(env, dict) else str(env))
    assert "pypi" in names
    section = _section(_read(MAINTAINERS), "## What release rights involve")
    missing = sorted(n for n in names if f"`{n}`" not in section)
    assert not missing, f"environments the release-rights table does not name: {missing}"


def test_successor_row_is_dated_or_says_not_recorded() -> None:
    _, rows = _table(_section(_read(SUCCESSION), "## The plan"))
    successor = [row for row in rows if "successor" in row[0].lower()]
    assert len(successor) == 1, "the plan has no row for a GitHub account successor"
    status = successor[0][1]
    assert status.startswith("Not recorded") or _DATE_RE.search(status), status

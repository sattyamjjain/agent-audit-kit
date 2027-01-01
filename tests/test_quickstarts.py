"""Each client quickstart lists the project files the surface table says AAK reads.

docs/quickstart/<client>.md tells a user which of their files a scan reads. That
list is `agent_audit_kit/surfaces.py`'s: the project rows of the client that a
scanner reads and the client loads. A path that moves in the table, or a row that
gains or loses its reader, fails here until the page says the same, so the page
cannot promise a file the scan skips.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from agent_audit_kit import surfaces
from agent_audit_kit.integrate.hosts import HOSTS

REPO_ROOT = Path(__file__).resolve().parent.parent
QUICKSTART = REPO_ROOT / "docs" / "quickstart"

#: Page name -> (surface-table client id, `aak integrate` host).
CLIENT_PAGES: dict[str, tuple[str, str]] = {
    "claude-code": ("claude-code", "claude"),
    "codex": ("openai-codex", "codex"),
    "cursor": ("cursor", "cursor"),
    "copilot": ("vscode-copilot", "copilot"),
    "gemini-cli": ("gemini-cli", "gemini"),
    "opencode": ("opencode", "opencode"),
    "kiro": ("kiro", "kiro"),
}

#: The two pages that list every client quickstart by name, in a sentence or a list of links.
_QUICKSTART_LIST_PAGES = ("start/index.md", "for/developers.md")

_BLOCK = re.compile(r"<!-- quickstart-files client=(?P<client>[\w-]+) -->\n(?P<body>.*?)<!-- /quickstart-files -->", re.S)
_FIRST_CELL = re.compile(r"^\| `(?P<path>[^`]+)` \|", re.M)
_QUICKSTART_LINK = re.compile(r"\.\./quickstart/([\w-]+\.md)")


def _expected(client_id: str) -> set[str]:
    client = next(c for c in surfaces.CLIENTS if c.id == client_id)
    return {
        row.pattern
        for row in client.surfaces
        if row.scope == "project" and row.readers and row.loaded != "no"
    }


def _listed(page: str) -> tuple[str, set[str]]:
    text = (QUICKSTART / f"{page}.md").read_text(encoding="utf-8")
    blocks = list(_BLOCK.finditer(text))
    assert len(blocks) == 1, f"{page}.md needs exactly one quickstart-files block"
    rows = _FIRST_CELL.findall(blocks[0]["body"])
    assert len(rows) == len(set(rows)), f"{page}.md lists a path twice"
    return blocks[0]["client"], set(rows)


def test_every_quickstart_page_is_known_here() -> None:
    on_disk = {p.stem for p in QUICKSTART.glob("*.md")}
    assert on_disk == set(CLIENT_PAGES) | {"ci"}


@pytest.mark.parametrize("page", sorted(CLIENT_PAGES))
def test_the_page_lists_what_the_surface_table_reads(page: str) -> None:
    client_id, _host = CLIENT_PAGES[page]
    block_client, listed = _listed(page)
    assert block_client == client_id
    expected = _expected(client_id)
    assert expected, f"the surface table has no read project rows for {client_id}"
    assert listed == expected, (
        f"docs/quickstart/{page}.md and surfaces.CLIENTS disagree. "
        f"On the page only: {sorted(listed - expected)}; in the table only: {sorted(expected - listed)}"
    )


@pytest.mark.parametrize("page", sorted(CLIENT_PAGES))
def test_the_page_names_its_integrate_host_and_the_full_table(page: str) -> None:
    _client_id, host = CLIENT_PAGES[page]
    assert host in HOSTS, f"aak integrate has no host {host!r}"
    text = (QUICKSTART / f"{page}.md").read_text(encoding="utf-8")
    assert f"aak integrate {host}" in text
    assert "](../coverage/clients.md#" in text


@pytest.mark.parametrize("page", _QUICKSTART_LIST_PAGES)
def test_every_quickstart_page_is_linked_from_the_pages_that_list_them(page: str) -> None:
    """A new quickstart page is added to both lists, not to whichever one the author remembered.

    The Kiro page of #1765 was missing from `docs/for/developers.md` when that PR was opened:
    the page itself, its CLIENT_PAGES entry and the start page were there, but the sentence in
    the developers page that names each quickstart was not. The nav entry only proves the page
    is reachable, not that the pages readers start from name it.
    """
    text = (REPO_ROOT / "docs" / page).read_text(encoding="utf-8")
    linked = set(_QUICKSTART_LINK.findall(text))
    on_disk = {p.name for p in QUICKSTART.glob("*.md")}
    assert linked == on_disk, (
        f"docs/{page} links quickstarts {sorted(linked)}, docs/quickstart/ holds {sorted(on_disk)}"
    )

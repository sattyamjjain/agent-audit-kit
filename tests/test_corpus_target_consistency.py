"""The State-of-MCP registry walk runs to the end of the registry, and says so.

``fetch_registry.py`` is the one network step in an otherwise offline,
reproducible report. Up to report v1.10 its walk stopped at
``len(records) >= target`` or at ``max_pages=40``, whichever came first, and
four surfaces (the Makefile, the argparse default, PREVALENCE.md, REPORT.md)
quoted ``--target 5000`` as "large enough to walk the whole registry to
cursor-exhaustion". It was not: the registry lists servers in name order, the
2026-07-26 walk hit the 40-page cap with a ``nextCursor`` still set, and the
1,641 servers it kept ran from ``ac.`` to ``com.clauxel.``, an alphabetical
slice the report then described as the registry. This file guards the fix:
no cap and no target anywhere, a walk that ends only when the registry returns
no cursor, a cache reader that refuses a slice, and a committed manifest that
records a complete walk.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
RESEARCH = REPO / "research" / "state-of-mcp-2026"
FETCH = RESEARCH / "fetch_registry.py"
PREVALENCE = RESEARCH / "PREVALENCE.md"
REPORT = RESEARCH / "REPORT.md"
MAKEFILE = REPO / "Makefile"
MANIFEST = RESEARCH / "corpus" / "registry-manifest.json"


def _fetcher() -> Any:
    spec = importlib.util.spec_from_file_location("somcp_fetch_registry_walk", FETCH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _page(names: list[str], cursor: str | None) -> dict[str, Any]:
    servers = [
        {
            "server": {"name": n, "version": "1.0.0",
                       "remotes": [{"type": "streamable-http", "url": "https://example.invalid/mcp"}]},
            "_meta": {"io.modelcontextprotocol.registry/official": {"status": "active", "isLatest": True}},
        }
        for n in names
    ]
    return {"servers": servers, "metadata": {"nextCursor": cursor, "count": len(servers)}}


def test_no_surface_caps_the_walk() -> None:
    corpus_target = re.search(r"^corpus:\n\t(.+)$", MAKEFILE.read_text(encoding="utf-8"), re.MULTILINE)
    assert corpus_target, "Makefile has no `corpus` target"
    assert "fetch_registry.py" in corpus_target.group(1)
    assert "--target" not in corpus_target.group(1)
    source = FETCH.read_text(encoding="utf-8")
    assert "max_pages" not in source
    assert '"--target"' not in source
    for doc in (PREVALENCE, REPORT):
        # The What-changed sections are dated records; v2.0's erratum quotes the
        # capped command it corrects.
        text = doc.read_text(encoding="utf-8").split("\n## What changed in v", 1)[0]
        assert "fetch_registry.py" in text, f"{doc.name} quotes no refresh command"
        assert not re.search(r"fetch_registry\.py --target", text), (
            f"{doc.name} still quotes the capped `--target` walk")


def test_the_walk_ends_only_when_the_registry_returns_no_cursor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fr = _fetcher()
    pages = {None: _page(["a.one/x", "a.two/x"], "c1"),
             "c1": _page(["b.one/x"], "c2"),
             "c2": _page(["c.one/x"], None)}
    asked: list[str | None] = []

    def fake_get(url: str, timeout: int = 30) -> dict[str, Any]:
        cursor = url.split("cursor=", 1)[1] if "cursor=" in url else None
        asked.append(cursor)
        return pages[cursor]

    monkeypatch.setattr(fr, "_http_get", fake_get)
    records = fr.fetch(tmp_path / "walk", sleep=0)
    assert asked == [None, "c1", "c2"]
    assert sorted(r["name"] for r in records) == ["a.one/x", "a.two/x", "b.one/x", "c.one/x"]
    assert sorted(p.name for p in (tmp_path / "walk").iterdir()) == [
        "page-00000.json", "page-00001.json", "page-00002.json"]
    rebuilt, complete = fr.from_cache(tmp_path / "walk")
    assert complete and sorted(r["name"] for r in rebuilt) == sorted(r["name"] for r in records)


def test_a_repeated_cursor_stops_the_walk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fr = _fetcher()
    monkeypatch.setattr(fr, "_http_get", lambda url, timeout=30: _page(["a.one/x"], "same"))
    with pytest.raises(SystemExit, match="twice"):
        fr.fetch(tmp_path / "walk", sleep=0)


def test_a_walk_never_writes_into_an_earlier_walks_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fr = _fetcher()
    (tmp_path / "page-000.json").write_text(json.dumps(_page(["a.one/x"], None)), encoding="utf-8")
    monkeypatch.setattr(fr, "_http_get", lambda url, timeout=30: pytest.fail("fetched over a cache"))
    with pytest.raises(SystemExit, match="already holds"):
        fr.fetch(tmp_path, sleep=0)


def test_the_cache_reader_refuses_a_slice_unless_asked(tmp_path: Path) -> None:
    fr = _fetcher()
    (tmp_path / "page-000.json").write_text(json.dumps(_page(["a.one/x"], "more")), encoding="utf-8")
    with pytest.raises(SystemExit, match="slice"):
        fr.from_cache(tmp_path)
    records, complete = fr.from_cache(tmp_path, allow_slice=True)
    assert not complete and [r["name"] for r in records] == ["a.one/x"]


def test_cached_pages_are_read_in_number_order(tmp_path: Path) -> None:
    """Page 1000 comes after page 999, though `page-1000` sorts first as text."""
    fr = _fetcher()
    server = {"name": "a.one/x", "remotes": [{"type": "streamable-http", "url": "https://example.invalid/mcp"}]}
    meta = {"io.modelcontextprotocol.registry/official": {"status": "active", "isLatest": True}}
    for n, version in ((999, "1.0.0"), (1000, "2.0.0")):
        page = {"servers": [{"server": {**server, "version": version}, "_meta": meta}],
                "metadata": {"nextCursor": None if n == 1000 else "next"}}
        (tmp_path / f"page-{n:03d}.json").write_text(json.dumps(page), encoding="utf-8")
    records, complete = fr.from_cache(tmp_path)
    assert complete and [r["version"] for r in records] == ["2.0.0"]


def test_the_committed_manifest_is_a_complete_walk() -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert manifest.get("complete_walk") is True, (
        "corpus/registry-manifest.json does not record a complete registry walk: "
        "rebuild it with `make corpus`, which walks until the registry returns no cursor")
    assert manifest["distinct_latest_servers"] == len(manifest["servers"])


def test_as_of_rebuilds_the_registry_at_a_past_time(tmp_path: Path) -> None:
    """Each name's newest version published by the cutoff, if it was active then."""
    fr = _fetcher()
    remote = [{"type": "streamable-http", "url": "https://example.invalid/mcp"}]

    def entry(name: str, version: str, published: str, status: str = "active",
              changed: str | None = None) -> dict[str, Any]:
        meta = {"status": status, "publishedAt": published, "statusChangedAt": changed or published,
                "isLatest": False}
        return {"server": {"name": name, "version": version, "remotes": remote},
                "_meta": {"io.modelcontextprotocol.registry/official": meta}}

    page = {"servers": [
        entry("a.kept/x", "1.0.0", "2026-07-01T00:00:00Z"),
        entry("a.kept/x", "1.1.0", "2026-07-20T00:00:00Z"),
        entry("a.kept/x", "2.0.0", "2026-09-01T00:00:00Z"),
        entry("b.later/x", "1.0.0", "2026-08-01T00:00:00Z"),
        entry("c.gone-before/x", "1.0.0", "2026-07-01T00:00:00Z", "deprecated", "2026-07-10T00:00:00Z"),
        entry("d.gone-after/x", "1.0.0", "2026-07-01T00:00:00Z", "deprecated", "2026-10-01T00:00:00Z"),
    ], "metadata": {"nextCursor": None}}
    (tmp_path / "page-00000.json").write_text(json.dumps(page), encoding="utf-8")
    records, complete = fr.from_cache(tmp_path, as_of="2026-07-26T10:38:00Z")
    assert complete
    assert sorted((r["name"], r["version"]) for r in records) == [
        ("a.kept/x", "1.1.0"), ("d.gone-after/x", "1.0.0")]


def test_as_of_needs_a_complete_walk(tmp_path: Path) -> None:
    fr = _fetcher()
    (tmp_path / "page-000.json").write_text(json.dumps(_page(["a.one/x"], "more")), encoding="utf-8")
    with pytest.raises(SystemExit, match="slice"):
        fr.from_cache(tmp_path, allow_slice=True, as_of="2026-07-26T10:38:00Z")

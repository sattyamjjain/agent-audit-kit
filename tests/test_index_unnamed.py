"""A server graded D or F is published unnamed until the ledger records a notice.

The fixture under tests/fixtures/index_unnamed/ is synthetic: seven servers,
every name under example.invalid, one per grade, plus a D and an F that the
ledger records a notice for. No real server is named anywhere in this file.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "index_unnamed"

spec = importlib.util.spec_from_file_location("index_builder_unnamed", ROOT / "benchmarks" / "index_builder.py")
assert spec is not None and spec.loader is not None
index_builder = importlib.util.module_from_spec(spec)
sys.modules["index_builder_unnamed"] = index_builder  # @dataclass looks its module up here
spec.loader.exec_module(index_builder)

TODAY = dt.date(2026, 12, 19)
UNNOTIFIED = {"example.invalid/echo-d": "D", "example.invalid/golf-f": "F"}
NAMED = (
    "example.invalid/alpha-a",
    "example.invalid/bravo-b",
    "example.invalid/charlie-c",
    "example.invalid/delta-notified",
    "example.invalid/foxtrot-notified",
)


def _ledger(extra: dict | None = None, tmp_path: Path | None = None) -> dict:
    if extra is None:
        return index_builder.load_ledger(FIXTURE / "ledger.json", today=TODAY)
    assert tmp_path is not None
    raw = json.loads((FIXTURE / "ledger.json").read_text(encoding="utf-8"))
    raw["notices"].update(extra)
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return index_builder.load_ledger(path, today=TODAY)


def _build(tmp_path: Path, ledger: dict | None = None) -> Path:
    site = tmp_path / "site"
    cards = index_builder.cards_from_index(FIXTURE / "index.json")
    index_builder.write_site(cards, site, ledger=_ledger() if ledger is None else ledger)
    return site


def _rows(site: Path) -> list[dict]:
    return json.loads((site / "data" / "index.json").read_text(encoding="utf-8"))


def _identifiers(name: str) -> tuple[str, ...]:
    slug = name.replace("/", "__").replace(".", "_").lower()
    return (name, name.split("/", 1)[1], slug, f"https://{name}")


def test_unnotified_d_and_f_name_nothing_anywhere_on_the_site(tmp_path: Path) -> None:
    site = _build(tmp_path)
    published = {p: p.read_text(encoding="utf-8") for p in site.rglob("*") if p.is_file()}
    assert len(published) == 3 + 7  # index.html, index.json, history.json, one page per row
    for name in UNNOTIFIED:
        for ident in _identifiers(name):
            for path, text in published.items():
                assert ident not in text, f"{ident!r} published in {path.relative_to(site)}"
                assert ident not in path.name
    assert (site / "server" / "_unnamed-1.html").is_file()
    assert (site / "server" / "_unnamed-2.html").is_file()


def test_unnamed_rows_keep_their_grade_and_counts(tmp_path: Path) -> None:
    source = {r["name"]: r for r in json.loads((FIXTURE / "index.json").read_text(encoding="utf-8"))}
    rows = {r["slug"]: r for r in _rows(_build(tmp_path))}
    for n, name in enumerate(UNNOTIFIED, start=1):
        row, before = rows[f"_unnamed-{n}"], source[name]
        assert row["name"] == f"Server #{n} (unnamed until notified)"
        assert row["repo_url"] == "" and row["first_seen"] == "" and row["rule_hits"] == {}
        for key in ("grade", "score", "critical", "high", "medium", "low", "last_scanned"):
            assert row[key] == before[key], key
        assert row["grade"] == UNNOTIFIED[name]
        assert row["disclosure_state"] == "embargoed" and row["notified_at"] is None


def test_grades_a_to_c_and_notified_servers_stay_named(tmp_path: Path) -> None:
    site = _build(tmp_path)
    index_html = (site / "index.html").read_text(encoding="utf-8")
    rows = {r["name"]: r for r in _rows(site)}
    for name in NAMED:
        slug = _identifiers(name)[2]
        assert rows[name]["slug"] == slug and rows[name]["repo_url"] == f"https://{name}"
        assert f'href="server/{slug}.html">{name}</a>' in index_html
        page = (site / "server" / f"{slug}.html").read_text(encoding="utf-8")
        assert f'<a href="https://{name}">https://{name}</a>' in page
    assert rows["example.invalid/foxtrot-notified"]["grade"] == "F"
    assert rows["example.invalid/foxtrot-notified"]["notified_at"] == "2026-12-01"


def test_table_order_and_history_are_unchanged(tmp_path: Path) -> None:
    site = _build(tmp_path)
    assert [r["grade"] for r in _rows(site)] == ["A", "B", "C", "D", "D", "F", "F"]
    assert [r["name"] for r in _rows(site)][4] == "Server #1 (unnamed until notified)"
    assert [r["name"] for r in _rows(site)][6] == "Server #2 (unnamed until notified)"
    history = json.loads((site / "data" / "history.json").read_text(encoding="utf-8"))
    assert history[-1]["distribution"] == {"A": 1, "B": 1, "C": 1, "D": 2, "F": 2}
    assert history[-1]["total"] == 7


def test_unnamed_pages_say_why_and_link_nowhere(tmp_path: Path) -> None:
    site = _build(tmp_path)
    page = (site / "server" / "_unnamed-2.html").read_text(encoding="utf-8")
    assert "<h1>Server #2 (unnamed until notified)</h1>" in page
    assert "shown without its name or repository" in page
    assert 'href=""' not in page and "https://" not in page.replace(
        "https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/disclosure-policy.md", ""
    )
    assert "shown unnamed, with no link to its repository" in " ".join(
        (site / "index.html").read_text(encoding="utf-8").split()
    )


def test_a_recorded_notice_names_the_server_at_the_next_build(tmp_path: Path) -> None:
    ledger = _ledger({"example_invalid__golf-f": {"notified_at": "2026-12-18", "channel": "security-md"}}, tmp_path)
    rows = _rows(_build(tmp_path, ledger))
    names = [r["name"] for r in rows]
    assert "example.invalid/golf-f" in names
    assert "Server #1 (unnamed until notified)" in names
    assert "Server #2 (unnamed until notified)" not in names  # numbers are reassigned
    assert "example.invalid/echo-d" not in names


def test_republish_keeps_unnamed_rows_unnamed(tmp_path: Path) -> None:
    first = _build(tmp_path)
    again = tmp_path / "again"
    rc = index_builder.main([
        "--from-index", str(first / "data" / "index.json"),
        "--history", str(first / "data" / "history.json"),
        "--ledger", str(FIXTURE / "ledger.json"),
        "--site-dir", str(again), "--clean",
    ])
    assert rc == 0
    assert _rows(again) == _rows(first)
    assert len(json.loads((again / "data" / "history.json").read_text(encoding="utf-8"))) == 1


def test_no_ledger_key_can_name_an_unnamed_row(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps({"_about": "x", "notices": {
        "_unnamed-1": {"notified_at": "2026-12-01", "channel": "email"},
    }}), encoding="utf-8")
    with pytest.raises(index_builder.LedgerError, match="not an index slug"):
        index_builder.load_ledger(path, today=TODAY)


@pytest.mark.parametrize(
    "doc",
    ["docs/explanation/index-method.md", "docs/disclosure-policy.md", "docs/guides/secure-your-mcp-server.md"],
)
def test_docs_state_the_grades_and_the_label_the_builder_uses(tmp_path: Path, doc: str) -> None:
    """Each page that says who is unnamed names the builder's grades, and its label."""
    text = " ".join((ROOT / doc).read_text(encoding="utf-8").split())
    grades = " or ".join(sorted(index_builder.UNNAMED_GRADES))
    assert f"graded {grades} is" in text
    label = next(r["name"] for r in _rows(_build(tmp_path)) if r["slug"].startswith("_unnamed-"))
    if doc != "docs/guides/secure-your-mcp-server.md":
        assert f'"{label.replace("#1", "#n")}"' in text

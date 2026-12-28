"""An entry on the omitted list is on no page of the index, whichever way it is built."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("index_builder_omitted", ROOT / "benchmarks" / "index_builder.py")
assert spec is not None and spec.loader is not None
index_builder = importlib.util.module_from_spec(spec)
sys.modules["index_builder_omitted"] = index_builder  # @dataclass looks its module up here
spec.loader.exec_module(index_builder)

GONE = "example-org/gone.server"


def _digest(slug: str) -> str:
    return hashlib.sha256(slug.encode("utf-8")).hexdigest()


def _omit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, digests: list) -> None:
    path = tmp_path / "omitted.json"
    path.write_text(json.dumps({"omitted": digests}), encoding="utf-8")
    monkeypatch.setattr(index_builder.load_omitted, "__defaults__", (path,))


def _crawl(tmp_path: Path) -> Path:
    path = tmp_path / "results.json"
    path.write_text(json.dumps({"configs": [
        {"source_repo": repo, "source_path": file, "findings_by_severity": {}}
        for repo, file in ((GONE, ".mcp.json"), (GONE, ".mcp.json.copy"), ("example-org/kept", ".mcp.json"))
    ]}), encoding="utf-8")
    return path


def test_a_crawl_and_a_re_render_both_leave_the_repository_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    _omit(tmp_path, monkeypatch, [])
    assert index_builder.main(["--input", str(_crawl(tmp_path)), "--site-dir", str(first)]) == 0
    assert len(json.loads((first / "data" / "index.json").read_text(encoding="utf-8"))) == 3

    _omit(tmp_path, monkeypatch, [_digest("example-org__gone_server")])
    assert index_builder.main(["--from-index", str(first / "data" / "index.json"), "--site-dir", str(second)]) == 0
    crawled = tmp_path / "crawled"
    assert index_builder.main(["--input", str(_crawl(tmp_path)), "--site-dir", str(crawled)]) == 0
    for site in (second, crawled):
        assert [r["name"] for r in json.loads((site / "data" / "index.json").read_text(encoding="utf-8"))] == [
            "example-org/kept"]
        assert not [p for p in site.rglob("*") if p.is_file() and "gone" in p.name + p.read_text(encoding="utf-8")]


@pytest.mark.parametrize("digests", [["example-org__gone_server"], "x", None])
def test_a_list_that_holds_anything_but_digests_fails_the_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, digests: object
) -> None:
    _omit(tmp_path, monkeypatch, digests)  # type: ignore[arg-type]
    with pytest.raises(index_builder.LedgerError):
        index_builder.write_site([], tmp_path / "site")


def test_a_missing_list_fails_the_build(tmp_path: Path) -> None:
    with pytest.raises(index_builder.LedgerError):
        index_builder.load_omitted(tmp_path / "none.json")


def test_the_shipped_list_loads() -> None:
    assert index_builder.load_omitted()

"""One parse of each Python source per scan, shared by every scanner that reads it.

Every scanner that reads Python parsed and walked each file itself, so a scan
parsed a file about 20 times: 26,097 parses for one project's 1,264 Python files
in 0.7.16. `run_scan` now holds `_helpers.sharing_parses` around the scanners:
`parse_python` keeps the tree it builds for a source and hands the same object
to the next parse of the same text, and `walk_nodes` answers a walk of a kept
tree from the list made when it was kept. These tests pin what that may and may
not change: the same tree for the same text only (str and bytes apart), nothing
kept outside a block or after it, no refusal or error kept, the node budget, the
walk order, and, run over the fixtures, that no scanner changes a tree another
scanner will read and that the findings are those of a scan that shares nothing.
"""

from __future__ import annotations

import ast
import dataclasses
import io
import tokenize
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.scanners import _helpers
from agent_audit_kit.scanners._helpers import (
    collecting_refusals,
    parse_python,
    sharing_parses,
    walk_nodes,
)

REPO = Path(__file__).resolve().parent.parent
SCANNERS = REPO / "agent_audit_kit" / "scanners"
FIXTURES = REPO / "tests" / "fixtures"

SOURCE = "import os\n\n\ndef tool(path):\n    if path:\n        return os.system(path)\n    return [x for x in path]\n"


def _nodes(source: str) -> int:
    return sum(1 for _ in ast.walk(ast.parse(source)))


# ---------------------------------------------------------------------------
# What is kept, and for how long
# ---------------------------------------------------------------------------

def test_a_source_parses_once_in_a_block_and_every_time_outside_one() -> None:
    assert parse_python(SOURCE, None) is not parse_python(SOURCE, None)
    with sharing_parses():
        first = parse_python(SOURCE, None)
        assert parse_python("".join(SOURCE), None) is first  # equal text, another str object
        assert ast.dump(first) == ast.dump(ast.parse(SOURCE))
    assert parse_python(SOURCE, None) is not first


def test_text_and_bytes_are_kept_apart() -> None:
    """A bytes source is decoded by its coding line, a str is not, so the same
    characters can make different trees: each kind is kept by itself."""
    raw = b"# -*- coding: latin-1 -*-\nx = '\xe9'\n"
    text = raw.decode("utf-8", errors="replace")
    with sharing_parses():
        from_raw = parse_python(raw, None)
        from_text = parse_python(text, None)
        assert from_raw is not from_text
        assert parse_python(raw, None) is from_raw
        assert parse_python(text, None) is from_text
    assert ast.literal_eval(from_raw.body[0].value) == "\xe9"  # type: ignore[attr-defined]
    assert ast.literal_eval(from_text.body[0].value) == "\ufffd"  # type: ignore[attr-defined]


def test_blocks_nest_and_drop_what_they_kept() -> None:
    with sharing_parses():
        outer = parse_python(SOURCE, None)
        with sharing_parses():
            inner = parse_python(SOURCE, None)
            assert inner is not outer
            assert parse_python(SOURCE, None) is inner
        assert parse_python(SOURCE, None) is outer
    assert _helpers._PARSE_SHARE.get() is None


def test_the_engine_shares_only_while_its_scanners_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit import engine

    seen: list[object] = []

    def spy(project_root: Path) -> tuple[list[object], set[str]]:
        seen.append(_helpers._PARSE_SHARE.get())
        return [], set()

    one = dataclasses.replace(engine._get_registry(strict_loading=False)[0], scan_fn=spy, kwargs_keys=[])
    monkeypatch.setattr(engine, "_get_registry", lambda **_: [one])
    run_scan(tmp_path)
    assert seen and seen[0] is not None
    assert _helpers._PARSE_SHARE.get() is None


def test_no_refusal_and_no_error_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    """A source that did not parse is parsed again by the next scanner, which
    refuses it or fails on it as the first did: each refusal is still recorded
    under that scanner's own collector."""
    with sharing_parses():
        for _ in range(2):
            with pytest.raises(SyntaxError):
                parse_python("def (:\n", None)

    def too_deep(source: str | bytes, filename: str) -> ast.Module:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(_helpers, "_ast_parse", too_deep)
    with sharing_parses():
        for scanner in ("first", "second"):
            with collecting_refusals() as refused:
                with pytest.raises(_helpers.RefusedSource):
                    parse_python(SOURCE, f"{scanner}.py")
            assert list(refused) == [f"{scanner}.py"]


def test_the_node_budget_is_spent_once_and_never_overdrawn(monkeypatch: pytest.MonkeyPatch) -> None:
    small = "x = 1\n"
    size = _nodes(SOURCE)
    with sharing_parses(max_nodes=size):
        tree = parse_python(SOURCE, None)
        assert parse_python(SOURCE, None) is tree  # exactly at the budget: kept
        assert parse_python(small, None) is not parse_python(small, None)  # nothing left
    with sharing_parses(max_nodes=size - 1):
        assert parse_python(SOURCE, None) is not parse_python(SOURCE, None)  # one over: not kept
        kept = parse_python(small, None)
        assert parse_python(small, None) is kept  # a smaller tree still fits
        share = _helpers._PARSE_SHARE.get()
        assert share is not None and share.room == size - 1 - _nodes(small)
    monkeypatch.setattr(_helpers, "SHARED_TREE_MAX_NODES", 0)
    with sharing_parses():
        assert parse_python(small, None) is not parse_python(small, None)


def test_the_node_budget_is_the_one_the_scanners_page_states() -> None:
    """The budget is the scan's memory bound (about 260 bytes a node on 3.12), so
    the page that states it holds it."""
    assert _helpers.SHARED_TREE_MAX_NODES == 1_000_000
    page = " ".join((REPO / "kb" / "areas" / "scanners.md").read_text(encoding="utf-8").split())
    assert "`SHARED_TREE_MAX_NODES` (1,000,000, about 250 MiB on 3.12)" in page


@pytest.mark.parametrize("budget, counted", [(3, 1), (0, 0)], ids=["too big", "budget spent"])
def test_a_tree_too_big_to_keep_is_counted_at_most_once(
    budget: int, counted: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A declined source is not walked again to learn it still does not fit, and
    once the budget is spent no tree is walked to count it at all: past the
    budget a parse costs what it did before sharing."""
    walks = 0
    real_walk = ast.walk

    def counting(node: ast.AST):  # type: ignore[no-untyped-def]
        nonlocal walks
        walks += 1
        return real_walk(node)

    with sharing_parses(max_nodes=budget):
        monkeypatch.setattr(ast, "walk", counting)
        for _ in range(5):
            parse_python(SOURCE, None)
        monkeypatch.setattr(ast, "walk", real_walk)
    assert walks == counted


# ---------------------------------------------------------------------------
# walk_nodes
# ---------------------------------------------------------------------------

def test_walk_nodes_meets_the_nodes_in_ast_walks_order() -> None:
    with sharing_parses():
        tree = parse_python(SOURCE, None)
        listed = walk_nodes(tree)
        assert next(listed) is tree  # an iterator, as ast.walk's generator is
        whole = [tree, *listed]
        assert len(whole) == len(list(ast.walk(tree)))
        assert all(a is b for a, b in zip(whole, ast.walk(tree)))
        func = tree.body[1]
        assert [id(n) for n in walk_nodes(func)] == [id(n) for n in ast.walk(func)]
    fresh = parse_python(SOURCE, None)
    assert [id(n) for n in walk_nodes(fresh)] == [id(n) for n in ast.walk(fresh)]


def test_a_tree_built_on_the_fly_is_walked_not_looked_up() -> None:
    """A kept tree is found by identity, never by an id a freed tree once had."""
    with sharing_parses():
        tree = parse_python(SOURCE, None)
        other = ast.parse(SOURCE)
        assert [id(n) for n in walk_nodes(other)] == [id(n) for n in ast.walk(other)]
        share = _helpers._PARSE_SHARE.get()
        assert share is not None
        share.walks[id(other)] = (tree, share.walks[id(tree)][1])  # an id pointing at another tree
        assert [id(n) for n in walk_nodes(other)] == [id(n) for n in ast.walk(other)]


def _ast_walk_calls(path: Path) -> list[int]:
    toks = list(tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline))
    return [
        a.start[0]
        for a, dot, word, paren in zip(toks, toks[1:], toks[2:], toks[3:])
        if a.type == tokenize.NAME and a.string == "ast" and dot.string == "." and word.string == "walk"
        and paren.string == "("
    ]


def test_no_scanner_walks_a_tree_with_ast_walk() -> None:
    """A scanner walks with `walk_nodes`, which is `ast.walk` for any tree but a
    shared one, so a walk of a shared tree is never paid for twice."""
    bare = {
        f"{path.relative_to(REPO).as_posix()}:{line}"
        for path in sorted(SCANNERS.rglob("*.py"))
        if path.name != "_helpers.py"
        for line in _ast_walk_calls(path)
    }
    assert not bare, sorted(bare)
    assert _ast_walk_calls(SCANNERS / "_helpers.py")  # the check reads what it means to


# ---------------------------------------------------------------------------
# Every scanner, over the fixtures
# ---------------------------------------------------------------------------

# Fixture trees with the most Python that opens scanners' gates; the 18 vendor and
# monorepo projects of the 25 Dec 2026 measurement and all of tests/fixtures were
# checked the same way (no tree changed) when sharing came in.
_PYTHON_ROOTS = (
    "taint", "mcp_server_code", "ssrf_gaps", "header_class", "agent_gates", "mcp_spec_2026",
    "mcp_authz_code", "spec_2026_results_elicitation", "host_gate", "auth_prefix", "a2a_v1",
    "dns_rebind", "policy_failopen", "mcp_codeexec_sandbox", "incidents", "mcp_stateless",
)
_NEW_ATTRIBUTES_ALLOWED = {_helpers._CHAIN_ENDS}  # chain_ends' memo: a function of its subtree


def _record_kept(monkeypatch: pytest.MonkeyPatch) -> list[tuple[ast.Module, str, list[ast.AST]]]:
    kept: list[tuple[ast.Module, str, list[ast.AST]]] = []
    real_keep = _helpers._ParseShare.keep

    def keep(self: _helpers._ParseShare, source: str | bytes, tree: ast.Module) -> None:
        real_keep(self, source, tree)
        listed = self.walks.get(id(tree))
        if listed is not None and listed[0] is tree:
            kept.append((tree, ast.dump(tree, include_attributes=True), listed[1]))

    monkeypatch.setattr(_helpers._ParseShare, "keep", keep)
    return kept


@pytest.mark.parametrize("name", _PYTHON_ROOTS)
def test_no_scanner_changes_a_tree_it_shares(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every registered scanner runs over the fixture with every tree shared; each
    tree must end as it was parsed, with the same walk, and no node may carry an
    attribute a scanner added (a later scanner would read it)."""
    monkeypatch.setattr(_helpers, "SHARED_TREE_MAX_NODES", 10**9)
    kept = _record_kept(monkeypatch)
    run_scan(FIXTURES / name)
    assert kept, f"no Python tree was shared under {name}"
    for tree, dump, listed in kept:
        assert ast.dump(tree, include_attributes=True) == dump
        assert all(a is b for a, b in zip(listed, ast.walk(tree)))
        for node in listed:
            added = set(vars(node)) - set(node._fields) - set(node._attributes) - _NEW_ATTRIBUTES_ALLOWED
            assert not added, (type(node).__name__, getattr(node, "lineno", None), sorted(added))


def _report(name: str) -> list[dict[str, object]]:
    result = run_scan(FIXTURES / name)
    return sorted((dataclasses.asdict(f) for f in result.findings), key=repr)


@pytest.mark.parametrize("name", ["header_class", "mcp_server_code", "agent_gates"])
def test_sharing_changes_no_finding(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """The same findings with every tree shared, with a budget that keeps only some,
    and with nothing shared (the scan before sharing)."""
    monkeypatch.setattr(_helpers, "SHARED_TREE_MAX_NODES", 0)
    alone = _report(name)
    assert alone
    for budget in (500, 10**9):
        monkeypatch.setattr(_helpers, "SHARED_TREE_MAX_NODES", budget)
        assert _report(name) == alone, budget

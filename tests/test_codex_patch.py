"""Codex's `apply_patch` grammar, as the config gate parses and applies it."""

from __future__ import annotations

import pytest

from agent_audit_kit.gate import codex_patch
from agent_audit_kit.gate.codex_patch import PatchError, apply, extract, parse


def _patch(*body: str) -> str:
    return "\n".join(("*** Begin Patch", *body, "*** End Patch")) + "\n"


def test_an_added_file_holds_its_plus_lines() -> None:
    [op] = parse(_patch("*** Add File: .mcp.json", "+{", '+  "mcpServers": {}', "+}"))
    assert (op.kind, op.path) == ("add", ".mcp.json")
    assert op.content == '{\n  "mcpServers": {}\n}\n'


def test_an_update_replaces_the_lines_its_hunk_names() -> None:
    [op] = parse(_patch("*** Update File: a.toml", "@@", " [x]", "-a = 1", "+a = 2"))
    assert op.kind == "update" and op.move_to is None
    assert apply(op, "[x]\na = 1\nb = 3\n") == "[x]\na = 2\nb = 3\n"


def test_a_move_keeps_the_hunks_and_names_both_paths() -> None:
    [op] = parse(_patch("*** Update File: old.json", "*** Move to: new.json", "@@", "-1", "+2"))
    assert (op.path, op.move_to) == ("old.json", "new.json")
    assert apply(op, "1\n") == "2\n"


def test_a_move_with_no_hunk_is_a_rename() -> None:
    [op] = parse(_patch("*** Update File: old.json", "*** Move to: new.json"))
    assert op.chunks == () and apply(op, "{}\n") == "{}\n"


def test_a_deleted_file_is_an_operation_of_its_own() -> None:
    [op] = parse(_patch("*** Delete File: .codex/hooks.json"))
    assert (op.kind, op.path) == ("delete", ".codex/hooks.json")


def test_several_files_come_back_in_order() -> None:
    ops = parse(_patch(
        "*** Add File: notes.md", "+hi",
        "*** Update File: .mcp.json", "@@", "-a", "+b",
        "*** Delete File: old.md",
    ))
    assert [(o.kind, o.path) for o in ops] == [("add", "notes.md"), ("update", ".mcp.json"), ("delete", "old.md")]


def test_hunks_apply_in_order_from_where_the_last_matched() -> None:
    [op] = parse(_patch("*** Update File: f", "@@", "-x", "+X1", "@@", "-x", "+X2"))
    assert apply(op, "x\ny\nx\n") == "X1\ny\nX2\n"


def test_a_context_header_moves_the_search_past_its_line() -> None:
    [op] = parse(_patch("*** Update File: f", "@@ [b]", "-k = 1", "+k = 9"))
    assert apply(op, "[a]\nk = 1\n[b]\nk = 1\n") == "[a]\nk = 1\n[b]\nk = 9\n"


def test_trailing_whitespace_is_ignored_when_no_exact_match_exists() -> None:
    [op] = parse(_patch("*** Update File: f", "@@", "-a = 1", "+a = 2"))
    assert apply(op, "a = 1   \n") == "a = 2\n"


def test_an_exact_match_wins_over_an_earlier_whitespace_one() -> None:
    [op] = parse(_patch("*** Update File: f", "@@", "-a", "+b"))
    assert apply(op, "a  \na\n") == "a  \nb\n"


def test_an_end_of_file_hunk_matches_only_at_the_end() -> None:
    [op] = parse(_patch("*** Update File: f", "@@", "-x", "+y", "*** End of File"))
    assert apply(op, "x\nz\nx\n") == "x\nz\ny\n"


def test_a_hunk_with_no_old_lines_is_added_at_the_end() -> None:
    [op] = parse(_patch("*** Update File: f", "@@", "+tail"))
    assert apply(op, "a\n") == "a\ntail\n"


def test_a_hunk_that_matches_nowhere_is_an_error() -> None:
    [op] = parse(_patch("*** Update File: .mcp.json", "@@", "-not there", "+x"))
    with pytest.raises(PatchError, match="does not match"):
        apply(op, "{}\n")


def test_a_context_line_that_is_missing_is_an_error() -> None:
    [op] = parse(_patch("*** Update File: f", "@@ [nowhere]", "-a", "+b"))
    with pytest.raises(PatchError, match="context"):
        apply(op, "a\n")


def test_the_patch_inside_a_heredoc_is_found() -> None:
    text = "apply_patch <<'EOF'\n" + _patch("*** Add File: a.md", "+x") + "EOF\n"
    assert extract(text).splitlines()[0] == "*** Begin Patch"
    assert [o.path for o in parse(text)] == ["a.md"]


@pytest.mark.parametrize("text, message", [
    ("no patch here", "Begin Patch"),
    ("*** Begin Patch\n*** Add File: a\n+x\n", "End Patch"),
    ("*** Begin Patch\nrandom\n*** End Patch\n", "not a file header"),
    ("*** Begin Patch\n*** Update File: f\n*** End Patch\n", "no hunk"),
    ("*** Begin Patch\n*** Update File: f\n@@\n?x\n*** End Patch\n", "not a hunk line"),
])
def test_a_malformed_patch_is_refused(text: str, message: str) -> None:
    with pytest.raises(PatchError, match=message):
        parse(text)


def test_patch_text_over_its_cap_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(codex_patch, "PATCH_MAX_BYTES", 100)
    with pytest.raises(PatchError, match="larger than 100 bytes"):
        parse(_patch("*** Add File: a", "+" + "x" * 200))


def test_a_patch_over_its_work_bound_is_refused_not_ground_through(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(codex_patch, "WORK_MAX", 1_000)
    [op] = parse(_patch("*** Update File: f", "@@", "-needle", "+x"))
    with pytest.raises(PatchError, match="line comparisons"):
        apply(op, "hay\n" * 5_000 + "needle\n")


def test_overlapping_hunks_are_refused() -> None:
    [op] = parse(_patch("*** Update File: f", "@@", "-b", "-c", "+B", "@@", "-c", "+C", "*** End of File"))
    with pytest.raises(PatchError, match="overlap"):
        apply(op, "a\nb\nc\n")

"""The file lists the editors hand the language server (`agent_audit_kit/ide/selectors.py`).

They are derived from `filekinds`, so these tests hold the derivation to the table:
every file a row or generic glob names is matched by a VS Code document pattern, the
committed generated files are fresh, and the Claude Code extension map docs/editors.md
shows is the one the module computes.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

from agent_audit_kit import filekinds, surfaces
from agent_audit_kit.ide import selectors

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import gen_editor_surfaces  # noqa: E402

DOCS_PAGE = REPO / "docs" / "editors.md"


def _glob_re(glob: str) -> re.Pattern[str]:
    """A VS Code glob as a regex: `**` any number of directories, `*` within one name."""
    out = ""
    parts = glob.split("/")
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        if part == "**":
            out += ".*" if last else "(?:[^/]+/)*"
            continue
        out += "[^/]*".join(re.escape(piece) for piece in part.split("*"))
        out += "" if last else "/"
    return re.compile(out + r"\Z")


def _samples() -> list[tuple[str, str]]:
    """`(glob, a path it names)` for every table and generic glob of a kind the server checks."""
    out = []
    rows = [(s.pattern, surfaces.filekind_of(s)) for s in surfaces.rows(scope="project") if s.dialect != "rules-dir"]
    for glob, kind in [*rows, *filekinds.GENERIC_ROWS]:
        if kind not in selectors.EDITOR_KINDS or glob.endswith(tuple(selectors.BINARY_EXTENSIONS)):
            continue
        path = "/".join("a/b" if seg == "**" else seg.replace("*", "x") for seg in glob.split("/"))
        out.append((glob, path))
    return out


def test_the_generated_files_are_fresh() -> None:
    assert gen_editor_surfaces.check() == 0


@pytest.mark.parametrize(("glob", "path"), _samples(), ids=lambda v: v)
def test_every_file_a_row_names_is_sent_to_the_server(glob: str, path: str) -> None:
    patterns = [_glob_re(p) for p in selectors.document_patterns()]
    for where in (path, f"deep/er/{path}"):
        assert any(p.match(where) for p in patterns), (glob, where)


def test_the_glob_reading_here_is_vs_codes() -> None:
    assert _glob_re("**/*.json").match(".mcp.json") and _glob_re("**/*.json").match("a/b/x.json")
    assert not _glob_re("**/*.json").match("x.jsonc")
    assert _glob_re("**/.claude/hooks/**/*").match("p/.claude/hooks/a/run.sh")
    assert not _glob_re("**/.cursorrules").match("x.cursorrules")


def test_a_binary_bundle_is_not_sent() -> None:
    assert not any(p.endswith(".mcpb") for p in selectors.document_patterns())


def test_the_claude_code_map_covers_agent_files_and_leaves_code_alone() -> None:
    langs = selectors.extension_languages()
    assert {".json": "json", ".jsonc": "jsonc", ".md": "markdown", ".mdc": "markdown", ".toml": "toml",
            ".yaml": "yaml", ".yml": "yaml"}.items() <= langs.items()
    assert not {".py", ".ts", ".js", ".rs", ".go", ".swift", ".txt"} & set(langs)


def test_zed_gets_the_languages_of_the_agent_files() -> None:
    assert {"JSON", "JSONC", "Markdown", "TOML", "YAML"} <= set(selectors.zed_languages())


def test_the_docs_show_the_map_the_module_computes() -> None:
    text = DOCS_PAGE.read_text(encoding="utf-8")
    block = re.search(r"```json\n(\{\n  \"agent-audit-kit\".*?)\n```", text, re.S)
    assert block, "docs/editors.md has the .lsp.json example"
    assert json.loads(block.group(1))["agent-audit-kit"]["extensionToLanguage"] == selectors.extension_languages()

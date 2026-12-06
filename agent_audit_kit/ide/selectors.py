"""Which files an editor hands the language server, derived from `filekinds`.

An editor decides which buffers it sends a language server before the server sees
them: VS Code by a document selector of globs, Claude Code's plugin `.lsp.json` by
file extension, Zed by language name. Each list here is computed from the rows that
decide a file's kind (`surfaces.CLIENTS` through `filekinds`, then
`filekinds.GENERIC_ROWS`), so a client path added to the table reaches the editors
with no second list to update. `scripts/gen_editor_surfaces.py` writes the VS Code
and Zed lists into their extensions; `tests/test_editor_surfaces.py` holds them fresh.

The lists are a coarse filter: `**/*.json` sends every JSON file, and the server
classifies each one exactly, answering a file of kind `other` with no diagnostics
before any scanner loads. A name no glob of a few characters can express (a
`.cursorrules` file, a `Dockerfile`) is listed by its own glob.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from agent_audit_kit import filekinds, surfaces

__all__ = [
    "BINARY_EXTENSIONS",
    "EDITOR_KINDS",
    "document_patterns",
    "extension_languages",
    "extensions",
    "zed_languages",
]

#: Every kind the server checks: all of `filekinds.KINDS` but `other`, the kinds
#: `aak check-file` checks.
EDITOR_KINDS: frozenset[str] = frozenset(k for k in filekinds.KINDS if k != filekinds.OTHER)

#: Extensions of files no editor opens as text (an MCP Bundle is a zip archive).
BINARY_EXTENSIONS: frozenset[str] = frozenset({".mcpb"})

#: An LSP language identifier per extension (the protocol's list, then VS Code's
#: ids for the formats it lacks). An extension not listed is sent as `plaintext`.
_LANGUAGE_IDS: dict[str, str] = {
    ".json": "json", ".jsonc": "jsonc", ".code-workspace": "jsonc",
    ".md": "markdown", ".mdc": "markdown",
    ".toml": "toml", ".yaml": "yaml", ".yml": "yaml",
    ".py": "python", ".pth": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascriptreact",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "typescriptreact",
    ".vue": "vue", ".svelte": "svelte", ".html": "html", ".htm": "html",
    ".rs": "rust", ".go": "go", ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
    ".cs": "csharp", ".php": "php", ".rb": "ruby", ".swift": "swift",
    ".sh": "shellscript", ".bash": "shellscript", ".zsh": "shellscript",
    ".ps1": "powershell", ".sql": "sql",
    ".xml": "xml", ".csproj": "xml", ".fsproj": "xml", ".vbproj": "xml", ".props": "xml", ".config": "xml",
    ".gradle": "groovy", ".env": "dotenv", ".dockerfile": "dockerfile",
    ".cfg": "ini", ".conf": "ini", ".cnf": "ini",
}

#: Zed's language name per extension, for the languages Zed or its first-party
#: extensions name this way. An extension not listed has no Zed language here.
_ZED_LANGUAGES: dict[str, str] = {
    ".json": "JSON", ".jsonc": "JSONC", ".md": "Markdown", ".toml": "TOML", ".yaml": "YAML", ".yml": "YAML",
    ".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript", ".tsx": "TSX",
    ".rs": "Rust", ".go": "Go", ".sh": "Shell Script", ".bash": "Shell Script", ".zsh": "Shell Script",
}


def _globs(kinds: frozenset[str]) -> Iterator[str]:
    """The table's and the generic globs of `kinds`, in table order."""
    for surface in surfaces.rows(scope="project"):
        if surface.dialect != "rules-dir" and surfaces.filekind_of(surface) in kinds:
            yield surface.pattern
    for glob, kind in filekinds.GENERIC_ROWS:
        if kind in kinds:
            yield glob


def _extension(name: str) -> str | None:
    """The extension every file a glob's last segment matches ends with, or None.

    `settings.json` and `*.versions.toml` end with a literal extension; `Dockerfile`,
    `.cursorrules`, `nginx*` and `Dockerfile.*` do not (a leading dot alone is a name,
    not an extension).
    """
    tail = name.rsplit("*", 1)[-1]
    stem, dot, ext = tail.rpartition(".")
    if not dot or not ext:
        return None
    if not stem and "*" not in name:
        return None  # `.cursorrules`, `.env`: a dot file's name, no extension
    return "." + ext


def extensions(kinds: Iterable[str] = EDITOR_KINDS) -> tuple[str, ...]:
    """The extensions of the files of `kinds` that carry one, binary ones left out, sorted."""
    chosen = frozenset(kinds)
    found = {_extension(glob.rsplit("/", 1)[-1]) for glob in _globs(chosen)}
    return tuple(sorted(e for e in found if e is not None and e not in BINARY_EXTENSIONS))


def document_patterns(kinds: Iterable[str] = EDITOR_KINDS) -> tuple[str, ...]:
    """Globs that match every file of `kinds` at any depth, for a VS Code document selector.

    A file with an extension is matched by `**/*<ext>`; any other by its own glob below
    `**/` (`**/.cursorrules`, `**/.clinerules/*`, `**/Dockerfile.*`). Sorted.
    """
    chosen = frozenset(kinds)
    out = {f"**/*{ext}" for ext in extensions(chosen)}
    for glob in _globs(chosen):
        if _extension(glob.rsplit("/", 1)[-1]) is None:
            out.add(glob if glob.startswith("**/") else "**/" + glob)
    return tuple(sorted(out))


def extension_languages(kinds: Iterable[str] = filekinds.AGENT_SURFACE_KINDS) -> dict[str, str]:
    """`{extension: LSP language id}` for the files of `kinds` that carry an extension:
    the `extensionToLanguage` map of a Claude Code plugin's `.lsp.json`.

    By default the agent files only (`filekinds.AGENT_SURFACE_KINDS`, which covers
    `package.json` and `pyproject.toml` through `.json` and `.toml`): a map by
    extension alone would send every `.swift` file for `Package.swift`, so code and
    manifest files are left to the language servers already running for them."""
    return {ext: _LANGUAGE_IDS.get(ext, "plaintext") for ext in extensions(kinds)}


def zed_languages(kinds: Iterable[str] = EDITOR_KINDS) -> tuple[str, ...]:
    """The Zed language names of the files of `kinds`, sorted: what a Zed extension's
    language server lists under `languages`. Zed attaches a server by language, so a
    file with no Zed language (a `.mdc` rule, a `Dockerfile`) is not sent from Zed."""
    return tuple(sorted({_ZED_LANGUAGES[e] for e in extensions(kinds) if e in _ZED_LANGUAGES}))

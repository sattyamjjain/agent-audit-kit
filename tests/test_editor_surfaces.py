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


# --- the extensions read the generated lists ---------------------------------

VSCODE = REPO / "vscode-extension"
ZED = REPO / "editors" / "zed"


def _toml(path: Path) -> dict:
    try:
        import tomllib
    except ModuleNotFoundError:  # 3.9 / 3.10, where the project ships tomli
        import tomli as tomllib  # type: ignore[no-redef]
    return tomllib.loads(path.read_text(encoding="utf-8"))


def _package() -> dict:
    return json.loads((VSCODE / "package.json").read_text(encoding="utf-8"))


def test_zed_starts_the_server_for_the_generated_languages() -> None:
    listed = [
        line for line in (ZED / "languages.generated.txt").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    manifest = _toml(ZED / "extension.toml")
    assert manifest["language_servers"]["agent-audit-kit"]["languages"] == listed == list(selectors.zed_languages())


def test_the_vscode_client_selects_the_generated_patterns() -> None:
    """The document selector is built from `DOCUMENT_PATTERNS`, not a list typed beside it."""
    command = (VSCODE / "src" / "serverCommand.ts").read_text(encoding="utf-8")
    client = (VSCODE / "src" / "lsp.ts").read_text(encoding="utf-8")
    assert 'import { DOCUMENT_PATTERNS } from "./surfaces.generated";' in command
    assert re.search(r"DOCUMENT_PATTERNS\.map\(\(pattern\) => \(\{ scheme: \"file\", pattern \}\)\)", command)
    assert "documentSelector: documentSelector()," in client


def test_the_vscode_types_are_the_engine_floor() -> None:
    """`tsc` checks the code against the oldest VS Code the manifest claims, and vsce
    refuses types newer than the engine, so the two name one version."""
    package = _package()
    engine = package["engines"]["vscode"]
    assert re.fullmatch(r"\^\d+\.\d+\.\d+", engine), engine
    assert package["devDependencies"]["@types/vscode"] == engine[1:]


def test_the_vscode_extension_activates_on_every_agent_file_language() -> None:
    events = set(_package()["activationEvents"])
    wanted = {f"onLanguage:{lang}" for lang in selectors.extension_languages().values() if lang != "plaintext"}
    assert wanted <= events, sorted(wanted - events)
    assert {"workspaceContains:**/.mcp.json", "workspaceContains:**/SKILL.md"} <= events


def test_only_user_settings_choose_the_server_command() -> None:
    """A workspace's `.vscode/settings.json` must not pick the program the editor runs:
    a cloned repository could otherwise run any command the moment it is opened."""
    setting = _package()["contributes"]["configuration"]["properties"]["agent-audit-kit.languageServer.command"]
    assert setting["scope"] == "machine"
    assert setting["default"] == []


def test_both_extensions_start_the_same_server_command() -> None:
    """VS Code (serverCommand.ts) and Zed (lib.rs) start `agent-audit-kit inspect-ide
    --serve`, and pin `uvx` to their own version when they fall back to it."""
    ts = (VSCODE / "src" / "serverCommand.ts").read_text(encoding="utf-8")
    rust = (ZED / "src" / "lib.rs").read_text(encoding="utf-8")
    ts_args = re.search(r"SERVER_ARGS: readonly string\[\] = \[([^\]]*)\]", ts)
    rust_args = re.search(r"SERVER_ARGS: \[&str; \d+\] = \[([^\]]*)\]", rust)
    assert ts_args and rust_args
    assert re.findall(r'"([^"]+)"', ts_args.group(1)) == re.findall(r'"([^"]+)"', rust_args.group(1)) == [
        "inspect-ide", "--serve",
    ]
    assert "agent-audit-kit==${extensionVersion}" in ts
    assert 'format!("agent-audit-kit=={}", env!("CARGO_PKG_VERSION"))' in rust


def test_the_vscode_client_sets_no_transport() -> None:
    """vscode-languageclient appends `--stdio` to an executable's arguments when the
    transport is set to stdio, and `inspect-ide` takes no such option; left unset,
    the client still talks over stdin and stdout."""
    client = (VSCODE / "src" / "lsp.ts").read_text(encoding="utf-8")
    assert "TransportKind" not in client and "transport:" not in client


def test_the_vsix_ships_its_runtime_dependency_and_no_agent_notes() -> None:
    ignored = [
        line.strip() for line in (VSCODE / ".vscodeignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert "CLAUDE.md" in ignored and "out/test/**" in ignored and "src/**" in ignored
    assert not {"node_modules/**", "node_modules/", "node_modules"} & set(ignored), (
        "vscode-languageclient is loaded at run time, so node_modules/ must be packed"
    )
    assert set(_package()["dependencies"]) == {"vscode-languageclient"}


def test_scan_diagnostics_link_the_rule_page_the_cli_links() -> None:
    from agent_audit_kit.rules.links import HELP_URI_BASE, help_uri

    messages = (VSCODE / "src" / "messages.ts").read_text(encoding="utf-8")
    base = re.search(r'export const RULE_PAGE_BASE = "([^"]+)";', messages)
    assert base and base.group(1) + "AAK-MCP-001/" == help_uri("AAK-MCP-001") == f"{HELP_URI_BASE}/AAK-MCP-001/"
    shared = (VSCODE / "src" / "diagnostics.ts").read_text(encoding="utf-8")
    assert "{ value: shape.code.value, target: vscode.Uri.parse(shape.code.target) }" in shared


def test_scan_and_sarif_build_diagnostics_one_way_and_never_as_hints() -> None:
    """Both paths go through `makeDiagnostic`, so they cannot drift apart, and no
    source writes a Hint: VS Code leaves Hints out of the Problems panel and F8, so
    a count of findings "shown in Problems" would include ones it does not list."""
    for name in ("extension.ts", "sarifReader.ts"):
        text = (VSCODE / "src" / name).read_text(encoding="utf-8")
        assert "makeDiagnostic(" in text and "new vscode.Diagnostic(" not in text, name
    for source in (VSCODE / "src").rglob("*.ts"):
        assert "DiagnosticSeverity.Hint" not in source.read_text(encoding="utf-8"), source.name


def test_the_scan_matches_the_servers_findings_from_the_clients_own_collection() -> None:
    """All three paths write source AgentAuditKit, so the scan tells the server's
    findings from its own by collection, never by `vscode.languages.getDiagnostics`;
    and it filters again whenever the client stores a file's diagnostics."""
    from agent_audit_kit.ide import lsp_diag

    client = (VSCODE / "src" / "lsp.ts").read_text(encoding="utf-8")
    extension = (VSCODE / "src" / "extension.ts").read_text(encoding="utf-8")
    messages = (VSCODE / "src" / "messages.ts").read_text(encoding="utf-8")
    assert f'export const DIAGNOSTIC_SOURCE = "{lsp_diag.SOURCE}";' in messages
    assert "this.client?.diagnostics?.get(uri)" in client
    assert "handleDiagnostics: (uri, diagnostics, next) => {" in client
    # Each publication carries whether the document is open and has unsaved changes,
    # which decide hidden, fixed on disk and closed (scanView.ts).
    assert "this.published.fire({ uri: key, open: document !== undefined, dirty: document?.isDirty ?? false });" in client
    assert "languageServer.onDidPublish((publication) => scanView.serverPublished(publication))" in extension
    assert "languageServer.onDidStop(() => scanView.serverStopped())" in extension
    # A crashed server clears its diagnostics with no publication and no stop() call.
    assert "client.onDidChangeState(whenStopped(State.Stopped, () => this.stopped.fire()))" in client
    # Rules the server runs on the file alone are hidden only while it reports them.
    assert "new Set(PARTIAL_RULES)" in extension
    generated = (VSCODE / "src" / "surfaces.generated.ts").read_text(encoding="utf-8")
    from agent_audit_kit import fastpath

    listed = re.search(r"export const PARTIAL_RULES: string\[\] = \[\n(.*?)\];", generated, re.S)
    assert listed and re.findall(r'"([^"]+)"', listed.group(1)) == sorted(fastpath.PARTIAL_RULES)
    assert "scanView.replace(findingsToDiagnostics(" in extension
    for source in (VSCODE / "src").rglob("*.ts"):
        assert "languages.getDiagnostics" not in source.read_text(encoding="utf-8"), source.name


def test_shutdown_stops_the_server_before_the_scan_collection_goes() -> None:
    """The server's stop makes the scan publish again, so the collection must outlive
    it; the guarded sink then shuts before the collection is disposed."""
    extension = (VSCODE / "src" / "extension.ts").read_text(encoding="utf-8")
    teardown = extension[extension.index("export async function deactivate(): Promise<void> {"):]
    order = ["await server?.stop();", "scanSink?.dispose();", "diagnosticCollection?.dispose();"]
    assert [teardown.index(step) for step in order] == sorted(teardown.index(step) for step in order)
    assert "scanSink = guardedSink<vscode.Diagnostic>(" in extension


def test_settings_writes_restart_the_server_through_a_debounce() -> None:
    extension = (VSCODE / "src" / "extension.ts").read_text(encoding="utf-8")
    handler = extension[extension.index("onDidChangeConfiguration("):]
    handler = handler[: handler.index("}),")]
    assert "restartSoon.trigger();" in handler and ".restart()" not in handler
    assert "debounced(() => void languageServer?.restart(), SETTINGS_RESTART_DELAY_MS" in extension


def test_the_extension_offers_no_quick_fix() -> None:
    """AAK edits nothing from the editor, so no code action claims to: a remediation
    shown as a Quick Fix title read as a fix that did nothing."""
    for source in (VSCODE / "src").glob("*.ts"):
        text = source.read_text(encoding="utf-8")
        assert "registerCodeActionsProvider" not in text and "CodeActionKind.QuickFix" not in text, source.name


def test_every_message_says_whose_it_is() -> None:
    """Each notification the extension writes starts with AgentAuditKit, so a screen
    reader names the extension first, and none prints a count as `finding(s)`."""
    shown = re.compile(r"show(?:Information|Warning|Error)Message\(\s*[`\"]([^`\"]*)")
    found = []
    for source in (VSCODE / "src").glob("*.ts"):
        text = source.read_text(encoding="utf-8")
        found += [(source.name, m.group(1)) for m in shown.finditer(text)]
        assert "(s)" not in text, source.name
    assert len(found) >= 5, found
    # The scan's finished message is built in messages.ts (scanFinishedMessage).
    messages = (VSCODE / "src" / "messages.ts").read_text(encoding="utf-8")
    assert "return `AgentAuditKit: scan finished, ${findingCount(total)}${already}.`;" in messages
    assert [f for f in found if not f[1].startswith("AgentAuditKit")] == []


def test_buttons_keep_one_label_and_the_log_takes_focus() -> None:
    """One label per action across messages, and the log command moves focus to the
    log (`show(true)` keeps it in the editor, so a screen reader hears nothing)."""
    for source in (VSCODE / "src").glob("*.ts"):
        text = source.read_text(encoding="utf-8")
        assert '"Open Setting"' not in text, source.name
        assert ".show(true)" not in text, source.name


def test_settings_and_commands_read_as_words() -> None:
    """A plain `description` shows backticks literally, and a slash in a title is read
    out as "slash"."""
    contributes = _package()["contributes"]
    for key, setting in contributes["configuration"]["properties"].items():
        assert "`" not in setting.get("description", ""), f"{key}: use markdownDescription for code"
        if "enum" in setting:
            assert len(setting.get("enumDescriptions", [])) == len(setting["enum"]), key
    for command in contributes["commands"]:
        assert "/" not in command["title"], command["title"]


@pytest.mark.parametrize("copy", ["vscode-extension/LICENSE", "editors/zed/LICENSE"])
def test_the_extension_licence_is_the_projects(copy: str) -> None:
    assert (REPO / copy).read_bytes() == (REPO / "LICENSE").read_bytes()

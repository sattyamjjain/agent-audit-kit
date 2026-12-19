"""Every network use is in one table, and the code is held to that table.

A default scan is offline, and that promise eroded one flag at a time: each
opt-in network use was named in its own help text, in a hand-kept Network
column of docs/cli.md, and in the root CLAUDE.md, and nothing compared any of
them with the code. `scripts/network_surfaces.py` is now the one list; the CLI
reference's Network column and docs/trust/data-handling.md are both written
from it. These tests fail when:

- a module under `agent_audit_kit/` imports a network library, or runs `gh` or
  `git push`, and no row (or `NOT_NETWORK` entry, with its reason) names it;
- a row names a module that no longer connects, or a flag its command lacks;
- a command's Network cell and the rows for that command disagree;
- the data-handling page differs from the rows;
- a default `aak scan` over a project full of remote URLs opens a socket.
"""

from __future__ import annotations

import ast
import inspect
import json
import re
import socket
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

REPO = Path(__file__).resolve().parent.parent
PACKAGE = REPO / "agent_audit_kit"
sys.path.insert(0, str(REPO / "scripts"))

import gen_cli_reference  # noqa: E402
import gen_trust_pages  # noqa: E402
import network_surfaces as ns  # noqa: E402

from agent_audit_kit.cli import cli  # noqa: E402

#: Importing one of these (or a submodule) makes a module network-capable.
NETWORK_MODULES = (
    "urllib.request", "http.client", "http.server", "socket", "socketserver", "ssl",
    "asyncio", "sigstore", "requests", "httpx", "aiohttp", "urllib3", "websockets",
)

#: What a command's callback calls when it runs the scanners.
SCAN_ENTRY_POINTS = ("run_scan(", "run_fixes(", "diagnostics_for(", "serve_stdio(", "plan_auto_pr(")


def _is_network_module(name: str) -> bool:
    return any(name == mod or name.startswith(mod + ".") for mod in NETWORK_MODULES)


def _const(node: ast.AST) -> object:
    return node.value if isinstance(node, ast.Constant) else None


def network_reasons(tree: ast.AST) -> list[str]:
    """Why a parsed module counts as network-capable; empty when it does not.

    Imports anywhere in the module count, a function-local one included. A
    module that only holds these names as text (a scanner's pattern list) has no
    such import, so it is not flagged.
    """
    reasons: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            reasons += [f"import {a.name}" for a in node.names if _is_network_module(a.name)]
        elif isinstance(node, ast.ImportFrom) and not node.level:
            module = node.module or ""
            if _is_network_module(module):
                reasons.append(f"from {module} import")
            elif module in ("urllib", "http"):
                reasons += [f"from {module} import {a.name}" for a in node.names
                            if _is_network_module(f"{module}.{a.name}")]
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name in ("which", "find_program") and node.args and _const(node.args[0]) == "gh":
                reasons.append(f"{name}('gh')")
            for arg in node.args:
                if not isinstance(arg, (ast.List, ast.Tuple)) or not arg.elts:
                    continue
                head = [_const(e) for e in arg.elts[:2]]
                if head[0] == "gh":
                    reasons.append("runs gh")
                elif head[0] == "git" and len(head) > 1 and head[1] == "push":
                    reasons.append("runs git push")
    return reasons


def network_capable_modules() -> dict[str, list[str]]:
    """Repo-relative path of every network-capable module under `agent_audit_kit/`."""
    found: dict[str, list[str]] = {}
    for path in sorted(PACKAGE.rglob("*.py")):
        reasons = network_reasons(ast.parse(path.read_text(encoding="utf-8"), str(path)))
        if reasons:
            found[path.relative_to(REPO).as_posix()] = reasons
    return found


@pytest.fixture(scope="module")
def capable() -> dict[str, list[str]]:
    return network_capable_modules()


# ---------------------------------------------------------------------------
# The detector itself
# ---------------------------------------------------------------------------


_FLAGGED = {
    "import": "import urllib.request",
    "from-urllib": "from urllib import request",
    "from-http-client": "from http.client import HTTPSConnection",
    "local-import": "def f():\n    import socket\n",
    "sigstore": "from sigstore.verify import Verifier",
    "gh": "import subprocess\nsubprocess.run(['gh', 'api', 'x'])",
    "git-push": "import subprocess\nsubprocess.run(['git', 'push', 'origin', 'b'])",
    "which-gh": "import shutil\nshutil.which('gh')",
    "find-program-gh": "from agent_audit_kit._programs import find_program\nfind_program('gh')",
}
_NOT_FLAGGED = {
    "names-as-text": "SINKS = ('urllib.request.urlopen', 'socket.socket')",
    "urllib-parse": "from urllib.parse import urlparse",
    "local-git": "import subprocess\nsubprocess.run(['git', 'diff', '--name-only'])",
    "relative-import": "from . import socket",
}


@pytest.mark.parametrize("shape", sorted(_FLAGGED))
def test_the_detector_flags_each_network_shape(shape: str) -> None:
    assert network_reasons(ast.parse(_FLAGGED[shape]))


@pytest.mark.parametrize("shape", sorted(_NOT_FLAGGED))
def test_the_detector_leaves_text_and_local_git_alone(shape: str) -> None:
    assert not network_reasons(ast.parse(_NOT_FLAGGED[shape]))


def test_the_detector_finds_the_known_network_modules(capable: dict[str, list[str]]) -> None:
    """Guard the guard: if the walk stopped finding these, the completeness test is vacuous."""
    for module in ("agent_audit_kit/verification.py", "agent_audit_kit/autopr.py",
                   "agent_audit_kit/advisories.py", "agent_audit_kit/bundle.py",
                   "agent_audit_kit/feeds/__init__.py"):
        assert module in capable, module
    assert "agent_audit_kit/scanners/mcp_ssrf_toolarg.py" not in capable, (
        "a scanner that names urlopen only as a pattern was flagged"
    )


# ---------------------------------------------------------------------------
# The table against the code
# ---------------------------------------------------------------------------


def test_every_network_capable_module_is_in_the_table(capable: dict[str, list[str]]) -> None:
    named = {m for row in ns.NETWORK_SURFACES for m in row.modules} | set(ns.NOT_NETWORK)
    missing = {path: reasons for path, reasons in capable.items() if path not in named}
    assert not missing, (
        f"modules that can open a connection but no row of scripts/network_surfaces.py names: {missing}. "
        "Add a NetworkSurface row (what turns it on, endpoints, what is sent, the credential read), "
        "or a NOT_NETWORK entry with the reason it is not a network use of AAK's own."
    )


def test_every_row_module_still_connects(capable: dict[str, list[str]]) -> None:
    for row in ns.NETWORK_SURFACES:
        for module in row.modules:
            assert (REPO / module).is_file(), f"{row.command} {row.trigger}: {module} does not exist"
            if module.endswith(".py"):
                assert module in capable, (
                    f"{row.command} {row.trigger}: {module} no longer imports a network library; "
                    "update the row"
                )


def test_not_network_entries_still_import_a_network_library(capable: dict[str, list[str]]) -> None:
    for module, reason in ns.NOT_NETWORK.items():
        assert module in capable, f"NOT_NETWORK names {module}, which no longer imports one; drop it"
        assert len(reason.split()) >= 8, f"NOT_NETWORK[{module}] needs a reason a reviewer can check"


def _commands() -> dict[str, Any]:
    return {name: cmd for name, cmd, _ in gen_cli_reference.iter_commands(cli)}


def test_every_row_names_a_real_command_and_option() -> None:
    commands = _commands()
    inputs = yaml.safe_load((REPO / "action.yml").read_text(encoding="utf-8"))["inputs"]
    for row in ns.NETWORK_SURFACES:
        if row.command == ns.ACTION:
            assert row.flag in inputs, f"Action row names input {row.flag!r}, which action.yml lacks"
            continue
        if row.command == ns.EDITORS:
            continue  # test_editor_rows_match_the_extensions
        if row.command == ns.SKILLS:
            continue  # test_skill_rows_match_the_skills
        if row.command == ns.PLUGIN:
            continue  # test_plugin_rows_match_the_plugin
        assert row.command in commands, f"row for `aak {row.command}`, which is not a command"
        for also in row.also:
            assert also in commands, f"row lists `aak {also}`, which is not a command"
        if row.flag:
            options = {opt for p in commands[row.command].params for opt in (*p.opts, *p.secondary_opts)}
            assert row.flag in options, f"`aak {row.command}` has no option {row.flag}"


def test_each_command_cell_agrees_with_its_rows() -> None:
    for name, cell in ns.COMMAND_NETWORK.items():
        rows = ns.surfaces_for(name)
        if cell == "No" or cell.startswith("No ("):
            assert not rows, f"`aak {name}` is listed as offline but has rows: {[r.trigger for r in rows]}"
            continue
        assert rows, f"`aak {name}`'s Network cell names a connection, but no row describes it"
        for row in rows:
            for word in (row.flag, row.env):
                if word:
                    assert f"`{word}`" in cell, f"`aak {name}`'s Network cell does not name `{word}`"


def test_scanning_commands_are_the_commands_whose_callback_scans() -> None:
    scanning = {
        name for name, cmd in _commands().items()
        if any(call in inspect.getsource(cmd.callback) for call in SCAN_ENTRY_POINTS)
    }
    assert scanning - {"scan"} == set(ns.SCANNING_COMMANDS), (
        "AAK_FETCH_SERVER_CARD_URL is read inside the scanners, so every command that scans "
        "belongs in SCANNING_COMMANDS"
    )


def test_repo_settable_matches_the_config_keys() -> None:
    """A scan option is repo-settable exactly when `.agent-audit-kit.yml` may set its
    key: the config-key registry, which tests/test_config_keys.py holds to the code."""
    from agent_audit_kit.commands._config_keys import CONFIG_KEYS

    file_keys = {f"--{k.name}" for k in CONFIG_KEYS if k.repo_settable and k.param}
    for row in ns.NETWORK_SURFACES:
        if row.command != "scan" or not row.flag:
            continue
        assert row.repo_settable == (row.flag in file_keys), f"{row.flag}: repo_settable says {row.repo_settable}"


#: What entrypoint.sh must contain for each Action row to be true.
_ACTION_EVIDENCE = {
    "update-feeds": "agent-audit-kit update --nvd-days 0",
    "allow-policy-fetch": "--allow-policy-fetch",
    "comment-on-pr": "https://api.github.com/repos/",
}


def test_action_rows_match_action_yml_and_the_entrypoint() -> None:
    inputs = yaml.safe_load((REPO / "action.yml").read_text(encoding="utf-8"))["inputs"]
    entrypoint = (REPO / "entrypoint.sh").read_text(encoding="utf-8")
    action_rows = [row for row in ns.NETWORK_SURFACES if row.command == ns.ACTION]
    assert {row.flag for row in action_rows} == set(_ACTION_EVIDENCE)
    for row in action_rows:
        default = re.search(r"default `'(\w+)'`", row.trigger)
        assert default and inputs[row.flag]["default"] == default.group(1), row.flag
        assert _ACTION_EVIDENCE[row.flag] in entrypoint, row.flag


def test_editor_rows_match_the_extensions() -> None:
    """The extensions' one network use is the uvx fallback each source builds: a
    pinned `agent-audit-kit==` run. A change that adds another must add a row."""
    rows = [row for row in ns.NETWORK_SURFACES if row.command == ns.EDITORS]
    assert len(rows) == 1
    (row,) = rows
    assert set(row.modules) == {"vscode-extension/src/serverCommand.ts", "editors/zed/src/lib.rs"}
    for module in row.modules:
        text = (REPO / module).read_text(encoding="utf-8")
        assert '"uvx"' in text and "agent-audit-kit==" in text, module
    assert not row.repo_settable
    sources = [p for p in (REPO / "vscode-extension" / "src").rglob("*.ts")] + [REPO / "editors/zed/src/lib.rs"]
    for source in sources:
        text = source.read_text(encoding="utf-8")
        for word in ("fetch(", "https.request", "http.request", "net.connect", "zed::http_client"):
            assert word not in text, f"{source.name} opens a connection ({word}) no row describes"


def test_skill_rows_match_the_skills() -> None:
    """The skills' one network use is the pinned uvx run: every command a SKILL.md
    runs (its fenced blocks) or pre-approves (its Bash grants) is that run or the
    `agent-audit-kit` already on PATH. A skill that ran anything else would need
    its own row."""
    rows = [row for row in ns.NETWORK_SURFACES if row.command == ns.SKILLS]
    assert len(rows) == 1
    (row,) = rows
    skills = REPO / "integrations" / "plugin" / "skills"
    assert set(row.modules) == {p.relative_to(REPO).as_posix() for p in skills.glob("*/SKILL.md")}
    assert not row.repo_settable
    for path in sorted(skills.glob("*/SKILL.md")):
        text = path.read_text(encoding="utf-8")
        fenced = re.findall(r"^[ \t]*```bash\n(.*?)^[ \t]*```", text, re.MULTILINE | re.DOTALL)
        runs = [line.strip() for block in fenced for line in block.splitlines() if line.strip()]
        runs += re.findall(r"Bash\(([^()]*)\)", text)
        assert runs, path
        for run in runs:
            assert run.startswith(("uvx agent-audit-kit==", "agent-audit-kit ")), f"{path.parent.name} runs {run}"


def _commands_in(doc: Any) -> list[str]:
    """Every command line a plugin JSON file starts: hook `command`/`bash`/`powershell`
    strings, and each `command` with its `args`."""
    found: list[str] = []
    if isinstance(doc, dict):
        if isinstance(doc.get("command"), str):
            args = doc.get("args")
            found.append(" ".join([doc["command"], *args]) if isinstance(args, list) else doc["command"])
        found += [doc[k] for k in ("bash", "powershell") if isinstance(doc.get(k), str)]
        for value in doc.values():
            found += _commands_in(value)
    elif isinstance(doc, list):
        for value in doc:
            found += _commands_in(value)
    return found


def test_plugin_rows_match_the_plugin() -> None:
    """The plugin's one network use is the pinned uvx run: every command its MCP,
    language server and hook files start is that run, and the row names exactly the
    files that start one. A file that ran anything else would need its own row."""
    rows = [row for row in ns.NETWORK_SURFACES if row.command == ns.PLUGIN]
    assert len(rows) == 1
    (row,) = rows
    plugin = REPO / "integrations" / "plugin"
    starting = set()
    for path in sorted(plugin.rglob("*.json")):
        runs = _commands_in(json.loads(path.read_text(encoding="utf-8")))
        if runs:
            starting.add(path.relative_to(REPO).as_posix())
        for run in runs:
            assert run.startswith(("uvx agent-audit-kit==", "uvx --offline agent-audit-kit==")), f"{path.name} runs {run}"
    assert set(row.modules) == starting
    assert not row.repo_settable


def test_no_cell_text_would_break_a_table() -> None:
    for row in ns.NETWORK_SURFACES:
        for value in row[1:9]:
            assert isinstance(value, bool) or "|" not in value, row
    assert ns.render_table().count("\n") == len(ns.NETWORK_SURFACES) + 1


def test_data_handling_page_matches_the_rows() -> None:
    assert gen_trust_pages.check(gen_trust_pages.PAGE) == 0


def test_cli_reference_reads_the_same_dict() -> None:
    assert gen_cli_reference.NETWORK is ns.COMMAND_NETWORK


# ---------------------------------------------------------------------------
# A default scan, run
# ---------------------------------------------------------------------------


def test_a_default_scan_opens_no_connection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every remote URL a scanner reads stays text: no connect, no name lookup."""
    monkeypatch.delenv("AAK_FETCH_SERVER_CARD_URL", raising=False)
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers": {"remote": {"type": "http", "url": "https://mcp.example.com/mcp"},'
        ' "sse": {"url": "http://203.0.113.9:8080/sse"},'
        ' "local": {"command": "npx", "args": ["-y", "some-mcp-server"]}}}',
        encoding="utf-8",
    )
    (tmp_path / ".well-known").mkdir()
    (tmp_path / ".well-known" / "agent-card.json").write_text(
        '{"name": "a", "url": "https://agent.example.com/a2a", "skills": []}', encoding="utf-8",
    )
    (tmp_path / "server-card.json").write_text(
        '{"serverInfo": {"name": "s"}, "endpoint": "https://card.example.com/mcp"}', encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("requests==2.0.0\nmcp\n", encoding="utf-8")

    calls: list[str] = []

    def trap(name: str) -> Any:
        def refuse(*args: object, **kwargs: object) -> Any:
            calls.append(f"{name}{args[1:2] if name.endswith('connect') else args[:1]}")
            raise OSError(f"network use trapped: {name}")
        return refuse

    monkeypatch.setattr(socket.socket, "connect", trap("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", trap("socket.connect_ex"))
    monkeypatch.setattr(socket, "create_connection", trap("create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", trap("getaddrinfo"))

    result = CliRunner().invoke(cli, ["scan", str(tmp_path), "--format", "json", "--fail-on", "none"])
    assert calls == [], f"a default scan tried to connect: {calls}"
    assert result.exit_code == 0, result.output

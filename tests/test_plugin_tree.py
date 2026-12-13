"""The agent plugin's tree, `integrations/plugin/` (docs/agent-plugin.md).

One tree is the plugin for seven hosts, each reading its own manifest. These tests
hold it offline, on every PR, to:

- the formats: the Agent Plugins 1.0 `plugin.json` and `mcp.json` against the
  vendored schemas, and each host manifest's keys against the keys its vendor
  documents (Claude Code's own validator runs in `agent-plugin.yml`);
- the layout the hosts need: every component path relative, inside the tree and
  present; no `bin/` (claude.ai refuses it), no root `hooks/` (Claude Code's and
  Gemini CLI's default hook files differ), no root `CLAUDE.md`, no `agents/` (Gemini
  CLI and Grok Build load every file there);
- the code it packages: the rendered files equal `scripts/gen_plugin_files.py`'s
  output, the MCP entries launch what the MCP Registry entry launches, and the hooks
  are `integrate.hosts`' renderers';
- the release: every pin and version field is `__version__`, the release sync moves
  each one, and after a bump the rendered files still match;
- the distribution build: the full tree is the source byte for byte, the Codex
  directory build carries no hook, the skills-only Codex build carries no hook and no
  server but a short description, an icon and its own README, and a zip is the same
  bytes twice.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from agent_audit_kit import __version__
from agent_audit_kit.ide import selectors
from agent_audit_kit.integrate.hosts import HookOptions, render_hooks

jsonschema = pytest.importorskip("jsonschema")

REPO = Path(__file__).resolve().parent.parent
PLUGIN = REPO / "integrations" / "plugin"
REGISTRY = REPO / "integrations" / "mcp-registry" / "server.json"
SCHEMAS = REPO / "tests" / "fixtures" / "agent_plugins" / "schemas" / "1.0.0"
WORKFLOW = REPO / ".github" / "workflows" / "agent-plugin.yml"
ICON = REPO / "vscode-extension" / "images" / "icon.png"
VERSION_RE = re.compile(r"\b\d+\.\d+\.\d+\b")

#: Claude Code's documented plugin.json keys (plugin manifest reference, read 2026-12-07).
CLAUDE_KEYS = frozenset({
    "$schema", "name", "displayName", "version", "description", "author", "homepage", "repository", "license",
    "keywords", "metadata", "icon", "documentationUrl", "supportUrl", "privacyPolicyUrl", "termsOfServiceUrl",
    "defaultEnabled", "engines", "dependencies", "network", "userConfig", "types", "channels", "skills",
    "commands", "agents", "hooks", "mcpServers", "lspServers", "outputStyles", "workflows", "experimental",
})
#: Claude Code's `lspServers` entry keys; an unknown one fails the plugin's load.
LSP_KEYS = frozenset({
    "command", "extensionToLanguage", "args", "transport", "env", "initializationOptions", "settings",
    "workspaceFolder", "startupTimeout", "shutdownTimeout", "requestTimeout", "restartOnCrash", "maxRestarts",
    "diagnostics",
})
#: Grok Build's documented `.cursor-plugin/plugin.json` keys (plugins reference, read 2026-12-07).
GROK_KEYS = frozenset({
    "name", "description", "version", "homepage", "repository", "license", "author", "keywords", "logo", "rules",
    "agents", "skills", "commands", "hooks", "mcpServers", "variables",
})
#: Gemini CLI's documented gemini-extension.json keys (extension reference, read 2026-12-07).
GEMINI_KEYS = frozenset({
    "name", "version", "description", "migratedTo", "mcpServers", "contextFileName", "excludeTools", "plan",
    "settings", "themes",
})
#: Names Claude Code's validator reserves (an error) for Anthropic's own plugins.
RESERVED = re.compile(r"^(?:claude|anthropic|anthropics|cc-plugin)(?:-|$)|^claude-code$|^claude-mods$")


def _load(relative: str) -> Any:
    return json.loads((PLUGIN / relative).read_text(encoding="utf-8"))


def _script(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"_{name}_for_plugin_tree", REPO / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _validator(name: str) -> Any:
    schema = json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))
    return jsonschema.Draft202012Validator(schema)


def _inside(relative: str) -> Path:
    """`relative`, a manifest's component path, as a path in the tree that exists."""
    assert relative.startswith("./"), relative
    target = (PLUGIN / relative).resolve()
    assert target == PLUGIN.resolve() or PLUGIN.resolve() in target.parents, relative
    assert target.exists(), relative
    return target


# ---- The formats ---------------------------------------------------------------------


@pytest.mark.parametrize("name", ["plugin", "mcp"])
def test_the_agent_plugins_core_validates_against_the_vendored_schema(name: str) -> None:
    doc = _load(f"{name}.json")
    assert doc["$schema"] == f"https://agent-plugins.org/schemas/1.0.0/{name}.schema.json"
    assert [e.message for e in _validator(name).iter_errors(doc)] == []


def test_the_codex_extension_names_its_interface_and_a_hook_file_in_the_tree() -> None:
    openai = _load("plugin.json")["extensions"]["com.openai"]
    assert openai["interface"]["displayName"] == "AgentAuditKit"
    assert openai["interface"]["category"] == "Developer Tools"
    assert _inside(openai["hooks"]) == (PLUGIN / "hosts" / "codex" / "hooks.json").resolve()


def test_the_claude_code_manifest_uses_documented_keys_and_paths_in_the_tree() -> None:
    doc = _load(".claude-plugin/plugin.json")
    assert set(doc) <= CLAUDE_KEYS, sorted(set(doc) - CLAUDE_KEYS)
    assert not RESERVED.search(doc["name"])
    for key in ("agents", "hooks"):
        values = doc[key] if isinstance(doc[key], list) else [doc[key]]
        for value in values:
            _inside(value)
    assert doc["agents"] == ["./hosts/claude/agents/aak-auditor.md"]
    assert doc["hooks"] == "./hosts/claude/hooks.json"
    assert set(doc["network"]["hosts"]) == {"pypi.org", "files.pythonhosted.org"}


def test_the_lsp_entry_is_a_strict_claude_code_lsp_config() -> None:
    doc = _load(".lsp.json")
    (entry,) = doc.values()
    assert set(entry) <= LSP_KEYS and {"command", "extensionToLanguage"} <= set(entry)
    assert " " not in entry["command"]
    assert entry["args"] == [f"agent-audit-kit=={__version__}", "inspect-ide", "--serve"]
    assert entry["extensionToLanguage"] == selectors.extension_languages()
    assert all(ext.startswith(".") for ext in entry["extensionToLanguage"])


def test_the_grok_build_manifest_uses_documented_keys_and_paths_in_the_tree() -> None:
    doc = _load(".cursor-plugin/plugin.json")
    assert set(doc) <= GROK_KEYS, sorted(set(doc) - GROK_KEYS)
    assert set(doc["author"]) <= {"name", "email"}
    for key in ("skills", "mcpServers", "hooks"):
        _inside(doc[key])


def test_the_gemini_extension_uses_documented_keys() -> None:
    doc = _load("gemini-extension.json")
    assert set(doc) <= GEMINI_KEYS, sorted(set(doc) - GEMINI_KEYS)
    assert doc["name"] == "agent-audit-kit"


@pytest.mark.parametrize(
    ("relative", "owner"),
    [
        (".claude-plugin/marketplace.json", True),
        (".github/plugin/marketplace.json", True),
        (".cursor-plugin/marketplace.json", True),
        (".agents/plugins/marketplace.json", False),
    ],
)
def test_each_marketplace_lists_the_plugin_at_the_repository_root(relative: str, owner: bool) -> None:
    doc = _load(relative)
    assert doc["name"] == "agent-audit-kit"
    if owner:
        assert doc["owner"]["name"]
    (entry,) = doc["plugins"]
    assert entry["name"] == "agent-audit-kit"
    source = entry["source"]
    assert source == "./" or source == {"source": "local", "path": "./"}


def _frontmatter(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n")
    data = yaml.safe_load(text.split("---", 2)[1])
    assert isinstance(data, dict)
    return data


def test_the_auditor_agents_are_read_only_and_use_the_plugins_mcp_server() -> None:
    claude = _frontmatter(PLUGIN / "hosts" / "claude" / "agents" / "aak-auditor.md")
    assert claude["name"] == "aak-auditor" and claude["model"] == "inherit"
    tools = [t.strip() for t in claude["tools"].split(",")]
    assert tools == ["Read", "Grep", "Glob", "mcp__plugin_agent-audit-kit_agent-audit-kit__*"]
    copilot = _frontmatter(PLUGIN / "com.github.copilot" / "agents" / "aak-auditor.agent.md")
    assert copilot["name"] == "aak-auditor" and copilot["description"] == claude["description"]
    assert copilot["tools"] == ["read", "search", "agent-audit-kit/*"]


# ---- The layout ----------------------------------------------------------------------


def test_no_directory_or_file_a_host_would_misread() -> None:
    for name in ("bin", "hooks", "agents", "CLAUDE.md", "commands"):
        assert not (PLUGIN / name).exists(), name


def test_the_license_is_the_repositorys() -> None:
    assert (PLUGIN / "LICENSE").read_bytes() == (REPO / "LICENSE").read_bytes()


def test_the_readme_says_what_it_checks_and_how_to_install() -> None:
    text = (PLUGIN / "README.md").read_text(encoding="utf-8")
    assert len(text.split()) >= 40
    for host in ("Claude Code", "Codex", "Copilot CLI", "VS Code", "Grok Build", "Gemini CLI", "Kiro"):
        assert f"| {host} |" in text, host
    assert "unverified" in text and "Offline" in text


def test_every_json_file_is_written_as_json_dumps_writes_it() -> None:
    """The release sync rewrites version fields with `json.dumps(indent=2)`, which would
    reformat any file written another way."""
    for path in sorted(PLUGIN.rglob("*.json")):
        text = path.read_text(encoding="utf-8")
        assert json.dumps(json.loads(text), indent=2, ensure_ascii=False) + "\n" == text, path.name
    text = REGISTRY.read_text(encoding="utf-8")
    assert json.dumps(json.loads(text), indent=2, ensure_ascii=False) + "\n" == text


# ---- The code it packages ------------------------------------------------------------


def test_the_rendered_files_are_fresh() -> None:
    gen = _script("gen_plugin_files")
    assert gen.check() == 0


def test_every_mcp_entry_launches_what_the_registry_entry_launches() -> None:
    entry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    (pypi,) = [p for p in entry["packages"] if p["registryType"] == "pypi"]
    want = [f"{pypi['identifier']}=={pypi['version']}"] + [a["value"] for a in pypi["packageArguments"]]
    assert want == [f"agent-audit-kit=={__version__}", "mcp", "serve"]
    servers = [
        _load("mcp.json")["mcpServers"]["agent-audit-kit"],
        _load(".mcp.json")["mcpServers"]["agent-audit-kit"],
        _load("gemini-extension.json")["mcpServers"]["agent-audit-kit"],
    ]
    for server in servers:
        assert server["command"] == pypi["runtimeHint"] == "uvx"
        assert server["args"] == want


@pytest.mark.parametrize(
    ("host", "relative"),
    [("claude", "hosts/claude/hooks.json"), ("codex", "hosts/codex/hooks.json"),
     ("cursor", "hosts/cursor/hooks.json"), ("copilot", "com.github.copilot/hooks/hooks.json")],
)
def test_each_hook_file_is_the_hosts_renderer_output(host: str, relative: str) -> None:
    assert _load(relative) == render_hooks(host, HookOptions(version=__version__))


# ---- The release ---------------------------------------------------------------------


def _strip_unpinned(doc: Any) -> Any:
    """`doc` without the values that name another project's version: schema URLs and
    Claude Code's minimum release."""
    if isinstance(doc, dict):
        return {k: _strip_unpinned(v) for k, v in doc.items() if k not in ("$schema", "engines")}
    if isinstance(doc, list):
        return [_strip_unpinned(v) for v in doc]
    return doc


def test_every_version_the_plugin_names_is_this_release() -> None:
    for path in sorted(p for p in PLUGIN.rglob("*") if p.is_file() and p.name != "LICENSE"):
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".json":
            text = json.dumps(_strip_unpinned(json.loads(text)))
        stray = sorted(set(VERSION_RE.findall(text)) - {__version__})
        assert stray == [], f"{path.relative_to(REPO)} names {stray}, not {__version__}"
    sync = _script("sync_repo_metadata")
    assert sync._plugin_drift(__version__) == []


def test_the_release_sync_reads_every_plugin_file_that_names_the_release() -> None:
    sync = _script("sync_repo_metadata")
    read = set(sync._iter_docs())
    fields = {p for p, _, _ in sync.PLUGIN_VERSION_FIELDS}
    for path in sorted(p for p in PLUGIN.rglob("*") if p.is_file()):
        if __version__ in path.read_text(encoding="utf-8"):
            assert path in read or path in fields, path.relative_to(REPO)


def test_a_hand_edited_version_field_fails_the_sync_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sync = _script("sync_repo_metadata")
    copy = tmp_path / "plugin.json"
    doc = _load("plugin.json")
    doc["version"] = "0.0.1"
    copy.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    monkeypatch.setattr(sync, "PLUGIN_VERSION_FIELDS", ((copy, "/version", "{v}"),))
    assert sync._plugin_drift(__version__) == [f"{copy} /version '0.0.1' should be {__version__!r}"]


def test_a_release_bump_moves_every_pin_and_the_rendered_files_still_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    sync, gen = _script("sync_repo_metadata"), _script("gen_plugin_files")
    plugin, registry = tmp_path / "plugin", tmp_path / "server.json"
    shutil.copytree(PLUGIN, plugin)
    shutil.copyfile(REGISTRY, registry)
    moved = tuple(
        (registry if p == REGISTRY else plugin / p.relative_to(PLUGIN), pointer, template)
        for p, pointer, template in sync.PLUGIN_VERSION_FIELDS
    )
    monkeypatch.setattr(sync, "PLUGIN_VERSION_FIELDS", moved)
    bumped = "9.9.9"
    ref = f"sattyamjjain/agent-audit-kit@v{bumped}"
    for path in [*plugin.rglob("*.json"), *plugin.rglob("*.md"), registry]:
        sync._rewrite(path, ref, bumped)
    sync._rewrite_plugin_versions(bumped)
    assert sync._plugin_drift(bumped) == []
    for path in [*plugin.rglob("*.json"), *plugin.rglob("*.md"), registry]:
        assert __version__ not in path.read_text(encoding="utf-8"), path.relative_to(tmp_path)
    for target, want in gen.rendered(bumped, plugin, registry).items():
        assert target.read_text(encoding="utf-8") == want, target.relative_to(tmp_path)


# ---- The distribution build -----------------------------------------------------------


def test_the_full_build_is_the_source_tree(tmp_path: Path) -> None:
    dist = _script("build_plugin_dist")
    files = dist.build(tmp_path / "out")
    assert sorted(f.as_posix() for f in files) == sorted(
        p.relative_to(PLUGIN).as_posix() for p in PLUGIN.rglob("*") if p.is_file() and p.name != ".DS_Store"
    )
    for relative in files:
        assert (tmp_path / "out" / relative).read_bytes() == (PLUGIN / relative).read_bytes()


def test_the_codex_directory_build_has_no_hook_file_and_no_hooks_key(tmp_path: Path) -> None:
    dist = _script("build_plugin_dist")
    out = tmp_path / "codex"
    dist.build(out, "codex-directory")
    names = {p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()}
    assert not any("hook" in n for n in names), names
    assert {"plugin.json", "mcp.json", "README.md", "LICENSE"} <= names
    assert any(n.startswith("skills/") and n.endswith("/SKILL.md") for n in names)
    doc = json.loads((out / "plugin.json").read_text(encoding="utf-8"))
    assert "hooks" not in doc["extensions"]["com.openai"]
    assert [e.message for e in _validator("plugin").iter_errors(doc)] == []


@pytest.mark.parametrize("target", ["codex-directory", "codex-skills"])
def test_a_zip_of_the_same_tree_is_the_same_bytes(tmp_path: Path, target: str) -> None:
    dist = _script("build_plugin_dist")
    archives = []
    for n in (1, 2):
        out = tmp_path / f"tree{n}"
        assert dist.main(["--out", str(out), "--target", target, "--zip", str(tmp_path / f"{n}.zip")]) == 0
        archives.append((tmp_path / f"{n}.zip").read_bytes())
    assert archives[0] == archives[1]
    with zipfile.ZipFile(tmp_path / "1.zip") as zf:
        names = zf.namelist()
        assert all(info.date_time == (1980, 1, 1, 0, 0, 0) for info in zf.infolist())
    assert "plugin.json" in names and names == sorted(names)
    assert set(names) == {p.relative_to(tmp_path / "tree1").as_posix() for p in (tmp_path / "tree1").rglob("*")
                          if p.is_file()}


# ---- The skills-only Codex build ------------------------------------------------------


def _codex_skills(tmp_path: Path) -> tuple[Path, list[str]]:
    """The `codex-skills` build in `tmp_path`, and the files it reports, as posix paths."""
    out = tmp_path / "codex-skills"
    files = _script("build_plugin_dist").build(out, "codex-skills")
    return out, sorted(f.as_posix() for f in files)


def _keys(value: Any) -> set[str]:
    """Every object member name in a parsed JSON document, at any depth."""
    if isinstance(value, dict):
        return set(value).union(*(_keys(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(_keys(v) for v in value))
    return set()


def test_the_codex_skills_build_is_the_skills_a_manifest_a_readme_the_licence_and_an_icon(tmp_path: Path) -> None:
    out, files = _codex_skills(tmp_path)
    skills = [p.relative_to(PLUGIN).as_posix() for p in (PLUGIN / "skills").rglob("*")
              if p.is_file() and p.name != ".DS_Store"]
    want = sorted(["plugin.json", "README.md", "LICENSE", "assets/logo.png", *skills])
    assert files == want
    assert sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()) == want
    for name in ["LICENSE", *skills]:
        assert (out / name).read_bytes() == (PLUGIN / name).read_bytes(), name


def test_the_codex_skills_build_has_no_hook_and_no_server(tmp_path: Path) -> None:
    out, files = _codex_skills(tmp_path)
    assert not any("hook" in name.lower() for name in files), files
    assert not set(files) & {"mcp.json", ".mcp.json", ".lsp.json", "gemini-extension.json"}
    assert not any(name.startswith((".", "hosts/", "com.")) for name in files), files
    doc = json.loads((out / "plugin.json").read_text(encoding="utf-8"))
    assert not _keys(doc) & {"hooks", "mcpServers", "lspServers"}
    assert [e.message for e in _validator("plugin").iter_errors(doc)] == []


def test_the_codex_skills_listing_has_a_short_description_and_the_projects_icon(tmp_path: Path) -> None:
    out, _ = _codex_skills(tmp_path)
    doc = json.loads((out / "plugin.json").read_text(encoding="utf-8"))
    interface = doc["extensions"]["com.openai"]["interface"]
    assert 0 < len(interface["shortDescription"]) <= 30, interface["shortDescription"]
    assert interface["logo"] == interface["composerIcon"] == "./assets/logo.png"
    assert (out / "assets" / "logo.png").read_bytes() == ICON.read_bytes()
    # Everything else is the source manifest's, less its hooks.
    source = _load("plugin.json")
    del source["extensions"]["com.openai"]["hooks"]
    for key in ("shortDescription", "logo", "composerIcon"):
        interface.pop(key)
        source["extensions"]["com.openai"]["interface"].pop(key, None)
    assert doc == source


def test_the_codex_skills_readme_names_each_skill_and_where_the_hooks_and_server_are(tmp_path: Path) -> None:
    out, _ = _codex_skills(tmp_path)
    readme = (out / "README.md").read_text(encoding="utf-8")
    skills = sorted(p.parent.name for p in (PLUGIN / "skills").glob("*/SKILL.md"))
    assert skills
    for name in skills:
        assert f"- `{name}`: " in readme, name
    assert "aak integrate codex" in readme and f"uvx agent-audit-kit=={__version__}" in readme
    assert readme.isascii() and readme != (PLUGIN / "README.md").read_text(encoding="utf-8")


def test_the_build_refuses_a_non_empty_output_and_a_symlink(tmp_path: Path) -> None:
    dist = _script("build_plugin_dist")
    (tmp_path / "busy").mkdir()
    (tmp_path / "busy" / "x").write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit):
        dist.build(tmp_path / "busy")
    source = tmp_path / "source"
    shutil.copytree(PLUGIN, source)
    (source / "link.json").symlink_to(source / "plugin.json")
    with pytest.raises(SystemExit, match="symbolic link"):
        dist.build(tmp_path / "out", source=source)


# ---- The workflow --------------------------------------------------------------------


def test_the_workflow_runs_each_hosts_validator_at_a_pinned_release() -> None:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    jobs = doc["jobs"]
    assert {"skills-ref", "claude-validate", "registry-validate"} <= set(jobs)
    claude = jobs["claude-validate"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", claude["env"]["CLAUDE_CODE_VERSION"])
    runs = "\n".join(str(s.get("run", "")) for s in claude["steps"])
    assert "scripts/build_plugin_dist.py" in runs
    assert runs.count("plugin validate --strict") == 2
    registry = jobs["registry-validate"]
    assert re.fullmatch(r"v\d+\.\d+\.\d+", registry["env"]["MCP_PUBLISHER_VERSION"])
    runs = "\n".join(str(s.get("run", "")) for s in registry["steps"])
    assert "cosign verify-blob" in runs and "mcp-publisher\" validate" in runs
    trigger = doc.get("on") or doc.get(True)
    for event in ("push", "pull_request"):
        paths = trigger[event]["paths"]
        for wanted in ("integrations/**", "agent_audit_kit/integrate/**", "agent_audit_kit/gate/**",
                       "agent_audit_kit/mcp_server/**", "scripts/gen_plugin_files.py", "scripts/build_plugin_dist.py"):
            assert wanted in paths, (event, wanted)

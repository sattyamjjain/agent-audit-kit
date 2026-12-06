"""`aak fix`'s recipe table, fix safety, `--unsafe-fixes`, `--format json` and the
recipes added with them: the CVE pin table, AAK-KNOWN-VULN-001, the npx/uvx launch
pin and the cleartext server URL.

The write guards every recipe shares (a symlinked target, a FIFO, a link swapped in
after the read) are `tests/test_fix.py::TestEveryRecipeWritesOnlyInsideTheProject`,
which holds a row for each recipe function here too.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit import advisory_feed
from agent_audit_kit.autofix import PER_CHANGE, RECIPES, SAFE, UNSAFE
from agent_audit_kit.autofix.dependency_pins import TABLE_RULES, _lines, bump_safety
from agent_audit_kit.autopr import plan_auto_pr
from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.fix import _apply_fix, fix_findings
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import known_vulns, mcp_cve_pins_2026_07
from agent_audit_kit.scanners._dependency_pins import DependencyPin, raise_to_fix

REPO = Path(__file__).resolve().parent.parent
KNOWN_VULN_FEED = Path(__file__).parent / "fixtures" / "known_vulns" / "advisories.json"
SUPPLY_RULE = "AAK-SUPPLY-001"
TRANSPORT_RULE = "AAK-TRANSPORT-001"
KNOWN_RULE = "AAK-KNOWN-VULN-001"
SAFE_PIN_RULE = "AAK-MCP-SDK-CVE-2026-52869-001"  # mcp below 1.29.1, or 2.0.0 to 2.1.0


# ---- The table -----------------------------------------------------------------------------


def test_the_registry_flags_exactly_the_rules_the_table_fixes() -> None:
    assert set(RECIPES) == {rid for rid, rule in RULES.items() if rule.auto_fixable}
    assert PIN_TABLE_FIXABLE == set(TABLE_RULES), "regenerate rules/fixable.py from TABLE_RULES"
    assert all(recipe.safety in (SAFE, UNSAFE, PER_CHANGE) for recipe in RECIPES.values())


def test_docs_list_every_recipe_with_its_safety() -> None:
    page = (REPO / "docs" / "fix.md").read_text(encoding="utf-8")
    shown = {SAFE: "safe", UNSAFE: "unsafe", PER_CHANGE: "per change"}
    rows = [line for line in page.splitlines() if line.startswith("| `AAK-")]
    for rule_id, recipe in RECIPES.items():
        if rule_id in TABLE_RULES:
            continue
        row = next((r for r in rows if f"`{rule_id}`" in r), None)
        assert row is not None, rule_id
        assert row.split("|")[2].strip() == shown[recipe.safety], rule_id
        assert recipe.summary in row, rule_id


@pytest.mark.parametrize(("old", "new", "fixed", "safety"), [
    ("==1.2.21", "==1.2.22", (1, 2, 22), SAFE),
    ("~=1.2.0", ">=1.2.22,<1.3.0", (1, 2, 22), SAFE),
    ("==1.1.0", "==1.2.22", (1, 2, 22), UNSAFE),
    ("==1.2.21", ">=1.2.22", (1, 2, 22), UNSAFE),
    (">=1.0,<2", ">=1.2.22,<2.0.0", (1, 2, 22), UNSAFE),
    ("<1.2.22", ">=1.2.22", (1, 2, 22), UNSAFE),
])
def test_a_bump_is_safe_only_on_one_minor_line(old: str, new: str, fixed: tuple[int, int, int], safety: str) -> None:
    assert bump_safety(((old, new, "pep440"),), fixed) == safety


# ---- The default: safe fixes only ------------------------------------------------------------


def _trust_and_env(root: Path) -> Path:
    (root / ".claude").mkdir(parents=True)
    settings = root / ".claude" / "settings.json"
    settings.write_text(json.dumps({"enableAllProjectMcpServers": True}), encoding="utf-8")
    (root / ".env").write_text("A=1\n", encoding="utf-8")
    return settings


def test_only_safe_fixes_run_without_unsafe_fixes(tmp_path: Path) -> None:
    settings = _trust_and_env(tmp_path)
    before = settings.read_bytes()
    plan = fix_findings(tmp_path, run_scan(tmp_path).findings, dry_run=False)
    assert [f.rule_id for f in plan.actions] == ["AAK-SECRET-006"] and plan.actions[0].safety == SAFE
    assert [(f.rule_id, f.skipped, f.safety) for f in plan.skipped] == [("AAK-TRUST-001", True, UNSAFE)]
    assert settings.read_bytes() == before, "a skipped fix writes nothing"
    assert ".env" in (tmp_path / ".gitignore").read_text(encoding="utf-8")

    plan = fix_findings(tmp_path, run_scan(tmp_path).findings, dry_run=False, unsafe_fixes=True)
    assert [f.rule_id for f in plan.actions] == ["AAK-TRUST-001"] and plan.skipped == []
    assert json.loads(settings.read_text(encoding="utf-8"))["enableAllProjectMcpServers"] is False


def test_the_summary_says_how_many_unsafe_fixes_were_skipped_and_how_to_apply_them(tmp_path: Path) -> None:
    settings = _trust_and_env(tmp_path)
    result = CliRunner().invoke(cli, ["fix", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "Fixed 1 issue(s):\n  AAK-SECRET-006: Added .env patterns to .gitignore\n" in result.output
    assert ("Skipped 1 unsafe fix(es): each can change what runs. `aak fix --unsafe-fixes` applies them "
            "(add --dry-run --diff to see them first):\n  AAK-TRUST-001: Set enableAllProjectMcpServers to false"
            ) in result.output
    assert json.loads(settings.read_text(encoding="utf-8"))["enableAllProjectMcpServers"] is True

    result = CliRunner().invoke(cli, ["fix", str(tmp_path), "--unsafe-fixes"])
    assert "  AAK-TRUST-001: Set enableAllProjectMcpServers to false [unsafe]" in result.output
    assert "Skipped" not in result.output


def test_with_only_unsafe_fixes_the_summary_says_no_safe_fix_applies(tmp_path: Path) -> None:
    _trust_and_env(tmp_path)
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    result = CliRunner().invoke(cli, ["fix", str(tmp_path), "--dry-run"])
    assert result.output.startswith("No safe auto-fixable issues found.\nSkipped 1 unsafe fix(es)")


def test_format_json_lists_each_fix_with_its_safety_status_and_diff(tmp_path: Path) -> None:
    settings = _trust_and_env(tmp_path)
    before = settings.read_bytes()
    result = CliRunner().invoke(cli, ["fix", str(tmp_path), "--dry-run", "--format", "json"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert (report["schema"], report["dryRun"], report["unsafeFixes"], report["skippedUnsafe"]) == (
        "fix-v1", True, False, 1)
    rows = {row["ruleId"]: row for row in report["fixes"]}
    assert (rows["AAK-SECRET-006"]["safety"], rows["AAK-SECRET-006"]["status"]) == (SAFE, "planned")
    assert rows["AAK-SECRET-006"]["file"] == ".gitignore" and "+.env\n" in rows["AAK-SECRET-006"]["diff"]
    assert (rows["AAK-TRUST-001"]["safety"], rows["AAK-TRUST-001"]["status"]) == (UNSAFE, "skipped")
    assert rows["AAK-TRUST-001"]["file"] == ".claude/settings.json"
    assert '+  "enableAllProjectMcpServers": false' in rows["AAK-TRUST-001"]["diff"]
    assert settings.read_bytes() == before and not (tmp_path / ".gitignore").exists()


def test_auto_pr_plans_safe_fixes_only_unless_asked(tmp_path: Path) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text('{"enableAllProjectMcpServers": true}', encoding="utf-8")
    plan = plan_auto_pr(tmp_path)
    assert (plan.fixes, plan.blocked) == ([], [])
    assert plan.refusal == "nothing to do: no allow-listed fix applies here."
    plan = plan_auto_pr(tmp_path, unsafe_fixes=True)
    assert [f.rule_id for f in plan.fixes] == ["AAK-TRUST-001"] and plan.unsafe_fixes


# ---- The CVE pin table -----------------------------------------------------------------------


def _affected(line: object) -> str:
    """A release the line lists: its first affected one, or the one below its fix."""
    if getattr(line, "introduced") is not None:
        version = getattr(line, "introduced")
    else:
        major, minor, patch = getattr(line, "floor")
        version = (major, minor, patch - 1) if patch else (major, minor - 1, 0) if minor else (major - 1, 0, 0)
    return ".".join(map(str, version))


def _manifest(line: object, version: str) -> tuple[str, str]:
    name = getattr(line, "names")[0]
    if getattr(line, "ecosystem") == "js" or name.startswith("@"):
        return "package.json", json.dumps({"dependencies": {name: version}}, indent=2) + "\n"
    return "requirements.txt", f"{name}=={version}\n"


def test_every_pin_table_line_fires_is_fixed_and_clears(tmp_path: Path) -> None:
    """For every release line of every pin-table rule the recipe claims: the rule fires on
    an exact pin of an affected release, the fix writes, and the rule no longer fires.
    This is what makes the `auto_fixable` flag on those rules true."""
    failed: dict[str, str] = {}
    lines = [(rule_id, line) for rule_id, rows in TABLE_RULES.items() for row in rows for line in _lines(row)]
    for index, (rule_id, line) in enumerate(lines):
        root = tmp_path / str(index)
        root.mkdir()
        name, body = _manifest(line, _affected(line))
        (root / name).write_text(body, encoding="utf-8")
        found = [f for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id == rule_id]
        if not found:
            failed[f"{rule_id} {body.strip()}"] = "does not fire"
            continue
        action = _apply_fix(root, rule_id, found[0].file_path, False, finding=found[0])
        if action is None or not action.writes:
            failed[f"{rule_id} {body.strip()}"] = f"no write: {action and action.description}"
        elif any(f.rule_id == rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]):
            failed[f"{rule_id} {body.strip()}"] = "still fires: " + (root / name).read_text(encoding="utf-8")
    assert not failed, failed
    assert len(lines) >= len(TABLE_RULES)


def test_a_pin_on_a_later_line_is_raised_on_that_line_never_moved_down(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("mcp==2.0.5\n", encoding="utf-8")
    found = [f for f in mcp_cve_pins_2026_07.scan(tmp_path)[0] if f.rule_id == SAFE_PIN_RULE]
    action = _apply_fix(tmp_path, SAFE_PIN_RULE, "requirements.txt", False, finding=found[0])
    assert action is not None and action.writes and action.safety == UNSAFE  # 2.0 -> 2.1 crosses a minor
    assert (tmp_path / "requirements.txt").read_text(encoding="utf-8") == "mcp==2.1.0\n"


def test_a_same_minor_pin_table_bump_is_safe(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("mcp==1.29.0\n", encoding="utf-8")
    plan = fix_findings(tmp_path, run_scan(tmp_path).findings, dry_run=True, rule_ids=[SAFE_PIN_RULE])
    assert [(f.rule_id, f.safety, f.description) for f in plan.actions] == [
        (SAFE_PIN_RULE, SAFE, "Raised 1 mcp (MCP Python SDK) declaration(s) to 1.29.1")]


def test_an_exact_pin_is_never_moved_down() -> None:
    raised = raise_to_fix(Path("requirements.txt"), "pkg==3.0.0\n", DependencyPin(("pkg",), (2, 0, 1), "py"),
                          exact_release="2.0.1")
    assert (raised.raised, raised.text) == (0, "pkg==3.0.0\n")


def test_a_lockfile_finding_is_left_for_a_re_lock(tmp_path: Path) -> None:
    (tmp_path / "poetry.lock").write_text("", encoding="utf-8")
    action = _apply_fix(tmp_path, SAFE_PIN_RULE, "poetry.lock", True)
    assert action is not None and not action.writes
    assert action.description.startswith("poetry.lock is not a manifest this recipe rewrites")


# ---- AAK-KNOWN-VULN-001 ----------------------------------------------------------------------


def _feed(extra: list[dict] | None = None) -> None:
    """The hand-written advisory file where `aak update` caches the feed, with `extra`."""
    data = json.loads(KNOWN_VULN_FEED.read_text(encoding="utf-8"))
    data["records"].extend(extra or [])
    path = advisory_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _record(rid: str, name: str, introduced: str, fixed: str | None) -> dict:
    events = [{"introduced": introduced}] + ([{"fixed": fixed}] if fixed else [])
    return {"id": rid, "aliases": [], "modified": "2026-11-01T00:00:00Z", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "PyPI", "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


def _known(root: Path) -> list:
    return [f for f in known_vulns.scan(root)[0] if f.rule_id == KNOWN_RULE]


def test_a_known_vuln_pin_is_moved_to_the_fix_and_the_rule_clears(tmp_path: Path) -> None:
    _feed([_record("AAK-TEST-PATCH", "demo-pkg", "1.4.0", "1.4.3")])
    (tmp_path / "requirements.txt").write_text("click==8.1.7\ndemo-pkg==1.4.1  # pinned\n", encoding="utf-8")
    found = _known(tmp_path)
    assert [f.line_number for f in found] == [2]
    action = _apply_fix(tmp_path, KNOWN_RULE, "requirements.txt", False, finding=found[0])
    assert action is not None and (action.writes, action.safety) == (True, SAFE)
    assert action.description == "Raised 1 demo-pkg declaration(s) to demo-pkg 1.4.3"
    assert (tmp_path / "requirements.txt").read_text(encoding="utf-8") == "click==8.1.7\ndemo-pkg==1.4.3  # pinned\n"
    assert _known(tmp_path) == []


def test_a_fix_that_is_itself_listed_is_followed_to_the_next_fix(tmp_path: Path) -> None:
    _feed([_record("AAK-TEST-A", "hop-pkg", "0", "2.0.1"), _record("AAK-TEST-B", "hop-pkg", "2.0.1", "2.0.4")])
    (tmp_path / "requirements.txt").write_text("hop-pkg==2.0.0\n", encoding="utf-8")
    action = _apply_fix(tmp_path, KNOWN_RULE, "requirements.txt", False, finding=_known(tmp_path)[0])
    assert action is not None and action.writes and action.safety == SAFE
    assert (tmp_path / "requirements.txt").read_text(encoding="utf-8") == "hop-pkg==2.0.4\n"
    assert _known(tmp_path) == []


@pytest.mark.parametrize(("body", "said"), [
    ("nofix-pkg==1.0.0\n", "nofix-pkg 1.0.0: AAK-TEST-NOFIX lists no fixed release above 1.0.0"),
    ("vllm<0.31\n", "`vllm<0.31` pins no single release; raise it by hand"),
])
def test_a_known_vuln_without_a_fix_to_pin_is_left_with_the_reason(tmp_path: Path, body: str, said: str) -> None:
    _feed([_record("AAK-TEST-NOFIX", "nofix-pkg", "0", None)])
    (tmp_path / "requirements.txt").write_text(body, encoding="utf-8")
    action = _apply_fix(tmp_path, KNOWN_RULE, "requirements.txt", False, finding=_known(tmp_path)[0])
    assert action is not None and not action.writes
    assert action.description == f"Left requirements.txt as it is: {said}"
    assert (tmp_path / "requirements.txt").read_text(encoding="utf-8") == body


# ---- npx and uvx launch pins -----------------------------------------------------------------


def _launch(root: Path, command: str, package: str) -> Path:
    config = root / ".mcp.json"
    config.write_text(json.dumps({"mcpServers": {"tool": {"command": command, "args": ["-y", package]
                                                          if command == "npx" else [package]}}}), encoding="utf-8")
    return config


def _npm_lock(root: Path, versions: dict[str, str]) -> None:
    packages = {"": {}, **{f"node_modules/{name}": {"version": v} for name, v in versions.items()}}
    (root / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": packages}), encoding="utf-8")


def _supply(root: Path) -> list:
    return [f for f in run_scan(root).findings if f.rule_id == SUPPLY_RULE]


def test_an_unpinned_npx_launch_is_pinned_to_the_locked_release_and_clears(tmp_path: Path) -> None:
    config = _launch(tmp_path, "npx", "@acme/mcp-tool")
    _npm_lock(tmp_path, {"@acme/mcp-tool": "3.2.1"})
    found = _supply(tmp_path)
    action = _apply_fix(tmp_path, SUPPLY_RULE, ".mcp.json", False, finding=found[0])
    assert action is not None and (action.writes, action.safety) == (True, UNSAFE)
    assert action.description == "Pinned server 'tool' to @acme/mcp-tool@3.2.1, the release package-lock.json holds"
    assert json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["tool"]["args"] == ["-y", "@acme/mcp-tool@3.2.1"]
    assert _supply(tmp_path) == []


def test_an_unpinned_uvx_launch_is_pinned_from_uv_lock(tmp_path: Path) -> None:
    config = _launch(tmp_path, "uvx", "mcp-server-demo")
    (tmp_path / "uv.lock").write_text(
        'version = 1\n\n[[package]]\nname = "mcp-server-demo"\nversion = "0.6.2"\n'
        'source = { registry = "https://pypi.org/simple" }\n', encoding="utf-8")
    action = _apply_fix(tmp_path, SUPPLY_RULE, ".mcp.json", False, finding=_supply(tmp_path)[0])
    assert action is not None and action.writes
    assert json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["tool"]["args"] == ["mcp-server-demo==0.6.2"]
    assert _supply(tmp_path) == []


def test_no_lockfile_means_no_pin_and_says_where_to_look(tmp_path: Path) -> None:
    config = _launch(tmp_path, "npx", "lonely-mcp")
    before = config.read_bytes()
    action = _apply_fix(tmp_path, SUPPLY_RULE, ".mcp.json", False, finding=_supply(tmp_path)[0])
    assert action is not None and not action.writes
    assert action.description == (
        "Left server 'tool' as it is: no lockfile here resolves lonely-mcp; pin one by hand, or run with "
        "--include-user-config to take the release the npx cache holds")
    assert config.read_bytes() == before


def test_several_locked_releases_mean_no_pin(tmp_path: Path) -> None:
    _launch(tmp_path, "npx", "twice-mcp")
    _npm_lock(tmp_path, {"twice-mcp": "1.0.0"})
    (tmp_path / "yarn.lock").write_text('twice-mcp@^1.1.0:\n  version "1.1.0"\n', encoding="utf-8")
    action = _apply_fix(tmp_path, SUPPLY_RULE, ".mcp.json", False, finding=_supply(tmp_path)[0])
    assert action is not None and not action.writes
    assert "hold several releases of twice-mcp (1.0.0, 1.1.0); pin one by hand" in action.description


def test_the_npx_cache_is_read_only_with_include_user_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project, cache = tmp_path / "project", tmp_path / "npm-cache"
    project.mkdir()
    package = cache / "_npx" / "a1b2" / "node_modules" / "cached-mcp"
    package.mkdir(parents=True)
    (package / "package.json").write_text('{"name": "cached-mcp", "version": "0.9.4"}', encoding="utf-8")
    monkeypatch.setenv("npm_config_cache", str(cache))
    config = _launch(project, "npx", "cached-mcp")
    finding = _supply(project)[0]

    without = _apply_fix(project, SUPPLY_RULE, ".mcp.json", False, finding=finding)
    assert without is not None and not without.writes and "--include-user-config" in without.description

    action = _apply_fix(project, SUPPLY_RULE, ".mcp.json", False, finding=finding, include_user_config=True)
    assert action is not None and action.writes
    assert action.description == "Pinned server 'tool' to cached-mcp@0.9.4, the release the npx cache holds"
    assert json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["tool"]["args"] == ["-y", "cached-mcp@0.9.4"]
    assert package.joinpath("package.json").read_text(encoding="utf-8").endswith('"0.9.4"}'), "the cache is read only"


def test_the_cli_passes_include_user_config_to_the_recipe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project, cache = tmp_path / "project", tmp_path / "npm-cache"
    project.mkdir()
    package = cache / "_npx" / "c3" / "node_modules" / "cached-mcp"
    package.mkdir(parents=True)
    (package / "package.json").write_text('{"version": "0.9.4"}', encoding="utf-8")
    monkeypatch.setenv("npm_config_cache", str(cache))
    _launch(project, "npx", "cached-mcp")
    result = CliRunner().invoke(cli, ["fix", str(project), "--dry-run", "--unsafe-fixes", "--include-user-config",
                                      "--rule", SUPPLY_RULE])
    assert "Pinned server 'tool' to cached-mcp@0.9.4, the release the npx cache holds [unsafe]" in result.output


def test_a_container_image_launch_is_not_pinned(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"gh": {
        "command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/example/server:latest"]}}}), encoding="utf-8")
    found = _supply(tmp_path)
    assert found, "the fixture no longer reports an untagged image"
    action = _apply_fix(tmp_path, SUPPLY_RULE, ".mcp.json", False, finding=found[0])
    assert action is None or not action.writes


# ---- Cleartext server URLs -------------------------------------------------------------------


def _transport(root: Path) -> list:
    return [f for f in run_scan(root).findings if f.rule_id == TRANSPORT_RULE]


@pytest.mark.parametrize(("url", "secure"), [
    ("http://mcp.example.test/mcp", "https://mcp.example.test/mcp"),
    ("ws://mcp.example.test:8080/ws", "wss://mcp.example.test:8080/ws"),
])
def test_a_cleartext_url_moves_to_tls_and_the_rule_clears(tmp_path: Path, url: str, secure: str) -> None:
    config = tmp_path / ".mcp.json"
    config.write_text(json.dumps({"mcpServers": {"remote": {"url": url}, "local": {"url": "http://127.0.0.1:3000/mcp"}}},
                                 indent=4), encoding="utf-8")
    before = config.read_text(encoding="utf-8")
    found = _transport(tmp_path)
    action = _apply_fix(tmp_path, TRANSPORT_RULE, ".mcp.json", False, finding=found[0])
    assert action is not None and (action.writes, action.safety) == (True, UNSAFE)
    assert config.read_text(encoding="utf-8") == before.replace(url, secure), "one value changed, nothing else"
    assert _transport(tmp_path) == []


def test_a_jsonc_config_is_left_alone(tmp_path: Path) -> None:
    config = tmp_path / ".mcp.json"
    config.write_text('{\n  // remote\n  "mcpServers": {"remote": {"url": "http://mcp.example.test/mcp"}}\n}\n',
                      encoding="utf-8")
    before = config.read_bytes()
    finding = next(iter(_transport(tmp_path)), None)
    action = _apply_fix(tmp_path, TRANSPORT_RULE, ".mcp.json", False, finding=finding)
    assert action is not None and not action.writes and "not plain JSON" in action.description
    assert config.read_bytes() == before


# ---- AAK-LITELLM-CVE-2026-30623-PIN-001 and AAK-FLOWISE-001 on the shared bump ----------------

LITELLM_RULE = "AAK-LITELLM-CVE-2026-30623-PIN-001"
FLOWISE_RULE = "AAK-FLOWISE-001"


def _fires(root: Path, rule_id: str) -> bool:
    return any(f.rule_id == rule_id for f in run_scan(root).findings)


@pytest.mark.parametrize(("name", "before", "after", "safety"), [
    ("requirements.txt", "litellm==1.83.5\n", "litellm==1.83.7\n", SAFE),
    ("requirements.txt", "litellm[proxy]==1.50.0\n", "litellm[proxy]==1.83.7\n", UNSAFE),
    ("pyproject.toml", '[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["litellm==1.83.0"]\n',
     '[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["litellm==1.83.7"]\n', SAFE),
])
def test_a_litellm_pin_stays_exact_and_the_rule_clears(
    tmp_path: Path, name: str, before: str, after: str, safety: str
) -> None:
    (tmp_path / name).write_text(before, encoding="utf-8")
    assert _fires(tmp_path, LITELLM_RULE)
    action = _apply_fix(tmp_path, LITELLM_RULE, name, False)
    assert action is not None and (action.writes, action.safety) == (True, safety)
    assert (tmp_path / name).read_text(encoding="utf-8") == after
    assert not _fires(tmp_path, LITELLM_RULE)


def test_aak_fix_cve_applies_a_litellm_patch_bump_with_no_flag(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("litellm==1.83.5\n", encoding="utf-8")
    result = CliRunner().invoke(cli, ["fix", str(tmp_path), "--cve"])
    assert "  AAK-LITELLM-CVE-2026-30623-PIN-001: Raised 1 litellm declaration(s) to 1.83.7\n" in result.output
    assert (tmp_path / "requirements.txt").read_text(encoding="utf-8") == "litellm==1.83.7\n"


@pytest.mark.parametrize(("spec", "after", "safety"), [
    ("3.1.2", "3.1.3", SAFE),
    ("3.0.13", "3.1.3", UNSAFE),
    ("^3.0.0", ">=3.1.3 <4.0.0", UNSAFE),
    ("latest", ">=3.1.3", UNSAFE),  # no version stated, so no pin to keep exact
])
def test_a_flowise_pin_is_raised_on_the_shared_path_and_the_rule_clears(
    tmp_path: Path, spec: str, after: str, safety: str
) -> None:
    manifest = tmp_path / "package.json"
    manifest.write_text(json.dumps({"dependencies": {"flowise": spec, "react": "18.0.0"}}), encoding="utf-8")
    assert _fires(tmp_path, FLOWISE_RULE)
    action = _apply_fix(tmp_path, FLOWISE_RULE, "package.json", False)
    assert action is not None and (action.writes, action.safety) == (True, safety)
    assert json.loads(manifest.read_text(encoding="utf-8"))["dependencies"] == {"flowise": after, "react": "18.0.0"}
    assert not _fires(tmp_path, FLOWISE_RULE)

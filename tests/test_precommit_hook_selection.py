"""The published pre-commit hooks select the files AAK reads, and run.

`.pre-commit-hooks.yaml` set `types: [json, yaml]`. pre-commit requires a file to carry
every tag listed in `types`, and no file is both json and yaml, so the hook selected
nothing and reported Skipped on every commit, while its `files` regex named only six
kinds of file. It also passed `--ci`, which writes `agent-audit-results.sarif` into the
working tree. `aak install-precommit` writes only the hook's id, so it inherited all of
that.

The selection is checked with pre-commit's own manifest loader and file classifier,
in a real directory, since the classifier drops names that do not exist. The corpus
guard scans the fixture trees and fails when a scanner reports a finding on a file the
default hook would not select, so a scanner that learns to read a new kind of file
fails here until the hook's regex learns it too.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path, PurePosixPath
from types import ModuleType
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from agent_audit_kit import surfaces
from agent_audit_kit.cli import cli
from agent_audit_kit.discovery import MCP_SERVER_CONFIGS
from agent_audit_kit.engine import run_scan

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST = REPO_ROOT / ".pre-commit-hooks.yaml"
DEFAULT_ID = "agent-audit-kit"
ALL_ID = "agent-audit-kit-all"

# Source files carry the taint and sink rules. The default hook leaves them to
# `agent-audit-kit-all`, so a finding on one is no gap in the default hook's selection.
SOURCE_SUFFIXES = frozenset(
    {"py", "pyi", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "vue", "go", "rs", "java", "kt", "cs", "rb", "php", "swift"}
)

# Every agent surface and every MCP config location a scanner reads, then the
# manifests, lockfiles, workflows and container files the supply-chain rules read.
SELECTED = tuple(dict.fromkeys((
    *(sample for samples in surfaces.SAMPLE_PATHS.values() for sample in samples),
    *MCP_SERVER_CONFIGS,
    "package-lock.json",
    "uv.lock",
    "requirements.txt",
    "pyproject.toml",
    "Cargo.lock",
    "go.mod",
    # The Maven and NuGet files the advisory and malicious-release rules read.
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gradle.lockfile",
    "gradle/dependency-locks/compileClasspath.lockfile",
    "gradle/libs.versions.toml",
    "src/Server/Server.csproj",
    "src/Lib/Lib.fsproj",
    "src/Legacy/Legacy.vbproj",
    "Directory.Packages.props",
    "packages.lock.json",
    "packages.config",
    # The RubyGems, Packagist and Swift lockfiles they read, an Xcode project's included.
    "Gemfile.lock",
    "composer.lock",
    "Package.resolved",
    "App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved",
    ".github/workflows/ci.yml",
    "Dockerfile",
    "Dockerfile.dev",
    "docker-compose.yml",
    ".env",
    ".env.local",
    ".cursor/rules/a.mdc",
)))
NOT_SELECTED = ("src/app.py", "index.ts", "lib.rs", "main.go")

# The hook every release up to 0.6.39 published.
OLD_HOOK: dict[str, Any] = {
    "files": r"(\.mcp\.json|mcp.*\.json|settings\.json|\.env|package\.json|pyproject\.toml)",
    "exclude": "^$",
    "types": ["json", "yaml"],
    "types_or": [],
    "exclude_types": [],
}
OLD_HOOK_FILES = (".mcp.json", ".cursor/mcp.json", ".claude/settings.json", "package.json", "pyproject.toml")

# The fixture trees hold a file for nearly every reader, so their findings sample
# every kind of file AAK reports on.
CORPUS_ROOTS = (REPO_ROOT / "tests" / "fixtures", REPO_ROOT / "examples")
PLANTED_CRITICAL = REPO_ROOT / "examples" / "vulnerable-configs" / "02-shell-injection"


@pytest.fixture(scope="module")
def clientlib() -> ModuleType:
    return pytest.importorskip("pre_commit.clientlib")


@pytest.fixture(scope="module")
def pre_commit_run() -> ModuleType:
    return pytest.importorskip("pre_commit.commands.run")


@pytest.fixture(scope="module")
def hooks(clientlib: ModuleType) -> dict[str, dict[str, Any]]:
    """The manifest as pre-commit reads it: schema-checked, defaults filled in."""
    return {hook["id"]: hook for hook in clientlib.load_manifest(str(MANIFEST))}


def _raw_hooks() -> dict[str, dict[str, Any]]:
    """The manifest as written, for the checks that need no pre-commit."""
    return {hook["id"]: hook for hook in yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))}


def _selected(
    run: ModuleType, hook: dict[str, Any], names: tuple[str, ...], root: Path, monkeypatch: pytest.MonkeyPatch
) -> set[str]:
    """The names pre-commit passes ``hook``, as `Classifier.filenames_for_hook` picks them."""
    for name in names:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("{}\n", encoding="utf-8")
    monkeypatch.chdir(root)
    classifier = run.Classifier(names)
    included = run.filter_by_include_exclude(classifier.filenames, hook["files"], hook["exclude"])
    return set(classifier.by_types(included, hook["types"], hook["types_or"], hook["exclude_types"]))


def test_the_manifest_defines_both_hooks_and_neither_narrows_by_type(hooks: dict[str, dict[str, Any]]) -> None:
    assert set(hooks) == {DEFAULT_ID, ALL_ID}
    for hook in hooks.values():
        # `file` is pre-commit's default, which every regular file carries.
        assert (hook["types"], hook["types_or"], hook["exclude_types"]) == (["file"], [], []), hook["id"]
        assert hook["pass_filenames"] is False, hook["id"]


def test_the_default_hook_selects_every_agent_surface_manifest_and_lockfile(
    pre_commit_run: ModuleType, hooks: dict[str, dict[str, Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    selected = _selected(pre_commit_run, hooks[DEFAULT_ID], SELECTED, tmp_path, monkeypatch)
    assert sorted(set(SELECTED) - selected) == []


def test_the_default_hook_leaves_a_source_only_commit_alone(
    pre_commit_run: ModuleType, hooks: dict[str, dict[str, Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _selected(pre_commit_run, hooks[DEFAULT_ID], NOT_SELECTED, tmp_path, monkeypatch) == set()


def test_the_all_hook_runs_on_every_commit(
    pre_commit_run: ModuleType, hooks: dict[str, dict[str, Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hook = hooks[ALL_ID]
    assert hook["always_run"] is True
    assert _selected(pre_commit_run, hook, NOT_SELECTED, tmp_path, monkeypatch) == set(NOT_SELECTED)
    assert hook["entry"] == hooks[DEFAULT_ID]["entry"]
    assert hook["args"] == hooks[DEFAULT_ID]["args"]


def test_the_old_hook_selected_none_of_the_files_its_regex_named(
    pre_commit_run: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Guard the guard: the selection check reproduces the bug this file fixes."""
    by_name_only = dict(OLD_HOOK, types=["file"])
    assert _selected(pre_commit_run, by_name_only, OLD_HOOK_FILES, tmp_path, monkeypatch) == set(OLD_HOOK_FILES)
    assert _selected(pre_commit_run, OLD_HOOK, OLD_HOOK_FILES, tmp_path, monkeypatch) == set()


def test_the_entry_install_precommit_writes_runs_the_default_hook(
    clientlib: ModuleType,
    pre_commit_run: ModuleType,
    hooks: dict[str, dict[str, Any]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The command writes only the hook's id, so the manifest decides what it selects.

    pre-commit lays the config's hook keys over the manifest's (`repository._hook`).
    """
    project = tmp_path / "proj"
    project.mkdir()
    result = CliRunner().invoke(cli, ["install-precommit", str(project)])
    assert result.exit_code == 0, result.output
    config = clientlib.load_config(str(project / ".pre-commit-config.yaml"))
    (entry,) = [repo for repo in config["repos"] if repo["repo"].endswith("/agent-audit-kit")]
    (configured,) = entry["hooks"]
    hook = {**hooks[configured["id"]], **configured}
    assert hook == hooks[DEFAULT_ID]
    selected = _selected(pre_commit_run, hook, (*SELECTED, *NOT_SELECTED), tmp_path / "repo", monkeypatch)
    assert selected == set(SELECTED)


@pytest.fixture(scope="module")
def reported_files() -> set[str]:
    """Every file the fixture trees draw a finding on, relative to its scan root."""
    return {
        Path(finding.file_path).as_posix()
        for root in CORPUS_ROOTS
        for finding in run_scan(project_root=root).findings
    }


def _is_source(name: str) -> bool:
    return PurePosixPath(name).suffix.lstrip(".") in SOURCE_SUFFIXES


def test_the_default_hook_selects_every_non_source_file_a_scanner_reports_on(reported_files: set[str]) -> None:
    files = re.compile(_raw_hooks()[DEFAULT_ID]["files"])
    unselected = sorted(name for name in reported_files if not files.search(name) and not _is_source(name))
    assert unselected == [], (
        "a scanner reports on files the default pre-commit hook never selects; widen the "
        f"`files` regex in .pre-commit-hooks.yaml: {unselected}"
    )


#: Rows whose pattern names files a reader reads only with a given suffix.
_HOOK_EXAMPLES = {".claude/hooks/**/*": ".claude/hooks/guard.sh"}


def _surface_path(pattern: str) -> str:
    """A path a project row names: `**/` one directory down, `*` as `probe`."""
    return _HOOK_EXAMPLES.get(pattern) or pattern.replace("**/", "a/").replace("*", "probe")


def _unselected_surfaces(files: re.Pattern[str]) -> list[str]:
    return sorted({
        path
        for surface in surfaces.rows(scope="project")
        if surface.readers and surface.dialect != "rules-dir"
        for path in [_surface_path(surface.pattern)]
        if not files.search(path) and not _is_source(path)
    })


def test_files_regex_matches_every_project_surface() -> None:
    """Every project file the surface table says a scanner reads, outside source
    code, is one the default hook runs on: a row added with a reader fails here
    until the regex selects its files."""
    assert _unselected_surfaces(re.compile(_raw_hooks()[DEFAULT_ID]["files"])) == []


def test_a_regex_without_the_rule_file_names_fails_the_surface_guard() -> None:
    """Guard the guard: Roo Code's and Kiro's `rules` files have no suffix."""
    narrower = _raw_hooks()[DEFAULT_ID]["files"].replace(r"|(.*/)?\.(roo|kiro)/rules", "")
    assert _unselected_surfaces(re.compile(narrower)) == [".kiro/rules", ".roo/rules"]


def test_a_regex_as_narrow_as_the_old_one_fails_the_corpus_guard(reported_files: set[str]) -> None:
    """Guard the guard: the corpus reaches past the six names the old hook knew."""
    old = re.compile(OLD_HOOK["files"])
    assert any(not old.search(name) and not _is_source(name) for name in reported_files)


def test_the_hook_args_fail_on_a_critical_finding_and_write_no_sarif(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """pre-commit runs the entry with the hook's args from the repository root."""
    project = tmp_path / "proj"
    shutil.copytree(PLANTED_CRITICAL, project)
    summary = tmp_path / "step-summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.chdir(project)
    for hook_id in (DEFAULT_ID, ALL_ID):
        result = CliRunner().invoke(cli, ["scan", *_raw_hooks()[hook_id]["args"]])
        assert result.exit_code == 1, result.output
        assert "AAK-MCP-008" in result.output
        assert sorted(p.name for p in tmp_path.rglob("*.sarif")) == []
        assert not summary.exists()


def test_the_old_ci_flag_wrote_sarif_into_the_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Guard the guard: the no-SARIF check above would see the file `--ci` writes."""
    project = tmp_path / "proj"
    shutil.copytree(PLANTED_CRITICAL, project)
    monkeypatch.chdir(project)
    result = CliRunner().invoke(cli, ["scan", "--ci"])
    assert result.exit_code == 1, result.output
    assert sorted(p.name for p in tmp_path.rglob("*.sarif")) == ["agent-audit-results.sarif"]

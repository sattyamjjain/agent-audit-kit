"""AAK-MCP-EXT-001: a dependency on an experimental MCP extension not pinned to a tag or commit."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.scanners._helpers import MANIFEST_MAX_BYTES
from agent_audit_kit.scanners.mcp_extensions import RULE_ID, ref_unpinned, scan

FIXTURES = Path(__file__).parent / "fixtures" / "mcp_spec_2026" / RULE_ID
REPO = "github.com/modelcontextprotocol/experimental-ext-tasks"


def _project(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def _package(deps: dict[str, str], section: str = "dependencies") -> dict[str, str]:
    return {"package.json": json.dumps({"name": "c", "version": "1.0.0", section: deps}, indent=2)}


def test_every_vulnerable_manifest_fires_and_no_negative_one_does() -> None:
    hits = [f for f in run_scan(project_root=FIXTURES / "vulnerable", rules=[RULE_ID]).findings if f.rule_id == RULE_ID]
    # osv-scanner.toml marks the fixture as intentionally vulnerable (scripts/sync_osv_ignores.py); it is no manifest.
    manifests = [p.name for p in (FIXTURES / "vulnerable").iterdir() if p.name != "osv-scanner.toml"]
    assert sorted({f.file_path for f in hits}) == sorted(manifests)
    assert all(f.line_number for f in hits)
    negative = run_scan(project_root=FIXTURES / "negative", rules=[RULE_ID]).findings
    assert [f for f in negative if f.rule_id == RULE_ID] == []


@pytest.mark.parametrize(("ref", "why"), [
    (None, "no ref, so whatever its default branch holds"),
    ("", "no ref, so whatever its default branch holds"),
    ("main", "the branch 'main'"),
    ("release-candidate", "the branch 'release-candidate'"),
    ("4f1c2d9", None),
    ("4f1c2d9e8b7a6f5e4d3c2b1a0f9e8d7c6b5a4f3e", None),
    ("v0.3.1", None),
    ("0.3", None),
    ("v1.0.0-rc.1", None),
    ("semver:^0.3.0", "the version range '^0.3.0'"),
    ("semver:0.3.0", None),
])
def test_a_ref_pins_only_a_commit_or_a_version_shaped_tag(ref: str | None, why: str | None) -> None:
    assert ref_unpinned(ref) == why


@pytest.mark.parametrize(("spec", "reported"), [
    ("github:modelcontextprotocol/experimental-ext-tasks", True),
    ("modelcontextprotocol/experimental-ext-tasks#main", True),
    ("git+ssh://git@github.com/modelcontextprotocol/experimental-ext-tasks.git", True),
    ("git@github.com:modelcontextprotocol/experimental-ext-tasks.git#develop", True),
    ("https://github.com/modelcontextprotocol/experimental-ext-tasks", True),
    ("https://github.com/modelcontextprotocol/experimental-ext-tasks#v0.3.1", False),
    ("github:modelcontextprotocol/experimental-ext-tasks#semver:^0.3.0", True),
    ("github:modelcontextprotocol/experimental-ext-tasks#4f1c2d9e", False),
    ("github:modelcontextprotocol/other-ext#main", False),
])
def test_npm_git_specs(tmp_path: Path, spec: str, reported: bool) -> None:
    _project(tmp_path, _package({"ext": spec}))
    assert bool(scan(tmp_path)[0]) is reported


@pytest.mark.parametrize(("name", "spec", "reported"), [
    ("@acme/experimental-ext-tasks", "^0.2.0", True),
    ("@acme/experimental-ext-tasks", "latest", True),
    ("@acme/experimental-ext-tasks", "0.2.0", False),
    ("@acme/experimental-ext-tasks", "=0.2.0", False),
    ("@acme/experimental-ext-tasks", "https://registry.example/x/-/x-0.2.0.tgz", False),
    ("@acme/experimental-ext-tasks", "file:../x", False),
    ("tasks", "npm:@acme/experimental-ext-tasks@^0.2.0", True),
    ("tasks", "npm:@acme/experimental-ext-tasks@0.2.0", False),
    ("mcp-tasks-preview", "^0.2.0", False),
])
def test_npm_registry_specs(tmp_path: Path, name: str, spec: str, reported: bool) -> None:
    _project(tmp_path, _package({name: spec}, "devDependencies"))
    assert bool(scan(tmp_path)[0]) is reported


def test_the_npm_finding_is_placed_on_its_entry(tmp_path: Path) -> None:
    _project(tmp_path, _package({"a": "1.0.0", "@acme/experimental-ext-tasks": "^0.2.0"}, "peerDependencies"))
    (finding,) = scan(tmp_path)[0]
    assert finding.line_number == 6
    assert finding.evidence == (
        "'@acme/experimental-ext-tasks' in peerDependencies ('^0.2.0') is not pinned to a tag or commit: "
        "the version range '^0.2.0'"
    )


@pytest.mark.parametrize(("line", "reported"), [
    (f"git+https://{REPO}.git#egg=ext", True),
    (f"git+https://{REPO}.git@main#egg=ext", True),
    (f"git+ssh://git@{REPO}.git@v0.3.1#egg=ext", False),
    (f"-e git+https://{REPO}.git@develop#egg=ext", True),
    (f"ext @ git+https://{REPO}.git@4f1c2d9e", False),
    ("mcp-experimental-ext-tasks>=0.2", True),
    ("mcp_experimental_ext_tasks", True),
    ("mcp-experimental-ext-tasks==0.2.0", False),
    ("mcp-experimental-ext-tasks===0.2.0", False),
    ("mcp-experimental-ext-tasks==0.2.*", True),
    ("mcp-tasks-preview>=0.2", False),
])
def test_requirements_lines(tmp_path: Path, line: str, reported: bool) -> None:
    _project(tmp_path, {"requirements-dev.txt": "mcp>=1.20\n" + line + "\n"})
    findings = scan(tmp_path)[0]
    assert bool(findings) is reported
    assert all(f.line_number == 2 for f in findings)


def test_pyproject_lists_poetry_tables_and_uv_sources(tmp_path: Path) -> None:
    _project(tmp_path, {"pyproject.toml": (
        "[project]\nname = 'c'\nversion = '1'\n"
        f"dependencies = ['a @ git+https://{REPO}.git@main']\n"
        "[project.optional-dependencies]\nx = ['mcp-experimental-ext-x>=1']\n"
        "[dependency-groups]\ndev = ['mcp-experimental-ext-y==1.0.0']\n"
        "[tool.poetry.dependencies]\n"
        f"b = {{ git = 'https://{REPO}', branch = 'main' }}\n"
        f"c = {{ git = 'https://{REPO}', tag = 'v0.3.1' }}\n"
        "mcp-experimental-ext-z = '^0.2'\nmcp-experimental-ext-w = '0.2.0'\n"
        "[tool.uv.sources]\n"
        f"d = [{{ git = 'https://{REPO}', rev = '4f1c2d9e' }}, {{ git = 'https://{REPO}' }}]\n"
    )})
    found = sorted((f.line_number, f.evidence.split(" is not")[0]) for f in scan(tmp_path)[0])
    assert [line for line, _ in found] == [4, 6, 10, 12, 15]
    assert found[-1][1] == f"'d' from 'https://{REPO}'"


def test_cargo_tables(tmp_path: Path) -> None:
    _project(tmp_path, {"Cargo.toml": (
        "[package]\nname = 'c'\nversion = '0.1.0'\n\n[dependencies]\n"
        f"a = {{ git = 'https://{REPO}', branch = 'main' }}\n"
        f"b = {{ git = 'https://{REPO}', rev = '4f1c2d9e' }}\n"
        "experimental-ext-c = '0.2'\nexperimental-ext-d = '=0.2.0'\n"
        "e = { package = 'experimental-ext-e', version = '^0.2' }\n"
        "[workspace.dependencies]\n"
        f"f = {{ git = 'https://{REPO}' }}\n"
        "[target.'cfg(unix)'.dev-dependencies]\n"
        f"g = {{ git = 'https://{REPO}', tag = 'v0.3.1' }}\nexperimental-ext-h = '~0.2'\n"
    )})
    found = [(f.line_number, f.evidence) for f in scan(tmp_path)[0]]
    assert [line for line, _ in found] == [6, 8, 10, 12, 15]
    assert "which Cargo reads as a range" in found[1][1]


def test_go_mod_reports_only_a_replace_to_a_local_directory(tmp_path: Path) -> None:
    _project(tmp_path, {"go.mod": (
        "module example.com/c\n\ngo 1.22\n\n"
        f"require {REPO}/v2 v2.0.0\n\nreplace (\n"
        f"\t{REPO}/v2 v2.0.0 => ./vendor/ext\n"
        f"\t{REPO}/v3 => github.com/fork/experimental-ext-tasks/v3 v3.0.1\n"
        "\texample.com/other => ../other\n)\n"
    )})
    (finding,) = scan(tmp_path)[0]
    assert finding.line_number == 8 and "'./vendor/ext'" in finding.evidence


def test_a_file_without_the_word_is_not_read_and_one_over_the_cap_is_not_either(tmp_path: Path) -> None:
    _project(tmp_path, {"a/package.json": json.dumps({"dependencies": {"x": "github:o/r#main"}})})
    deps = json.dumps({"dependencies": {"@acme/experimental-ext-t": "^1.0.0"}})
    _project(tmp_path, {"b/package.json": deps + " " * (MANIFEST_MAX_BYTES - len(deps)),
                        "c/package.json": deps + " " * (MANIFEST_MAX_BYTES - len(deps) + 1)})
    findings, files = scan(tmp_path)
    assert [f.file_path for f in findings] == ["b/package.json"] and files == {"b/package.json"}


def test_lockfiles_are_not_read(tmp_path: Path) -> None:
    lock = {"packages": {"node_modules/@acme/experimental-ext-t": {"resolved": f"git+ssh://git@{REPO}.git#main"}}}
    _project(tmp_path, {"package-lock.json": json.dumps(lock), "Cargo.lock": f'[[package]]\nsource = "git+https://{REPO}?branch=main"\n'})
    assert scan(tmp_path) == ([], set())

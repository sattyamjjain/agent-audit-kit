"""A repository cannot choose where a report lands.

Each command below writes the file `-o` names in a project that already holds a symlink
under that name, leading outside. The file outside must keep its bytes, a dangling link
must create nothing, and the command must exit 2 and say why.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit._output_file import OutputRefused, write_output
from agent_audit_kit.cli import cli

KEPT = b"kept\n"

COMMANDS: dict[str, tuple[list[str], str]] = {
    "scan --ci": (["scan", ".", "--ci"], "agent-audit-results.sarif"),
    "scan -o": (["scan", ".", "-o", "planted"], "planted"),
    "scan --extra-report": (["scan", ".", "--extra-report", "json=planted"], "planted"),
    "scan --pr-summary-out": (["scan", ".", "--pr-summary-out", "planted"], "planted"),
    "scan --create-baseline": (["scan", ".", "--create-baseline", "planted"], "planted"),
    "score --badge": (["score", ".", "--badge", "-o", "planted"], "planted"),
    "score --badge-json": (["score", ".", "--badge-json", "-o", "planted"], "planted"),
    "score provenance": (["score", ".", "--badge-json", "-o", "b.json"], "b-provenance.json"),
    "sbom": (["sbom", ".", "-o", "planted"], "planted"),
    "vex": (["vex", ".", "-o", "planted"], "planted"),
    "report text": (["report", ".", "--framework", "soc2", "--format", "text", "-o", "planted"], "planted"),
    "report pdf": (["report", ".", "--framework", "soc2", "--format", "pdf", "-o", "planted.pdf"], "planted.pdf"),
    "suggest": (["suggest", "run.sarif", "-o", "planted"], "planted"),
    "export-rules": (["export-rules", "--out", "planted"], "planted"),
    "evidence create": (["evidence", "create", ".", "-o", "planted"], "planted"),
}


def _tree(tmp_path: Path) -> tuple[Path, Path]:
    project, outside = tmp_path / "project", tmp_path / "outside"
    project.mkdir()
    outside.mkdir()
    (project / ".mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")
    (project / "run.sarif").write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    return project, outside


@pytest.mark.parametrize("dangling", [False, True])
@pytest.mark.parametrize("case", sorted(COMMANDS))
def test_a_planted_link_is_refused(
    case: str, dangling: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    args, name = COMMANDS[case]
    if case == "report pdf":
        pytest.importorskip("reportlab")
    project, outside = _tree(tmp_path)
    victim = outside / "victim"
    if not dangling:
        victim.write_bytes(KEPT)
    (project / name).symlink_to(victim)
    monkeypatch.chdir(project)

    result = CliRunner().invoke(cli, args)

    assert result.exit_code == 2, result.output
    assert "is a symlink" in result.output and "Traceback" not in result.output
    assert victim.exists() is not dangling
    if not dangling:
        assert victim.read_bytes() == KEPT


@pytest.mark.parametrize("case", sorted(COMMANDS))
def test_the_same_command_writes_a_regular_file(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    args, name = COMMANDS[case]
    if case == "report pdf":
        pytest.importorskip("reportlab")
    project, _ = _tree(tmp_path)
    monkeypatch.chdir(project)
    result = CliRunner().invoke(cli, args)
    assert result.exit_code == 0, result.output
    assert (project / name).stat().st_size


def test_a_project_scanned_from_elsewhere_is_guarded_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project, outside = _tree(tmp_path)
    (project / "out.json").symlink_to(outside / "victim")
    (tmp_path / "cwd").mkdir()
    monkeypatch.chdir(tmp_path / "cwd")
    result = CliRunner().invoke(cli, ["scan", str(project), "-o", str(project / "out.json")])
    assert result.exit_code == 2 and "is a symlink" in result.output
    assert not (outside / "victim").exists()


def test_a_linked_directory_that_leads_outside_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project, outside = _tree(tmp_path)
    (project / "reports").symlink_to(outside, target_is_directory=True)
    monkeypatch.chdir(project)
    for name in ("reports/out.json", str(project / "reports" / "out.json"), "x/../reports/out.json"):
        with pytest.raises(OutputRefused):
            write_output(Path(name), "x", None)
    assert not list(outside.iterdir())


def test_a_second_spelling_of_the_project_is_guarded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`/tmp/p/out` while the working directory is `/private/tmp/p`."""
    project, outside = _tree(tmp_path)
    (tmp_path / "alias").symlink_to(project, target_is_directory=True)
    (project / "out").symlink_to(outside / "victim")
    monkeypatch.chdir(project)
    with pytest.raises(OutputRefused):
        write_output(tmp_path / "alias" / "out", "x", None)
    assert not (outside / "victim").exists()


def test_a_path_outside_the_project_is_the_operators(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project, outside = _tree(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "latest").symlink_to(outside / "report")
    monkeypatch.chdir(project)
    write_output(elsewhere / "latest", "a\nb\n", None)
    assert (outside / "report").read_bytes() == f"a{os.linesep}b{os.linesep}".encode()


@pytest.mark.skipif(not os.path.exists("/dev/stdout"), reason="no /dev/stdout")
def test_the_filesystem_root_guards_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir("/")
    write_output(Path("/dev/null"), "x", None)


def test_a_second_spelling_of_the_root_is_the_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`-o "$PWD/reports/x"` where `$PWD` goes through a link, and `reports` leads out."""
    project, outside = _tree(tmp_path)
    (project / "reports").symlink_to(outside, target_is_directory=True)
    (project / "sub").mkdir()
    (outside / "x").write_bytes(KEPT)
    (tmp_path / "alias").symlink_to(project, target_is_directory=True)
    (tmp_path / "deep").symlink_to(project / "sub", target_is_directory=True)
    monkeypatch.chdir(project)
    spellings = [tmp_path / "alias" / "reports" / "x", Path(f"{tmp_path}/deep/../reports/x")]
    if (tmp_path / "PROJECT").exists():  # a file system that ignores case
        spellings.append(tmp_path / "PROJECT" / "reports" / "x")
    for spelling in spellings:
        with pytest.raises(OutputRefused):
            write_output(spelling, "x", None)
        monkeypatch.chdir(tmp_path)
        with pytest.raises(OutputRefused):
            write_output(spelling, "x", project)
        monkeypatch.chdir(project)
    assert (outside / "x").read_bytes() == KEPT


@pytest.mark.parametrize("name", ["../x", "../sibling/x", "sub/../../x"])
def test_a_path_that_leaves_the_directory_is_written(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`..` is the operator's own way out; no file in the project chose it."""
    project, _ = _tree(tmp_path)
    (project / "sub").mkdir()
    (tmp_path / "sibling").mkdir()
    monkeypatch.chdir(project)
    write_output(Path(name), "x", project)
    assert Path(name).read_bytes() == b"x"
    result = CliRunner().invoke(cli, ["sbom", ".", "-o", name])
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize("name", ["reports/../x", "../project/reports/x", "../project/link"])
def test_a_link_is_refused_however_dots_spell_it(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, outside = _tree(tmp_path)
    (outside / "x").write_bytes(KEPT)
    (outside / "deep").mkdir()
    (project / "reports").symlink_to(outside / "deep" if name.startswith("reports") else outside)
    (project / "link").symlink_to(outside / "x")
    monkeypatch.chdir(project)
    with pytest.raises(OutputRefused):
        write_output(Path(name), "x", project)
    assert (outside / "x").read_bytes() == KEPT


FROM_OUTSIDE = {
    "scan": ["scan", "P", "-o", "P/x"],
    "scan --airlock-policy-out": ["scan", "P", "--airlock-policy-out", "P/dir/new"],
    "sbom": ["sbom", "P", "-o", "P/x"],
    "vex": ["vex", "P", "-o", "P/x"],
    "score --badge": ["score", "P", "--badge", "-o", "P/x"],
    "score --aivss": ["score", "P/run.sarif", "--aivss", "-o", "P/x"],
    "report text": ["report", "P", "--framework", "soc2", "--format", "text", "-o", "P/x"],
    "report pdf": ["report", "P", "--framework", "soc2", "--format", "pdf", "-o", "P/dir/victim"],
    "evidence create": ["evidence", "create", "P", "-o", "P/x"],
}


@pytest.mark.parametrize("case", sorted(FROM_OUTSIDE))
def test_the_scanned_project_is_guarded_from_another_directory(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if case == "report pdf":
        pytest.importorskip("reportlab")
    project, outside = _tree(tmp_path)
    (outside / "victim").write_bytes(KEPT)
    (project / "x").symlink_to(outside / "victim")
    (project / "dir").symlink_to(outside, target_is_directory=True)
    (tmp_path / "cwd").mkdir()
    monkeypatch.chdir(tmp_path / "cwd")
    args = [arg.replace("P", str(project), 1) if arg.startswith("P") else arg for arg in FROM_OUTSIDE[case]]
    result = CliRunner().invoke(cli, args)
    assert result.exit_code == 2, result.output
    assert "annot write" in result.output, result.output
    assert (outside / "victim").read_bytes() == KEPT
    assert [entry.name for entry in outside.iterdir()] == ["victim"]

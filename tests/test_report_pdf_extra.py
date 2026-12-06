"""`aak report`'s PDF needs reportlab, which the `pdf` extra now declares.

`--format` defaulted to `pdf` and no extra declared reportlab, so a plain install
wrote a `.txt` in the PDF's place, exited 0, and named the bare package as the fix.
Now an explicit `--format pdf` without reportlab exits 2 before scanning and writes
nothing, and the implicit default keeps its text version but says so and how to get
the PDF.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit import cli as cli_module
from agent_audit_kit.output import pdf_report

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    import tomli as tomllib  # type: ignore[no-redef,import-not-found]

REPO = Path(__file__).resolve().parent.parent
INSTALL = "pip install 'agent-audit-kit[pdf]'"


def _without_reportlab(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every `import reportlab...` fail, cached submodules included, as the
    other report tests do."""
    for name in [n for n in sys.modules if n.startswith("reportlab.")]:
        monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.setitem(sys.modules, "reportlab", None)


def _project(tmp_path: Path) -> Path:
    project = tmp_path / "proj"
    project.mkdir()
    (project / ".mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")
    return project


def _invoke(project: Path, monkeypatch: pytest.MonkeyPatch, *extra: str):
    monkeypatch.chdir(project)
    return CliRunner().invoke(cli_module.cli, ["report", ".", "--framework", "soc2", *extra])


def _no_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(**_: object) -> None:  # pragma: no cover - must never run
        raise AssertionError("scanned although the PDF could not be built")

    monkeypatch.setattr(cli_module, "run_scan", _boom)


@pytest.mark.parametrize("output", [(), ("-o", "named.pdf")], ids=["default-name", "named"])
def test_explicit_pdf_without_reportlab_exits_2_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: tuple[str, ...]
) -> None:
    _without_reportlab(monkeypatch)
    _no_scan(monkeypatch)
    project = _project(tmp_path)

    result = _invoke(project, monkeypatch, "--format", "pdf", *output)

    assert result.exit_code == 2
    assert result.output == (
        f"PDF output needs reportlab: {INSTALL}, or pass --format text.\n"
    )
    assert sorted(p.name for p in project.iterdir()) == [".mcp.json"]


def test_no_format_without_reportlab_writes_text_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _without_reportlab(monkeypatch)
    project = _project(tmp_path)

    result = _invoke(project, monkeypatch)

    assert result.exit_code == 0, result.output
    assert result.output == (
        f"NOTE: wrote the text report to aak-compliance-soc2.txt; PDF output needs `{INSTALL}`.\n"
    )
    assert (project / "aak-compliance-soc2.txt").read_text(encoding="utf-8").startswith(
        "agent-audit-kit compliance report"
    )


def test_a_reportlab_that_is_found_but_will_not_import_still_fails_an_explicit_pdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check before the scan only looks for the package; if it is there but
    broken, `_build_pdf` falls back, and an explicit --format pdf still exits 2."""
    _without_reportlab(monkeypatch)
    monkeypatch.setattr(pdf_report, "reportlab_installed", lambda: True)
    project = _project(tmp_path)

    result = _invoke(project, monkeypatch, "--format", "pdf")

    assert result.exit_code == 2
    assert result.output.startswith("NOTE: wrote the text report to aak-compliance-soc2.txt;")


def test_text_and_the_crosswalk_never_need_reportlab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _without_reportlab(monkeypatch)
    project = _project(tmp_path)

    text = _invoke(project, monkeypatch, "--format", "text")
    assert text.exit_code == 0, text.output
    assert text.output.startswith("agent-audit-kit compliance report")

    crosswalk = CliRunner().invoke(
        cli_module.cli, ["report", "--framework", "standards-crosswalk", "--format", "pdf"]
    )
    assert crosswalk.exit_code == 0, crosswalk.output
    assert "PDF output needs" not in crosswalk.output


def test_explicit_pdf_with_reportlab_writes_a_pdf(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("reportlab")
    project = _project(tmp_path)

    result = _invoke(project, monkeypatch, "--format", "pdf")

    assert result.exit_code == 0, result.output
    assert (project / "aak-compliance-soc2.pdf").read_bytes().startswith(b"%PDF-")


def test_reportlab_installed_reads_a_masked_module_as_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    _without_reportlab(monkeypatch)
    assert pdf_report.reportlab_installed() is False


def test_the_pdf_extra_declares_reportlab_and_dev_pulls_it_in() -> None:
    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    extras = project["optional-dependencies"]
    assert [req for req in extras["pdf"] if req.startswith("reportlab")] == ["reportlab>=4.0"]
    assert "agent-audit-kit[pdf]" in extras["dev"]
    # Not a runtime dependency: the default install stays click and PyYAML.
    assert not any(req.startswith("reportlab") for req in project["dependencies"])


def test_the_help_names_the_extra() -> None:
    result = CliRunner().invoke(cli_module.cli, ["report", "--help"])
    assert result.exit_code == 0
    # Click wraps the help text at the hyphen in the package name.
    assert "kit[pdf]" in result.output
    assert "falls back to text when missing" not in " ".join(result.output.split())

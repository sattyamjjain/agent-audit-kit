"""`aak sbom`: CycloneDX 1.7 by default, 1.6 and 1.5 with `--spec-version`.

The SBOM and the AI-BOM are held to the schema of the version they declare,
vendored offline under tests/fixtures/cyclonedx/ (its README names the tag and
SHA-256 of each file). 1.5 is pinned to the document the emitter wrote before
1.7 became the default by `tests/test_cbom.py`'s golden file; these tests pin
what the versions share and where they differ, and how the CLI refuses a
version a format cannot honour.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.commands.sbom import SPEC_VERSION_CHOICES, sbom_cmd
from agent_audit_kit.output.cbom import emit_cbom
from agent_audit_kit.output.sbom import (
    DEFAULT_SPEC_VERSION,
    SPEC_VERSIONS,
    emit_cyclonedx,
    schema_url,
    tool_component,
)

import _cyclonedx

VERSIONS = ("1.5", "1.6", "1.7")


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    """One pinned MCP server, two model vendors' SDKs and two agent-platform SDKs."""
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"fs": {
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "."]}}}),
        encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("anthropic==0.25.0\nlangchain==0.1.0\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"@modelcontextprotocol/sdk": "^1.2.3", "openai": "4.0.0"}}), encoding="utf-8")
    return tmp_path


def _emit(project: Path, spec_version: str, aibom: bool) -> dict[str, Any]:
    text = emit_cyclonedx(project, aibom=aibom, rule_bundle_sha256="ab" * 32 if aibom else None,
                          fired_incidents=["OX-MCP-2026-04-15"] if aibom else None, spec_version=spec_version)
    return json.loads(text)


# ---------------------------------------------------------------------------
# Each version against its own schema
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("aibom", [False, True], ids=["sbom", "aibom"])
@pytest.mark.parametrize("spec_version", VERSIONS)
def test_each_spec_version_validates_against_its_schema(project: Path, spec_version: str, aibom: bool) -> None:
    doc = _emit(project, spec_version, aibom)
    assert (doc["bomFormat"], doc["specVersion"]) == ("CycloneDX", spec_version)
    types = {c["type"] for c in doc["components"]}
    assert "application" in types
    if aibom:  # the AI-BOM parts are present, so the schema checked them too
        assert "machine-learning-model" in types and doc["formulation"][0]["components"]
    assert not _cyclonedx.errors(doc, spec_version)


@pytest.mark.parametrize(("field", "value", "first_version"), [
    ("tags", ["mcp"], "1.6"),
    ("isExternal", False, "1.7"),
])
def test_each_validator_is_its_own_version_s_schema(project: Path, field: str, value: Any, first_version: str) -> None:
    """A component field a version added fails every older schema and passes its own,
    so no version is checked against a more lenient one."""
    for spec_version in VERSIONS:
        doc = _emit(project, spec_version, aibom=False)
        doc["components"][0][field] = value
        assert bool(_cyclonedx.errors(doc, spec_version)) == (spec_version < first_version), spec_version


@pytest.mark.parametrize("spec_version", VERSIONS)
def test_the_validator_rejects_a_component_type_no_version_defines(project: Path, spec_version: str) -> None:
    doc = _emit(project, spec_version, aibom=False)
    doc["components"][0]["type"] = "mcp-server"
    assert _cyclonedx.errors(doc, spec_version)


# ---------------------------------------------------------------------------
# What the versions share and where they differ
# ---------------------------------------------------------------------------


def test_the_default_is_1_7_and_names_the_tool_as_the_cbom_does(project: Path) -> None:
    doc = json.loads(emit_cyclonedx(project))
    assert doc["specVersion"] == DEFAULT_SPEC_VERSION == "1.7"
    assert doc["$schema"] == schema_url("1.7") == "http://cyclonedx.org/schema/bom-1.7.schema.json"
    cbom = json.loads(emit_cbom(project).text)
    assert doc["$schema"] == cbom["$schema"]
    assert doc["metadata"]["tools"] == cbom["metadata"]["tools"] == {"components": [tool_component()]}
    assert list(doc)[:3] == ["$schema", "bomFormat", "specVersion"]


def test_1_6_carries_its_own_schema_and_the_object_form(project: Path) -> None:
    doc = _emit(project, "1.6", aibom=True)
    assert doc["$schema"] == "http://cyclonedx.org/schema/bom-1.6.schema.json"
    assert doc["metadata"]["tools"] == {"components": [tool_component()]}


def test_1_5_keeps_the_legacy_tools_array_and_no_schema_key(project: Path) -> None:
    doc = _emit(project, "1.5", aibom=True)
    assert "$schema" not in doc
    assert doc["metadata"]["tools"] == [
        {"vendor": "agent-audit-kit", "name": "agent-audit-kit", "version": tool_component()["version"]}]


@pytest.mark.parametrize("aibom", [False, True], ids=["sbom", "aibom"])
def test_every_version_lists_the_same_components(project: Path, aibom: bool) -> None:
    docs = [_emit(project, v, aibom) for v in VERSIONS]
    assert all(d["components"] == docs[0]["components"] for d in docs)
    assert all(d["metadata"].get("properties") == docs[0]["metadata"].get("properties") for d in docs)
    if aibom:  # the formulation's bom-ref is random per document; its components are not
        assert all(d["formulation"][0]["components"] == docs[0]["formulation"][0]["components"] for d in docs)


def test_an_unknown_spec_version_raises(project: Path) -> None:
    with pytest.raises(ValueError, match="'1.4' is not one of 1.5, 1.6, 1.7"):
        emit_cyclonedx(project, spec_version="1.4")


def test_the_cli_offers_the_emitter_s_versions_and_default() -> None:
    assert SPEC_VERSION_CHOICES == SPEC_VERSIONS == VERSIONS
    option = next(p for p in sbom_cmd.params if p.name == "spec_version")
    assert option.default == DEFAULT_SPEC_VERSION


# ---------------------------------------------------------------------------
# The CLI
# ---------------------------------------------------------------------------


def _run(*args: str) -> Any:
    return CliRunner().invoke(cli, ["sbom", *args])


@pytest.mark.parametrize("fmt", ["cyclonedx", "aibom"])
@pytest.mark.parametrize("spec_version", VERSIONS)
def test_the_cli_writes_the_version_asked_for(project: Path, fmt: str, spec_version: str) -> None:
    res = _run(str(project), "--format", fmt, "--spec-version", spec_version)
    assert res.exit_code == 0, res.output
    doc = json.loads(res.output)
    assert doc["specVersion"] == spec_version
    assert not _cyclonedx.errors(doc, spec_version)


@pytest.mark.parametrize("fmt", ["cyclonedx", "aibom"])
def test_the_cli_default_is_1_7(project: Path, fmt: str) -> None:
    res = _run(str(project), "--format", fmt)
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["specVersion"] == "1.7"


def test_a_spec_version_with_spdx_is_a_usage_error(project: Path) -> None:
    res = _run(str(project), "--format", "spdx", "--spec-version", "1.7")
    assert res.exit_code == 2
    assert "SPDX 2.3" in res.output
    assert _run(str(project), "--format", "spdx").exit_code == 0


@pytest.mark.parametrize("spec_version", ["1.5", "1.6"])
def test_the_cbom_refuses_an_older_spec_version(project: Path, spec_version: str) -> None:
    res = _run(str(project), "--format", "cbom", "--spec-version", spec_version)
    assert res.exit_code == 2
    assert "CycloneDX 1.7 only" in res.output


def test_the_cbom_takes_1_7_named(project: Path) -> None:
    res = _run(str(project), "--format", "cbom", "--spec-version", "1.7")
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["specVersion"] == "1.7"


@pytest.mark.parametrize("spec_version", ["1.4", "2.0"])
def test_a_version_outside_the_choices_is_refused(project: Path, spec_version: str) -> None:
    assert _run(str(project), "--spec-version", spec_version).exit_code == 2


# ---------------------------------------------------------------------------
# The vendored schemas
# ---------------------------------------------------------------------------


def test_each_vendored_schema_is_the_file_its_readme_names() -> None:
    """The README's SHA-256 column covers every schema file, and each digest holds."""
    readme = (_cyclonedx.SCHEMAS / "README.md").read_text(encoding="utf-8")
    rows = dict(re.findall(r"^\| `([^`]+\.schema\.json)` \|[^|\n]*\| `([0-9a-f]{64})` \|$", readme, re.M))
    assert set(rows) == {p.name for p in _cyclonedx.SCHEMAS.glob("*.schema.json")}
    for name, digest in rows.items():
        assert hashlib.sha256((_cyclonedx.SCHEMAS / name).read_bytes()).hexdigest() == digest, name

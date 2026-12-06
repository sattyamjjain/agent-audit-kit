"""The MCP Registry entry, `integrations/mcp-registry/server.json`, and its ownership proofs.

The registry checks a PyPI package's README for `mcp-name: <server name>` and an OCI
image for the `io.modelcontextprotocol.server.name` label, so both live in the files
that build the release the entry names (README.md is PyPI's long description).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agent_audit_kit import __version__

jsonschema = pytest.importorskip("jsonschema")

REPO = Path(__file__).resolve().parent.parent
ENTRY = REPO / "integrations" / "mcp-registry" / "server.json"
SCHEMA = REPO / "tests" / "fixtures" / "mcp_registry" / "server.schema.2025-12-11.json"
NAME = "io.github.sattyamjjain/agent-audit-kit"


def _entry() -> dict:
    return json.loads(ENTRY.read_text(encoding="utf-8"))


def test_the_entry_validates_against_the_vendored_schema() -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    entry = _entry()
    assert entry["$schema"] == schema["$id"]
    validator = jsonschema.Draft7Validator(schema, format_checker=jsonschema.FormatChecker())
    assert [e.message for e in validator.iter_errors(entry)] == []


def test_the_description_fits_the_registry_limit_and_the_name_is_ours() -> None:
    entry = _entry()
    assert len(entry["description"]) <= 100
    assert entry["name"] == NAME


def test_every_version_in_the_entry_is_the_release() -> None:
    entry = _entry()
    assert entry["version"] == __version__
    by_type = {p["registryType"]: p for p in entry["packages"]}
    assert by_type["pypi"]["identifier"] == "agent-audit-kit"
    assert by_type["pypi"]["version"] == __version__
    assert by_type["oci"]["identifier"] == f"ghcr.io/sattyamjjain/agent-audit-kit:{__version__}"


def test_each_package_launches_mcp_serve() -> None:
    for package in _entry()["packages"]:
        values = [a.get("value") for a in package["packageArguments"]]
        assert values[:2] == ["mcp", "serve"], package["registryType"]


def test_the_readme_carries_the_ownership_line() -> None:
    text = (REPO / "README.md").read_text(encoding="utf-8")
    # The registry's boundary rule: the name is followed by whitespace, a tag or `-->`.
    assert re.search(r"mcp-name: " + re.escape(NAME) + r"(?=\s|<|-->)", text)


def test_the_dockerfile_carries_the_label() -> None:
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    assert f'LABEL io.modelcontextprotocol.server.name="{NAME}"' in text

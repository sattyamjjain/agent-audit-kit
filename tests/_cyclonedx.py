"""Validate a CycloneDX document against the schemas vendored in tests/fixtures/cyclonedx/.

Offline: every schema a `bom-1.N.schema.json` refers to by relative `$ref`
(`spdx.schema.json`, `jsf-0.82.schema.json`, and for 1.7
`cryptography-defs.schema.json`) is vendored beside it and registered under its
own `$id`, so nothing is fetched. That directory's README names the tag and
SHA-256 of each file.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

SCHEMAS = Path(__file__).resolve().parent / "fixtures" / "cyclonedx"


def validator(spec_version: str) -> Any:
    """A Draft 7 validator for `bom-<spec_version>.schema.json`, with format checks on."""
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    schemas = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(SCHEMAS.glob("*.schema.json"))]
    registry = referencing.Registry().with_resources(
        (s["$id"], referencing.Resource.from_contents(s)) for s in schemas)
    bom = next(s for s in schemas if s["$id"].endswith(f"/bom-{spec_version}.schema.json"))
    validator_cls = jsonschema.Draft7Validator
    return validator_cls(bom, registry=registry, format_checker=validator_cls.FORMAT_CHECKER)


def errors(doc: dict[str, Any], spec_version: str) -> list[tuple[list[Any], str]]:
    """The first five errors as (path, message), sorted by path; empty when `doc` is valid."""
    found = sorted(validator(spec_version).iter_errors(doc), key=lambda e: [str(p) for p in e.absolute_path])
    return [(list(e.absolute_path), e.message[:200]) for e in found[:5]]

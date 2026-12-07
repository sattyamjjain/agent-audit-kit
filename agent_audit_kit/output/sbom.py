"""SBOM emission for scanned MCP/agent projects (CycloneDX 1.7 + SPDX 2.3).

Walks MCP config files and Python/Node manifests to enumerate the MCP
server packages the project depends on, then emits a minimal but
spec-compliant SBOM. Intended for EU AI Act Article 15 evidence bundles.

CycloneDX is 1.7 by default; `spec_version` (`aak sbom --spec-version`) also
writes 1.6 or 1.5 for an ingester that does not read 1.7 yet. 1.6 and 1.7 carry
`$schema` and list the tool in the object form `metadata.tools.components`, as
the CBOM (`output/cbom.py`) does; 1.5 is the document this module wrote before
1.7 became the default, with the legacy `metadata.tools` array (deprecated
since 1.5, still valid) and no `$schema`. The components are the same in all
three, and every version validates against its own schema
(`tests/fixtures/cyclonedx/`, `tests/test_sbom.py`).

Refs:
- CycloneDX 1.7 (ECMA-424 2nd ed.): https://cyclonedx.org/docs/1.7/json/
- SPDX 2.3: https://spdx.github.io/spdx-spec/v2.3
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from agent_audit_kit import __version__
from agent_audit_kit.discovery import MCP_SERVER_CONFIGS
from agent_audit_kit.scanners._helpers import iter_mcp_servers, loads_jsonc


SPEC_VERSIONS: tuple[str, ...] = ("1.5", "1.6", "1.7")
DEFAULT_SPEC_VERSION = "1.7"
TOOL_NAME = "agent-audit-kit"

_MCP_CONFIG_NAMES = MCP_SERVER_CONFIGS
_PKG_NPM_RE = re.compile(r"@[\w\-./]+@[\d][\w\-.+]*")
_PKG_AT_RE = re.compile(r"[\w\-./]+@[\d][\w\-.+]*")


def _discover_mcp_packages(project_root: Path) -> list[dict]:
    pkgs: dict[str, dict] = {}
    for name in _MCP_CONFIG_NAMES:
        path = project_root / name
        if not path.is_file():
            continue
        try:
            data = loads_jsonc(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        # Both server maps: `.vscode/mcp.json` keeps its servers under `servers`,
        # and reading `mcpServers` alone left every VS Code server out of the SBOM.
        for server_name, server_cfg in iter_mcp_servers(data):
            args = server_cfg.get("args") or []
            if not isinstance(args, list):
                continue
            for arg in args:
                if not isinstance(arg, str):
                    continue
                m = _PKG_NPM_RE.search(arg) or _PKG_AT_RE.fullmatch(arg.strip())
                if not m:
                    continue
                spec = m.group(0)
                name_part, version = spec.rsplit("@", 1)
                pkgs[spec] = {
                    "name": name_part,
                    "version": version,
                    "purl": f"pkg:npm/{name_part}@{version}",
                    "mcp_server": server_name,
                    # Which config declared this package. Not emitted in any
                    # SBOM -- `emit_cyclonedx` and `emit_spdx` read only
                    # name/version/purl/mcp_server -- but `output.vex` needs it
                    # to tell whether a finding landed on the artifact that
                    # declares this product.
                    "source": name,
                }
    return list(pkgs.values())


_AGENT_PLATFORM_SDKS: tuple[tuple[str, str], ...] = (
    ("langchain", "langchain"),
    ("langsmith", "langsmith"),
    ("langgraph", "langgraph"),
    ("langfuse", "langfuse"),
    ("helicone", "helicone"),
    ("humanloop", "humanloop"),
    ("anthropic", "anthropic"),
    ("openai", "openai"),
    ("@modelcontextprotocol/sdk", "@modelcontextprotocol/sdk"),
    ("modelcontextprotocol", "modelcontextprotocol"),
    ("mcp", "mcp"),
)

_ML_MODEL_HINTS: tuple[tuple[str, str, str], ...] = (
    ("anthropic", "Claude", "Anthropic"),
    ("openai", "GPT", "OpenAI"),
    ("cohere", "Command", "Cohere"),
)


def _discover_agent_platform_components(project_root: Path) -> list[dict]:
    """Enumerate detected agent-platform SDKs from package.json + Python deps.

    Returns CycloneDX component dicts with type ``library`` (the same in 1.5 to 1.7).
    """

    hits: list[dict] = []

    pkg = project_root / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            data = {}
        if isinstance(data, dict):
            all_deps: dict[str, str] = {}
            for section in ("dependencies", "devDependencies", "peerDependencies"):
                d = data.get(section) or {}
                if isinstance(d, dict):
                    all_deps.update({k: str(v) for k, v in d.items()})
            for sdk_key, sdk_name in _AGENT_PLATFORM_SDKS:
                if sdk_key in all_deps:
                    hits.append({
                        "type": "library",
                        "name": sdk_name,
                        "version": all_deps[sdk_key],
                        "purl": f"pkg:npm/{sdk_name}@{all_deps[sdk_key]}",
                        "scope": "required",
                    })

    for req in project_root.glob("requirements*.txt"):
        try:
            text = req.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            name = line.split("#", 1)[0].strip().split("[")[0].split("=")[0].split(">")[0].split("<")[0].strip()
            if not name:
                continue
            for sdk_key, sdk_name in _AGENT_PLATFORM_SDKS:
                if name.lower() == sdk_key.lower() and sdk_key.startswith("@") is False:
                    # Extract the literal pin if present (best-effort).
                    version = ""
                    if "==" in line:
                        version = line.split("==", 1)[1].strip().split()[0]
                    hits.append({
                        "type": "library",
                        "name": sdk_name,
                        "version": version,
                        "purl": f"pkg:pypi/{sdk_name}" + (f"@{version}" if version else ""),
                        "scope": "required",
                    })
                    break
    return hits


def _discover_ml_model_components(project_root: Path) -> list[dict]:
    """Return CycloneDX ML/AI-BOM machine-learning-model components (1.5 to 1.7).

    Heuristic: presence of an API-client package hints at that vendor's
    model family. Deliberately coarse — v0.3.3 ships the emitter, the
    fine-grained detection can be layered on in later releases.
    """

    hits: list[dict] = []
    blob = ""
    for name in ("requirements.txt", "pyproject.toml", "package.json", "Pipfile"):
        p = project_root / name
        if p.is_file():
            try:
                blob += p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

    for needle, family, vendor in _ML_MODEL_HINTS:
        if needle in blob.lower():
            hits.append({
                "type": "machine-learning-model",
                "name": f"{vendor} {family}",
                "description": f"{vendor} {family} family inferred from declared SDK dependency",
                "supplier": {"name": vendor},
            })
    return hits


def schema_url(spec_version: str) -> str:
    """The `$schema` URL of one CycloneDX JSON schema version."""
    return f"http://cyclonedx.org/schema/bom-{spec_version}.schema.json"


def tool_component() -> dict:
    """agent-audit-kit as a `metadata.tools.components` entry (1.5 onwards)."""
    return {"type": "application", "name": TOOL_NAME, "version": __version__}


def _tools(spec_version: str) -> list[dict] | dict:
    """`metadata.tools`: the legacy array at 1.5, the object form from 1.6.

    1.5 keeps the array so `--spec-version 1.5` writes what the emitter wrote
    before 1.7 became the default, for an ingester that reads nothing newer.
    """
    if spec_version == "1.5":
        return [{"vendor": TOOL_NAME, "name": TOOL_NAME, "version": __version__}]
    return {"components": [tool_component()]}


def emit_cyclonedx(
    project_root: Path,
    *,
    aibom: bool = False,
    rule_bundle_sha256: str | None = None,
    fired_incidents: list[str] | None = None,
    spec_version: str = DEFAULT_SPEC_VERSION,
    timestamp: datetime | None = None,
) -> str:
    """Emit a CycloneDX SBOM (or AI-BOM extension when ``aibom=True``).

    ``spec_version`` is one of `SPEC_VERSIONS`, 1.7 by default; the module
    docstring says what differs between them.

    ``timestamp`` pins the document: it is ``metadata.timestamp``, and the
    serial number and the formulation's bom-ref are derived from the content
    (that time included) instead of drawn at random, so the same tree gives the
    same bytes. `aak evidence create` passes its bundle's ``createdAt``; without
    it the document carries the current time and a random serial, as `aak sbom`
    writes it.

    When ``aibom`` is True the emitter adds:
    - ``machine-learning-model`` components per detected vendor SDK.
    - A ``formulation`` block enumerating detected agent-platform SDKs.
    - Metadata properties for the rule-bundle sha256 and fired incident
      references — surface that aligns with the procurement-artifact
      shape the April 2026 AI-BOM briefs are coalescing around.

    Raises:
        ValueError: ``spec_version`` is not one of `SPEC_VERSIONS`.
    """
    if spec_version not in SPEC_VERSIONS:
        raise ValueError(f"CycloneDX spec version {spec_version!r} is not one of {', '.join(SPEC_VERSIONS)}")

    pkgs = _discover_mcp_packages(project_root)

    metadata: dict = {
        "timestamp": (timestamp or datetime.now(timezone.utc)).isoformat(),
        "tools": _tools(spec_version),
    }

    components: list[dict] = [
        {
            "type": "application",
            "name": p["name"],
            "version": p["version"],
            "purl": p["purl"],
            "properties": [
                {"name": "aak:mcp_server", "value": p["mcp_server"]},
            ],
        }
        for p in pkgs
    ]

    doc: dict = {} if spec_version == "1.5" else {"$schema": schema_url(spec_version)}
    doc.update({
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
        "components": components,
    })

    if aibom:
        ml_models = _discover_ml_model_components(project_root)
        platform_sdks = _discover_agent_platform_components(project_root)
        components.extend(ml_models)

        properties = metadata.setdefault("properties", [])
        if rule_bundle_sha256:
            properties.append({
                "name": "aak:rule-bundle-sha256",
                "value": rule_bundle_sha256,
            })
        for inc in fired_incidents or []:
            properties.append({
                "name": "aak:incident-fired",
                "value": inc,
            })
        if platform_sdks:
            ref = _content_hex(platform_sdks) if timestamp is not None else uuid.uuid4().hex
            doc["formulation"] = [{
                "bom-ref": f"formulation-{ref[:8]}",
                "components": platform_sdks,
            }]
        # Top-level marker so downstream tools can branch on "this BOM
        # is an AI-BOM" without sniffing for ml-model components.
        metadata.setdefault("properties", properties).append({
            "name": "aak:aibom",
            "value": "1",
        })

    if timestamp is not None:
        doc["serialNumber"] = f"urn:uuid:{uuid.uuid5(_SERIAL_NAMESPACE, _content_hex(doc))}"
    return json.dumps(doc, indent=2)


#: The namespace of a pinned document's serial number (`emit_cyclonedx(timestamp=...)`).
_SERIAL_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/sattyamjjain/agent-audit-kit/sbom")


def _content_hex(value: object) -> str:
    """The SHA-256 of ``value`` as canonical JSON, any ``serialNumber`` left out."""
    if isinstance(value, dict):
        value = {k: v for k, v in value.items() if k != "serialNumber"}
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def emit_spdx(project_root: Path) -> str:
    pkgs = _discover_mcp_packages(project_root)
    doc_id = f"SPDXRef-DOCUMENT-{uuid.uuid4().hex[:8]}"
    packages = []
    for i, p in enumerate(pkgs, start=1):
        packages.append(
            {
                "SPDXID": f"SPDXRef-Package-{i}",
                "name": p["name"],
                "versionInfo": p["version"],
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": p["purl"],
                    }
                ],
            }
        )
    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": doc_id,
        "name": project_root.name,
        # SPDX 2.3 requires a unique absolute URI here and does not require it
        # to resolve -- but it must be under a namespace the creator controls,
        # or uniqueness is not actually guaranteed. agent-audit-kit.dev is not
        # registered by anyone, so every SBOM this tool emitted was claiming a
        # namespace a stranger could take.
        "documentNamespace": f"https://sattyamjjain.github.io/agent-audit-kit/sbom/{doc_id}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).isoformat(),
            "creators": [f"Tool: agent-audit-kit-{__version__}"],
        },
        "packages": packages,
    }
    return json.dumps(doc, indent=2)

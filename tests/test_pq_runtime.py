"""pq_runtime: AAK-PQC-RUNTIME-001, a declared runtime older than the first release
that prefers post-quantum key exchange by default.

Every threshold lives in `data/pq_tls_defaults.json` with the url it was read from;
the first test holds each row to that. The fixtures are written here, one project
per case: Dockerfile `FROM` lines, Node.js version files, an `engines` range,
Cargo.lock and Python lockfile entries and exact pins. They pin each verdict the
order asked for, the floating tags that resolve past the threshold, and what the
rule leaves alone (its stated limitations).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import pq_runtime

RULE = "AAK-PQC-RUNTIME-001"
DATA = Path(pq_runtime.__file__).resolve().parent.parent / "data" / "pq_tls_defaults.json"
_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _found(root: Path) -> list[tuple[str, int | None]]:
    findings, _ = pq_runtime.scan(root)
    assert all(f.rule_id == RULE for f in findings)
    return sorted((f.file_path, f.line_number) for f in findings)


def _evidence(root: Path) -> str:
    findings, _ = pq_runtime.scan(root)
    assert len(findings) == 1, [f.evidence for f in findings]
    return findings[0].evidence


def _cargo(*entries: tuple[str, str, bool]) -> str:
    blocks = ["version = 3\n"]
    for name, version, registry in entries:
        source = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n' if registry else ""
        blocks.append(f'[[package]]\nname = "{name}"\nversion = "{version}"\n{source}')
    return "\n".join(blocks)


def _uv(*entries: tuple[str, str]) -> str:
    blocks = ["version = 1\n"]
    for name, version in entries:
        blocks.append(f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
                      'source = { registry = "https://pypi.org/simple" }\n')
    return "\n".join(blocks)


# ---- the data file -----------------------------------------------------------------------


def _rows(data: dict) -> list[tuple[str, dict]]:
    rows: list[tuple[str, dict]] = []
    for key, subject in data["subjects"].items():
        for line, row in subject["lines"].items():
            rows.append((f"{key} {line}", row))
            rows.extend((f"{key} {line} tier", tier) for tier in row.get("tiers", ()))
        rows.append((f"{key} older", subject["older"]))
        rows.append((f"{key} newer", subject["newer"]))
        if "requires" in subject:
            rows.append((f"{key} requires", subject["requires"]))
    return rows


def test_every_row_names_its_source_and_the_date_it_was_read() -> None:
    data = json.loads(DATA.read_text(encoding="utf-8"))
    rows = _rows(data)
    assert len(rows) > 40
    for name, row in rows:
        assert str(row.get("url", "")).startswith("https://"), name
        assert _ISO_DATE.match(str(row.get("read_at", ""))), name
        if row.get("released") is not None:
            assert _ISO_DATE.match(row["released"]), name
    for key, subject in data["subjects"].items():
        for field in ("first_means_url", "codenames_url"):
            if field in subject:
                assert subject[field].startswith("https://"), (key, field)
        assert subject["protocol"] in ("TLS", "SSH")


def test_a_first_release_has_shipped() -> None:
    """A release only scheduled is not counted (Java 21.0.14 sits in a note until it
    ships), and nothing here reads the calendar."""
    data = json.loads(DATA.read_text(encoding="utf-8"))
    for key, subject in data["subjects"].items():
        for line, row in subject["lines"].items():
            assert "scheduled" not in row, (key, line)
            if row["first"] is None:
                continue
            assert _ISO_DATE.match(str(row.get("released"))), (key, line)
            assert row["first"].startswith(line) or line.startswith(row["first"]), (key, line)
    assert "21.0.14" in data["subjects"]["java"]["lines"]["21"]["note"]


def test_the_data_file_parses_into_every_subject() -> None:
    assert set(pq_runtime.subjects()) == {"node", "golang", "debian", "ubuntu", "java", "rustls", "paramiko"}


# ---- the registry entry --------------------------------------------------------------------


def test_the_rule_is_info_supply_chain_and_says_what_it_cannot_see() -> None:
    rule = RULES[RULE]
    assert rule.severity is Severity.INFO
    assert rule.category is Category.SUPPLY_CHAIN
    assert rule.owasp_agentic_references == ["ASI07"] and rule.aicm_references == ["CEK-03"]
    assert not rule.owasp_mcp_references and not rule.cve_references
    text = f"{rule.title} {rule.description} {rule.remediation} {rule.limitations}".lower()
    for word in ("quantum-safe", "is vulnerable", "negotiates classical", "broken"):
        assert word not in text, word
    assert "likely offers only classical key exchange" in rule.description
    assert "not the tls library a build links or the group a connection negotiates" in text


def test_the_remediation_puts_the_hybrid_first_and_p384_as_the_fallback() -> None:
    remediation = RULES[RULE].remediation
    assert remediation.index("X25519MLKEM768") < remediation.index("P-384")
    assert "SecP384r1MLKEM1024" in remediation
    assert "P-256" not in remediation and "X25519 only" not in remediation


# ---- Node.js ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tag, reported",
    [
        ("node:20.11.1-slim", True),
        ("node:20", True),                     # no 20.x release bundles OpenSSL 3.5
        ("node:iron", True),
        ("node:hydrogen-slim", True),
        ("node:lts-hydrogen", True),
        ("node:22.19", True),                  # floats over 22.19.x, all below 22.20.0
        ("node:22.19.0-alpine", True),
        ("node:23.11.1", True),
        ("node:24.4.1-bookworm", True),
        ("docker.io/library/node:20", True),
        ("node:22", False),                    # floats inside a line that has crossed
        ("node:22.20", False),
        ("node:22.20.0", False),
        ("node:24", False),
        ("node:24.5.0", False),
        ("node:25.0.0", False),
        ("node:26-alpine", False),
        ("node:27", False),
        ("node:jod", False),
        ("node:lts", False),
        ("node:latest", False),
        ("node:current-alpine", False),
        ("node", False),
        ("node@sha256:" + "a" * 64, False),     # a digest alone names nothing to judge
        ("bitnami/node:20", False),            # another publisher's image
    ],
)
def test_node_images(tmp_path: Path, tag: str, reported: bool) -> None:
    _write(tmp_path, {"Dockerfile": f"FROM {tag}\nCMD [\"node\"]\n"})
    assert _found(tmp_path) == ([("Dockerfile", 1)] if reported else [])


def test_node_evidence_names_the_bundled_openssl_and_the_first_release(tmp_path: Path) -> None:
    _write(tmp_path, {"Dockerfile": "FROM node:22.19.0-slim\n"})
    evidence = _evidence(tmp_path)
    assert evidence.startswith("`FROM node:22.19.0-slim` (base image): Node.js 22.19.0 bundles OpenSSL 3.0")
    assert "likely offers only classical key exchange" in evidence
    assert "22.20.0" in evidence and "X25519MLKEM768" in evidence


@pytest.mark.parametrize(
    "name, text, reported",
    [
        (".nvmrc", "v20.11.1\n", True),
        (".nvmrc", "lts/iron\n", True),
        (".nvmrc", "18\n", True),
        (".nvmrc", "22\n", False),
        (".nvmrc", "lts/*\n", False),
        (".nvmrc", "node\n", False),
        (".nvmrc", "system\n", False),           # whatever the host has: not judged
        (".nvmrc", "# pinned\n24.4.1\n", True),
        (".nvmrc", "24.5.0\n20.0.0\n", False),   # nvm reads the first line only
        (".node-version", "18.20.4\n", True),
        (".tool-versions", "nodejs 20.11.1\n", True),
        (".tool-versions", "node 23.0.0\n", True),
        (".tool-versions", "nodejs lts-iron\n", True),
        (".tool-versions", "nodejs 24.5.0\npython 3.12.1\n", False),
    ],
)
def test_node_version_files(tmp_path: Path, name: str, text: str, reported: bool) -> None:
    _write(tmp_path, {name: text})
    found = _found(tmp_path)
    assert bool(found) is reported, found


def test_each_tool_versions_value_is_judged_once(tmp_path: Path) -> None:
    _write(tmp_path, {".tool-versions": "nodejs 22.19.0 24.5.0 22.19.0\n"})
    assert _found(tmp_path) == [(".tool-versions", 1)]


@pytest.mark.parametrize(
    "spec, reported",
    [(">=20", True), (">=18.0.0 <23", True), ("^22.0.0", True), (">=22.20.0", False),
     ("^22.20.0 || ^24.5.0", False), ("*", False), ("latest", False)],
)
def test_engines_node_is_judged_at_its_lowest_release(tmp_path: Path, spec: str, reported: bool) -> None:
    _write(tmp_path, {"package.json": json.dumps({"name": "x", "engines": {"node": spec}}, indent=2)})
    found = _found(tmp_path)
    assert found == ([("package.json", 3)] if reported else [])
    if reported:
        assert "engines says what the package supports, not what runs" in _evidence(tmp_path)


# ---- Go -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tag, reported",
    [("golang:1.22.4", True), ("golang:1.21-alpine", True), ("golang:1.23", True),
     ("golang:1.23.4-bookworm", True), ("golang:1.24", False), ("golang:1.24.0-alpine", False),
     ("golang:1.24rc1", False), ("golang:1.27.4-trixie", False), ("golang:1", False),
     ("golang:latest", False), ("golang:alpine", False)],
)
def test_golang_images(tmp_path: Path, tag: str, reported: bool) -> None:
    _write(tmp_path, {"Dockerfile": f"FROM {tag} AS build\nFROM scratch\n"})
    assert _found(tmp_path) == ([("Dockerfile", 1)] if reported else [])


def test_go_1_23_is_named_for_its_draft_not_as_classical_only(tmp_path: Path) -> None:
    _write(tmp_path, {"Dockerfile": "FROM golang:1.23\n"})
    evidence = _evidence(tmp_path)
    assert "X25519Kyber768Draft00" in evidence and "no standardized hybrid group" in evidence
    assert "only classical" not in evidence


# ---- Python images and Debian/Ubuntu bases ----------------------------------------------


@pytest.mark.parametrize(
    "tag, reported",
    [("python:3.12-slim-bookworm", True), ("python:3.12-bookworm", True), ("python:bookworm", True),
     ("python:3.9-bullseye", True), ("python:3.8-slim-buster", True), ("python:3.12-slim", False),
     ("python:3.12", False), ("python:3.12-trixie", False), ("python:3.12-alpine", False),
     ("python:3.12.4", False),              # an older patch, maybe on Debian 12: not judged
     ("python:3.12-windowsservercore", False)],
)
def test_python_images_by_debian_suffix(tmp_path: Path, tag: str, reported: bool) -> None:
    _write(tmp_path, {"Dockerfile": f"FROM {tag}\n"})
    assert _found(tmp_path) == ([("Dockerfile", 1)] if reported else [])


def test_python_evidence_says_cpython_links_the_system_openssl(tmp_path: Path) -> None:
    _write(tmp_path, {"Dockerfile": "FROM python:3.12-slim-bookworm\n"})
    evidence = _evidence(tmp_path)
    assert "CPython links the system OpenSSL" in evidence and "Debian 12 ships OpenSSL 3.0" in evidence
    assert "Debian 13 (trixie)" in evidence


@pytest.mark.parametrize(
    "tag, reported",
    [("debian:12", True), ("debian:12.15-slim", True), ("debian:bookworm", True),
     ("debian:bookworm-20261123-slim", True), ("debian:11", True), ("debian:buster", True),
     ("debian:stretch", True), ("debian:13", False), ("debian:trixie-slim", False),
     ("debian:latest", False), ("debian:stable", False), ("debian:oldstable", False),
     ("ubuntu:24.04", True), ("ubuntu:22.04", True), ("ubuntu:jammy", True),
     ("ubuntu:noble-20261120.1", True), ("ubuntu:20.04", True), ("ubuntu:18.04", True),
     ("ubuntu:25.04", True), ("ubuntu:14.04", True), ("ubuntu:25.10", False), ("ubuntu:26.04", False),
     ("ubuntu:resolute", False), ("ubuntu:latest", False), ("ubuntu:rolling", False)],
)
def test_distribution_bases(tmp_path: Path, tag: str, reported: bool) -> None:
    _write(tmp_path, {"Dockerfile": f"FROM {tag}\n"})
    assert _found(tmp_path) == ([("Dockerfile", 1)] if reported else [])


# ---- Java ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tag, reported",
    [("eclipse-temurin:21.0.13.1_2-jdk-noble", True), ("eclipse-temurin:25.0.4_7-jdk", True),
     ("eclipse-temurin:17-jre", True), ("eclipse-temurin:11", True), ("eclipse-temurin:8u432-b06-jre", True),
     ("eclipse-temurin:26", True), ("openjdk:17-jdk-slim", True),
     ("eclipse-temurin:21", True),           # 21.0.14 is only scheduled: no 21.x has it yet
     ("eclipse-temurin:21-jre-noble", True),
     ("eclipse-temurin:25.0.5.1_2-jdk", False), ("eclipse-temurin:25", False),
     ("eclipse-temurin:27.0.1.1_4-jre", False), ("eclipse-temurin:latest", False),
     ("openjdk:28-ea-27-jdk", False), ("amazoncorretto:17", False)],
)
def test_java_images(tmp_path: Path, tag: str, reported: bool) -> None:
    _write(tmp_path, {"Dockerfile": f"FROM {tag}\n"})
    assert _found(tmp_path) == ([("Dockerfile", 1)] if reported else [])


# ---- rustls and paramiko ------------------------------------------------------------------


@pytest.mark.parametrize(
    "version, reported, says",
    [("0.21.12", True, "has no hybrid key-exchange group"), ("0.23.21", True, "has no hybrid"),
     ("0.23.22", True, "only after its classical groups"), ("0.23.26", True, "only after its classical groups"),
     ("0.23.27", False, ""), ("0.23.48", False, ""), ("0.24.0-dev.3", False, "")],
)
def test_rustls_in_cargo_lock(tmp_path: Path, version: str, reported: bool, says: str) -> None:
    _write(tmp_path, {"Cargo.lock": _cargo(("ring", "0.17.14", True), ("rustls", version, True))})
    findings, _ = pq_runtime.scan(tmp_path)
    assert [(f.file_path, f.line_number) for f in findings] == ([("Cargo.lock", 9)] if reported else [])
    if reported:
        assert says in findings[0].evidence and "ring provider offers no hybrid group" in findings[0].evidence


def test_a_workspace_crate_named_rustls_is_the_projects_own_code(tmp_path: Path) -> None:
    _write(tmp_path, {"Cargo.lock": _cargo(("rustls", "0.20.0", False))})
    assert _found(tmp_path) == []


def test_a_lockfile_reports_each_release_once(tmp_path: Path) -> None:
    _write(tmp_path, {"Cargo.lock": _cargo(("rustls", "0.21.12", True), ("rustls", "0.23.25", True),
                                           ("rustls", "0.23.30", True))})
    assert [line for _, line in _found(tmp_path)] == [4, 9]


@pytest.mark.parametrize(
    "files, expected",
    [
        ({"uv.lock": _uv(("paramiko", "3.4.0"), ("cryptography", "48.0.0"))}, [("uv.lock", 4)]),
        ({"uv.lock": _uv(("paramiko", "5.1.0"), ("cryptography", "46.0.3"))}, [("uv.lock", 4)]),
        ({"uv.lock": _uv(("paramiko", "5.1.0"), ("cryptography", "48.0.0"))}, []),
        ({"uv.lock": _uv(("paramiko", "5.2.1"))}, []),       # no cryptography in the file: not judged
        ({"poetry.lock": _uv(("paramiko", "2.12.0"))}, [("poetry.lock", 4)]),
        ({"requirements.txt": "paramiko==3.4.0\n"}, [("requirements.txt", 1)]),
        ({"requirements-dev.txt": "requests\nparamiko==5.1.0\ncryptography==47.0.0\n"},
         [("requirements-dev.txt", 2)]),
        ({"requirements.txt": "paramiko>=3.0\n"}, []),         # a range names no installed release
        ({"pyproject.toml": '[project]\nname = "x"\ndependencies = ["paramiko==3.5.1"]\n'}, [("pyproject.toml", 3)]),
    ],
)
def test_paramiko(tmp_path: Path, files: dict[str, str], expected: list[tuple[str, int]]) -> None:
    _write(tmp_path, files)
    assert _found(tmp_path) == expected


def test_paramiko_beside_an_old_cryptography_names_the_condition(tmp_path: Path) -> None:
    _write(tmp_path, {"uv.lock": _uv(("paramiko", "5.1.0"), ("cryptography", "46.0.3"))})
    evidence = _evidence(tmp_path)
    assert evidence.startswith("uv.lock resolves paramiko 5.1.0 with cryptography 46.0.3, whose wheels do not")
    assert "cryptography 48.0.0" in evidence and "SSH key exchange" in evidence


# ---- Dockerfile reading -----------------------------------------------------------------


def test_stages_args_and_lines(tmp_path: Path) -> None:
    _write(tmp_path, {"Dockerfile": (
        "ARG NODE=20.11.1\nARG GO=1.24\n"
        "FROM node:${NODE}-slim AS web\n"
        "FROM golang:${GO} AS build\n"
        "FROM --platform=linux/amd64 debian:bookworm-slim\n"
        "FROM web\n"
        "FROM ${UNSET}\n"
    )})
    assert _found(tmp_path) == [("Dockerfile", 3), ("Dockerfile", 5)]
    findings, _ = pq_runtime.scan(tmp_path)
    assert findings[0].evidence.startswith("`FROM node:${NODE}-slim` (base image of stage `web`): Node.js 20.11.1")


def test_containerfiles_and_named_dockerfiles_are_read(tmp_path: Path) -> None:
    _write(tmp_path, {"Containerfile": "FROM node:18\n", "deploy/app.Dockerfile": "FROM node:18\n",
                      "node_modules/x/Dockerfile": "FROM node:18\n"})
    assert _found(tmp_path) == [("Containerfile", 1), ("deploy/app.Dockerfile", 1)]


# ---- what it does not read (the limitations) ---------------------------------------------


@pytest.mark.parametrize(
    "files",
    [
        # An MCP launcher path: AAK-RUNTIME-ADV-001 reads it, this rule does not.
        {".mcp.json": json.dumps({"mcpServers": {"x": {"command": "/home/u/.nvm/versions/node/v20.11.1/bin/node"}}})},
        # The go.mod `go` line is AAK-PQC-KEX-002's; the `toolchain` line names only a minimum,
        # and Go requires it to be at least the `go` line.
        {"go.mod": "module example.com/m\n\ngo 1.23\n\ntoolchain go1.23.4\n"},
        # A distribution Node.js links the system OpenSSL; the install is not read.
        {"Dockerfile": "FROM debian:13\nRUN apt-get update && apt-get install -y nodejs\n"},
        # The interpreter's OpenSSL is never inferred from a Python version.
        {".python-version": "3.8.18\n", "requirements.txt": "requests==2.31.0\n"},
        # CI, compose and Kubernetes image fields.
        {".github/workflows/ci.yml": "jobs:\n  t:\n    steps:\n      - uses: actions/setup-node@v4\n"
                                     "        with:\n          node-version: 18\n"},
        {"docker-compose.yml": "services:\n  web:\n    image: node:20\n"},
        # Cargo.lock records no features or provider: rustls on ring is not seen.
        {"Cargo.lock": _cargo(("ring", "0.17.14", True), ("rustls", "0.23.30", True))},
        # Other JDK images.
        {"Dockerfile": "FROM amazoncorretto:17\nFROM sapmachine:17\n"},
    ],
)
def test_what_the_rule_does_not_read(tmp_path: Path, files: dict[str, str]) -> None:
    _write(tmp_path, files)
    assert _found(tmp_path) == []


def test_an_oversized_dockerfile_is_not_read(tmp_path: Path) -> None:
    _write(tmp_path, {"Dockerfile": "FROM node:18\n" + "# x\n" * 300_000})
    assert _found(tmp_path) == []


# ---- the CBOM assets --------------------------------------------------------------------


def test_crypto_assets_cover_every_judged_declaration_and_every_finding(tmp_path: Path) -> None:
    _write(tmp_path, {
        "Dockerfile": "FROM node:20\nFROM node:24\nFROM python:3.12-slim-bookworm\nFROM alpine:3.20\n",
        "uv.lock": _uv(("paramiko", "5.1.0"), ("cryptography", "46.0.3")),
        "Cargo.lock": _cargo(("rustls", "0.23.30", True)),
    })
    findings, _ = pq_runtime.scan(tmp_path)
    assets = pq_runtime.crypto_assets(tmp_path)
    assert assets == sorted(assets, key=lambda a: (a.path, a.line or 0, a.name, a.properties))
    assert [(a.path, a.line, a.name) for a in assets] == [
        ("Cargo.lock", 4, "TLS"), ("Dockerfile", 1, "TLS"), ("Dockerfile", 2, "TLS"),
        ("Dockerfile", 3, "TLS"), ("uv.lock", 4, "SSH"),
    ]
    assert all(a.asset_type == "protocol" and a.source == "pq_runtime" and a.algorithm is None for a in assets)
    reported = {(f.file_path, f.line_number) for f in findings}
    below = {(a.path, a.line) for a in assets if ("pqDefaultKeyExchange", "below-first-release") in a.properties}
    assert reported == below == {("Dockerfile", 1), ("Dockerfile", 3), ("uv.lock", 4)}
    by_line = {(a.path, a.line): dict(a.properties) for a in assets}
    assert by_line[("Dockerfile", 2)]["pqFirstRelease"] == "24.5.0"
    assert by_line[("Dockerfile", 1)]["pqFirstRelease"] == "none on this line"
    assert by_line[("Dockerfile", 1)]["symbol"] == "FROM node:20"
    assert by_line[("Dockerfile", 3)]["runtime"] == "python"
    assert by_line[("uv.lock", 4)]["pqRequiresBelowFirstRelease"] == "cryptography 46.0.3"
    assert by_line[("uv.lock", 4)]["symbol"] == "uv.lock: paramiko 5.1.0"
    # Unknown names land as `aak:<name>` in the CBOM, so none carries the prefix itself.
    assert not any(name.startswith("aak:") for a in assets for name, _ in a.properties)
    for asset in assets:
        assert list(asset.properties) == sorted(asset.properties)


# ---- the engine ---------------------------------------------------------------------------


def test_the_engine_runs_the_scanner(tmp_path: Path) -> None:
    _write(tmp_path, {".nvmrc": "v20.11.1\n"})
    result = run_scan(project_root=tmp_path, rules=[RULE])
    assert [(f.rule_id, f.file_path, f.line_number, f.severity) for f in result.findings] == [
        (RULE, ".nvmrc", 1, Severity.INFO)]

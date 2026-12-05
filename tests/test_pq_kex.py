"""AAK-PQC-KEX-001/-002/-003: post-quantum key exchange switched off in code,
runtime settings or go.mod (scanners/pq_kex.py)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.scanners import pq_kex
from agent_audit_kit.scanners._crypto_assets import CryptoAsset

KEX_001, KEX_002, KEX_003 = "AAK-PQC-KEX-001", "AAK-PQC-KEX-002", "AAK-PQC-KEX-003"
PY_GATE = {"requirements.txt": "mcp>=1.2\n"}
TS_GATE = {"package.json": json.dumps({"dependencies": {"@modelcontextprotocol/sdk": "^1.0.0"}})}
GO_SDK = "require github.com/mark3labs/mcp-go v0.30.0\n"


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _hits(root: Path, files: dict[str, str], rule: str | None = None) -> list[tuple[str, str, int | None]]:
    findings, _ = pq_kex.scan(_write(root, files))
    return [(f.rule_id, f.file_path, f.line_number) for f in findings if rule is None or f.rule_id == rule]


def _evidence(root: Path, files: dict[str, str]) -> list[str]:
    findings, _ = pq_kex.scan(_write(root, files))
    return [f.evidence for f in findings]


# ---- GODEBUG and the Node flag ------------------------------------------------------


@pytest.mark.parametrize("value, off", [
    ("tlsmlkem=0", ["tlsmlkem"]),
    ("tlssecpmlkem=0", ["tlssecpmlkem"]),
    ("http2client=0,tlsmlkem=0,tlssecpmlkem=0", ["tlsmlkem", "tlssecpmlkem"]),
    ("tlsmlkem=0,tlsmlkem=1", []),  # the last setting wins, as internal/godebug parses it
    ("tlsmlkem=1,tlsmlkem=0", ["tlsmlkem"]),
    ("tlsmlkem=0#0101", ["tlsmlkem"]),  # a bisect pattern is not part of the value
    ("tlsmlkem=1", []),
    ("xtlsmlkem=0", []),
    ("", []),
])
def test_godebug_values_are_read_as_the_runtime_reads_them(value: str, off: list[str]) -> None:
    assert pq_kex.godebug_off(value) == off


@pytest.mark.parametrize("words, capped", [
    (["--tls-max-v1.2"], True),
    (["--tls_max_v1.2"], True),  # node matches `_` and `-` alike
    (["--tls-max-v1.2", "--tls-max-v1.3"], False),  # node takes the highest ceiling
    (["--tls-max-v1.3"], False),
    (["--max-old-space-size=100"], False),
])
def test_node_ceiling_flags(words: list[str], capped: bool) -> None:
    assert pq_kex.node_caps_at_12(words) is capped


# ---- AAK-PQC-KEX-001: Python ----------------------------------------------------------


def test_python_set_ecdh_curve_and_set_groups(tmp_path: Path) -> None:
    src = (
        "import ssl\n"
        "ctx = ssl.create_default_context()\n"
        "ctx.set_ecdh_curve('prime256v1')\n"
        "ctx.set_groups('X25519:secp384r1')\n"
    )
    assert _hits(tmp_path, {**PY_GATE, "server.py": src}) == [
        (KEX_001, "server.py", 3), (KEX_001, "server.py", 4),
    ]


@pytest.mark.parametrize("call", [
    "ctx.set_ecdh_curve('P-256')",  # set_ecdh_curve rejects it at run time: nothing changes
    "ctx.set_ecdh_curve('secp256r1')",
    "ctx.set_ecdh_curve(name)",
    "ctx.set_ecdh_curve('brainpoolP256r1')",  # outside the shared vocabulary
    "ctx.set_groups('X25519MLKEM768:X25519')",
    "ctx.set_groups('DEFAULT')",
    "ctx.set_groups('DEFAULT:-X25519MLKEM768')",
    "ctx.set_groups('SecP384r1MLKEM1024:secp384r1')",
    "ctx.set_groups(GROUPS)",
])
def test_python_stands_down(tmp_path: Path, call: str) -> None:
    assert _hits(tmp_path, {**PY_GATE, "server.py": f"import ssl\nctx = ssl.create_default_context()\n{call}\n"}) == []


def test_python_needs_an_mcp_project(tmp_path: Path) -> None:
    src = "import ssl\nssl.create_default_context().set_ecdh_curve('prime256v1')\n"
    assert _hits(tmp_path, {"server.py": src}) == []


def test_test_files_are_skipped(tmp_path: Path) -> None:
    src = "import ssl\nssl.create_default_context().set_ecdh_curve('prime256v1')\n"
    assert _hits(tmp_path, {**PY_GATE, "tests/test_tls.py": src, "test_x.py": src}) == []


# ---- AAK-PQC-KEX-001 / -003: TS/JS -----------------------------------------------------


def test_node_options_and_defaults(tmp_path: Path) -> None:
    src = (
        "import tls from 'node:tls';\n"
        "tls.connect({ host: 'h', ecdhCurve: 'P-256:P-384' });\n"
        "tls.createServer({ 'ecdhCurve': \"X25519\" });\n"
        "https.request({ maxVersion: 'TLSv1.2' });\n"
        "new https.Agent({ secureProtocol: 'TLSv1_2_method' });\n"
        "tls.DEFAULT_ECDH_CURVE = 'P-384';\n"
        "tls.DEFAULT_MAX_VERSION = 'TLSv1.1';\n"
    )
    assert _hits(tmp_path, {**TS_GATE, "client.ts": src}) == [
        (KEX_001, "client.ts", 2), (KEX_001, "client.ts", 3), (KEX_003, "client.ts", 4),
        (KEX_003, "client.ts", 5), (KEX_001, "client.ts", 6), (KEX_003, "client.ts", 7),
    ]


@pytest.mark.parametrize("line", [
    "tls.connect({ ecdhCurve: 'auto' });",
    "tls.connect({ ecdhCurve: 'X25519MLKEM768:X25519' });",
    "tls.connect({ ecdhCurve: curves });",
    "tls.connect({ ecdhCurve: 'P-256' + extra });",
    "tls.connect({ maxVersion: 'TLSv1.3' });",
    "tls.connect({ secureProtocol: 'TLS_method' });",
    "const v = cond ? maxVersion : 'TLSv1.2';",
    "// tls.connect({ ecdhCurve: 'P-256' });",
    "const s = \"{ ecdhCurve: 'P-256' }\";",
    "type O = { maxVersion: 'TLSv1.2' | 'TLSv1.3' };",
    "tls.DEFAULT_ECDH_CURVE = 'auto';",
])
def test_node_stands_down(tmp_path: Path, line: str) -> None:
    assert _hits(tmp_path, {**TS_GATE, "client.ts": line + "\n"}) == []


def test_node_statement_and_comment_endings(tmp_path: Path) -> None:
    src = (
        "tls.DEFAULT_ECDH_CURVE = 'P-256'\n"  # no semicolon: the line ends the statement
        "tls.connect({ maxVersion: 'TLSv1.2' // pinned for an old proxy\n});\n"
        "tls.DEFAULT_MAX_VERSION = 'TLSv1.2' + suffix\n"
    )
    assert _hits(tmp_path, {**TS_GATE, "client.js": src}) == [(KEX_001, "client.js", 1), (KEX_003, "client.js", 2)]


def test_type_declaration_files_are_not_read(tmp_path: Path) -> None:
    assert _hits(tmp_path, {**TS_GATE, "opts.d.ts": "export const o = { maxVersion: 'TLSv1.2' };\n"}) == []


# ---- AAK-PQC-KEX-001 / -003: Go source -------------------------------------------------


def _go_project(main: str, gomod: str = "module example.com/s\n\ngo 1.26\n\n" + GO_SDK) -> dict[str, str]:
    return {"go.mod": gomod, "main.go": main}


def test_go_curve_preferences_and_max_version(tmp_path: Path) -> None:
    src = (
        "package main\n\nimport \"crypto/tls\"\n\nfunc main() {\n"
        "\t_ = &tls.Config{\n"
        "\t\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, // classical\n"
        "\t\tMaxVersion:       tls.VersionTLS12,\n"
        "\t}\n"
        "\tvar c tls.Config\n"
        "\tc.CurvePreferences = []tls.CurveID{tls.CurveID(23)}\n"
        "}\n"
    )
    assert _hits(tmp_path, _go_project(src)) == [
        (KEX_001, "main.go", 7), (KEX_003, "main.go", 8), (KEX_001, "main.go", 11),
    ]


def test_go_evidence_shows_the_elements_read(tmp_path: Path) -> None:
    src = ("package main\n\nimport \"crypto/tls\"\n\nvar c = tls.Config{CurvePreferences: []tls.CurveID{\n"
           "\ttls.X25519, // fast\n\ttls.CurveP384,\n}}\n")
    (evidence,) = _evidence(tmp_path, _go_project(src))
    assert "`tls.X25519, tls.CurveP384`" in evidence and "fast" not in evidence


@pytest.mark.parametrize("field", [
    "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}",
    "CurvePreferences: []tls.CurveID{tls.CurveID(4588), tls.X25519}",  # 0x11EC, X25519MLKEM768
    "CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}",
    "CurvePreferences: []tls.CurveID{}",  # empty means the default
    "CurvePreferences: curves",
    "CurvePreferences: []tls.CurveID{tls.X25519, myCurve}",
    "MaxVersion: tls.VersionTLS13",
    "// MaxVersion: tls.VersionTLS12",
])
def test_go_stands_down(tmp_path: Path, field: str) -> None:
    src = f"package main\n\nimport \"crypto/tls\"\n\nfunc main() {{\n\t_ = &tls.Config{{\n\t\t{field},\n\t}}\n}}\n"
    assert _hits(tmp_path, _go_project(src)) == []


def _go_func(body: str) -> dict[str, str]:
    return _go_project("package main\n\nimport \"crypto/tls\"\n\nfunc main() {\n\tc := &tls.Config{}\n"
                       + body + "}\n")


@pytest.mark.parametrize("body, expected", [
    # Found on GitHub: MaxVersion is 0 (no cap), not the first value.
    ("\tc.MinVersion, c.MaxVersion = tls.VersionTLS12, 0\n", []),
    # Found on GitHub: MaxVersion is the second value, TLS 1.1.
    ("\tc.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS11\n", [(7, "tls.VersionTLS11")]),
    ("\tc.MaxVersion, c.MinVersion = tls.VersionTLS12, tls.VersionTLS10\n", [(7, "tls.VersionTLS12")]),
    ("\tc.MinVersion, c.MaxVersion = versions()\n", []),  # counts differ: a call returning two values
    ("\tc.MinVersion, c.MaxVersion = tls.VersionTLS12,\n\t\ttls.VersionTLS11\n", [(7, "tls.VersionTLS11")]),
    ("\tc.MaxVersion =\n\t\ttls.VersionTLS12\n", [(7, "tls.VersionTLS12")]),
    ("\tc.MaxVersion = 0\n", []),
    ("\t_ = tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: 0}\n", []),
    ("\t_ = tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}\n", [(7, "tls.VersionTLS11")]),
    ("\tif c.MaxVersion == tls.VersionTLS12 {\n\t}\n", []),
    ("\tf(c.MaxVersion, tls.VersionTLS12)\n", []),
    ("\ta, b := c.MaxVersion, tls.VersionTLS12\n", []),
    ("\tfunc() { c.MaxVersion = tls.VersionTLS11 }()\n", [(7, "tls.VersionTLS11")]),
])
def test_go_max_version_pairs_tuple_assignments_by_position(
    tmp_path: Path, body: str, expected: list[tuple[int, str]]
) -> None:
    findings, _ = pq_kex.scan(_write(tmp_path, _go_func(body)))
    got = [(f.line_number, f.evidence.split("`")[3]) for f in findings if f.rule_id == KEX_003]
    assert got == expected


@pytest.mark.parametrize("body, expected", [
    ("\told, c.CurvePreferences = []tls.CurveID{tls.X25519}, nil\n", []),  # the literal is old's
    ("\tc.CurvePreferences, old = []tls.CurveID{tls.X25519}, nil\n", [(KEX_001, "main.go", 7)]),
    ("\tc.CurvePreferences, old = curves()\n", []),
])
def test_go_curve_preferences_pairs_tuple_assignments_by_position(
    tmp_path: Path, body: str, expected: list[tuple[str, str, int]]
) -> None:
    assert _hits(tmp_path, _go_func(body)) == expected


@pytest.mark.parametrize("line, fires", [
    ("ctx.minimum_version, ctx.maximum_version = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3", False),
    ("ctx.maximum_version, ctx.minimum_version = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1", True),
    ("[ctx.minimum_version, ctx.maximum_version] = [ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1]", True),
    ("ctx.minimum_version, ctx.maximum_version = versions()", False),
    ("a.maximum_version = b.maximum_version = ssl.TLSVersion.TLSv1_2", True),
])
def test_python_pairs_tuple_assignments_by_position(tmp_path: Path, line: str, fires: bool) -> None:
    src = f"import ssl\nctx = ssl.create_default_context()\n{line}\n"
    assert bool(_hits(tmp_path, {**PY_GATE, "server.py": src}, KEX_003)) is fires


def test_go_source_needs_an_mcp_project(tmp_path: Path) -> None:
    src = "package main\n\nimport \"crypto/tls\"\n\nvar c = tls.Config{MaxVersion: tls.VersionTLS12}\n"
    assert _hits(tmp_path, _go_project(src, "module example.com/s\n\ngo 1.26\n")) == []


# ---- AAK-PQC-KEX-001: Rust -------------------------------------------------------------

RS_GATE = {"Cargo.toml": "[package]\nname = \"s\"\n\n[dependencies]\nrmcp = \"0.8\"\nrustls = \"0.23\"\n"}


def test_rust_kx_groups_and_ring_provider(tmp_path: Path) -> None:
    src = (
        "use rustls::crypto::{aws_lc_rs, ring, CryptoProvider};\n"
        "fn p<'a>(x: &'a str) -> CryptoProvider {\n"
        "    let _ = ring::default_provider();\n"
        "    CryptoProvider {\n"
        "        kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP384R1],\n"
        "        ..aws_lc_rs::default_provider()\n"
        "    }\n"
        "}\n"
    )
    assert _hits(tmp_path, {**RS_GATE, "src/tls.rs": src}) == [(KEX_001, "src/tls.rs", 3), (KEX_001, "src/tls.rs", 5)]


@pytest.mark.parametrize("src", [
    "fn p() { let _ = ring::default_provider(); }\n",  # not rustls' ring
    "use rustls::crypto::aws_lc_rs::kx_group;\n"
    "fn p() -> P { P { kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519], ..d() } }\n",
    "fn p() -> P { P { kx_groups: vec![my_group(), kx_group::X25519], ..d() } }\n",
    "fn p() -> P { P { kx_groups: GROUPS.to_vec(), ..d() } }\n",
    "// kx_groups: vec![kx_group::X25519]\n",
])
def test_rust_stands_down(tmp_path: Path, src: str) -> None:
    assert _hits(tmp_path, {**RS_GATE, "src/tls.rs": src}) == []


_RS_PROD = "use rustls::crypto::{aws_lc_rs::kx_group, ring, CryptoProvider};\n"


@pytest.mark.parametrize("test_code", [
    "#[test]\nfn t() {\n    let _ = ring::default_provider();\n}\n",
    "#[tokio::test(flavor = \"multi_thread\")]\nasync fn t() {\n"
    "    let _ = CryptoProvider { kx_groups: vec![kx_group::SECP256R1], ..d() };\n}\n",
    "#[cfg(test)]\nmod tests {\n    use super::*;\n    fn helper() -> P {\n"
    "        P { kx_groups: vec![kx_group::X25519], ..ring::default_provider() }\n    }\n}\n",
    "#[test]\n#[should_panic(expected = \"no; group\")]\nfn t() { let _ = ring::default_provider(); }\n",
])
def test_rust_test_code_is_skipped(tmp_path: Path, test_code: str) -> None:
    assert _hits(tmp_path, {**RS_GATE, "src/lib.rs": _RS_PROD + test_code}) == []


@pytest.mark.parametrize("name", ["tests.rs", "test.rs"])
def test_rust_test_module_files_are_skipped(tmp_path: Path, name: str) -> None:
    src = _RS_PROD + "fn p() { let _ = ring::default_provider(); }\n"
    assert _hits(tmp_path, {**RS_GATE, f"src/{name}": src, "src/prod.rs": src}) == [(KEX_001, "src/prod.rs", 2)]


def test_rust_code_outside_tests_still_reported(tmp_path: Path) -> None:
    src = (_RS_PROD + "#[cfg(test)]\nmod tests;\n"
           "#[cfg(not(test))]\nfn real() { let _ = ring::default_provider(); }\n"
           "#[test]\nfn t() {}\n"
           "fn p() -> P { P { kx_groups: vec![kx_group::X25519], ..d() } }\n")
    assert _hits(tmp_path, {**RS_GATE, "src/lib.rs": src}) == [(KEX_001, "src/lib.rs", 5), (KEX_001, "src/lib.rs", 8)]


# ---- AAK-PQC-KEX-002: go.mod, //go:debug and main packages -------------------------------


def _module(go_line: str = "go 1.26", extra: str = "", main: str = "package main\n\nfunc main() {}\n",
            main_path: str = "cmd/server/main.go", sdk: bool = True) -> dict[str, str]:
    """A module whose go.mod requires a Go MCP SDK (the gate), or, with `sdk`
    off, requires nothing and leaves the gate to a root requirements.txt."""
    if not sdk:
        return {**PY_GATE, "go.mod": f"module example.com/s\n\n{go_line}\n{extra}", main_path: main}
    return {"go.mod": f"module example.com/s\n\n{go_line}\n\n{GO_SDK}{extra}", main_path: main}


@pytest.mark.parametrize("files, expected", [
    (_module("go 1.23"), [("go.mod", 3)]),
    (_module("go 1.23.4"), [("go.mod", 3)]),
    (_module("go 1.21"), [("go.mod", 3)]),
    (_module("go 1.24"), []),
    (_module("go 1.25"), []),  # X25519MLKEM768 stays on; only the NIST-curve hybrids are off
    (_module("go 1.23rc1"), []),  # a pre-release go line sets no defaults
    (_module("go 1.26", "\ngodebug tlsmlkem=0\n"), [("go.mod", 7)]),
    (_module("go 1.26", "\ngodebug (\n\tpanicnil=1\n\ttlssecpmlkem=0\n)\n"), [("go.mod", 9)]),
    (_module("go 1.26", "\ngodebug default=go1.23\n"), [("go.mod", 7)]),
    (_module("go 1.23", "\ngodebug default=go1.24\n"), []),
    (_module("go 1.23", "\ngodebug tlsmlkem=1\n"), []),
    (_module("go 1.26", main="//go:debug tlsmlkem=0\npackage main\n\nfunc main() {}\n"),
     [("cmd/server/main.go", 1)]),
    (_module("go 1.23", main="// Server.\n//go:debug tlsmlkem=1\npackage main\n\nfunc main() {}\n"), []),
    (_module("go 1.26", "\ngodebug tlsmlkem=0\n", "//go:debug tlsmlkem=1\npackage main\n"), []),
    (_module("go 1.23", main="package lib\n"), []),  # a library module sets nothing for its importers
    (_module("go 1.23", main="//go:build ignore\n\npackage main\n"), []),
    (_module("go 1.23", main="package main\n", main_path="cmd/server/main_test.go"), []),
])
def test_go_build_defaults(tmp_path: Path, files: dict[str, str], expected: list[tuple[str, int]]) -> None:
    assert [(rel, line) for _, rel, line in _hits(tmp_path, files, KEX_002)] == expected


def test_a_go_mod_with_no_go_line_reads_as_116(tmp_path: Path) -> None:
    files = {"go.mod": f"module example.com/s\n\n{GO_SDK}", "main.go": "package main\n"}
    assert _hits(tmp_path, files, KEX_002) == [(KEX_002, "go.mod", 1)]


def test_a_module_under_a_go_work_is_not_judged(tmp_path: Path) -> None:
    files = {"go.work": "go 1.26\n\nuse ./svc\n", **{f"svc/{k}": v for k, v in _module("go 1.23").items()}}
    assert _hits(tmp_path, files, KEX_002) == []


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a FIFO")
def test_a_main_package_whose_go_mod_was_not_read_is_not_judged_by_an_outer_one(tmp_path: Path) -> None:
    """svc/ is its own module; its go.mod is a FIFO the capped reader skips, so
    the root go.mod's go line must not be taken for it."""
    _write(tmp_path, {"go.mod": f"module example.com/root\n\ngo 1.22\n\n{GO_SDK}", "lib.go": "package root\n",
                      "svc/main.go": "package main\n"})
    os.mkfifo(tmp_path / "svc" / "go.mod")
    assert _hits(tmp_path, {}, KEX_002) == []


def test_one_finding_per_deciding_line_names_the_packages(tmp_path: Path) -> None:
    files = {**_module("go 1.22"), "cmd/b/main.go": "package main\n", "cmd/c/main.go": "package main\n"}
    findings, _ = pq_kex.scan(_write(tmp_path, files))
    assert [(f.rule_id, f.file_path, f.line_number) for f in findings] == [(KEX_002, "go.mod", 3)]
    assert "`cmd/b`, `cmd/c`, `cmd/server`" in findings[0].evidence


GO = shutil.which("go") or ("/usr/local/go/bin/go" if os.access("/usr/local/go/bin/go", os.X_OK) else None)


def _go_minor() -> int:
    if GO is None:
        return 0
    out = subprocess.run([GO, "env", "GOVERSION"], capture_output=True, text=True,
                         env={**os.environ, "GOTOOLCHAIN": "local"}, timeout=60).stdout
    m = re.match(r"go1\.(\d+)", out.strip())
    return int(m.group(1)) if m else 0


@pytest.mark.skipif(_go_minor() < 24, reason="needs a local Go 1.24 or later (offline)")
@pytest.mark.parametrize("case", range(9))
def test_the_go_command_agrees(tmp_path: Path, case: int) -> None:
    """The go command's own DefaultGODEBUG for each shape (`go list`, offline, no
    build) says tlsmlkem=0 exactly where the scanner reports it."""
    shapes = [
        _module("go 1.23", sdk=False), _module("go 1.24", sdk=False), _module("go 1.23rc1", sdk=False),
        _module("go 1.26", "\ngodebug tlsmlkem=0\n", sdk=False),
        _module("go 1.26", "\ngodebug default=go1.22\n", sdk=False),
        _module("go 1.23", "\ngodebug default=go1.24\n", sdk=False),
        _module("go 1.26", main="//go:debug tlsmlkem=0\npackage main\n\nfunc main() {}\n", sdk=False),
        _module("go 1.23", main="//go:debug tlsmlkem=1\npackage main\n\nfunc main() {}\n", sdk=False),
        {**PY_GATE, "go.mod": "module example.com/s\n", "cmd/server/main.go": "package main\n\nfunc main() {}\n"},
    ]
    root = _write(tmp_path / "p", shapes[case])
    env = {**os.environ, "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOFLAGS": "", "GOWORK": "off",
           "GOCACHE": str(tmp_path / "cache"), "GOPATH": str(tmp_path / "gopath")}
    listed = subprocess.run([GO, "list", "-f", "{{.DefaultGODEBUG}}", "./cmd/server"], cwd=root,
                            capture_output=True, text=True, env=env, timeout=120)
    assert listed.returncode == 0, listed.stderr[-500:]
    go_says = "tlsmlkem=0" in listed.stdout.strip().split(",")
    findings, _ = pq_kex.scan(root)
    we_say = any(f.rule_id == KEX_002 and "`tlsmlkem=0`" in f.evidence for f in findings)
    assert go_says is we_say, (shapes[case], listed.stdout, listed.stderr[-500:])


# ---- AAK-PQC-KEX-002 / -003: environments --------------------------------------------------


def test_dockerfile_final_stage_env_with_arg_defaults(tmp_path: Path) -> None:
    dockerfile = (
        "FROM golang:1.26 AS build\n"
        "ENV GODEBUG=tlsmlkem=0\n"  # build stage only: never reaches the image
        "RUN go build -o /app .\n"
        "FROM gcr.io/distroless/base AS base\n"
        "ARG DBG=tlsmlkem=0\n"
        "ENV GODEBUG=${DBG}\n"
        "FROM base\n"
        "ENV NODE_OPTIONS=\"--max-old-space-size=100 --tls-max-v1.2\"\n"
    )
    assert _hits(tmp_path, {"Dockerfile": dockerfile}) == [(KEX_002, "Dockerfile", 6), (KEX_003, "Dockerfile", 8)]


@pytest.mark.parametrize("dockerfile", [
    "FROM golang:1.26 AS build\nENV GODEBUG=tlsmlkem=0\nFROM scratch\nCOPY --from=build /app /app\n",
    "FROM scratch\nENV GODEBUG=$UNSET\n",
    "FROM scratch\nENV GODEBUG=tlsmlkem=0\nENV GODEBUG=tlsmlkem=1\n",
    "FROM scratch\nARG GODEBUG=tlsmlkem=0\nRUN ./app\n",
    "FROM scratch\nENV NODE_OPTIONS=\"--tls-max-v1.2 --tls-max-v1.3\"\n",
])
def test_dockerfile_stands_down(tmp_path: Path, dockerfile: str) -> None:
    assert _hits(tmp_path, {"Containerfile": dockerfile}) == []


def test_compose_environment_map_and_list(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  a:\n    image: x\n    environment:\n      GODEBUG: \"tlsmlkem=0,tlsmlkem=1\"\n"
        "  b:\n    image: y\n    environment:\n      - GODEBUG=http2client=0,tlsmlkem=0\n"
        "  c:\n    image: z\n    environment:\n      GODEBUG: ${GODEBUG}\n      NODE_OPTIONS: --tls-max-v1.2\n"
    )
    assert _hits(tmp_path, {"docker-compose.prod.yml": compose}) == [
        (KEX_002, "docker-compose.prod.yml", 9), (KEX_003, "docker-compose.prod.yml", 14),
    ]


def test_workflow_env_at_every_level(tmp_path: Path) -> None:
    workflow = (
        "on: push\nenv:\n  GODEBUG: tlssecpmlkem=0\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
        "    env:\n      GODEBUG: ${{ vars.GODEBUG }}\n"
        "    steps:\n      - run: go test ./...\n        env:\n          GODEBUG: tlsmlkem=0\n"
    )
    assert _hits(tmp_path, {".github/workflows/ci.yml": workflow, "ci.yml": workflow}) == [
        (KEX_002, ".github/workflows/ci.yml", 3), (KEX_002, ".github/workflows/ci.yml", 12),
    ]


def test_mcp_server_env_and_node_launch(tmp_path: Path) -> None:
    config = {"mcpServers": {
        "go": {"command": "srv", "env": {"GODEBUG": "tlsmlkem=0"}},
        "n": {"command": "node", "args": ["--tls-max-v1.2", "s.js"]},
        "n2": {"command": "node", "args": ["--tls-max-v1.2", "s.js"], "env": {"NODE_OPTIONS": "--tls-max-v1.3"}},
        "n3": {"command": "node", "args": ["s.js", "--tls-max-v1.2"]},
        "n4": {"command": "/usr/bin/node", "args": ["--inspect"], "env": {"NODE_OPTIONS": "--tls-max-v1.2"}},
        "n5": {"command": "node", "args": ["--tls-max-v1.3", "s.js"], "env": {"NODE_OPTIONS": "--tls-max-v1.2"}},
        "ok": {"command": "srv", "env": {"GODEBUG": "tlsmlkem=1"}},
    }}
    assert _hits(tmp_path, {".mcp.json": json.dumps(config, indent=2)}) == [
        (KEX_002, ".mcp.json", 6), (KEX_003, ".mcp.json", 9), (KEX_003, ".mcp.json", 39),
    ]


def test_environment_arms_need_no_mcp_sdk(tmp_path: Path) -> None:
    assert _hits(tmp_path, {"Dockerfile": "FROM scratch\nENV GODEBUG=tlsmlkem=0\n"}) == [(KEX_002, "Dockerfile", 2)]


def test_evidence_never_claims_what_a_connection_negotiates(tmp_path: Path) -> None:
    files = {
        **PY_GATE, "server.py": "import ssl\nssl.create_default_context().set_ecdh_curve('prime256v1')\n",
        "Dockerfile": "FROM scratch\nENV GODEBUG=tlsmlkem=0 NODE_OPTIONS=--tls-max-v1.2\n",
    }
    for text in _evidence(tmp_path, files):
        assert "quantum-safe" not in text and "broken" not in text and "negotiat" not in text, text


# ---- crypto_assets ---------------------------------------------------------------------------


def test_crypto_assets_come_from_the_same_reads(tmp_path: Path) -> None:
    """The CBOM conventions: a group is an algorithm asset under its IANA name with
    no Algorithm (the CBOM resolves it), a written list is also one TLS protocol
    asset whose `tlsGroup` values keep the list's order, and a cap or a GODEBUG
    switch is a TLS protocol asset led by its `symbol`."""
    files = {
        **PY_GATE,
        "server.py": "import ssl\nc = ssl.create_default_context()\nc.set_groups('X25519MLKEM768:X25519')\n"
                     "c.set_ecdh_curve('prime256v1')\nc.maximum_version = ssl.TLSVersion.TLSv1_2\n",
        "client.ts": "tls.connect({ ecdhCurve: 'P-384:X25519:P-256' });\n",
        "Dockerfile": "FROM scratch\nENV GODEBUG=tlsmlkem=0\n",
    }
    _write(tmp_path, files)
    assets = pq_kex.crypto_assets(tmp_path)
    assert assets == sorted(assets, key=lambda a: (a.path, a.line or 0, a.name, a.asset_type, a.properties))
    assert all(isinstance(a, CryptoAsset) and a.source == "pq_kex" for a in assets)
    got = {(a.path, a.line, a.asset_type, a.name, a.properties) for a in assets}
    # The hybrid list stood down, but its groups are inventoried, each with no Algorithm.
    assert {
        ("server.py", 3, "algorithm", "X25519MLKEM768", (("symbol", "set_groups"),)),
        ("server.py", 3, "algorithm", "x25519", (("symbol", "set_groups"),)),
        ("server.py", 3, "protocol", "TLS",
         (("symbol", "set_groups"), ("tlsGroup", "X25519MLKEM768"), ("tlsGroup", "x25519"))),
        ("server.py", 4, "algorithm", "secp256r1", (("symbol", "set_ecdh_curve"),)),
        ("server.py", 4, "protocol", "TLS", (("symbol", "set_ecdh_curve"), ("tlsGroup", "secp256r1"))),
        ("server.py", 5, "protocol", "TLS", (("symbol", "maximum_version"), ("protocolVersion", "1.2"))),
        # In the list's own order, not sorted.
        ("client.ts", 1, "protocol", "TLS",
         (("symbol", "ecdhCurve"), ("tlsGroup", "secp384r1"), ("tlsGroup", "x25519"), ("tlsGroup", "secp256r1"))),
        ("Dockerfile", 2, "protocol", "TLS", (("symbol", "GODEBUG"), ("godebug", "tlsmlkem=0"))),
    } <= got
    assert all(a.algorithm is None for a in assets)
    assert not any(name.startswith("aak:") for a in assets for name, _ in a.properties)
    findings, _ = pq_kex.scan(tmp_path)
    assert {(f.file_path, f.line_number) for f in findings} <= {(a.path, a.line) for a in assets}


def test_the_ring_provider_is_inventoried_without_an_order(tmp_path: Path) -> None:
    src = "use rustls::crypto::ring;\nfn p() { let _ = ring::default_provider(); }\n"
    _write(tmp_path, {**RS_GATE, "src/t.rs": src})
    assets = pq_kex.crypto_assets(tmp_path)
    assert [(a.asset_type, a.name, a.properties) for a in assets] == [
        ("algorithm", name, (("symbol", "ring::default_provider"),)) for name in ("secp256r1", "secp384r1", "x25519")
    ]


# ---- the engine -------------------------------------------------------------------------------


def test_registered_and_filtered_by_rule(tmp_path: Path) -> None:
    _write(tmp_path, {"Dockerfile": "FROM scratch\nENV GODEBUG=tlsmlkem=0\n"})
    result = run_scan(project_root=tmp_path, rules=[KEX_002], strict_loading=True)
    assert [(f.rule_id, f.severity.value) for f in result.findings] == [(KEX_002, "low")]
    assert result.scanner_failures == []


# ---- the bounds the limitations name ------------------------------------------------------------


def test_a_rustls_use_list_is_read_for_256_characters(tmp_path: Path) -> None:
    call = "fn p() { let _ = ring::default_provider(); }\n"
    near = "use rustls::crypto::{" + "a, " * 10 + "ring};\n"
    far = "use rustls::crypto::{" + "a, " * 90 + "ring};\n"  # `ring` past the first 256 characters
    assert _hits(tmp_path / "near", {**RS_GATE, "src/t.rs": near + call}) == [(KEX_001, "src/t.rs", 2)]
    assert _hits(tmp_path / "far", {**RS_GATE, "src/t.rs": far + call}) == []


def test_a_dockerfile_value_filled_past_1024_characters_is_not_judged(tmp_path: Path) -> None:
    def dockerfile(pad: int) -> str:
        return f"FROM scratch\nARG P={'a' * pad}\nENV GODEBUG=$P,tlsmlkem=0\n"
    assert _hits(tmp_path / "short", {"Dockerfile": dockerfile(1000)}) == [(KEX_002, "Dockerfile", 3)]
    assert _hits(tmp_path / "long", {"Dockerfile": dockerfile(1100)}) == []


def test_a_dockerfile_default_modifier_is_not_filled_in(tmp_path: Path) -> None:
    files = {"Dockerfile": "FROM scratch\nENV GODEBUG=${GODEBUG:-tlsmlkem=0}\n"}
    assert _hits(tmp_path, files) == []

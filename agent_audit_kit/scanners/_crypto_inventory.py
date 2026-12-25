"""Cryptography no AAK rule reads, inventoried for `aak sbom --format cbom`.

A helper, never a scanner: it reports no finding, judges nothing, and the engine
never runs it. `output/cbom.py` calls `crypto_assets()` beside the scanners' own,
so the CBOM lists what these readers saw as well as what the rules read. OMB
M-26-15 Appendix A asks for a central CBOM that static analysis feeds; these are
the readers for the parts of a project no rule needs.

What is read, file by file, under the walk every scanner uses (`kept_dirs`:
`node_modules/`, `.venv/`, `dist/`, `build/` and the other `SKIP_DIRS` are not
entered, nor `.claude/worktrees/`):

* Python (`.py`, at most `SOURCE_MAX_BYTES`), by its syntax tree, in a file that
  imports the library:
  - JWT/JOSE (`jwt` for PyJWT, `jose`, `jwcrypto`, `authlib`, `joserfc`): an
    `algorithm=`, `algorithms=` or `alg=` keyword whose value is a string, or a
    list, tuple or set of strings, a registered JOSE `alg` (RFC 7518, RFC 8037,
    RFC 9864, RFC 8812, RFC 9964); a dict literal whose `"alg"` key is one;
    Authlib's `JsonWebToken([...])`, `JsonWebSignature([...])` and
    `JsonWebEncryption([...])` lists. An encode or sign call adds `sign`, a
    decode or verify call `verify`.
  - pyca `cryptography`: `rsa.generate_private_key` and `dsa.generate_private_key`
    with a literal `key_size`, `ec.generate_private_key` with a curve class,
    `dh.generate_parameters`, `generate()` on the Ed25519, Ed448, X25519, X448,
    `MLKEM768PrivateKey`, `MLKEM1024PrivateKey` and `MLDSA44/65/87PrivateKey`
    classes (the `mlkem` and `mldsa` modules, 47.0 with AWS-LC or BoringSSL,
    48.0 with OpenSSL 3.5 or later), and `.sign`, `.verify`, `.encrypt`,
    `.decrypt` and `.exchange` calls given an `ECDSA(...)`, `PSS(...)`,
    `PKCS1v15()`, `OAEP(...)` or `ECDH()` argument directly.
* TS/JS (`.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`, at most
  `SOURCE_MAX_BYTES`), by pattern, comments blanked: an `alg:` or `algorithm:`
  property set to a registered JOSE `alg` (jsonwebtoken's `sign` options, jose's
  `setProtectedHeader`), an `algorithms: [...]` list (jsonwebtoken's and jose's
  verify options), jose's `importPKCS8`, `importSPKI`, `importJWK` and
  `importX509` second argument, and `generateKeyPair` / `generateKeyPairSync` with
  a literal type: Node's `rsa`, `rsa-pss`, `dsa`, `dh`, `ec`, `ed25519`, `ed448`,
  `x25519`, `x448`, `ml-dsa-44/65/87`, `ml-kem-512/768/1024` and `slh-dsa-*`
  (with `modulusLength` or `namedCurve` from the options that follow within
  `_JS_OPTIONS_WINDOW` characters), or a JOSE `alg` (jose's `generateKeyPair`).
* Go (`.go`, at most `SOURCE_MAX_BYTES`), by pattern, comments blanked:
  `rsa.GenerateKey` (with a literal size), `ecdsa.GenerateKey(elliptic.P256() ...)`,
  `ecdh.P256()` / `P384()` / `P521()` / `X25519()`, `ed25519.GenerateKey`,
  `mlkem.GenerateKey768` / `GenerateKey1024` and `NewDecapsulationKey768/1024`,
  and the `rsa`, `ecdsa` and `ed25519` sign, verify, encrypt and decrypt
  functions.
* JSON (`.json`, `.jwks`, `.jwk`, and a file with no extension under a
  `.well-known/` directory, such as `openid-configuration`, at most
  `CONFIG_MAX_BYTES`), parsed whole when it holds `"kty"` or
  `_alg_values_supported`: a JWK Set's `keys[]`, or a single JWK, by `kty`,
  `crv`, `alg` and `use` only (RFC 7517, and RFC 9964's `kty: "AKP"` with
  `alg: ML-DSA-*`), each placed on its `"kty"` line when the file has one per
  key; and authorization-server, OpenID Provider and protected-resource
  metadata's `*_alg_values_supported` lists (the signing ones, and the JWE
  `alg` ones beside them), placed on the key's line. A JWK with neither a
  registered `alg` nor a known `kty`/`crv` (an `oct` key with no `alg`) names
  no algorithm and is left out.
* PEM files (`.pem`, `.key`, `.p8`, `.crt`, `.cer`, `.cert`, `.csr`, and
  ssh-keygen's default private key names, at most `CONFIG_MAX_BYTES`): the
  label of each `-----BEGIN <label>-----` line, read with secret_exposure's
  header pattern, and nothing else. A certificate is listed by its label and
  file; a key by its label, as private or public key material.

Never read, and so never in a CBOM: a key's bytes (PEM bodies, JWK `d`, `k`,
`n`, `x` or any member but the four above), an RSA key's size from its modulus,
a value reached through a variable (`algorithm=ALG`), WebCrypto's
`subtle.generateKey`, Java, C, C#, Rust and every file over its cap. A symmetric
algorithm (HMAC) is listed with no quantum level; nothing here calls one weak.
"""

from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path
from typing import Any

from ._crypto_assets import (
    JOSE_ALGS,
    KEY_AGREE,
    MLKEM512,
    MLKEM768,
    MLKEM1024,
    PKE,
    SIGNATURE,
    X448,
    X25519,
    ECDH_P256,
    ECDH_P384,
    ECDH_P521,
    Algorithm,
    CryptoAsset,
)
from ._helpers import (
    CONFIG_MAX_BYTES,
    SOURCE_MAX_BYTES,
    blank_js_comments,
    find_line_numbers,
    kept_dirs,
    line_at,
    loads_json,
    parse_python,
    read_bytes_capped,
    read_text_capped,
    refusing_overflow,
    relative_posix,
    walk_nodes,
    walk_tree,
)
from .secret_exposure import _PEM_HEADER, CERTIFICATE_EXTENSIONS, PEM_KEY_EXTENSIONS, PRIVATE_KEY_FILENAMES

SOURCE = "_crypto_inventory"

#: A family or primitive the code does not settle (an RSA or EC key generated
#: with no use named). The CBOM leaves such a field out rather than guess one.
UNSTATED = ""

_PY_EXTS = (".py",)
_JS_EXTS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
_GO_EXTS = (".go",)
_JSON_EXTS = (".json", ".jwks", ".jwk")
_PEM_EXTS = frozenset(PEM_KEY_EXTENSIONS | CERTIFICATE_EXTENSIONS | {".cert", ".csr"})


# ------------------------------------------------------------------ vocabulary

def _keygen_rsa(bits: int | None) -> Algorithm:
    # CycloneDX 1.7 registers no bare RSA family (only RSASSA-* and RSAES-*,
    # which name a use the generating call does not show). Named "RSA-2048
    # key", never "RSA-2048": that is a certificate's RSASSA-PKCS1 key's name
    # (`_crypto_assets.x509_key_algorithm`), and one name on two components
    # with different families reads as one algorithm listed twice.
    if bits is None:
        return Algorithm("RSA key", UNSTATED, UNSTATED, nist_quantum_level=0)
    return Algorithm(f"RSA-{bits} key", UNSTATED, UNSTATED, parameter_set=str(bits), nist_quantum_level=0)


def _keygen_ec(label: str | None, curve: str | None) -> Algorithm:
    # An EC key serves ECDSA or ECDH; the generating call does not say which.
    return Algorithm(f"EC {label} key" if label else "EC key", UNSTATED, UNSTATED, curve=curve,
                     nist_quantum_level=0)


def _ecdsa(label: str | None, curve: str | None) -> Algorithm:
    return Algorithm(f"ECDSA {label}" if label else "ECDSA", "ECDSA", SIGNATURE, curve=curve, nist_quantum_level=0)


def _sized(name: str, family: str, primitive: str, bits: int | None) -> Algorithm:
    if bits is None:
        return Algorithm(name, family, primitive, nist_quantum_level=0)
    return Algorithm(f"{name}-{bits}", family, primitive, parameter_set=str(bits), nist_quantum_level=0)


#: Curve spellings (pyca class names, Node `namedCurve`, Go `elliptic`/`ecdh`,
#: JWK `crv`) to (display label, CycloneDX `ellipticCurve`).
_CURVES: dict[str, tuple[str, str]] = {
    "SECP192R1": ("P-192", "nist/P-192"),
    "SECP224R1": ("P-224", "nist/P-224"),
    "SECP256R1": ("P-256", "nist/P-256"),
    "SECP384R1": ("P-384", "nist/P-384"),
    "SECP521R1": ("P-521", "nist/P-521"),
    "SECP256K1": ("secp256k1", "secg/secp256k1"),
    "P224": ("P-224", "nist/P-224"),
    "P256": ("P-256", "nist/P-256"),
    "P384": ("P-384", "nist/P-384"),
    "P521": ("P-521", "nist/P-521"),
    "P-224": ("P-224", "nist/P-224"),
    "P-256": ("P-256", "nist/P-256"),
    "P-384": ("P-384", "nist/P-384"),
    "P-521": ("P-521", "nist/P-521"),
    "prime256v1": ("P-256", "nist/P-256"),
    "secp256r1": ("P-256", "nist/P-256"),
    "secp384r1": ("P-384", "nist/P-384"),
    "secp521r1": ("P-521", "nist/P-521"),
    "secp256k1": ("secp256k1", "secg/secp256k1"),
}

_RSASSA_PSS = Algorithm("RSASSA-PSS", "RSASSA-PSS", SIGNATURE, nist_quantum_level=0)
_RSASSA_PKCS1 = Algorithm("RSASSA-PKCS1-v1_5", "RSASSA-PKCS1", SIGNATURE, nist_quantum_level=0)
_RSAES_OAEP = Algorithm("RSAES-OAEP", "RSAES-OAEP", PKE, nist_quantum_level=0)
_RSAES_PKCS1 = Algorithm("RSAES-PKCS1-v1_5", "RSAES-PKCS1", PKE, nist_quantum_level=0)
_ECDH = Algorithm("ECDH", "ECDH", KEY_AGREE, nist_quantum_level=0)
_ED25519 = JOSE_ALGS["Ed25519"]
_ED448 = JOSE_ALGS["Ed448"]

# NIST IR 8547 Table 3 (FIPS 205): the 128, 192 and 256 parameter sets are categories 1, 3 and 5.
_SLH_DSA_LEVEL = {"128": 1, "192": 3, "256": 5}


def _slh_dsa(node_type: str) -> Algorithm | None:
    m = re.fullmatch(r"slh-dsa-(sha2|shake)-(128|192|256)([sf])", node_type)
    if m is None:
        return None
    param = f"{m.group(1).upper()}-{m.group(2)}{m.group(3)}"
    return Algorithm(f"SLH-DSA-{param}", "SLH-DSA", SIGNATURE, parameter_set=param,
                     nist_quantum_level=_SLH_DSA_LEVEL[m.group(2)])


def _asset(rel: str, line: int | None, alg: Algorithm, symbol: str, function: str | None = None) -> CryptoAsset:
    props: list[tuple[str, str]] = []
    if function:
        props.append(("cryptoFunction", function))
    props.append(("symbol", symbol))
    return CryptoAsset("algorithm", alg.name, rel, line, SOURCE, alg, tuple(props))


# ---------------------------------------------------------------------- Python

_JOSE_MODULES = frozenset({"jwt", "jose", "jwcrypto", "authlib", "joserfc"})
_PY_HINTS = (*sorted(_JOSE_MODULES), "cryptography")
_ALG_KEYWORDS = frozenset({"algorithm", "algorithms", "alg"})
_ALG_LIST_CLASSES = frozenset({"JsonWebToken", "JsonWebSignature", "JsonWebEncryption"})
#: The JOSE call an `alg` is passed to, and the CycloneDX `cryptoFunctions` value it adds.
_CALL_FUNCTION: dict[str, str] = {
    **dict.fromkeys(("encode", "sign", "serialize", "serialize_compact", "serialize_json",
                     "make_signed_token", "add_signature"), "sign"),
    **dict.fromkeys(("decode", "verify", "deserialize", "deserialize_compact", "deserialize_json",
                     "validate"), "verify"),
    "encrypt": "encrypt", "make_encrypted_token": "encrypt", "decrypt": "decrypt",
}
_PYCA_KEY_CLASSES: dict[str, Algorithm] = {
    "Ed25519PrivateKey": _ED25519,
    "Ed448PrivateKey": _ED448,
    "X25519PrivateKey": X25519,
    "X448PrivateKey": X448,
    "MLKEM768PrivateKey": MLKEM768,
    "MLKEM1024PrivateKey": MLKEM1024,
    "MLDSA44PrivateKey": JOSE_ALGS["ML-DSA-44"],
    "MLDSA65PrivateKey": JOSE_ALGS["ML-DSA-65"],
    "MLDSA87PrivateKey": JOSE_ALGS["ML-DSA-87"],
}
_PYCA_KEYGEN_METHODS = frozenset({"generate", "from_seed_bytes"})
_PYCA_USE_METHODS = frozenset({"sign", "verify", "encrypt", "decrypt", "exchange"})


def _dotted(node: ast.expr) -> list[str]:
    """`a.b.c` as ["a", "b", "c"]; the trailing names of anything else."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return parts[::-1]


def _jose_literals(node: ast.expr) -> list[tuple[int, Algorithm]]:
    """(line, algorithm) for each registered JOSE `alg` string `node` is, or
    holds as a list, tuple or set."""
    elts = node.elts if isinstance(node, (ast.List, ast.Tuple, ast.Set)) else [node]
    found: list[tuple[int, Algorithm]] = []
    for elt in elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value in JOSE_ALGS:
            found.append((elt.lineno, JOSE_ALGS[elt.value]))
    return found


def _int(node: ast.expr | None) -> int | None:
    if isinstance(node, ast.Constant) and type(node.value) is int and 0 < node.value < 1 << 20:
        return node.value
    return None


def _curve_of(node: ast.expr | None) -> tuple[str | None, str | None]:
    """The (label, CycloneDX curve) of a pyca curve argument: `ec.SECP256R1()` or the class."""
    if isinstance(node, ast.Call):
        node = node.func
    parts = _dotted(node) if node is not None else []
    if parts and parts[-1] in _CURVES:
        return _CURVES[parts[-1]]
    return None, None


def _argument(call: ast.Call, keyword: str, position: int) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == keyword:
            return kw.value
    return call.args[position] if len(call.args) > position else None


class _PyReader(ast.NodeVisitor):
    def __init__(self, rel: str, jose: bool, pyca: bool, imported_from: dict[str, str]) -> None:
        self.rel = rel
        self.jose = jose
        self.pyca = pyca
        self.imported_from = imported_from
        self.assets: list[CryptoAsset] = []
        self._dicts_read: set[int] = set()

    def _add(self, line: int | None, alg: Algorithm, symbol: str, function: str | None = None) -> None:
        self.assets.append(_asset(self.rel, line, alg, symbol, function))

    def _jose_dict(self, node: ast.Dict, symbol: str, function: str | None) -> None:
        self._dicts_read.add(id(node))
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and key.value == "alg":
                for line, alg in _jose_literals(value):
                    self._add(line, alg, symbol, function)

    def _jose_call(self, node: ast.Call, parts: list[str]) -> None:
        name = parts[-1] if parts else ""
        symbol = ".".join(parts) or "call"
        function = _CALL_FUNCTION.get(name)
        for kw in node.keywords:
            if kw.arg in _ALG_KEYWORDS:
                for line, alg in _jose_literals(kw.value):
                    self._add(line, alg, f"{symbol}({kw.arg}=)", function)
            elif isinstance(kw.value, ast.Dict):
                self._jose_dict(kw.value, symbol, function)
        for arg in node.args:
            if isinstance(arg, ast.Dict):
                self._jose_dict(arg, symbol, function)
            elif name in _ALG_LIST_CLASSES and isinstance(arg, (ast.List, ast.Tuple, ast.Set)):
                for line, alg in _jose_literals(arg):
                    self._add(line, alg, symbol)

    def _module_of(self, parts: list[str]) -> str:
        if len(parts) > 1:
            return parts[-2]
        return self.imported_from.get(parts[0], "") if parts else ""

    def _pyca_call(self, node: ast.Call, parts: list[str]) -> None:
        if not parts:
            return
        name, module, symbol = parts[-1], self._module_of(parts), ".".join(parts)
        if name == "generate_private_key" and module == "rsa":
            self._add(node.lineno, _keygen_rsa(_int(_argument(node, "key_size", 1))), symbol, "keygen")
        elif name == "generate_private_key" and module == "dsa":
            self._add(node.lineno, _sized("DSA", "DSA", SIGNATURE, _int(_argument(node, "key_size", 0))),
                      symbol, "keygen")
        elif name == "generate_private_key" and module == "ec":
            label, curve = _curve_of(_argument(node, "curve", 0))
            self._add(node.lineno, _keygen_ec(label, curve), symbol, "keygen")
        elif name == "generate_parameters" and module == "dh":
            self._add(node.lineno, _sized("DH", "FFDH", KEY_AGREE, _int(_argument(node, "key_size", 1))),
                      symbol, "keygen")
        elif name in _PYCA_KEYGEN_METHODS and module in _PYCA_KEY_CLASSES:
            self._add(node.lineno, _PYCA_KEY_CLASSES[module], symbol, "keygen")
        elif name in _PYCA_USE_METHODS:
            for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                if not isinstance(arg, ast.Call):
                    continue
                scheme = (_dotted(arg.func) or [""])[-1]
                alg = _pyca_scheme(scheme, name)
                if alg is not None:
                    self._add(arg.lineno, alg, f"{name}({scheme})", None if name == "exchange" else name)

    def visit_Call(self, node: ast.Call) -> None:
        parts = _dotted(node.func)
        if self.jose:
            self._jose_call(node, parts)
        if self.pyca:
            self._pyca_call(node, parts)
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        if self.jose and id(node) not in self._dicts_read:
            self._jose_dict(node, "alg", None)
        self.generic_visit(node)


def _pyca_scheme(scheme: str, method: str) -> Algorithm | None:
    if scheme == "ECDSA" and method in ("sign", "verify"):
        return _ecdsa(None, None)
    if scheme == "PSS" and method in ("sign", "verify"):
        return _RSASSA_PSS
    if scheme == "PKCS1v15":
        return _RSASSA_PKCS1 if method in ("sign", "verify") else _RSAES_PKCS1 if method in ("encrypt", "decrypt") else None
    if scheme == "OAEP" and method in ("encrypt", "decrypt"):
        return _RSAES_OAEP
    if scheme == "ECDH" and method == "exchange":
        return _ECDH
    return None


def _imports(tree: ast.Module) -> tuple[set[str], dict[str, str]]:
    """The top-level modules a file imports, and each name it imports from a
    module mapped to that module's last part (`generate_private_key` -> `rsa`)."""
    roots: set[str] = set()
    imported_from: dict[str, str] = {}
    for node in walk_nodes(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            roots.add(node.module.split(".")[0])
            for alias in node.names:
                imported_from[alias.asname or alias.name] = node.module.rsplit(".", 1)[-1]
    return roots, imported_from


def _python_assets(rel: str, text: str, path: Path) -> list[CryptoAsset]:
    if not any(hint in text for hint in _PY_HINTS):
        return []
    try:
        tree = parse_python(text, path)
    except (SyntaxError, ValueError):
        return []
    roots, imported_from = _imports(tree)
    jose = bool(roots & _JOSE_MODULES)
    pyca = "cryptography" in roots
    if not (jose or pyca):
        return []
    reader = _PyReader(rel, jose, pyca, imported_from)
    with refusing_overflow(path):
        walk_tree(reader.visit, tree)
        return reader.assets
    return []


# ----------------------------------------------------------------------- TS/JS

_JS_HINTS = ("jsonwebtoken", "jose", "crypto", "jwt", "generateKeyPair", "alg")
_JS_ALG_PROP_RE = re.compile(r"""\b(alg|algorithm)['"]?\s*:\s*(['"`])([A-Za-z0-9_+-]{2,20})\2""")
_JS_ALG_LIST_RE = re.compile(r"""\balgorithms['"]?\s*:\s*\[([^\[\]]{0,400})\]""")
_JS_STRING_RE = re.compile(r"""(['"`])([A-Za-z0-9_+-]{2,20})\1""")
_JS_IMPORT_KEY_RE = re.compile(
    r"""\bimport(PKCS8|SPKI|JWK|X509)\s*\([^()]{0,300}?,\s*(['"`])([A-Za-z0-9_+-]{2,20})\2""")
_JS_PAIR_GEN_RE = re.compile(r"""\b(generateKeyPair(?:Sync)?)\s*\(\s*(['"`])([A-Za-z0-9-]{2,24})\2""")
_JS_CALL_BEFORE_RE = re.compile(
    r"\b(setProtectedHeader|sign|verify|jwtVerify|compactVerify|flattenedVerify|generalVerify"
    r"|jwtDecrypt|compactDecrypt|encrypt|decrypt)\s*\(")
#: How far back from an `alg:` property the call it is passed to is looked for,
#: and how far past `generateKeyPair(` its options are read: fixed windows, so a
#: file of many matches costs its length, never its length times the matches.
_JS_CALL_WINDOW = 160
_JS_OPTIONS_WINDOW = 300
_JS_MODULUS_RE = re.compile(r"\b(?:modulusLength|primeLength)\s*:\s*(\d{3,5})\b")
_JS_CURVE_RE = re.compile(r"""\bnamedCurve\s*:\s*(['"`])([A-Za-z0-9-]{2,20})\1""")
_JS_FUNCTION = {
    "setProtectedHeader": "sign", "sign": "sign", "verify": "verify", "jwtVerify": "verify",
    "compactVerify": "verify", "flattenedVerify": "verify", "generalVerify": "verify",
    "jwtDecrypt": "decrypt", "compactDecrypt": "decrypt", "encrypt": "encrypt", "decrypt": "decrypt",
}
_NODE_KEY_TYPES: dict[str, Algorithm] = {
    "ed25519": _ED25519,
    "ed448": _ED448,
    "x25519": X25519,
    "x448": X448,
    "ml-dsa-44": JOSE_ALGS["ML-DSA-44"],
    "ml-dsa-65": JOSE_ALGS["ML-DSA-65"],
    "ml-dsa-87": JOSE_ALGS["ML-DSA-87"],
    "ml-kem-512": MLKEM512,
    "ml-kem-768": MLKEM768,
    "ml-kem-1024": MLKEM1024,
}


def _js_function(text: str, start: int) -> str | None:
    """The call an object literal at `start` is passed to, when one opens just before it."""
    window = text[max(0, start - _JS_CALL_WINDOW):start]
    last = None
    for last in _JS_CALL_BEFORE_RE.finditer(window):
        pass
    if last is None or ";" in window[last.end():]:
        return None
    return _JS_FUNCTION[last.group(1)]


def _node_keygen(kind: str, options: str) -> Algorithm | None:
    if kind in _NODE_KEY_TYPES:
        return _NODE_KEY_TYPES[kind]
    if kind.startswith("slh-dsa-"):
        return _slh_dsa(kind)
    size = _JS_MODULUS_RE.search(options)
    bits = int(size.group(1)) if size else None
    if kind == "rsa":
        return _keygen_rsa(bits)
    if kind == "rsa-pss":
        return _sized("RSASSA-PSS", "RSASSA-PSS", SIGNATURE, bits)
    if kind == "dsa":
        return _sized("DSA", "DSA", SIGNATURE, bits)
    if kind == "dh":
        return _sized("DH", "FFDH", KEY_AGREE, bits)
    if kind == "ec":
        named = _JS_CURVE_RE.search(options)
        if named is None:
            return _keygen_ec(None, None)
        label, curve = _CURVES.get(named.group(2), (named.group(2), None))
        return _keygen_ec(label, curve)
    return None


def _js_assets(rel: str, text: str) -> list[CryptoAsset]:
    if not any(hint in text for hint in _JS_HINTS):
        return []
    code = blank_js_comments(text)
    assets: list[CryptoAsset] = []
    for m in _JS_ALG_PROP_RE.finditer(code):
        alg = JOSE_ALGS.get(m.group(3))
        if alg is not None:
            assets.append(_asset(rel, line_at(code, m.start(3)), alg, f"{m.group(1)}:",
                                 _js_function(code, m.start())))
    for m in _JS_ALG_LIST_RE.finditer(code):
        for s in _JS_STRING_RE.finditer(m.group(1)):
            alg = JOSE_ALGS.get(s.group(2))
            if alg is not None:
                assets.append(_asset(rel, line_at(code, m.start(1) + s.start()), alg, "algorithms:", "verify"))
    for m in _JS_IMPORT_KEY_RE.finditer(code):
        alg = JOSE_ALGS.get(m.group(3))
        if alg is not None:
            assets.append(_asset(rel, line_at(code, m.start(3)), alg, f"import{m.group(1)}"))
    for m in _JS_PAIR_GEN_RE.finditer(code):
        kind = m.group(3)
        options = code[m.end():m.end() + _JS_OPTIONS_WINDOW]
        cut = min((i for i in (options.find(";"), options.find("generateKeyPair")) if i >= 0), default=-1)
        if cut >= 0:
            options = options[:cut]
        alg = JOSE_ALGS.get(kind) or _node_keygen(kind, options)
        if alg is not None:
            assets.append(_asset(rel, line_at(code, m.start(3)), alg, m.group(1), "keygen"))
    return assets


# -------------------------------------------------------------------------- Go

_GO_RSA_KEYGEN_RE = re.compile(r"\brsa\.GenerateKey\s*\(")
_GO_RSA_SIZE_RE = re.compile(r"[^,()]{1,80},\s*(\d{3,5})\s*\)")
_GO_ECDSA_KEYGEN_RE = re.compile(r"\becdsa\.GenerateKey\s*\(")
_GO_ELLIPTIC_RE = re.compile(r"\s*elliptic\.(P224|P256|P384|P521)\s*\(")
_GO_ECDH_RE = re.compile(r"\becdh\.(P256|P384|P521|X25519)\s*\(\s*\)")
_GO_GENERATE_RE = re.compile(r"\s*\.\s*GenerateKey\b")
_GO_ED25519_RE = re.compile(r"\bed25519\.(GenerateKey|NewKeyFromSeed|Sign|Verify|VerifyWithOptions)\s*\(")
_GO_MLKEM_RE = re.compile(r"\bmlkem\.(GenerateKey|NewDecapsulationKey)(768|1024)\s*\(")
_GO_ECDSA_USE_RE = re.compile(r"\becdsa\.(SignASN1|Sign|VerifyASN1|Verify)\s*\(")
_GO_RSA_USE_RE = re.compile(
    r"\brsa\.(SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS|EncryptOAEP|DecryptOAEP"
    r"|EncryptPKCS1v15|DecryptPKCS1v15)\s*\(")
_GO_ECDH_CURVES = {"P256": ECDH_P256, "P384": ECDH_P384, "P521": ECDH_P521, "X25519": X25519}
_GO_RSA_USES = {
    "SignPKCS1v15": (_RSASSA_PKCS1, "sign"), "SignPSS": (_RSASSA_PSS, "sign"),
    "VerifyPKCS1v15": (_RSASSA_PKCS1, "verify"), "VerifyPSS": (_RSASSA_PSS, "verify"),
    "EncryptOAEP": (_RSAES_OAEP, "encrypt"), "DecryptOAEP": (_RSAES_OAEP, "decrypt"),
    "EncryptPKCS1v15": (_RSAES_PKCS1, "encrypt"), "DecryptPKCS1v15": (_RSAES_PKCS1, "decrypt"),
}
_GO_ED25519_USES = {
    "GenerateKey": "keygen", "NewKeyFromSeed": "keygen", "Sign": "sign", "Verify": "verify",
    "VerifyWithOptions": "verify",
}


def _go_assets(rel: str, text: str) -> list[CryptoAsset]:
    if "crypto/" not in text:
        return []
    code = blank_js_comments(text)
    assets: list[CryptoAsset] = []

    def add(offset: int, alg: Algorithm, symbol: str, function: str | None) -> None:
        assets.append(_asset(rel, line_at(code, offset), alg, symbol, function))

    for m in _GO_RSA_KEYGEN_RE.finditer(code):
        size = _GO_RSA_SIZE_RE.match(code, m.end())
        add(m.start(), _keygen_rsa(int(size.group(1)) if size else None), "rsa.GenerateKey", "keygen")
    for m in _GO_ECDSA_KEYGEN_RE.finditer(code):
        curve = _GO_ELLIPTIC_RE.match(code, m.end())
        if curve is None:
            add(m.start(), _ecdsa(None, None), "ecdsa.GenerateKey", "keygen")
        else:
            add(m.start(), _ecdsa(*_CURVES[curve.group(1)]), "ecdsa.GenerateKey", "keygen")
    for m in _GO_ECDH_RE.finditer(code):
        keygen = _GO_GENERATE_RE.match(code, m.end()) is not None
        add(m.start(), _GO_ECDH_CURVES[m.group(1)], f"ecdh.{m.group(1)}", "keygen" if keygen else None)
    for m in _GO_ED25519_RE.finditer(code):
        add(m.start(), _ED25519, f"ed25519.{m.group(1)}", _GO_ED25519_USES[m.group(1)])
    for m in _GO_MLKEM_RE.finditer(code):
        add(m.start(), MLKEM768 if m.group(2) == "768" else MLKEM1024, f"mlkem.{m.group(1)}{m.group(2)}", "keygen")
    for m in _GO_ECDSA_USE_RE.finditer(code):
        add(m.start(), _ecdsa(None, None), f"ecdsa.{m.group(1)}", "sign" if m.group(1).startswith("Sign") else "verify")
    for m in _GO_RSA_USE_RE.finditer(code):
        alg, function = _GO_RSA_USES[m.group(1)]
        add(m.start(), alg, f"rsa.{m.group(1)}", function)
    return assets


# ------------------------------------------------------------------------ JSON

_KTY_RE = re.compile(r'"kty"\s*:')
_KEYS_RE = re.compile(r'"keys"\s*:')
_JWK_OKP: dict[str, Algorithm] = {"Ed25519": _ED25519, "Ed448": _ED448, "X25519": X25519, "X448": X448}


def _jwk_algorithm(jwk: dict[str, Any]) -> Algorithm | None:
    """The algorithm a JWK names by `alg`, or by `kty`, `crv` and `use`. No other member is read."""
    alg, kty, crv, use = (jwk.get(k) for k in ("alg", "kty", "crv", "use"))
    if isinstance(alg, str) and alg in JOSE_ALGS:
        return JOSE_ALGS[alg]
    if kty == "EC" and isinstance(crv, str) and crv in _CURVES:
        label, curve = _CURVES[crv]
        if use == "sig":
            return _ecdsa(label, curve)
        if use == "enc":
            return Algorithm(f"ECDH {label}", "ECDH", KEY_AGREE, curve=curve, nist_quantum_level=0)
        return _keygen_ec(label, curve)
    if kty == "OKP" and isinstance(crv, str):
        return _JWK_OKP.get(crv)
    if kty == "RSA":
        return _keygen_rsa(None)
    return None


def _lines(text: str, pattern: re.Pattern[str]) -> list[int]:
    return [line_at(text, m.start()) for m in pattern.finditer(text)]


def _first_line(text: str, pattern: re.Pattern[str]) -> int | None:
    m = pattern.search(text)
    return line_at(text, m.start()) if m else None


def _json_assets(rel: str, text: str, path: Path) -> list[CryptoAsset]:
    if '"kty"' not in text and "_alg_values_supported" not in text:
        return []
    try:
        data = loads_json(text, path)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    assets: list[CryptoAsset] = []
    keys = data.get("keys")
    jwks = [k for k in keys if isinstance(k, dict) and isinstance(k.get("kty"), str)] if isinstance(keys, list) else []
    if jwks:
        kty_lines = _lines(text, _KTY_RE)
        keys_line = _first_line(text, _KEYS_RE)
        placed = len(kty_lines) == len(jwks)
        for i, jwk in enumerate(jwks):
            alg = _jwk_algorithm(jwk)
            if alg is not None:
                assets.append(_asset(rel, kty_lines[i] if placed else keys_line, alg, f"keys[{i}]"))
    elif isinstance(data.get("kty"), str):
        alg = _jwk_algorithm(data)
        if alg is not None:
            assets.append(_asset(rel, _first_line(text, _KTY_RE), alg, "kty"))
    metadata = sorted(k for k, v in data.items() if k.endswith("_alg_values_supported") and isinstance(v, list))
    if metadata:
        key_lines = find_line_numbers(text, [f'"{key}"' for key in metadata])
        for key in metadata:
            for value in data[key]:
                alg = JOSE_ALGS.get(value) if isinstance(value, str) else None
                if alg is not None:
                    assets.append(_asset(rel, key_lines[f'"{key}"'], alg, key))
    return assets


# ------------------------------------------------------------------------- PEM

_CERTIFICATE_LABELS = frozenset({"CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"})


def _pem_assets(rel: str, data: bytes, suffix: str) -> list[CryptoAsset]:
    """One asset per `-----BEGIN <label>-----` line, by label and line only."""
    if b"-----BEGIN " not in data:
        return []
    text = data.decode("latin-1")
    assets: list[CryptoAsset] = []
    for m in _PEM_HEADER.finditer(text):
        label = m.group(0)[len("-----BEGIN "):-len("-----")].strip()
        if not label:
            continue
        line = line_at(text, m.start())
        props: list[tuple[str, str]] = [("symbol", label)]
        if label in _CERTIFICATE_LABELS:
            props.append(("certificateFormat", "X.509"))
            if suffix:
                props.append(("certificateFileExtension", suffix.lstrip(".")))
            assets.append(CryptoAsset("certificate", label, rel, line, SOURCE, None, tuple(props)))
            continue
        material = "private-key" if "PRIVATE KEY" in label else "public-key" if "PUBLIC KEY" in label else "other"
        props += [("materialType", material), ("format", "PEM")]
        assets.append(CryptoAsset("related-crypto-material", label, rel, line, SOURCE, None, tuple(props)))
    return assets


# ------------------------------------------------------------------------ walk

def _sort_key(asset: CryptoAsset) -> tuple[str, int, str, str, str]:
    return (asset.path, asset.line or 0, asset.name, asset.asset_type, repr((asset.algorithm, asset.properties)))


def _file_assets(path: Path, rel: str, filename: str) -> list[CryptoAsset]:
    lower = filename.lower()
    suffix = os.path.splitext(lower)[1]
    well_known = ".well-known/" in f"/{rel}" and not suffix
    try:
        if lower.endswith(_PY_EXTS):
            return _python_assets(rel, read_text_capped(path, SOURCE_MAX_BYTES, errors="replace"), path)
        if lower.endswith(_JS_EXTS):
            return _js_assets(rel, read_text_capped(path, SOURCE_MAX_BYTES, errors="replace"))
        if lower.endswith(_GO_EXTS):
            return _go_assets(rel, read_text_capped(path, SOURCE_MAX_BYTES, errors="replace"))
        if lower.endswith(_JSON_EXTS) or well_known:
            return _json_assets(rel, read_text_capped(path, CONFIG_MAX_BYTES, errors="replace"), path)
        if suffix in _PEM_EXTS or filename in PRIVATE_KEY_FILENAMES:
            return _pem_assets(rel, read_bytes_capped(path, CONFIG_MAX_BYTES), suffix)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return []
    return []


def crypto_assets(project_root: Path) -> list[CryptoAsset]:
    """The cryptographic assets these readers see in `project_root`, sorted by
    path, line and name. Inventory only: nothing here is a finding.

    Args:
        project_root: The root directory of the project.

    Returns:
        The assets, each with its path relative to `project_root`.
    """
    found: dict[CryptoAsset, None] = {}
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            rel = relative_posix(path, project_root)
            for asset in _file_assets(path, rel, filename):
                found[asset] = None
    return sorted(found, key=_sort_key)


__all__ = ["SOURCE", "UNSTATED", "crypto_assets"]

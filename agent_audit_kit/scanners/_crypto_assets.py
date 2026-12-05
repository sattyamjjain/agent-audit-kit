"""Shared cryptography vocabulary for the AAK-PQC-* rules and the CBOM.

The post-quantum readiness rules and ``aak sbom --format cbom`` name the same
things: TLS key-exchange groups, SSH key-exchange methods, JOSE algorithms and
the curves behind them. Both read this one table, so a finding and the CBOM
entry for the same line never disagree. Every name here is a published
identifier:

* TLS groups: the IANA TLS Supported Groups registry, with the hybrid code
  points of RFC 10024 (X25519MLKEM768 0x11EC, SecP256r1MLKEM768 0x11EB,
  SecP384r1MLKEM1024 0x11ED) and the pure ML-KEM code points (0x0200-0x0202),
  under the spellings OpenSSL, Go's crypto/tls and Node accept.
* SSH key exchange: RFC 10042 (mlkem768x25519-sha256 and its NIST-curve
  siblings) and RFC 9941 (sntrup761x25519-sha512).
* JOSE: RFC 7518, RFC 8037 and RFC 9864 (EdDSA, Ed25519, Ed448), RFC 8812
  (ES256K) and RFC 9964 (ML-DSA-44, ML-DSA-65, ML-DSA-87).
* CycloneDX 1.7: ``algorithmFamily`` and ``ellipticCurve`` values exactly as
  ``cryptography-defs.schema.json`` spells them, and the ``primitive`` enum of
  ``bom-1.7.schema.json``.
* ``nistQuantumSecurityLevel``: the security categories FIPS 203 and FIPS 204
  assign (ML-KEM-512/768/1024 are 1/3/5, ML-DSA-44/65/87 are 2/3/5); 0 for an
  algorithm Shor's algorithm breaks, which NIST IR 8547 (final, 27 Oct 2026)
  deprecates after 2030 and disallows after 2035. ``None`` means the field does
  not apply (symmetric algorithms, which Grover's algorithm only weakens).

Nothing in this module judges a project. It names things; the scanners decide
what a project declared.
"""

from __future__ import annotations

from dataclasses import dataclass

# CycloneDX 1.7 ``algorithmProperties.primitive`` values used here.
SIGNATURE = "signature"
KEY_AGREE = "key-agree"
KEM = "kem"
PKE = "pke"
MAC = "mac"
COMBINER = "combiner"


@dataclass(frozen=True)
class Algorithm:
    """One algorithm in CycloneDX terms.

    Attributes:
        name: The display name the CBOM and finding evidence use.
        family: CycloneDX ``algorithmFamily``.
        primitive: CycloneDX ``primitive``.
        parameter_set: CycloneDX ``parameterSetIdentifier`` or None.
        curve: CycloneDX ``ellipticCurve`` or None.
        nist_quantum_level: ``nistQuantumSecurityLevel``; 0 when a
            cryptographically relevant quantum computer breaks it, None when
            the field does not apply.
    """

    name: str
    family: str
    primitive: str
    parameter_set: str | None = None
    curve: str | None = None
    nist_quantum_level: int | None = None

    @property
    def quantum_vulnerable(self) -> bool:
        return self.nist_quantum_level == 0


X25519 = Algorithm("X25519", "ECDH", KEY_AGREE, curve="other/Curve25519", nist_quantum_level=0)
X448 = Algorithm("X448", "ECDH", KEY_AGREE, curve="other/Curve448", nist_quantum_level=0)
ECDH_P256 = Algorithm("ECDH P-256", "ECDH", KEY_AGREE, curve="nist/P-256", nist_quantum_level=0)
ECDH_P384 = Algorithm("ECDH P-384", "ECDH", KEY_AGREE, curve="nist/P-384", nist_quantum_level=0)
ECDH_P521 = Algorithm("ECDH P-521", "ECDH", KEY_AGREE, curve="nist/P-521", nist_quantum_level=0)
MLKEM512 = Algorithm("ML-KEM-512", "ML-KEM", KEM, parameter_set="512", nist_quantum_level=1)
MLKEM768 = Algorithm("ML-KEM-768", "ML-KEM", KEM, parameter_set="768", nist_quantum_level=3)
MLKEM1024 = Algorithm("ML-KEM-1024", "ML-KEM", KEM, parameter_set="1024", nist_quantum_level=5)


def _ffdhe(bits: int) -> Algorithm:
    return Algorithm(f"FFDHE-{bits}", "FFDH", KEY_AGREE, parameter_set=str(bits), nist_quantum_level=0)


@dataclass(frozen=True)
class TlsGroup:
    """A TLS 1.3 key-exchange group (IANA TLS Supported Groups registry).

    Attributes:
        name: The IANA name.
        codepoint: The registry code point.
        components: The algorithms it combines (two for a hybrid).
        obsolete: A pre-standard draft code point no current library offers.
    """

    name: str
    codepoint: int
    components: tuple[Algorithm, ...]
    obsolete: bool = False

    @property
    def post_quantum(self) -> bool:
        """True when the group includes ML-KEM (hybrid or pure)."""
        return any(c.family == "ML-KEM" for c in self.components) or self.obsolete

    @property
    def hybrid(self) -> bool:
        return self.post_quantum and len(self.components) > 1


_GROUPS: tuple[tuple[TlsGroup, tuple[str, ...]], ...] = (
    (TlsGroup("secp256r1", 0x0017, (ECDH_P256,)),
     ("secp256r1", "p-256", "p256", "prime256v1", "curvep256")),
    (TlsGroup("secp384r1", 0x0018, (ECDH_P384,)),
     ("secp384r1", "p-384", "p384", "curvep384")),
    (TlsGroup("secp521r1", 0x0019, (ECDH_P521,)),
     ("secp521r1", "p-521", "p521", "curvep521")),
    (TlsGroup("x25519", 0x001D, (X25519,)), ("x25519",)),
    (TlsGroup("x448", 0x001E, (X448,)), ("x448",)),
    (TlsGroup("ffdhe2048", 0x0100, (_ffdhe(2048),)), ("ffdhe2048",)),
    (TlsGroup("ffdhe3072", 0x0101, (_ffdhe(3072),)), ("ffdhe3072",)),
    (TlsGroup("ffdhe4096", 0x0102, (_ffdhe(4096),)), ("ffdhe4096",)),
    (TlsGroup("ffdhe6144", 0x0103, (_ffdhe(6144),)), ("ffdhe6144",)),
    (TlsGroup("ffdhe8192", 0x0104, (_ffdhe(8192),)), ("ffdhe8192",)),
    (TlsGroup("MLKEM512", 0x0200, (MLKEM512,)), ("mlkem512",)),
    (TlsGroup("MLKEM768", 0x0201, (MLKEM768,)), ("mlkem768",)),
    (TlsGroup("MLKEM1024", 0x0202, (MLKEM1024,)), ("mlkem1024",)),
    (TlsGroup("SecP256r1MLKEM768", 0x11EB, (ECDH_P256, MLKEM768)), ("secp256r1mlkem768",)),
    (TlsGroup("X25519MLKEM768", 0x11EC, (MLKEM768, X25519)), ("x25519mlkem768",)),
    (TlsGroup("SecP384r1MLKEM1024", 0x11ED, (ECDH_P384, MLKEM1024)), ("secp384r1mlkem1024",)),
    (TlsGroup("X25519Kyber768Draft00", 0x6399, (X25519,), obsolete=True),
     ("x25519kyber768draft00",)),
)

#: Lower-cased alias (OpenSSL, Go identifier without ``tls.``, Node) to group.
TLS_GROUPS: dict[str, TlsGroup] = {alias: g for g, aliases in _GROUPS for alias in aliases}

#: Tokens that hand the choice back to the library's own default list.
TLS_DEFAULT_TOKENS: frozenset[str] = frozenset({"default", "auto"})


def tls_group(token: str) -> TlsGroup | None:
    """Look a group up by any spelling this module knows.

    Accepts ``X25519MLKEM768``, ``prime256v1``, ``P-256``, Go's ``tls.CurveP256``
    and ``CurveP256``, case-insensitively. Returns None for anything else.
    """
    key = token.strip().lower()
    if key.startswith("tls."):
        key = key[4:]
    return TLS_GROUPS.get(key)


@dataclass(frozen=True)
class GroupList:
    """A parsed group list (OpenSSL ``Groups``, Node ``ecdhCurve``, nginx).

    Attributes:
        groups: Known groups named, in order, removals excluded.
        removed: Known groups the list removes (OpenSSL 3.5 ``-name``).
        unknown: Tokens this module cannot name.
        uses_default: The list keeps the library default (``DEFAULT``, ``auto``).
    """

    groups: tuple[TlsGroup, ...]
    removed: tuple[TlsGroup, ...]
    unknown: tuple[str, ...]
    uses_default: bool

    @property
    def offers_post_quantum(self) -> bool | None:
        """True when a post-quantum group is named, False when the list
        names only classical groups, None when that cannot be told (it keeps
        the library default, or names a token this module does not know)."""
        if any(g.post_quantum for g in self.groups):
            return True
        if self.uses_default or self.unknown:
            return None
        return False if self.groups else None


def parse_group_list(text: str) -> GroupList:
    """Split a group list on ``:``, ``,``, ``/`` and whitespace.

    OpenSSL 3.5 prefixes are honoured: ``?`` (ignore if unknown) and ``*``
    (send a key share) are dropped, ``-`` marks a removal from the default.
    """
    groups: list[TlsGroup] = []
    removed: list[TlsGroup] = []
    unknown: list[str] = []
    uses_default = False
    for raw in text.replace(",", ":").replace("/", ":").split(":"):
        for token in raw.split():
            remove = token.startswith("-")
            name = token.lstrip("?*-").strip()
            if not name:
                continue
            if name.lower() in TLS_DEFAULT_TOKENS:
                uses_default = True
                continue
            group = tls_group(name)
            if group is None:
                unknown.append(name)
            elif remove:
                removed.append(group)
            else:
                groups.append(group)
    return GroupList(tuple(groups), tuple(removed), tuple(unknown), uses_default)


# --------------------------------------------------------------------- SSH

#: SSH key-exchange methods that combine ML-KEM or sntrup761 with a classical
#: exchange (RFC 10042, RFC 9941 and OpenSSH's pre-RFC name).
SSH_KEX_POST_QUANTUM: frozenset[str] = frozenset({
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
})

#: Classical SSH key-exchange methods (RFC 8731, RFC 5656, RFC 8268, RFC 4419).
SSH_KEX_CLASSICAL: frozenset[str] = frozenset({
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "curve448-sha512",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group15-sha512",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group17-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group-exchange-sha256",
})

#: Pseudo-methods that negotiate extensions, not keys.
SSH_KEX_SIGNALS: frozenset[str] = frozenset({
    "ext-info-c",
    "ext-info-s",
    "kex-strict-c-v00@openssh.com",
    "kex-strict-s-v00@openssh.com",
})


# -------------------------------------------------------------------- JOSE

def _rsa(name: str, family: str, primitive: str = SIGNATURE) -> Algorithm:
    return Algorithm(name, family, primitive, nist_quantum_level=0)


def _ec(name: str, curve: str | None, family: str = "ECDSA", primitive: str = SIGNATURE) -> Algorithm:
    return Algorithm(name, family, primitive, curve=curve, nist_quantum_level=0)


#: JOSE ``alg`` values (JWS and JWE key management) to algorithms.
JOSE_ALGS: dict[str, Algorithm] = {
    "RS256": _rsa("RS256", "RSASSA-PKCS1"),
    "RS384": _rsa("RS384", "RSASSA-PKCS1"),
    "RS512": _rsa("RS512", "RSASSA-PKCS1"),
    "PS256": _rsa("PS256", "RSASSA-PSS"),
    "PS384": _rsa("PS384", "RSASSA-PSS"),
    "PS512": _rsa("PS512", "RSASSA-PSS"),
    "ES256": _ec("ES256", "nist/P-256"),
    "ES384": _ec("ES384", "nist/P-384"),
    "ES512": _ec("ES512", "nist/P-521"),
    "ES256K": _ec("ES256K", "secg/secp256k1"),
    "EdDSA": _ec("EdDSA", None, family="EdDSA"),
    "Ed25519": _ec("Ed25519", "other/Ed25519", family="EdDSA"),
    "Ed448": _ec("Ed448", "other/Ed448", family="EdDSA"),
    "ML-DSA-44": Algorithm("ML-DSA-44", "ML-DSA", SIGNATURE, parameter_set="44", nist_quantum_level=2),
    "ML-DSA-65": Algorithm("ML-DSA-65", "ML-DSA", SIGNATURE, parameter_set="65", nist_quantum_level=3),
    "ML-DSA-87": Algorithm("ML-DSA-87", "ML-DSA", SIGNATURE, parameter_set="87", nist_quantum_level=5),
    "HS256": Algorithm("HS256", "HMAC", MAC, parameter_set="256"),
    "HS384": Algorithm("HS384", "HMAC", MAC, parameter_set="384"),
    "HS512": Algorithm("HS512", "HMAC", MAC, parameter_set="512"),
    "RSA-OAEP": _rsa("RSA-OAEP", "RSAES-OAEP", PKE),
    "RSA-OAEP-256": _rsa("RSA-OAEP-256", "RSAES-OAEP", PKE),
    "RSA1_5": _rsa("RSA1_5", "RSAES-PKCS1", PKE),
    "ECDH-ES": _ec("ECDH-ES", None, family="ECDH", primitive=KEY_AGREE),
    "ECDH-ES+A128KW": _ec("ECDH-ES+A128KW", None, family="ECDH", primitive=KEY_AGREE),
    "ECDH-ES+A192KW": _ec("ECDH-ES+A192KW", None, family="ECDH", primitive=KEY_AGREE),
    "ECDH-ES+A256KW": _ec("ECDH-ES+A256KW", None, family="ECDH", primitive=KEY_AGREE),
}


def jose_alg(value: str) -> Algorithm | None:
    """Look a JOSE ``alg`` up exactly as registered (JOSE names are case-sensitive)."""
    return JOSE_ALGS.get(value.strip())


# ------------------------------------------------------------- CBOM assets

@dataclass(frozen=True)
class CryptoAsset:
    """One cryptographic asset a scanner saw, for the CBOM.

    Attributes:
        asset_type: CycloneDX ``assetType``: ``algorithm``, ``protocol``,
            ``certificate`` or ``related-crypto-material``.
        name: Display name (``X25519MLKEM768``, ``ES256``, ``TLS``).
        path: POSIX path relative to the project root.
        line: 1-based line, or None when a reader keeps no line.
        source: The module that saw it (``pq_kex``, ``a2a_protocol``).
        algorithm: The algorithm, for ``algorithm`` assets.
        properties: Extra ``(name, value)`` pairs, sorted by the emitter.
    """

    asset_type: str
    name: str
    path: str
    line: int | None
    source: str
    algorithm: Algorithm | None = None
    properties: tuple[tuple[str, str], ...] = ()


# ------------------------------------------------ X.509 public-key algorithms
#
# Appended for pq_certs (AAK-PQC-CERT-001 and the certificate inventory): the
# subjectPublicKeyInfo algorithm OIDs a certificate names, in dotted form.
# Classical ones: RFC 3279 (rsaEncryption, DSA), RFC 4055 (RSASSA-PSS), RFC 5480
# (id-ecPublicKey and the NIST named curves), SEC 2 (secp256k1), RFC 5639
# (Brainpool) and RFC 8410 (Ed25519, Ed448, X25519, X448). Post-quantum ones,
# all under NIST's CSOR arc 2.16.840.1.101.3.4: RFC 9881 (ML-DSA, sigAlgs 17 to
# 19), RFC 9909 (SLH-DSA, sigAlgs 20 to 31, and HashSLH-DSA, 35 to 46) and RFC
# 9935 (ML-KEM, kems 1 to 3). SLH-DSA's security category is FIPS 205's: 1 for
# the 128 sets, 3 for 192, 5 for 256.

#: id-ecPublicKey: the key's curve is the AlgorithmIdentifier's parameter.
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
#: rsaEncryption and id-RSASSA-PSS: the key size is the modulus's.
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_RSASSA_PSS = "1.2.840.113549.1.1.10"

#: Named-curve OIDs to CycloneDX ``ellipticCurve`` values.
X509_CURVES: dict[str, str] = {
    "1.2.840.10045.3.1.1": "nist/P-192",
    "1.3.132.0.33": "nist/P-224",
    "1.2.840.10045.3.1.7": "nist/P-256",
    "1.3.132.0.34": "nist/P-384",
    "1.3.132.0.35": "nist/P-521",
    "1.3.132.0.10": "secg/secp256k1",
    "1.3.36.3.3.2.8.1.1.7": "brainpool/brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpool/brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpool/brainpoolP512r1",
}


def _slh_dsa(parameter_set: str) -> Algorithm:
    level = {"128": 1, "192": 3, "256": 5}[parameter_set.split("-")[1][:3]]
    return Algorithm(f"SLH-DSA-{parameter_set}", "SLH-DSA", SIGNATURE, parameter_set=parameter_set,
                     nist_quantum_level=level)


_SLH_DSA_SETS = (
    "SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
    "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f",
)

#: Key OIDs whose algorithm the OID alone fixes (no curve or size to read).
X509_KEY_ALGORITHMS: dict[str, Algorithm] = {
    "1.2.840.10040.4.1": Algorithm("DSA", "DSA", SIGNATURE, nist_quantum_level=0),
    "1.3.101.112": JOSE_ALGS["Ed25519"],
    "1.3.101.113": JOSE_ALGS["Ed448"],
    "1.3.101.110": X25519,
    "1.3.101.111": X448,
    "2.16.840.1.101.3.4.3.17": JOSE_ALGS["ML-DSA-44"],
    "2.16.840.1.101.3.4.3.18": JOSE_ALGS["ML-DSA-65"],
    "2.16.840.1.101.3.4.3.19": JOSE_ALGS["ML-DSA-87"],
    "2.16.840.1.101.3.4.4.1": MLKEM512,
    "2.16.840.1.101.3.4.4.2": MLKEM768,
    "2.16.840.1.101.3.4.4.3": MLKEM1024,
    **{f"2.16.840.1.101.3.4.3.{20 + i}": _slh_dsa(s) for i, s in enumerate(_SLH_DSA_SETS)},
    **{f"2.16.840.1.101.3.4.3.{35 + i}": _slh_dsa(s) for i, s in enumerate(_SLH_DSA_SETS)},
}


def x509_key_algorithm(key_oid: str | None, curve_oid: str | None = None,
                       rsa_bits: int | None = None) -> Algorithm | None:
    """The algorithm of a certificate's subject public key, or None when this
    module cannot name it (an unknown OID, an EC key on explicit parameters).

    An EC key is named for the curve (``ECDSA P-256``) and an RSA key for its
    modulus (``RSA-2048``). Both are recorded as signature keys, the use a
    certificate's key is put to when it signs; an rsaEncryption key is filed
    under RSASSA-PKCS1, the scheme X.509 pairs it with, an id-RSASSA-PSS key
    under RSASSA-PSS. HashSLH-DSA keys share their pure set's name.
    """
    if key_oid == OID_EC_PUBLIC_KEY:
        curve = X509_CURVES.get(curve_oid or "")
        if curve is None:
            return None
        return Algorithm(f"ECDSA {curve.split('/', 1)[1]}", "ECDSA", SIGNATURE, curve=curve, nist_quantum_level=0)
    if key_oid in (OID_RSA_ENCRYPTION, OID_RSASSA_PSS):
        family = "RSASSA-PSS" if key_oid == OID_RSASSA_PSS else "RSASSA-PKCS1"
        size = str(rsa_bits) if rsa_bits else None
        return Algorithm(f"RSA-{rsa_bits}" if rsa_bits else "RSA", family, SIGNATURE, parameter_set=size,
                         nist_quantum_level=0)
    return X509_KEY_ALGORITHMS.get(key_oid or "")

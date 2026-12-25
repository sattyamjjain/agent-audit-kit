"""AAK-PQC-CERT-001: committed CA certificates on P-256 or a smaller curve, and
the certificate inventory the CBOM reads.

A project commits a CA certificate when it runs its own CA, for mTLS between
agents and MCP servers or for a test or staging chain. Chrome stops trusting P-256
CA keys in the chains it trusts by default on 15 March 2027, and CERT-In advisory
CIAD-2026-0063 tells operators to move website and server keys off ECDSA P-256.
This module reports the CA certificates that advice reaches and records the key
algorithm of every certificate it reads, through ``crypto_assets``.

A CA the project does not run, or runs only for tests, is inventoried, not
reported (``_reported``): a self-issued certificate named only for loopback
(``openssl req -x509`` under the stock openssl.cnf sets ``cA`` TRUE, so every
self-signed ``localhost`` test certificate carries it); a self-issued root in a
trust store, a file of ``TRUST_STORE_MIN_CERTIFICATES`` or more certificates or a
directory holding that many self-issued ones across its files (a Matter PAA
directory, one root per file); a root whose fingerprint ``public_roots`` lists;
and a certificate on a path the LOW code rules treat as not deployed. In 158
certificate files from GitHub paths naming ``mcp`` (5 December 2026), those cases
were 21 of the 22 P-256 certificates with ``cA`` TRUE.

The reader is stdlib only (``cryptography`` is no runtime dependency of AAK) and
reads exactly the X.509 fields it needs: the subjectPublicKeyInfo algorithm and
curve, the RSA modulus size, the basicConstraints ``cA`` flag, the subject and
issuer names and the validity dates. It never recurses: it descends a fixed path
through the certificate, and every loop (the tbsCertificate's fields, the
extensions, the name's attributes) steps over one element per pass. A length
past the end of its parent, a length of more than four bytes, an indefinite
length or a tag in the high-number form ends the read of that certificate,
which is then skipped: none of those is DER, which X.509 requires.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import os
import posixpath
import re
from collections import Counter
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners import _crypto_assets as vocab
from agent_audit_kit.scanners._helpers import (
    FileNotRead,
    kept_dirs,
    line_at,
    loads_json,
    make_finding,
    read_bytes_capped,
    relative_posix,
)
from agent_audit_kit.scanners._http_routes import TEST_FILE_RE
from agent_audit_kit.scanners.llm_call_shapes import _NOT_DEPLOYED
from agent_audit_kit.scanners.secret_exposure import CERTIFICATE_EXTENSIONS, _private_key_offsets

RULE_ID = "AAK-PQC-CERT-001"
_SOURCE = "pq_certs"

#: Files read for PEM text: the certificate names, and `.pem`.
_PEM_SUFFIXES = CERTIFICATE_EXTENSIONS | {".pem"}
#: Files read as one DER certificate when they hold no PEM text.
_DER_SUFFIXES = CERTIFICATE_EXTENSIONS | {".der"}
_SUFFIXES = _PEM_SUFFIXES | _DER_SUFFIXES
_MAX_FILE_BYTES = 1_000_000

# RFC 7468's CERTIFICATE label, OpenSSL's TRUSTED CERTIFICATE (a certificate
# followed by trust settings) and the old X509 CERTIFICATE.
_BEGIN = re.compile(r"-----BEGIN ((?:X509 |TRUSTED )?CERTIFICATE)-----")

#: The curves the rule reports: P-256 and the smaller NIST curves, and secp256k1.
REPORTED_CURVES = frozenset({"nist/P-256", "secg/secp256k1", "nist/P-224", "nist/P-192"})
_CURVE_SPELLING = {
    "nist/P-256": "P-256 (prime256v1)",
    "secg/secp256k1": "secp256k1",
    "nist/P-224": "P-224 (secp224r1)",
    "nist/P-192": "P-192 (prime192v1)",
}

# DER tags.
_BOOLEAN, _INTEGER, _BIT_STRING, _OCTET_STRING, _NULL, _OID = 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
_SEQUENCE, _SET = 0x30, 0x31
_UTC_TIME, _GENERALIZED_TIME = 0x17, 0x18
_VERSION, _EXTENSIONS = 0xA0, 0xA3

# basicConstraints (2.5.29.19), subjectAltName (2.5.29.17) and commonName
# (2.5.4.3), as the content octets of their OIDs.
_BASIC_CONSTRAINTS = bytes((0x55, 0x1D, 0x13))
_SUBJECT_ALT_NAME = bytes((0x55, 0x1D, 0x11))
_COMMON_NAME = bytes((0x55, 0x04, 0x03))
# GeneralName's dNSName [2] and iPAddress [7], both primitive.
_DNS_NAME, _IP_ADDRESS = 0x82, 0x87
# A host name is at most 253 characters; a longer name is read this far only.
_MAX_LABEL_BYTES = 256
# An OID longer than this is not decoded: no registered algorithm comes near it,
# and decoding grows an integer by seven bits a byte.
_MAX_OID_BYTES = 64
# A serial number longer than this is not rendered (RFC 5280 allows 20 octets,
# and a 21st is the sign octet DER adds).
_MAX_SERIAL_BYTES = 32
# The subject and issuer are rendered up to this many characters.
_MAX_NAME_CHARS = 512
# What the evidence shows of a subject.
_EVIDENCE_NAME_CHARS = 160
#: A file of at least this many certificates is read as a trust store (certifi's
#: `cacert.pem`, a distribution's `ca-certificates.crt`): its self-issued roots
#: belong to the CAs that run them, so they are inventoried, not reported. A
#: project's own chain or CA file holds a handful.
TRUST_STORE_MIN_CERTIFICATES = 11
_PUBLIC_ROOTS_PATH = Path(__file__).resolve().parent.parent / "data" / "public_roots_p256.json"

_NAME_ATTRIBUTES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "STREET",
    "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber",
    "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
    "1.2.840.113549.1.9.1": "emailAddress",
}
_STRING_CODECS = {
    0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii", 0x1A: "ascii", 0x14: "latin-1",
    0x1E: "utf-16-be", 0x1C: "utf-32-be",
}


@dataclass(frozen=True)
class Certificate:
    """What this reader takes from one certificate.

    Attributes:
        key_oid: The subjectPublicKeyInfo algorithm OID, dotted, or None.
        curve_oid: An EC key's named curve, dotted; ``explicit`` for curve
            parameters written out; None for a key with no curve.
        rsa_bits: An RSA key's modulus size in bits.
        ca: The basicConstraints ``cA`` flag; None when the certificate has no
            basicConstraints extension.
        subject: The subject, rendered ``C=US, O=Example, CN=Root``.
        issuer: The issuer, rendered the same way.
        not_before: notBefore as ISO 8601, or None when it does not parse.
        not_after: notAfter as ISO 8601, or None.
        serial: The serial number as `openssl x509 -serial` prints it:
            uppercase hexadecimal of its magnitude, an even number of digits,
            `-` before a negative one; None when it is longer than
            `_MAX_SERIAL_BYTES` or empty.
        self_issued: The subject and issuer are the same name.
        loopback_only: Every name the certificate carries (its subject's
            commonNames and its subjectAltName entries) is a loopback name:
            `localhost`, a `.localhost` name, 127.0.0.0/8 or ::1.
        fingerprint: SHA-256 of the certificate's DER, lowercase hex.
    """

    key_oid: str | None
    curve_oid: str | None
    rsa_bits: int | None
    ca: bool | None
    subject: str
    issuer: str
    not_before: str | None
    not_after: str | None
    serial: str | None = None
    self_issued: bool = False
    loopback_only: bool = False
    fingerprint: str = ""

    @property
    def algorithm(self) -> vocab.Algorithm | None:
        return vocab.x509_key_algorithm(self.key_oid, self.curve_oid, self.rsa_bits)

    @property
    def common_name(self) -> str | None:
        for part in self.subject.split(", "):
            if part.startswith("CN="):
                return part[3:]
        return None


@dataclass(frozen=True)
class _Seen:
    """One certificate where it was found."""

    path: str
    line: int | None
    certificate: Certificate
    file_format: str
    extension: str
    holds_private_key: bool
    in_trust_store: bool = False
    not_deployed: bool = False


# ----------------------------------------------------------------- DER reading

def _tlv(der: bytes, pos: int, end: int) -> tuple[int, int, int] | None:
    """``(tag, content start, content end)`` of the element at ``pos``, or None
    when it is not DER that fits inside ``end``."""
    if pos + 2 > end:
        return None
    tag = der[pos]
    if tag & 0x1F == 0x1F:
        return None
    first = der[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > end:
            return None
        length = int.from_bytes(der[pos:pos + count], "big")
        pos += count
    if length > end - pos:
        return None
    return tag, pos, pos + length


def _children(der: bytes, start: int, end: int) -> list[tuple[int, int, int]] | None:
    """The elements inside ``[start, end)``, or None when one is malformed."""
    out: list[tuple[int, int, int]] = []
    pos = start
    while pos < end:
        element = _tlv(der, pos, end)
        if element is None:
            return None
        out.append(element)
        pos = element[2]
    return out


def _first(der: bytes, start: int, end: int, tag: int) -> tuple[int, int, int] | None:
    element = _tlv(der, start, end)
    return element if element is not None and element[0] == tag else None


_KNOWN_OIDS: dict[bytes, str] = {}


def _oid_bytes(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray()
    for value in [40 * arcs[0] + arcs[1], *arcs[2:]]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        out.extend(reversed(chunk))
    return bytes(out)


for _dotted in (
    *vocab.X509_CURVES, *vocab.X509_KEY_ALGORITHMS, vocab.OID_EC_PUBLIC_KEY, vocab.OID_RSA_ENCRYPTION,
    vocab.OID_RSASSA_PSS, *_NAME_ATTRIBUTES,
):
    _KNOWN_OIDS[_oid_bytes(_dotted)] = _dotted


def _oid(content: bytes) -> str | None:
    """The dotted OID, or None when it is empty, malformed or over the cap."""
    known = _KNOWN_OIDS.get(content)
    if known is not None:
        return known
    if not content or len(content) > _MAX_OID_BYTES or content[-1] & 0x80:
        return None
    arcs: list[int] = []
    value = 0
    for byte in content:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(str(a) for a in (first, arcs[0] - 40 * first, *arcs[1:]))


def _time(der: bytes, element: tuple[int, int, int]) -> str | None:
    tag, start, end = element
    text = der[start:end].decode("ascii", errors="replace")
    if tag == _UTC_TIME and len(text) == 13 and text[:12].isdigit() and text[12] == "Z":
        year = int(text[:2])
        text = ("19" if year >= 50 else "20") + text
    elif not (tag == _GENERALIZED_TIME and len(text) == 15 and text[:14].isdigit() and text[14] == "Z"):
        return None
    return f"{text[:4]}-{text[4:6]}-{text[6:8]}T{text[8:10]}:{text[10:12]}:{text[12:14]}Z"


def _name(der: bytes, element: tuple[int, int, int]) -> str:
    """A Name rendered in encoded order, ``C=US, O=Example, CN=Root``, cut at
    ``_MAX_NAME_CHARS`` characters; the walk stops there too."""
    parts: list[str] = []
    used = 0
    pos, end = element[1], element[2]
    while pos < end and used <= _MAX_NAME_CHARS:
        rdn = _tlv(der, pos, end)
        if rdn is None or rdn[0] != _SET:
            break
        pos = rdn[2]
        attributes: list[str] = []
        inner = rdn[1]
        while inner < rdn[2] and used <= _MAX_NAME_CHARS:
            pair = _tlv(der, inner, rdn[2])
            if pair is None or pair[0] != _SEQUENCE:
                break
            inner = pair[2]
            oid = _first(der, pair[1], pair[2], _OID)
            value = _tlv(der, oid[2], pair[2]) if oid else None
            if oid is None or value is None:
                continue
            key = _oid(der[oid[1]:oid[2]]) or "?"
            label = _NAME_ATTRIBUTES.get(key, key)
            budget = _MAX_NAME_CHARS - used + 1
            codec = _STRING_CODECS.get(value[0])
            raw = der[value[1]:min(value[2], value[1] + 4 * budget)]
            shown = raw.decode(codec, errors="replace") if codec else "#" + raw[:budget].hex()
            attributes.append(f"{label}={shown}")
            used += len(attributes[-1]) + 2
        if attributes:
            parts.append("+".join(attributes))
    text = ", ".join(parts)
    return text if len(text) <= _MAX_NAME_CHARS else text[:_MAX_NAME_CHARS] + "..."


def _rsa_bits(der: bytes, bit_string: tuple[int, int, int]) -> int | None:
    start, end = bit_string[1], bit_string[2]
    if start >= end or der[start] != 0:
        return None
    key = _first(der, start + 1, end, _SEQUENCE)
    modulus = _first(der, key[1], key[2], _INTEGER) if key else None
    if modulus is None:
        return None
    digits = der[modulus[1]:modulus[2]].lstrip(b"\x00")
    return (len(digits) - 1) * 8 + digits[0].bit_length() if digits else None


def _public_key(der: bytes, spki: tuple[int, int, int]) -> tuple[str | None, str | None, int | None]:
    parts = _children(der, spki[1], spki[2])
    if not parts or len(parts) != 2 or parts[0][0] != _SEQUENCE or parts[1][0] != _BIT_STRING:
        return None, None, None
    algorithm = _children(der, parts[0][1], parts[0][2])
    if not algorithm or algorithm[0][0] != _OID:
        return None, None, None
    key_oid = _oid(der[algorithm[0][1]:algorithm[0][2]])
    curve_oid: str | None = None
    rsa_bits: int | None = None
    if key_oid == vocab.OID_EC_PUBLIC_KEY and len(algorithm) > 1:
        params = algorithm[1]
        curve_oid = _oid(der[params[1]:params[2]]) if params[0] == _OID else (
            "explicit" if params[0] == _SEQUENCE else None)
    elif key_oid in (vocab.OID_RSA_ENCRYPTION, vocab.OID_RSASSA_PSS):
        rsa_bits = _rsa_bits(der, parts[1])
    return key_oid, curve_oid, rsa_bits


def _basic_constraints_ca(der: bytes, value: tuple[int, int, int]) -> bool | None:
    constraints = _first(der, value[1], value[2], _SEQUENCE)
    if constraints is None:
        return None
    flag = _first(der, constraints[1], constraints[2], _BOOLEAN)
    return bool(flag and flag[2] > flag[1] and der[flag[1]])


def _alt_names(der: bytes, value: tuple[int, int, int]) -> tuple[str, ...]:
    """The dNSName and iPAddress entries of a subjectAltName; any other kind of
    name is kept as `""`, which no loopback test accepts."""
    names = _first(der, value[1], value[2], _SEQUENCE)
    out: list[str] = []
    pos, end = (names[1], names[2]) if names else (0, 0)
    while pos < end:
        entry = _tlv(der, pos, end)
        if entry is None:
            return ("",)
        pos = entry[2]
        content = der[entry[1]:entry[2]]
        if entry[0] == _DNS_NAME and len(content) <= _MAX_LABEL_BYTES:
            out.append(content.decode("ascii", errors="replace"))
        elif entry[0] == _IP_ADDRESS and len(content) in (4, 16):
            out.append(str(ipaddress.ip_address(content)))
        else:
            out.append("")
    return tuple(out)


def _extensions(der: bytes, extensions: tuple[int, int, int]) -> tuple[bool | None, tuple[str, ...] | None]:
    """The basicConstraints ``cA`` flag (None when the extension is absent or
    unreadable) and the subjectAltName's names (None when there is none), in
    one pass over the extensions; the first of each counts, as RFC 5280 allows
    only one."""
    sequence = _first(der, extensions[1], extensions[2], _SEQUENCE)
    if sequence is None:
        return None, None
    ca: bool | None = None
    alt: tuple[str, ...] | None = None
    seen_ca = seen_alt = False
    pos, end = sequence[1], sequence[2]
    while pos < end and not (seen_ca and seen_alt):
        extension = _tlv(der, pos, end)
        if extension is None or extension[0] != _SEQUENCE:
            break
        pos = extension[2]
        oid = _first(der, extension[1], extension[2], _OID)
        which = der[oid[1]:oid[2]] if oid else b""
        if which not in (_BASIC_CONSTRAINTS, _SUBJECT_ALT_NAME) or oid is None:
            continue
        value = _tlv(der, oid[2], extension[2])
        if value is not None and value[0] == _BOOLEAN:
            value = _tlv(der, value[2], extension[2])
        if value is None or value[0] != _OCTET_STRING:
            continue
        if which == _BASIC_CONSTRAINTS and not seen_ca:
            seen_ca, ca = True, _basic_constraints_ca(der, value)
        elif which == _SUBJECT_ALT_NAME and not seen_alt:
            seen_alt, alt = True, _alt_names(der, value)
    return ca, alt


def _common_names(der: bytes, name: tuple[int, int, int]) -> tuple[str, ...]:
    """Every commonName in a Name, each cut at `_MAX_LABEL_BYTES` bytes."""
    out: list[str] = []
    pos, end = name[1], name[2]
    while pos < end:
        rdn = _tlv(der, pos, end)
        if rdn is None or rdn[0] != _SET:
            break
        pos = rdn[2]
        inner = rdn[1]
        while inner < rdn[2]:
            pair = _tlv(der, inner, rdn[2])
            if pair is None or pair[0] != _SEQUENCE:
                break
            inner = pair[2]
            oid = _first(der, pair[1], pair[2], _OID)
            value = _tlv(der, oid[2], pair[2]) if oid else None
            if oid is not None and value is not None and der[oid[1]:oid[2]] == _COMMON_NAME:
                codec = _STRING_CODECS.get(value[0], "latin-1")
                out.append(der[value[1]:min(value[2], value[1] + _MAX_LABEL_BYTES)].decode(codec, errors="replace"))
    return tuple(out)


def _is_loopback_name(text: str) -> bool:
    host = text.strip().lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _serial(content: bytes) -> str | None:
    """A serial number's INTEGER content octets as uppercase hex of its
    magnitude (the DER sign octet dropped), as `openssl x509 -serial` prints it.

    RFC 5280 allows 20 octets; one past `_MAX_SERIAL_BYTES` is not rendered.
    """
    if not content or len(content) > _MAX_SERIAL_BYTES:
        return None
    value = int.from_bytes(content, "big", signed=True)
    digits = f"{abs(value):X}"
    digits = "0" * (len(digits) % 2) + digits
    return f"-{digits}" if value < 0 else digits


def parse_certificate(der: bytes) -> Certificate | None:
    """The fields this module reads from one DER certificate, or None when it is
    not one (see the module docstring for what ends a read)."""
    outer = _first(der, 0, len(der), _SEQUENCE)
    tbs = _first(der, outer[1], outer[2], _SEQUENCE) if outer else None
    if tbs is None:
        return None
    fields: list[tuple[int, int, int]] = []
    pos = tbs[1]
    extensions = None
    while pos < tbs[2]:
        element = _tlv(der, pos, tbs[2])
        if element is None:
            return None
        pos = element[2]
        if element[0] == _EXTENSIONS:
            extensions = element
            break
        if element[0] != _VERSION and len(fields) < 6:
            fields.append(element)
    if len(fields) < 6:
        return None
    serial, signature, issuer, validity, subject, spki = fields
    if (serial[0], signature[0], issuer[0], validity[0], subject[0], spki[0]) != (
        _INTEGER, _SEQUENCE, _SEQUENCE, _SEQUENCE, _SEQUENCE, _SEQUENCE,
    ):
        return None
    key_oid, curve_oid, rsa_bits = _public_key(der, spki)
    dates = _children(der, validity[1], validity[2]) or []
    times = [_time(der, d) for d in dates[:2]] if len(dates) == 2 else [None, None]
    ca, alt_names = _extensions(der, extensions) if extensions else (None, None)
    names = _common_names(der, subject) + (alt_names or ())
    return Certificate(
        key_oid=key_oid,
        curve_oid=curve_oid,
        rsa_bits=rsa_bits,
        ca=ca,
        subject=_name(der, subject),
        issuer=_name(der, issuer),
        not_before=times[0],
        not_after=times[1],
        fingerprint=hashlib.sha256(der[:outer[2]]).hexdigest() if outer else "",
        serial=_serial(der[serial[1]:serial[2]]),
        self_issued=der[subject[1]:subject[2]] == der[issuer[1]:issuer[2]],
        loopback_only=bool(names) and all(_is_loopback_name(n) for n in names),
    )


# ------------------------------------------------------------------ the files

def _candidate_files(project_root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for name in sorted(filenames):
            if os.path.splitext(name)[1].lower() in _SUFFIXES:
                found.append(Path(dirpath) / name)
    return found


def _pem_blocks(text: str) -> list[tuple[int, bytes]]:
    """``(offset of the BEGIN line, DER)`` for each certificate block that is
    base64 between a CERTIFICATE header and its own END line.

    The END line is looked up once and reused until a header lies past it, so a
    file of headers with no END costs one pass, as in secret_exposure.
    """
    blocks: list[tuple[int, bytes]] = []
    end_at = -1
    for header in _BEGIN.finditer(text):
        if end_at < header.end():
            end_at = text.find("-----END ", header.end())
            if end_at < 0:
                break
        if not text.startswith(f"-----END {header.group(1)}-----", end_at):
            continue
        body = "".join(text[header.end():end_at].split())
        try:
            blocks.append((header.start(), base64.b64decode(body, validate=True)))
        except (binascii.Error, ValueError):
            continue
    return blocks


def _seen(project_root: Path) -> tuple[list[_Seen], set[str]]:
    """Every certificate the module reads, and the files it read: what ``scan``
    and ``crypto_assets`` both start from."""
    seen: list[_Seen] = []
    files: set[str] = set()
    for path in _candidate_files(project_root):
        suffix = path.suffix.lower()
        try:
            data = read_bytes_capped(path, _MAX_FILE_BYTES)
        except (FileNotRead, OSError):
            continue
        rel = relative_posix(path, project_root)
        files.add(rel)
        extension = suffix.lstrip(".")
        if b"-----BEGIN " in data and suffix in _PEM_SUFFIXES:
            text = data.decode("latin-1")
            # Every name read for PEM is one AAK-SECRET-005 reports a bare
            # private-key header in (`written_out=False`), so this stands down
            # exactly where that rule reports the file.
            holds_key = b"PRIVATE KEY" in data and bool(_private_key_offsets(text, written_out=False))
            parsed = [(offset, cert) for offset, der in _pem_blocks(text) if (cert := parse_certificate(der))]
            store = len(parsed) >= TRUST_STORE_MIN_CERTIFICATES
            for offset, cert in parsed:
                seen.append(_Seen(rel, line_at(text, offset), cert, "PEM", extension, holds_key,
                                  in_trust_store=store and cert.self_issued, not_deployed=_not_deployed(rel)))
        elif b"-----BEGIN " not in data and suffix in _DER_SUFFIXES:
            cert = parse_certificate(data)
            if cert is not None:
                seen.append(_Seen(rel, None, cert, "DER", extension, False, not_deployed=_not_deployed(rel)))
    return _mark_split_trust_stores(seen), files


def _mark_split_trust_stores(seen: list[_Seen]) -> list[_Seen]:
    """A directory holding `TRUST_STORE_MIN_CERTIFICATES` or more self-issued
    certificates across its files is a trust store split one root per file (a
    Matter PAA directory, a `certs/` copy of a system store): mark its self-issued
    certificates as trust-store roots. One count per directory, then one pass."""
    roots = Counter(posixpath.dirname(item.path) for item in seen if item.certificate.self_issued)
    return [
        replace(item, in_trust_store=True)
        if item.certificate.self_issued and roots[posixpath.dirname(item.path)] >= TRUST_STORE_MIN_CERTIFICATES
        else item
        for item in seen
    ]


def _not_deployed(rel: str) -> bool:
    """A certificate under a directory the LOW code rules treat as not deployed
    (`tests`, `fixtures`, `examples`, `samples`, `demos` and their singulars, as
    AAK-LLM-NO-MAX-TOKENS-001 skips them), or a path `_http_routes.TEST_FILE_RE`
    reads as a test path (`testdata/`, `e2e/`, `__tests__/`, a mock or fake path)."""
    return any(part in _NOT_DEPLOYED for part in rel.split("/")[:-1]) or bool(TEST_FILE_RE.search(rel))


@lru_cache(maxsize=1)
def public_roots() -> frozenset[str]:
    """The SHA-256 fingerprints in `data/public_roots_p256.json`: Mozilla's
    roots on P-256 or a smaller curve, from the certifi versions it names."""
    data = loads_json(_PUBLIC_ROOTS_PATH.read_text(encoding="utf-8"), _PUBLIC_ROOTS_PATH)
    return frozenset(str(entry["sha256"]).lower() for entry in data.get("roots", ()))


def _reported(item: _Seen) -> bool:
    cert = item.certificate
    algorithm = cert.algorithm
    return (
        cert.ca is True
        and not (cert.self_issued and cert.loopback_only)
        and not item.in_trust_store
        and not item.not_deployed
        and cert.fingerprint not in public_roots()
        and not item.holds_private_key
        and cert.key_oid == vocab.OID_EC_PUBLIC_KEY
        and algorithm is not None
        and algorithm.curve in REPORTED_CURVES
    )


def _evidence(cert: Certificate) -> str:
    algorithm = cert.algorithm
    curve = _CURVE_SPELLING[algorithm.curve] if algorithm and algorithm.curve else "?"
    subject = cert.subject or "(empty subject)"
    if len(subject) > _EVIDENCE_NAME_CHARS:
        subject = subject[:_EVIDENCE_NAME_CHARS] + "..."
    until = f", valid until {cert.not_after}" if cert.not_after else ""
    return f"CA certificate (basicConstraints cA TRUE) with an ECDSA key on {curve}: subject {subject}{until}"


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """AAK-PQC-CERT-001 over the certificate files in the project.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        The findings, and the certificate files read, relative to the root.
    """
    seen, files = _seen(project_root)
    findings = [
        make_finding(RULE_ID, item.path, _evidence(item.certificate), item.line)
        for item in seen
        if _reported(item)
    ]
    return findings, files


def crypto_assets(project_root: Path) -> list[vocab.CryptoAsset]:
    """One ``certificate`` asset per certificate read, its ``algorithm`` the
    subject public key's (None when this module cannot name it, the OID then in
    ``aak:publicKeyAlgorithmOid``). Property names that CycloneDX 1.7's
    ``certificateProperties`` defines are spelled as it spells them."""
    assets: list[vocab.CryptoAsset] = []
    for item in _seen(project_root)[0]:
        cert = item.certificate
        properties: list[tuple[str, str]] = [
            ("certificateFormat", "X.509"),
            ("certificateFileExtension", item.extension),
            ("subjectName", cert.subject),
            ("issuerName", cert.issuer),
            ("aak:encoding", item.file_format),
            ("aak:ca", "unset" if cert.ca is None else str(cert.ca).lower()),
            ("aak:selfIssued", str(cert.self_issued).lower()),
            ("aak:loopbackOnly", str(cert.loopback_only).lower()),
            ("aak:trustStoreRoot", str(item.in_trust_store).lower()),
            ("aak:publicRoot", str(cert.fingerprint in public_roots()).lower()),
            ("aak:notDeployedPath", str(item.not_deployed).lower()),
            ("aak:sha256Fingerprint", cert.fingerprint),
        ]
        if cert.not_before:
            properties.append(("notValidBefore", cert.not_before))
        if cert.not_after:
            properties.append(("notValidAfter", cert.not_after))
        if cert.serial:
            properties.append(("serialNumber", cert.serial))
        if cert.key_oid:
            properties.append(("aak:publicKeyAlgorithmOid", cert.key_oid))
        if cert.curve_oid:
            properties.append(("aak:ellipticCurveOid", cert.curve_oid))
        if cert.rsa_bits:
            properties.append(("aak:rsaModulusBits", str(cert.rsa_bits)))
        assets.append(vocab.CryptoAsset(
            asset_type="certificate",
            name=cert.common_name or cert.subject or "X.509 certificate",
            path=item.path,
            line=item.line,
            source=_SOURCE,
            algorithm=cert.algorithm,
            properties=tuple(sorted(properties)),
        ))
    return sorted(assets, key=lambda a: (a.path, a.line or 0, a.name))

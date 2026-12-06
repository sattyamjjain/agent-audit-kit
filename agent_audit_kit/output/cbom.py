"""CycloneDX 1.7 cryptographic bill of materials (`aak sbom --format cbom`).

The CBOM lists what AAK's static readers saw: every module in
`CRYPTO_ASSET_SOURCES` that exports `crypto_assets(project_root)` hands over
`CryptoAsset`s (`scanners/_crypto_assets.py`) built from the same parse its
rules use, so a finding and the CBOM entry for one line never disagree, and
`scanners/_crypto_inventory.py` adds what no rule reads (JWT algorithm
literals, key generation calls, JWK Sets, OAuth and OpenID metadata, PEM
labels). Nothing here judges an asset: no finding, no score, no "vulnerable"
flag. `nistQuantumSecurityLevel` is the NIST category the vocabulary assigns
(0 for an algorithm Shor's algorithm breaks), and it is left out where it does
not apply, as for HMAC.

The document:

* `specVersion` 1.7 with `$schema`, and only 1.7: the document uses fields
  1.6 lacks (`relatedCryptographicAssets`, the `cryptography-defs` registry),
  so `aak sbom --spec-version`, which takes `cyclonedx` and `aibom` back to
  1.6 or 1.5, refuses any other version for the CBOM. The `$schema` URL and
  the tool entry come from `output/sbom.py`, so the SBOM and AI-BOM at 1.6
  and 1.7 name the tool as the CBOM does.
* One `cryptographic-asset` component per distinct algorithm (assetType,
  name, family, parameter set, curve) and per distinct protocol setting; one
  per certificate however many files hold it, matched on issuer and serial
  number and also on subject, validity and key, since test CAs reuse serials;
  one per place for a certificate with no issuer or serial and for key
  material, since two a reader cannot tell apart are not one.
  `evidence.occurrences` lists every location and line, sorted. Its
  `additionalContext` names the reader that saw it and what was said there
  alone: an algorithm's unmapped properties (a note about one Agent Card is
  not true of every place the algorithm appears), and a certificate's fields
  where its copies differ (`certificateFileExtension` of a `.pem` and a
  `.der`).
* A certificate, protocol or key that names an algorithm links to that
  algorithm's own component through `relatedCryptographicAssets`.
* `metadata` names agent-audit-kit and its version as the tool, the project
  directory as the component, `lifecycles` `pre-build` (source files, not a
  build), and properties: the scope note below, each reader that ran, each
  file a reader refused, and each reader that failed. `compositions` says the
  completeness is `unknown`.
* No wall clock: `metadata.timestamp` appears only when `SOURCE_DATE_EPOCH`
  is set (reproducible-builds.org), and `serialNumber` is a uuid5 over the
  project name and the sorted bom-refs with their occurrences, so the same
  tree gives the same bytes and a changed one a new serial.

Never emitted: key bytes. A reader passes no key material, and this module
drops, whoever passed it, a `value` property of key material, any string
holding PEM armor or a 64-character base64 run (one with upper and lower case
letters and a digit, which hex never has), and masks what
`redaction.redact_evidence` masks in evidence.

The property names this module maps into CycloneDX fields (anything else
becomes a component property: a name that already has a namespace, `aak:ca`
or `cdx:x`, as it is, a bare one as `aak:<name>`):

* `cryptoFunction` (CycloneDX's enum) to `algorithmProperties.cryptoFunctions`;
  `symbol` to `occurrences[].symbol`;
* protocols: `protocolType`, `protocolVersion`, `tlsGroup` (in order) and
  `cipherSuite` to `protocolProperties`;
* certificates: `serialNumber`, `subjectName`, `issuerName`,
  `certificateFormat`, `certificateFileExtension`, and `notValidBefore` /
  `notValidAfter` (RFC 3339) to `certificateProperties`;
* key material: `materialType`, `format` and `size` to
  `relatedCryptoMaterialProperties`.

An `algorithm` asset with no `algorithm` whose name is a TLS group the
vocabulary knows is resolved through `tls_group()`: one curve becomes that
curve's algorithm, and a hybrid stays one component named for the group, with
primitive `combiner` and the quantum level of its ML-KEM part. A hybrid is
never split into its classical and ML-KEM halves.

Refs: CycloneDX 1.7 (ECMA-424 2nd ed.), `bom-1.7.schema.json` and
`cryptography-defs.schema.json` as vendored under `tests/fixtures/cyclonedx/`.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple, Sequence

from agent_audit_kit.output.sbom import schema_url, tool_component
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.scanners._crypto_assets import COMBINER, Algorithm, CryptoAsset, tls_group
from agent_audit_kit.scanners._helpers import collecting_refusals

SPEC_VERSION = "1.7"
SCHEMA_URL = schema_url(SPEC_VERSION)

#: The modules whose `crypto_assets(project_root)` feed the CBOM. A module that
#: does not exist, or has no `crypto_assets`, is skipped; one that fails to
#: import or raises is named in the metadata and makes the CBOM incomplete.
CRYPTO_ASSET_SOURCES: tuple[str, ...] = (
    "agent_audit_kit.scanners.pq_kex",
    "agent_audit_kit.scanners.pq_server_config",
    "agent_audit_kit.scanners.pq_runtime",
    "agent_audit_kit.scanners.pq_certs",
    "agent_audit_kit.scanners.a2a_protocol",
    "agent_audit_kit.scanners._crypto_inventory",
)

SCOPE_NOTE = (
    "Lists the cryptographic assets agent-audit-kit's static readers saw in this project's own files: "
    "algorithm names and parameters written in code and configuration, protocol settings, and certificate "
    "and key files by path and PEM label. It is not a complete inventory: it does not see what dependencies, "
    "binaries or a runtime do on their own, or anything its readers do not cover. It does not say whether an "
    "asset is used at run time, and it makes no judgment of security, readiness, or conformance to any "
    "minimum-elements list. No key material is read into it."
)

_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/sattyamjjain/agent-audit-kit/cbom")

_ASSET_TYPES = ("algorithm", "certificate", "protocol", "related-crypto-material")
_CRYPTO_FUNCTIONS = frozenset({
    "generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify",
    "encapsulate", "decapsulate", "other", "unknown",
})
_PROTOCOL_TYPES = frozenset({
    "tls", "ssh", "ipsec", "ike", "sstp", "wpa", "dtls", "quic", "eap-aka", "eap-aka-prime", "prins", "5g-aka",
})
_MATERIAL_TYPES = frozenset({
    "private-key", "public-key", "secret-key", "key", "ciphertext", "signature", "digest",
    "initialization-vector", "nonce", "seed", "salt", "shared-secret", "tag", "additional-data", "password",
    "credential", "token", "other", "unknown",
})
_CERT_TEXT = ("serialNumber", "subjectName", "issuerName", "notValidBefore", "notValidAfter",
              "certificateFormat", "certificateFileExtension")
_CERT_DATES = frozenset({"notValidBefore", "notValidAfter"})
_PROTOCOL_KEYS = frozenset({"protocolType", "protocolVersion", "tlsGroup", "cipherSuite"})
_MATERIAL_KEYS = frozenset({"materialType", "format", "size"})
_DATE_TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})")
_PEM_ARMOR_RE = re.compile(r"-----(?:BEGIN|END)\b|PRIVATE KEY-----")
_BASE64_RUN_RE = re.compile(r"[A-Za-z0-9+/=_-]{64,}")
_UPPER_RE = re.compile(r"[A-Z]")
_LOWER_RE = re.compile(r"[a-z]")
_DIGIT_RE = re.compile(r"[0-9]")
_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")
_EPOCH_RE = re.compile(r"\d{1,12}")


class Collected(NamedTuple):
    """What the sources handed over, and what they could not.

    Attributes:
        assets: Every asset, as the sources returned them.
        readers: The short name of each source whose `crypto_assets` ran.
        not_read: `(path, reason)` for each file a reader refused.
        failed: `(source, error type)` for each source that failed.
    """

    assets: tuple[CryptoAsset, ...]
    readers: tuple[str, ...]
    not_read: tuple[tuple[str, str], ...]
    failed: tuple[tuple[str, str], ...]


class Cbom(NamedTuple):
    """A rendered CBOM and what kept it from covering every reader and file."""

    text: str
    not_read: tuple[tuple[str, str], ...]
    failed: tuple[tuple[str, str], ...]

    @property
    def incomplete(self) -> bool:
        return bool(self.not_read or self.failed)


def _short(module: str) -> str:
    return module.rsplit(".", 1)[-1]


def _relative(path: str, project_root: Path) -> str:
    try:
        return Path(path).relative_to(project_root).as_posix()
    except ValueError:
        return Path(path).as_posix()


def collect(project_root: Path, sources: Sequence[str] = CRYPTO_ASSET_SOURCES) -> Collected:
    """Call each source's `crypto_assets(project_root)`.

    A source that is not there (the module, or its `crypto_assets`) is
    skipped. One that fails to import, or raises, is recorded by its error's
    type, never its message, which could quote a file.
    """
    assets: list[CryptoAsset] = []
    readers: list[str] = []
    failed: list[tuple[str, str]] = []
    with collecting_refusals() as refused:
        for name in sources:
            try:
                module = importlib.import_module(name)
            except ModuleNotFoundError as exc:
                if exc.name != name:
                    failed.append((_short(name), type(exc).__name__))
                continue
            except Exception as exc:  # noqa: BLE001 -- a source that breaks is reported, never dropped
                failed.append((_short(name), type(exc).__name__))
                continue
            reader = getattr(module, "crypto_assets", None)
            if not callable(reader):
                continue
            try:
                got = list(reader(project_root))
            except Exception as exc:  # noqa: BLE001 -- as above
                failed.append((_short(name), type(exc).__name__))
                continue
            readers.append(_short(name))
            assets.extend(a for a in got if isinstance(a, CryptoAsset))
    not_read = sorted((_relative(path, project_root), reason) for path, reason in refused.items())
    return Collected(tuple(assets), tuple(readers), tuple(not_read), tuple(sorted(failed)))


# --------------------------------------------------------------- sanitizing

def _holds_key_material(value: str) -> bool:
    """PEM armor, or a run of 64 base64 characters mixing upper case, lower
    case and digits, as base64 of key bytes does: hex (a certificate serial,
    a fingerprint) and lower-case names never mix both cases."""
    if _PEM_ARMOR_RE.search(value):
        return True
    return any(_UPPER_RE.search(run) and _LOWER_RE.search(run) and _DIGIT_RE.search(run)
               for run in _BASE64_RUN_RE.findall(value))


def _property_name(name: str) -> str:
    """A component property's name: `aak:ca` and any other namespaced name as
    it is (never `aak:aak:ca`), a bare one under `aak:`."""
    return name if ":" in name else f"aak:{name}"


def _clean(value: str) -> str | None:
    """`value` as it may appear in the CBOM, or None when it must not."""
    if _holds_key_material(value):
        return None
    return redact_evidence(value)


# ------------------------------------------------------------- the assembly

def _resolved(asset: CryptoAsset) -> Algorithm | None:
    """The asset's algorithm, or the TLS group its name spells (see the module docstring)."""
    if asset.algorithm is not None or asset.asset_type != "algorithm":
        return asset.algorithm
    group = tls_group(asset.name)
    if group is None:
        return None
    if len(group.components) == 1 and not group.obsolete:
        return group.components[0]
    levels = [c.nist_quantum_level for c in group.components if c.family == "ML-KEM"]
    level = max((lv for lv in levels if lv is not None), default=None)
    return Algorithm(group.name, "", COMBINER, nist_quantum_level=level)


def _algorithm_key(alg: Algorithm) -> tuple[Any, ...]:
    return ("algorithm", alg.name, alg.family, alg.parameter_set, alg.curve, alg.primitive, alg.nist_quantum_level)


def _algorithm_properties(alg: Algorithm) -> dict[str, Any]:
    props: dict[str, Any] = {}
    if alg.primitive:
        props["primitive"] = alg.primitive
    if alg.family:
        props["algorithmFamily"] = alg.family
    if alg.parameter_set:
        props["parameterSetIdentifier"] = alg.parameter_set
    if alg.curve:
        props["ellipticCurve"] = alg.curve
    if alg.nist_quantum_level is not None:
        props["nistQuantumSecurityLevel"] = alg.nist_quantum_level
    return props


@dataclass
class _Occurrence:
    """One place a component was seen, and what was said of it there."""

    symbols: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    context: set[tuple[str, str]] = field(default_factory=set)
    typed: set[tuple[str, Any]] = field(default_factory=set)


@dataclass
class _Entry:
    """One component as it is assembled.

    `typed` and `extra` are the component's own fields and properties, for a
    protocol or key material, which are keyed by all they say. An algorithm's
    unmapped properties, and a certificate's fields and properties, are kept
    per occurrence: an algorithm merges places that say different things
    about it (one Agent Card's dual-signature note is not true of a JWK Set),
    and one certificate committed twice (`.pem` and `.der`) differs in its
    file extension.
    """

    asset_type: str
    name: str
    ref: str
    algorithm: Algorithm | None = None
    typed: dict[str, Any] = field(default_factory=dict)
    extra: set[tuple[str, str]] = field(default_factory=set)
    functions: set[str] = field(default_factory=set)
    related: set[str] = field(default_factory=set)
    occurrences: dict[tuple[str, int | None], _Occurrence] = field(default_factory=dict)

    def seen(self, asset: CryptoAsset, symbols: list[str], context: set[tuple[str, str]] | None = None,
             typed: dict[str, Any] | None = None) -> None:
        here = self.occurrences.setdefault((asset.path, asset.line), _Occurrence())
        here.symbols.update(symbols)
        here.sources.add(asset.source)
        here.context.update(context or ())
        here.typed.update((typed or {}).items())


@dataclass
class _Split:
    """An asset's properties, sorted into what CycloneDX fields they fill."""

    functions: list[str] = field(default_factory=list)
    symbols: list[str] = field(default_factory=list)
    typed: dict[str, Any] = field(default_factory=dict)
    groups: list[str] = field(default_factory=list)
    suites: list[str] = field(default_factory=list)
    extra: set[tuple[str, str]] = field(default_factory=set)


def _typed(asset_type: str, name: str, value: str, split: _Split) -> bool:
    """File one property under its CycloneDX field; False when it has none."""
    if asset_type == "protocol" and name in _PROTOCOL_KEYS:
        if name == "tlsGroup":
            if value not in split.groups:
                split.groups.append(value)
        elif name == "cipherSuite":
            if value not in split.suites:
                split.suites.append(value)
        elif name == "protocolType" and value.lower() in _PROTOCOL_TYPES:
            split.typed["type"] = value.lower()
        elif name == "protocolVersion":
            split.typed["version"] = value
        else:
            return False
        return True
    if asset_type == "certificate" and name in _CERT_TEXT:
        if name in _CERT_DATES and not _DATE_TIME_RE.fullmatch(value):
            return False
        split.typed[name] = value
        return True
    if asset_type == "related-crypto-material" and name in _MATERIAL_KEYS:
        if name == "materialType":
            if value not in _MATERIAL_TYPES:
                return False
            split.typed["type"] = value
        elif name == "size":
            if not value.isdigit() or len(value) > 6:
                return False
            split.typed["size"] = int(value)
        else:
            split.typed[name] = value
        return True
    return False


def _split(asset: CryptoAsset) -> _Split:
    split = _Split()
    for raw_name, raw_value in asset.properties:
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            continue
        if asset.asset_type == "related-crypto-material" and raw_name.rsplit(":", 1)[-1].lower() == "value":
            continue  # CycloneDX's relatedCryptoMaterialProperties.value is the key itself
        value = _clean(raw_value)
        if value is None or _holds_key_material(raw_name):
            continue
        if raw_name == "cryptoFunction":
            if value in _CRYPTO_FUNCTIONS and value not in split.functions:
                split.functions.append(value)
                continue
        elif raw_name == "symbol":
            split.symbols.append(value)
            continue
        elif _typed(asset.asset_type, raw_name, value, split):
            continue
        split.extra.add((_property_name(raw_name), value))
    if asset.asset_type == "protocol" and "type" not in split.typed and asset.name.lower() in _PROTOCOL_TYPES:
        split.typed["type"] = asset.name.lower()
    return split


def _ref(asset_type: str, name: str, key: tuple[Any, ...]) -> str:
    digest = hashlib.sha256(repr(key).encode("utf-8")).hexdigest()[:12]
    slug = _SLUG_RE.sub("-", name).strip("-")[:60] or "asset"
    return f"{asset_type}:{slug}:{digest}"


class _Assembly:
    def __init__(self) -> None:
        self.entries: dict[tuple[Any, ...], _Entry] = {}

    def _entry(self, key: tuple[Any, ...], asset_type: str, name: str) -> _Entry:
        entry = self.entries.get(key)
        if entry is None:
            entry = self.entries[key] = _Entry(asset_type, name, _ref(asset_type, name, key))
        return entry

    def _algorithm(self, alg: Algorithm, asset: CryptoAsset, split: _Split) -> _Entry:
        entry = self._entry(_algorithm_key(alg), "algorithm", alg.name)
        entry.algorithm = alg
        entry.functions.update(split.functions)
        entry.seen(asset, split.symbols)
        return entry

    def add(self, asset: CryptoAsset) -> None:
        if asset.asset_type not in _ASSET_TYPES or not asset.name or _holds_key_material(asset.name):
            return
        split = _split(asset)
        alg = _resolved(asset)
        if asset.asset_type == "algorithm":
            if alg is None:
                entry = self._entry(("algorithm", asset.name, None), "algorithm", asset.name)
                entry.functions.update(split.functions)
            else:
                entry = self._algorithm(alg, asset, split)
            entry.seen(asset, split.symbols, split.extra)
            return
        linked = self._algorithm(alg, asset, _Split(split.functions, split.symbols)) if alg is not None else None
        if asset.asset_type == "certificate":
            entry = self._certificate(asset, alg, split)
        else:
            entry = self._keyed(asset, split, alg)
            entry.seen(asset, split.symbols)
        if linked is not None:
            entry.related.add(linked.ref)

    def _certificate(self, asset: CryptoAsset, alg: Algorithm | None, split: _Split) -> _Entry:
        """One certificate per issuer and serial number, however many files hold
        it; one per place when either is missing, since two certificates a
        reader cannot tell apart are not one.

        RFC 5280 makes a serial unique per issuer, but test CAs and hand-built
        fixtures reuse one: tests/test_pq_certs.py's DER builder gives every
        certificate the same issuer and serial, and keying on those two alone
        merged 18 certificates with different subjects and keys into one. The
        key therefore also holds the subject, the validity dates and the
        subject key's algorithm, on which two copies of one certificate always
        agree.
        """
        typed = split.typed
        issuer, serial = typed.get("issuerName"), typed.get("serialNumber")
        key: tuple[Any, ...] = (
            "certificate", issuer, serial, typed.get("subjectName"), typed.get("notValidBefore"),
            typed.get("notValidAfter"), _algorithm_key(alg) if alg else None,
        ) if issuer and serial else ("certificate", asset.name, asset.path, asset.line)
        entry = self._entry(key, "certificate", asset.name)
        entry.seen(asset, split.symbols, split.extra, split.typed)
        return entry

    def _keyed(self, asset: CryptoAsset, split: _Split, alg: Algorithm | None) -> _Entry:
        """A protocol setting, or key material (one per place), keyed by all it says."""
        key: tuple[Any, ...] = (
            asset.asset_type, asset.name, tuple(sorted(split.typed.items())), tuple(split.groups),
            tuple(split.suites), tuple(sorted(split.extra)), _algorithm_key(alg) if alg else None,
        )
        if asset.asset_type == "related-crypto-material":
            key += (asset.path, asset.line)
        entry = self._entry(key, asset.asset_type, asset.name)
        entry.typed = dict(split.typed)
        entry.extra = set(split.extra)
        if split.groups or split.suites:
            entry.typed["cipherSuites"] = [{"name": s} for s in split.suites] + (
                [{"tlsGroups": list(split.groups)}] if split.groups else [])
        return entry


def _common(entry: _Entry) -> tuple[set[tuple[str, Any]], set[tuple[str, str]]]:
    """A certificate's fields and properties every occurrence agrees on."""
    occurrences = list(entry.occurrences.values())
    typed = set.intersection(*(o.typed for o in occurrences)) if occurrences else set()
    context = set.intersection(*(o.context for o in occurrences)) if occurrences else set()
    return typed, context


def _occurrences(entry: _Entry) -> list[dict[str, Any]]:
    common_typed, common_context = _common(entry) if entry.asset_type == "certificate" else (set(), set())
    out: list[dict[str, Any]] = []
    for (path, line), here in sorted(
        entry.occurrences.items(), key=lambda item: (item[0][0], -1 if item[0][1] is None else item[0][1])
    ):
        occurrence: dict[str, Any] = {"location": path}
        if line is not None:
            occurrence["line"] = line
        if here.symbols:
            occurrence["symbol"] = "; ".join(sorted(here.symbols))
        said = sorted((here.typed - common_typed) | (here.context - common_context), key=lambda kv: (kv[0], str(kv[1])))
        occurrence["additionalContext"] = "; ".join(
            ["read by " + ", ".join(sorted(here.sources)), *(f"{name}: {value}" for name, value in said)])
        out.append(occurrence)
    return out


_CERT_ORDER = {name: i for i, name in enumerate(_CERT_TEXT)}
_MATERIAL_ORDER = {"type": 0, "size": 1, "format": 2}


def _crypto_properties(entry: _Entry) -> dict[str, Any]:
    crypto: dict[str, Any] = {"assetType": entry.asset_type}
    related = [{"type": "algorithm", "ref": ref} for ref in sorted(entry.related)]
    if entry.asset_type == "algorithm":
        props = _algorithm_properties(entry.algorithm) if entry.algorithm else {}
        if entry.functions:
            props["cryptoFunctions"] = sorted(entry.functions)
        if props:
            crypto["algorithmProperties"] = props
    elif entry.asset_type == "protocol":
        props = {k: entry.typed[k] for k in ("type", "version", "cipherSuites") if k in entry.typed}
        if related:
            props["relatedCryptographicAssets"] = related
        if props:
            crypto["protocolProperties"] = props
    elif entry.asset_type == "certificate":
        props = dict(sorted(_common(entry)[0], key=lambda kv: _CERT_ORDER.get(kv[0], 99)))
        if related:
            props["relatedCryptographicAssets"] = related
        if props:
            crypto["certificateProperties"] = props
    else:
        props = dict(sorted(entry.typed.items(), key=lambda kv: _MATERIAL_ORDER.get(kv[0], 99)))
        if related:
            props["relatedCryptographicAssets"] = related
        if props:
            crypto["relatedCryptoMaterialProperties"] = props
    return crypto


def _component(entry: _Entry) -> dict[str, Any]:
    component: dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": entry.ref,
        "name": entry.name,
        "cryptoProperties": _crypto_properties(entry),
        "evidence": {"occurrences": _occurrences(entry)},
    }
    extra = _common(entry)[1] if entry.asset_type == "certificate" else entry.extra
    if extra:
        component["properties"] = [{"name": n, "value": v} for n, v in sorted(extra)]
    return component


def _deferred(assets: Sequence[CryptoAsset]) -> list[CryptoAsset]:
    """Drop a PEM-label certificate the inventory saw in a file where another
    reader saw a certificate too: that reader parsed it, the label read did not."""
    parsed = {a.path for a in assets if a.asset_type == "certificate" and a.source != "_crypto_inventory"}
    return [a for a in assets if not (a.asset_type == "certificate" and a.source == "_crypto_inventory"
                                      and a.path in parsed)]


def components(assets: Sequence[CryptoAsset]) -> list[dict[str, Any]]:
    """The CycloneDX components for `assets`, sorted by asset type, name and bom-ref."""
    assembly = _Assembly()
    ordered = sorted(_deferred(assets), key=lambda a: (
        a.path, a.line or 0, a.name, a.asset_type, a.source, repr((a.algorithm, a.properties))))
    for asset in ordered:
        assembly.add(asset)
    entries = sorted(assembly.entries.values(), key=lambda e: (_ASSET_TYPES.index(e.asset_type), e.name, e.ref))
    return [_component(e) for e in entries]


# ----------------------------------------------------------------- document

def source_date(value: str | None) -> str | None:
    """`SOURCE_DATE_EPOCH` as an RFC 3339 UTC time, None when unset.

    A malformed value raises ValueError, as reproducible-builds.org asks:
    a build that cannot honour it should stop, not stamp the wall clock.
    """
    if value is None:
        return None
    if not _EPOCH_RE.fullmatch(value.strip()):
        raise ValueError(f"SOURCE_DATE_EPOCH must be a whole number of seconds, not {value!r}")
    try:
        return datetime.fromtimestamp(int(value.strip()), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"SOURCE_DATE_EPOCH is out of range: {value!r}") from exc


def serial_number(project_name: str, comps: Sequence[dict[str, Any]]) -> str:
    """A uuid5 over the project name and the sorted bom-refs with their occurrences."""
    canonical = json.dumps(
        [project_name, sorted([c["bom-ref"], c["evidence"]["occurrences"]] for c in comps)],
        sort_keys=True, separators=(",", ":"),
    )
    return f"urn:uuid:{uuid.uuid5(_NAMESPACE, canonical)}"


def build_cbom(project_root: Path, collected: Collected, timestamp: str | None = None) -> dict[str, Any]:
    """The CBOM document for what `collect` returned."""
    comps = components(collected.assets)
    project_name = project_root.name or "project"
    properties = [{"name": "aak:cbom:scope", "value": SCOPE_NOTE}]
    properties += [{"name": "aak:cbom:reader", "value": r} for r in sorted(collected.readers)]
    properties += [{"name": "aak:cbom:not-read", "value": f"{p}: {reason}"} for p, reason in collected.not_read]
    properties += [{"name": "aak:cbom:reader-failed", "value": f"{s}: {err}"} for s, err in collected.failed]
    metadata: dict[str, Any] = {}
    if timestamp is not None:
        metadata["timestamp"] = timestamp
    metadata["lifecycles"] = [{"phase": "pre-build"}]
    metadata["tools"] = {"components": [tool_component()]}
    metadata["component"] = {"type": "application", "bom-ref": "project", "name": project_name}
    metadata["properties"] = properties
    return {
        "$schema": SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial_number(project_name, comps),
        "version": 1,
        "metadata": metadata,
        "components": comps,
        "compositions": [{"aggregate": "unknown", "assemblies": ["project"]}],
    }


def emit_cbom(project_root: Path, sources: Sequence[str] = CRYPTO_ASSET_SOURCES) -> Cbom:
    """Collect, assemble and render the CBOM for `project_root`.

    Raises:
        ValueError: `SOURCE_DATE_EPOCH` is set but is not a whole number of seconds.
    """
    timestamp = source_date(os.environ.get("SOURCE_DATE_EPOCH"))
    collected = collect(project_root, sources)
    doc = build_cbom(project_root, collected, timestamp)
    return Cbom(json.dumps(doc, indent=2), collected.not_read, collected.failed)


__all__ = [
    "CRYPTO_ASSET_SOURCES",
    "Cbom",
    "Collected",
    "SCOPE_NOTE",
    "SPEC_VERSION",
    "build_cbom",
    "collect",
    "components",
    "emit_cbom",
    "serial_number",
    "source_date",
]

"""Rule-bundle packaging and verification.

Sigstore signs release artifacts in CI (see .github/workflows/release.yml).
This module:
- builds a reproducible JSON bundle of the rule catalog
  (`agent-audit-kit export-rules --out rules.json`)
- computes a SHA-256 digest the user can independently verify
- verifies a file a release signed against the Sigstore bundle published
  beside it, and that the signer is this repository's release workflow, when
  sigstore is installed (`pip install "agent-audit-kit[verify]"`;
  `agent-audit-kit verify-bundle`)

The scanner still runs without these deps; signing is opt-in for
compliance workflows.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from agent_audit_kit._output_file import write_output
from agent_audit_kit.rules.builtin import RULES

# Who signs a release: release.yml, keyless, on a `v*` tag push. The Fulcio
# certificate's SAN is that workflow at the tag, `<this>@refs/tags/v0.6.9`.
_RELEASE_WORKFLOW = "https://github.com/sattyamjjain/agent-audit-kit/.github/workflows/release.yml"
_GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com"


BUNDLE_SCHEMA_PREFIX = "agent-audit-kit/rule-bundle/"

#: Each schema's additions, with the value a rule written under an older schema
#: reads as (docs/rule-schema.md). 1 is the original field set.
SCHEMA_ADDITIONS: dict[int, dict[str, Any]] = {
    2: {"incident_references": [], "aicm_references": []},
    3: {"owasp_ast_references": []},
    4: {
        "atlas_references": [],
        "owasp_llm_references": [],
        "cosai_mcp_references": [],
        "nist_ai_600_1_references": [],
        "maestro_references": [],
        "reference_provenance": {},
    },
}


def build_bundle() -> dict:
    """Assemble a deterministic dict of every rule (for signing)."""
    from agent_audit_kit.models import SCHEMA_VERSION

    entries = sorted(RULES.items())
    return {
        # Bumped whenever RuleDefinition grows new reference fields; SCHEMA_ADDITIONS
        # lists what each version added.
        "schema": f"{BUNDLE_SCHEMA_PREFIX}{SCHEMA_VERSION}",
        "rules": [rule_entry(rule) for _, rule in entries],
    }


def bundle_schema(doc: Any) -> int | None:
    """The schema version of a parsed rule bundle, or None when it is not one."""
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        return None
    schema = doc.get("schema")
    if not isinstance(schema, str) or not schema.startswith(BUNDLE_SCHEMA_PREFIX):
        return None
    version = schema[len(BUNDLE_SCHEMA_PREFIX):]
    return int(version) if version.isdigit() else None


def read_bundle(doc: Any) -> list[dict]:
    """The rules of a parsed rule bundle of any schema, each with every field this
    release knows.

    A rule from an older bundle gets the default of each field its schema lacks
    (an empty list; an empty provenance map, so its schema-4 references read as
    absent, never as reviewed). Fields from a newer schema are kept as they are,
    so a reader built for 4 can read 5. Raises ValueError for anything that is not
    a rule bundle.
    """
    version = bundle_schema(doc)
    if version is None:
        raise ValueError(f"not an AgentAuditKit rule bundle (no {BUNDLE_SCHEMA_PREFIX}N schema)")
    defaults: dict[str, Any] = {}
    for added_in, fields in SCHEMA_ADDITIONS.items():
        if added_in > version:
            defaults.update(fields)
    rules: list[dict] = []
    for entry in doc["rules"]:
        if not isinstance(entry, dict) or "rule_id" not in entry:
            raise ValueError("a rule bundle entry has no rule_id")
        filled = {key: (value.copy() if isinstance(value, (list, dict)) else value)
                  for key, value in defaults.items()}
        filled.update(entry)
        rules.append(filled)
    return rules


def _bundle_note(blob: bytes) -> str:
    """`` · rule bundle schema N`` when the file is a rule bundle, else nothing."""
    from agent_audit_kit.models import SCHEMA_VERSION

    try:
        doc = json.loads(blob)
    except (ValueError, RecursionError):  # not JSON, or nested past the parser's depth
        return ""
    version = bundle_schema(doc)
    if version is None:
        return ""
    if version < SCHEMA_VERSION:
        return (f" · rule bundle schema {version}, older than this release's "
                f"{SCHEMA_VERSION}: fields added since read as empty")
    if version > SCHEMA_VERSION:
        return (f" · rule bundle schema {version}, newer than this release's "
                f"{SCHEMA_VERSION}: fields it does not know are kept unread")
    return f" · rule bundle schema {version}"


def rule_entry(rule: Any) -> dict:
    """One rule as the bundle writes it: its fields, enums as their values.

    `aak rule show --format json` prints the same entry, so the two cannot
    describe a rule differently.
    """
    return {
        "rule_id": rule.rule_id,
        **{
            k: (v.value if hasattr(v, "value") else v)
            for k, v in asdict(rule).items()
            if k != "rule_id"
        },
    }


def bundle_bytes() -> bytes:
    """The rule bundle exactly as `write_bundle` writes it (`aak export-rules`)."""
    return json.dumps(build_bundle(), indent=2, sort_keys=True).encode("utf-8")


def bundle_sha256() -> str:
    """The SHA-256 of this release's rule bundle: the digest `aak export-rules`
    prints and a release publishes as `rules.json.sha256`."""
    return hashlib.sha256(bundle_bytes()).hexdigest()


def write_bundle(path: Path) -> str:
    """Write bundle to `path`. Returns the SHA-256 digest."""
    blob = bundle_bytes()
    write_output(path, blob, None)
    return hashlib.sha256(blob).hexdigest()


def _signers(cert: Any) -> list[str]:
    """The URI identities in a signing certificate's SAN."""
    from cryptography.x509 import SubjectAlternativeName, UniformResourceIdentifier

    try:
        san = cert.extensions.get_extension_for_class(SubjectAlternativeName).value
    except Exception:  # noqa: BLE001 -- no SAN extension: no identity to report
        return []
    return list(san.get_values_for_type(UniformResourceIdentifier))


def _release_policy(tag: str | None) -> Any:
    """The identity a release signature has to carry.

    With ``tag``, exactly release.yml at that tag. Without it, release.yml at any
    ``v*`` tag: a rule bundle does not record its own version, so that is as far
    as the file alone can pin it. A valid Sigstore signature from anyone else --
    another repository, another workflow, a branch -- fails either way.
    """
    from sigstore.errors import VerificationError
    from sigstore.verify import policy

    if tag:
        return policy.Identity(identity=f"{_RELEASE_WORKFLOW}@refs/tags/{tag}", issuer=_GITHUB_OIDC_ISSUER)

    class _ReleaseTag(policy.VerificationPolicy):
        def verify(self, cert: Any) -> None:
            signers = _signers(cert)
            if not any(s.startswith(f"{_RELEASE_WORKFLOW}@refs/tags/v") for s in signers):
                raise VerificationError(f"signed by {signers}, not by {_RELEASE_WORKFLOW} on a version tag")

    return policy.AllOf([policy.OIDCIssuer(_GITHUB_OIDC_ISSUER), _ReleaseTag()])


def identity_policy(identity: str, issuer: str) -> Any:
    """The policy for a file someone other than this project signed: exactly the
    signer ``identity`` (the certificate's SAN: an email address, or a workflow
    URL at a ref) from the OIDC ``issuer``."""
    from sigstore.verify import policy

    return policy.Identity(identity=identity, issuer=issuer)


def verify_file(
    blob: bytes,
    signature_path: Path,
    policy: Callable[[], Any],
    *,
    offline: bool,
) -> tuple[bool, str]:
    """Verify ``blob`` against the Sigstore bundle at ``signature_path``.

    ``policy`` builds the identity policy the signing certificate must meet
    (`_release_policy`, `identity_policy`); it is called only once sigstore has
    imported, since building one imports sigstore too. ``offline`` uses the
    trust root that ships with sigstore instead of refreshing it over TUF. Both
    `aak verify-bundle` and `aak update --import --signature` verify here.

    Returns (ok, message): the signer on success, else why it failed. Never
    raises: a missing sigstore, an unreadable or malformed signature file and a
    failed check are each a False with the reason.
    """
    try:
        from sigstore.models import Bundle
        from sigstore.verify import Verifier
    except ImportError:
        if getattr(sys, "frozen", False):
            # A standalone binary built for a platform sigstore has no wheel for
            # (packaging/assets.py TARGETS); pip cannot add it to a binary.
            return False, (
                "this binary was built without signature verification (no sigstore wheel for its "
                'platform): verify with pip install "agent-audit-kit[verify]" or the Sigstore CLI'
            )
        return False, 'sigstore is not installed: pip install "agent-audit-kit[verify]" and re-run'
    try:
        signed = Bundle.from_json(signature_path.read_bytes())
        Verifier.production(offline=offline).verify_artifact(blob, signed, policy())
    except Exception as exc:  # noqa: BLE001 -- any failure is a failed verification, and says why
        return False, f"sigstore verification failed: {exc}"
    signers = ", ".join(_signers(signed.signing_certificate))
    return True, f"sigstore verified · signed by {signers}"


def verify_bundle(
    bundle_path: Path,
    signature_path: Path | None = None,
    *,
    tag: str | None = None,
    offline: bool = False,
) -> tuple[bool, str]:
    """Verify a rule bundle, or any other file a release signed.

    Without ``signature_path`` only the SHA-256 is returned, to compare with the
    published ``rules.json.sha256``. With it, the Sigstore bundle
    (``rules.json.sigstore.json``) must verify for this file and carry the
    release workflow's identity (`_release_policy`). ``offline`` uses the trust
    root that ships with sigstore instead of refreshing it over TUF.

    Through 0.6.9 this imported ``VerificationMaterials`` and called
    ``Verifier.verify``, both gone since sigstore 3.0, with no identity policy:
    it could not verify a release, and said sigstore was missing when it was not.

    Returns (ok, message).
    """
    if not bundle_path.is_file():
        return False, f"bundle not found: {bundle_path}"
    blob = bundle_path.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()

    note = _bundle_note(blob)

    if signature_path is None:
        return True, f"sha256={digest} (signature not supplied; compare against trusted digest){note}"

    ok, message = verify_file(blob, signature_path, lambda: _release_policy(tag), offline=offline)
    if not ok:
        return False, f"{message}. Bundle SHA-256: {digest}"
    return True, f"{message} · sha256={digest}{note}"

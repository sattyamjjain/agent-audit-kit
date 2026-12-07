"""sigstore's signing API, faked, for the tests of `feed_bundle.sign_blob` and its callers.

`aak update --export --sign` and `aak evidence create --sign` sign through
`feed_bundle.sign_blob`, which needs an OIDC identity no test has. `install`
puts stand-ins for the four sigstore names it imports into `sys.modules` and
returns a `FakeSigstore` whose fields set what `detect_credential` answers and
record what was asked: no network, no browser.
"""

from __future__ import annotations

import importlib.machinery
import sys
from dataclasses import dataclass, field
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

OIDC_URL = "https://oauth2.sigstore.dev/auth"
SIGNED_JSON = '{"signed": true}'


@dataclass
class FakeSigstore:
    """What the fake answers, and what it was asked."""

    #: `detect_credential`'s answer: a token, or None for no ambient identity.
    token: str | None = None
    #: When set, `detect_credential` raises sigstore's IdentityError with this text.
    error: str | None = None
    #: The OIDC URL of each browser sign-in started.
    browser: list[str] = field(default_factory=list)
    #: (the identity token, the bytes) of each signature made.
    signed: list[tuple[str, bytes]] = field(default_factory=list)
    #: How many times the trust root was fetched (a connection to Sigstore's TUF repository).
    trust_fetches: int = 0


def _module(name: str, **attrs: Any) -> ModuleType:
    module = ModuleType(name)
    module.__spec__ = importlib.machinery.ModuleSpec(name, None)  # find_spec reads it
    for key, value in attrs.items():
        setattr(module, key, value)
    return module


def install(monkeypatch: pytest.MonkeyPatch) -> FakeSigstore:
    """Fake `sigstore.oidc`, `sigstore.models` and `sigstore.sign` for this test."""
    state = FakeSigstore()

    class IdentityError(Exception):
        pass

    def detect_credential() -> str | None:
        if state.error is not None:
            raise IdentityError(state.error)
        return state.token

    class IdentityToken:
        def __init__(self, raw: str) -> None:
            self.raw = raw

    class Issuer:
        def __init__(self, url: str) -> None:
            self.url = url

        def identity_token(self) -> IdentityToken:
            state.browser.append(self.url)
            return IdentityToken("browser-token")

    class _Signer:
        def __init__(self, identity: IdentityToken) -> None:
            self.identity = identity

        def __enter__(self) -> _Signer:
            return self

        def __exit__(self, *_exc: object) -> bool:
            return False

        def sign_artifact(self, blob: bytes) -> SimpleNamespace:
            state.signed.append((self.identity.raw, blob))
            return SimpleNamespace(to_json=lambda: SIGNED_JSON)

    class SigningContext:
        @classmethod
        def from_trust_config(cls, _trust: object) -> SigningContext:
            return cls()

        def signer(self, identity: IdentityToken) -> _Signer:
            return _Signer(identity)

    class ClientTrustConfig:
        @classmethod
        def production(cls) -> SimpleNamespace:
            state.trust_fetches += 1
            return SimpleNamespace(signing_config=SimpleNamespace(get_oidc_url=lambda: OIDC_URL))

    oidc = _module("sigstore.oidc", IdentityError=IdentityError, IdentityToken=IdentityToken, Issuer=Issuer,
                   detect_credential=detect_credential)
    models = _module("sigstore.models", ClientTrustConfig=ClientTrustConfig)
    sign = _module("sigstore.sign", SigningContext=SigningContext)
    root = _module("sigstore", oidc=oidc, models=models, sign=sign)
    for module in (root, oidc, models, sign):
        monkeypatch.setitem(sys.modules, module.__name__, module)
    return state

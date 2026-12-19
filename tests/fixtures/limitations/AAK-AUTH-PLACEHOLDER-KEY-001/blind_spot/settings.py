# The same fallback, built in ways the Python arm does not follow: a helper function, a
# config loader's default, a constant from a constants module, inside a function, a name
# the secret-name pattern misses and a placeholder outside the word list.
import os

from pydantic import BaseModel, Field

from .constants import DEFAULT_AUTH_KEY


def _env(name: str, fallback: str) -> str:
    return os.getenv(name) or fallback


class Settings(BaseModel):
    auth_key: str = _env("AUTH_KEY", "replace-me")
    admin_token: str = Field(default="replace-me")
    master_key_token: str = os.getenv("MASTER_KEY_TOKEN") or DEFAULT_AUTH_KEY
    crypt_key: str = os.getenv("CRYPT_KEY") or "replace-me"
    session_secret: str = os.getenv("SESSION_SECRET") or "insecure-default"


def load() -> dict[str, str]:
    auth_key = os.getenv("AUTH_KEY") or "replace-me"
    return {"auth_key": auth_key}

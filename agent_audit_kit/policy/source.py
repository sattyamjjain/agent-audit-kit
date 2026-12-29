"""Where an org policy comes from, and reading it.

Three places name a policy, the first that is set wins:

1. `--org-policy SOURCE` on the command line;
2. the environment variable `AAK_ORG_POLICY`, which a platform team sets in a CI
   template or a runner image, outside the repository. These two are the only
   forms where "a repository cannot loosen it" fully holds;
3. `extends: SOURCE` in the repository's `.agent-audit-kit.yml`, a convenience a
   repository can delete, so CI that needs the guarantee passes
   `--require-policy-sha256`. Its path resolves inside the scanned project (the
   folder of a `--config` outside it), as a custom rule file's does, so a
   repository cannot have AAK read a file elsewhere on the runner. When 1 or 2 is
   set, `extends` is ignored with a note.

`SOURCE` is a local path or `https://host/path#sha256=<64 hex>`. A URL without the
pin, and any other scheme, are refused. A URL is fetched only under
`--allow-policy-fetch` (`policy.fetch`), never because a file said so; the bytes
are checked against the pin before they are parsed, then kept in
`AAK_HOME/policy-cache/<sha256>.yml`, and a later run reads that copy with no
network and no flag, since the pin already fixes the content.

The file is read like any file a scan reads: at most `CONFIG_MAX_BYTES` (1 MB),
a regular file, and parsed by the capped YAML loader. A file the reader or the
parser refuses (`PolicyRefused`) costs the run its policy, which `aak scan`
reports as AAK-INTERNAL-SCANNER-FAIL against the file, so the run is
INCOMPLETE; any other problem (`PolicyError`: a missing file, a URL without a pin,
a fetch that failed, a hash that differs, an invalid policy) stops the scan with
exit 2.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from agent_audit_kit.paths import aak_home
from agent_audit_kit.policy.model import OrgPolicy, PolicyError, parse_policy
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, FileNotRead, load_yaml, read_bytes_capped

__all__ = [
    "CACHE_DIR",
    "ENV_VAR",
    "PolicyRefused",
    "PolicySource",
    "chosen_source",
    "load_policy",
    "parse_source",
]

#: The environment variable naming the policy, after `--org-policy`.
ENV_VAR = "AAK_ORG_POLICY"
#: The folder under `AAK_HOME` that keeps fetched policies by SHA-256.
CACHE_DIR = "policy-cache"
#: How `extends` is named in messages.
EXTENDS = "extends"

_PIN_RE = re.compile(r"sha256=([0-9a-fA-F]{64})")
_HEX_RE = re.compile(r"[0-9a-f]{64}")


class PolicyRefused(Exception):
    """The policy file is one the capped reader or parser refuses (over 1 MB, not
    a regular file, nested or aliased past the YAML bounds)."""

    def __init__(self, shown: str, reason: str) -> None:
        super().__init__(f"{shown}: {reason}")
        self.shown = shown
        self.reason = reason


@dataclass(frozen=True)
class PolicySource:
    """A policy's location.

    Attributes:
        text: As written.
        origin: `--org-policy`, `AAK_ORG_POLICY` or `extends`.
        path: The file, for a local policy.
        url: The URL without its fragment, for a remote one.
        pin: The SHA-256 a URL is pinned to (lower case), "" for a path.
    """

    text: str
    origin: str
    path: Path | None = None
    url: str = ""
    pin: str = ""

    @property
    def shown(self) -> str:
        """How reports name it: the path as written, or the URL without its query."""
        if self.path is not None:
            return self.text
        parts = urlsplit(self.url)
        return f"{parts.scheme}://{parts.netloc}{parts.path}"


def parse_source(text: str, origin: str, *, base: Path, fence: Path | None = None) -> PolicySource:
    """Read a SOURCE value.

    Args:
        text: The value.
        origin: Who named it (`--org-policy`, `AAK_ORG_POLICY`, `extends`).
        base: The folder a relative path is read from.
        fence: For `extends`, the folder the path must resolve inside.

    Raises:
        PolicyError: an http or other non-https URL, a URL without a
            `#sha256=` pin or with credentials in it, or an `extends` path
            outside the fence.
    """
    value = text.strip()
    if not value:
        raise PolicyError(f"{origin}: the policy source is empty")
    scheme = value.split(":", 1)[0].lower() if "://" in value else ""
    if scheme:
        return _url_source(value, scheme, origin)
    path = Path(value).expanduser() if origin != EXTENDS else Path(value)
    if not path.is_absolute():
        path = base / path
    if fence is not None and not _inside(path, fence):
        raise PolicyError(
            f"{EXTENDS}: {value} resolves outside the scanned project, so it is not read; "
            "pass a policy elsewhere on the machine with --org-policy or AAK_ORG_POLICY"
        )
    return PolicySource(value, origin, path=path)


def _url_source(value: str, scheme: str, origin: str) -> PolicySource:
    if scheme != "https":
        raise PolicyError(f"{origin}: {scheme}:// policies are refused; a policy URL is https, pinned by #sha256=")
    parts = urlsplit(value)
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise PolicyError(f"{origin}: a policy URL carries no credentials; download a private policy and pass its path")
    if not parts.hostname:
        raise PolicyError(f"{origin}: the policy URL names no host")
    pin = _PIN_RE.fullmatch(parts.fragment)
    if pin is None:
        raise PolicyError(f"{origin}: a policy URL must end in #sha256=<64 hex digits>, the SHA-256 of the file")
    return PolicySource(value, origin, url=value.split("#", 1)[0], pin=pin.group(1).lower())


def _inside(path: Path, fence: Path) -> bool:
    try:
        path.resolve().relative_to(fence.resolve())
    except (OSError, ValueError):
        return False
    return True


def chosen_source(
    cli_value: str | None,
    config: Mapping[str, Any],
    *,
    project_root: Path,
    config_path: str | None,
    environ: Mapping[str, str] | None = None,
) -> tuple[PolicySource | None, list[str]]:
    """The policy this run uses, and notes for stderr.

    `--org-policy`, else `AAK_ORG_POLICY`, else the config's `extends`.

    Raises:
        PolicyError: as `parse_source` does, or an `extends` that is not a string.
    """
    env = os.environ if environ is None else environ
    notes: list[str] = []
    extends = config.get("extends")
    if extends is not None and not isinstance(extends, str):
        raise PolicyError(f"{EXTENDS} in .agent-audit-kit.yml must be a path or a pinned https URL (got {extends!r})")
    outside = cli_value or env.get(ENV_VAR) or ""
    if outside:
        origin = "--org-policy" if cli_value else ENV_VAR
        if extends:
            notes.append(f"{origin} names the org policy, so the config's {EXTENDS}: {extends} is ignored")
        return parse_source(outside, origin, base=Path.cwd()), notes
    if not extends:
        return None, notes
    config_file = Path(config_path) if config_path else project_root / ".agent-audit-kit.yml"
    root = project_root.resolve()
    fence = root if _inside(config_file, root) else config_file.parent.resolve()
    return parse_source(extends, EXTENDS, base=config_file.parent, fence=fence), notes


def cache_path(sha256: str) -> Path:
    return aak_home() / CACHE_DIR / f"{sha256}.yml"


def _cached(pin: str) -> bytes | None:
    try:
        data = read_bytes_capped(cache_path(pin), CONFIG_MAX_BYTES)
    except OSError:
        return None
    return data if hashlib.sha256(data).hexdigest() == pin else None


def _keep(pin: str, data: bytes) -> None:
    """Write a fetched policy into the cache; a cache that cannot be written is skipped."""
    target = cache_path(pin)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_name(f".{target.name}.{os.getpid()}.part")
        partial.write_bytes(data)
        os.replace(partial, target)
    except OSError:
        return


def _read(source: PolicySource, *, allow_fetch: bool) -> bytes:
    if source.path is not None:
        try:
            return read_bytes_capped(source.path, CONFIG_MAX_BYTES)
        except FileNotFoundError:
            raise PolicyError(f"{source.origin}: no policy file at {source.text}") from None
        except FileNotRead as exc:
            raise PolicyRefused(source.shown, str(exc)) from None
        except OSError as exc:
            raise PolicyError(f"{source.origin}: {source.text} cannot be read ({exc})") from None
    cached = _cached(source.pin)
    if cached is not None:
        return cached
    if not allow_fetch:
        raise PolicyError(
            f"{source.origin}: the policy at {source.shown} is not in the cache, and it is fetched only with "
            "--allow-policy-fetch on the command line"
        )
    from agent_audit_kit.policy.fetch import fetch

    data = fetch(source.url)
    if hashlib.sha256(data).hexdigest() != source.pin:
        raise PolicyError(
            f"{source.origin}: the policy fetched from {source.shown} has SHA-256 "
            f"{hashlib.sha256(data).hexdigest()}, not the {source.pin} its URL pins"
        )
    _keep(source.pin, data)
    return data


def load_policy(source: PolicySource, *, allow_fetch: bool = False) -> OrgPolicy:
    """Read, check and parse the policy `source` names.

    Raises:
        PolicyRefused: the capped reader or YAML parser refused the file.
        PolicyError: anything else that stops the policy being used.
    """
    data = _read(source, allow_fetch=allow_fetch)
    digest = hashlib.sha256(data).hexdigest()
    if source.pin and digest != source.pin:
        raise PolicyError(f"{source.origin}: {source.shown} has SHA-256 {digest}, not the pinned {source.pin}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyError(f"{source.origin}: {source.shown} is not UTF-8 text") from None
    try:
        document = load_yaml(text, source.shown)
    except yaml.YAMLError as exc:
        from agent_audit_kit.scanners._helpers import RefusedYAML

        if isinstance(exc, RefusedYAML):
            raise PolicyRefused(source.shown, str(exc)) from None
        raise PolicyError(f"{source.origin}: {source.shown} is not valid YAML ({_first_line(exc)})") from None
    policy = parse_policy(document, source=source.shown, sha256=digest)
    policy.from_operator = source.origin != EXTENDS
    return policy


def _first_line(exc: Exception) -> str:
    """The parser's complaint without the quoted source lines PyYAML adds."""
    return str(exc).splitlines()[0][:200] if str(exc) else type(exc).__name__


def checked_sha256(value: str) -> str:
    """`--require-policy-sha256`'s value in lower case.

    Raises:
        PolicyError: not 64 hex digits.
    """
    low = value.strip().lower()
    if not _HEX_RE.fullmatch(low):
        raise PolicyError(f"--require-policy-sha256 takes the policy file's SHA-256, 64 hex digits (got {value!r})")
    return low

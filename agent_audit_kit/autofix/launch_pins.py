"""Recipe for AAK-SUPPLY-001 and AAK-MCP-007: an `npx` or `uvx` launch with no exact version.

The launch is pinned to one release (`npx -y pkg` to `pkg@1.2.3`, `uvx pkg` to
`pkg==1.2.3`), and the version comes only from what this machine already has:

* a lockfile in the config's directory or the project root that resolves the
  package to one release (package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml or
  yarn.lock for npm; uv.lock, poetry.lock or Pipfile.lock for PyPI);
* with `aak fix --include-user-config`, npm's npx cache or uv's tool environments
  (`scanners._launcher_caches`), when they hold one release of it.

Never the network and never a guess: no version found, or several, means no fix,
and the action says why. UNSAFE: the release that ran before was whatever the
launcher resolved that day, so a pin can change it.

Only an npm or PyPI registry package written as its own argument in a plain-JSON
server map is rewritten (`_json_config`); a container image, a git reference, a
`dnx` launch or a launch inside a shell string is left for the user.
"""

from __future__ import annotations

import re
from typing import Any

from agent_audit_kit.autofix._json_config import read_config, write_config
from agent_audit_kit.autofix._recipe import UNSAFE, FixRequest, Recipe
from agent_audit_kit.fix import FixAction
from agent_audit_kit.scanners._helpers import mcp_server_maps
from agent_audit_kit.scanners._launchers import (
    Launched,
    invocation_packages,
    launch_subject,
    npm_spec,
    pin_problem,
    py_spec,
)

#: Lockfile name -> the name `_lockfile_raw_entries` reads it under, per launcher registry.
LOCKFILES: dict[str, tuple[tuple[str, str], ...]] = {
    "js": (("package-lock.json", "package-lock.json"), ("npm-shrinkwrap.json", "package-lock.json"),
           ("pnpm-lock.yaml", "pnpm-lock.yaml"), ("yarn.lock", "yarn.lock")),
    "py": (("uv.lock", "uv.lock"), ("poetry.lock", "poetry.lock"), ("Pipfile.lock", "pipfile.lock")),
}
_SUBJECT_RE = re.compile(r"Server '(?P<server>.*)' arg: (?P<spec>\S+)\Z")
# A PyPI spec's name and extras, the part a pin keeps (`mcp-server-git[cli]`).
_PY_HEAD_RE = re.compile(r"\s*[A-Za-z0-9][A-Za-z0-9._-]*(?:\s*\[[^\]]*\])?")


def _wanted(ecosystem: str, name: str) -> set[str]:
    from agent_audit_kit.malicious_feed import canonical_name

    return {name.lower(), canonical_name("npm" if ecosystem == "js" else "PyPI", name)}


def _locked(request: FixRequest, ecosystem: str, name: str) -> tuple[set[str], list[str]]:
    """The releases the lockfiles beside the config and at the root resolve `name` to,
    and the lockfiles that named it. Read capped, for the decision only."""
    from agent_audit_kit.scanners._dependency_pins import read_text
    from agent_audit_kit.scanners._manifest_deps import MAX_LOCKFILE_BYTES
    from agent_audit_kit.scanners.mcp_cve_pins_2026_07 import _lockfile_raw_entries

    versions: set[str] = set()
    named: list[str] = []
    wanted = _wanted(ecosystem, name)
    for directory in dict.fromkeys((request.path.parent, request.project_root)):
        for filename, reader in LOCKFILES[ecosystem]:
            text = read_text(directory / filename, MAX_LOCKFILE_BYTES)
            if text is None:
                continue
            found = {v for rows in _lockfile_raw_entries(text, reader, wanted).values() for _line, v in rows}
            if found:
                versions |= found
                named.append(filename)
    return versions, named


def _cached(ecosystem: str, name: str) -> set[str]:
    from agent_audit_kit.scanners._launcher_caches import npx_cached, uv_cached

    reader = npx_cached if ecosystem == "js" else uv_cached
    return {entry.version for entry in reader(_wanted(ecosystem, name))}


def _version(request: FixRequest, ecosystem: str, name: str) -> tuple[str | None, str]:
    """(the release to pin, where it came from), or (None, why there is none)."""
    versions, named = _locked(request, ecosystem, name)
    source = " and ".join(named)
    if not versions and request.include_user_config:
        versions = _cached(ecosystem, name)
        source = "the npx cache" if ecosystem == "js" else "uv's tool cache"
    if len(versions) == 1:
        return next(iter(versions)), source
    if versions:
        listed = ", ".join(sorted(versions))
        return None, f"{source} hold several releases of {name} ({listed}); pin one by hand"
    caches = ("the npx cache" if ecosystem == "js" else "uv's tool cache")
    if request.include_user_config:
        return None, f"no lockfile here resolves {name} and {caches} holds no release of it; pin one by hand"
    return None, (f"no lockfile here resolves {name}; pin one by hand, or run with --include-user-config "
                  f"to take the release {caches} holds")


def _pinned_spec(spec: str, ecosystem: str, name: str, version: str) -> str | None:
    if ecosystem == "js":
        return ("npm:" if spec.startswith("npm:") else "") + f"{name}@{version}"
    m = _PY_HEAD_RE.match(spec)
    return None if m is None else m.group(0).strip() + "==" + version


def _fix_launch_pin(request: FixRequest) -> FixAction | None:
    """Pin the launch the finding names to the release a lockfile (or cache) holds."""
    path, rule_id = request.path, request.rule_id
    subject = launch_subject(request.finding.evidence) if request.finding is not None else None
    m = _SUBJECT_RE.match(subject or "")
    if m is None:
        return FixAction(rule_id, str(path), "The finding names no launch this recipe can pin", False)
    server, spec = m.group("server"), m.group("spec")
    read = read_config(request)
    if isinstance(read, FixAction):
        return read
    raw, data = read
    for _key, servers in mcp_server_maps(data, path):
        cfg = servers.get(server)
        if not isinstance(cfg, dict):
            continue
        command, args = cfg.get("command"), cfg.get("args")
        if not isinstance(command, str) or not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            continue
        launched = [p for p in invocation_packages([command, *args]) if p.spec == spec and not p.extra]
        if not launched:
            return None  # pinned already (an earlier fix), or not this server's launch
        hit = launched[0]
        if hit.ecosystem not in LOCKFILES or args.count(spec) != 1:
            return FixAction(rule_id, str(path),
                             f"Left server '{server}' as it is: only an npx or uvx package written as its own "
                             "argument is pinned here; pin it by hand", False)
        return _pin(request, raw, data, args, hit, server)
    return FixAction(rule_id, str(path),
                     f"Left {path.name} as it is: server '{server}' is not in a plain-JSON server map; "
                     "pin it by hand", False)


def _pin(request: FixRequest, raw: bytes, data: Any, args: list[str], hit: Launched, server: str) -> FixAction:
    """Rewrite `hit`'s argument to the release `_version` finds, or say why not."""
    path, rule_id = request.path, request.rule_id
    ecosystem, spec = hit.ecosystem, hit.spec
    parts = npm_spec(spec) if ecosystem == "js" else py_spec(spec)
    if parts.kind != "registry" or not parts.name:
        return FixAction(rule_id, str(path),
                         f"Left server '{server}' as it is: {spec} is not a registry package; pin it by hand", False)
    version, source = _version(request, ecosystem, parts.name)
    if version is None:
        return FixAction(rule_id, str(path), f"Left server '{server}' as it is: {source}", False)
    new = _pinned_spec(spec, ecosystem, parts.name, version)
    if new is None or pin_problem(Launched(ecosystem, new, hit.launcher)) is not None:
        return FixAction(rule_id, str(path),
                         f"Left server '{server}' as it is: {source} holds {version}, which is not one exact "
                         "release; pin it by hand", False)
    args[args.index(spec)] = new
    refused = write_config(request, raw, data, [(spec, new)])
    if refused is not None:
        return FixAction(rule_id, str(path), f"Failed to fix: {refused}", False)
    return FixAction(rule_id, str(path), f"Pinned server '{server}' to {new}, the release {source} holds",
                     not request.dry_run, writes=True)


def _recipe() -> Recipe:
    return Recipe(_fix_launch_pin, UNSAFE,
                  "Pins an `npx`/`uvx` launch to the one release the project's lockfile (or, with "
                  "`--include-user-config`, the npx or uv cache) holds.")


RECIPES: dict[str, Recipe] = {"AAK-SUPPLY-001": _recipe(), "AAK-MCP-007": _recipe()}

"""AAK-ORGPOLICY-*: MCP servers, hosts and packages an org policy's lists deny or leave out.

A platform team's policy (`agent_audit_kit.policy`, `aak scan --org-policy`) can
hold allow and deny lists of three kinds, and this module judges a project against
them. Without a policy, or with no entry in any list, it reads nothing and reports
nothing, so a default scan is unchanged.

* Servers (`servers.allow`, `servers.deny`): every server of the MCP configs the
  MCP rules read, in every client's dialect (`surfaces.scoped_mcp_config_files`,
  `_mcp_dialects.load`), the user's under `include_user_config`, not a
  publisher's manifest. A server's identities are its key (`name:`), its
  command's file name (`command:`), each package a launcher in its command line
  fetches (`npm:`, `pypi:`, `nuget:`, through `_launchers.launched_packages`), the
  image a container runner starts (`image:`, by repository and as written) and the
  host of its `url` (`host:`). Any identity matching a deny pattern reports
  SERVER-DENIED-001; else, when the allow list holds entries, a server none of
  whose identities matches reports SERVER-UNAPPROVED-001.
* Hosts (`hosts.allow`, `hosts.deny`): the `url` (`serverUrl`, `httpUrl`) of the
  same servers, the URLs of the A2A Agent Cards `a2a_protocol` finds and the
  transport endpoint of the server cards `mcp_server_card` reads. A URL whose two
  parser readings (`_helpers.url_hosts`) name different hosts is denied when any
  host is, and approved only when every host is.
* Packages (`packages.deny`): what AAK-MALICIOUS-RELEASE-001 reads, through its
  own file walk (`malicious_releases._files`): manifest declarations, MCP config
  launches and the npm, PyPI and NuGet lockfiles. `packages.allow` judges MCP
  server launches alone.

Each finding names the pattern or entry that matched and the policy's name, and
is placed on its server's (or declaration's) line. The scanner never changes a
severity: `severity-overrides` in the policy does, after the scan.

Matching is linear in the identities read (`policy.patterns`), and the readers
are the ones the MCP, A2A, server-card and malicious-release rules already use, so
no file is parsed a new way here.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding

from ._helpers import loads_json, make_finding, placed, read_text_capped, relative_posix, shown_path, url_hosts
from ._launchers import basename, image_reference, launched_packages, npm_spec, nuget_spec, py_spec, run_image, shell_tokens
from ._mcp_dialects import McpFile
from ._mcp_dialects import load as load_mcp_config

if TYPE_CHECKING:
    from agent_audit_kit.policy.model import OrgPolicy
    from agent_audit_kit.policy.patterns import PackageEntry

    from ._manifest_deps import Declaration

SERVER_DENIED = "AAK-ORGPOLICY-SERVER-DENIED-001"
SERVER_UNAPPROVED = "AAK-ORGPOLICY-SERVER-UNAPPROVED-001"
HOST_DENIED = "AAK-ORGPOLICY-HOST-DENIED-001"
HOST_UNAPPROVED = "AAK-ORGPOLICY-HOST-UNAPPROVED-001"
PACKAGE_DENIED = "AAK-ORGPOLICY-PACKAGE-DENIED-001"
PACKAGE_UNAPPROVED = "AAK-ORGPOLICY-PACKAGE-UNAPPROVED-001"

#: The keys a server's remote URL is written under (`.mcp.json`, Windsurf, Gemini CLI).
_URL_KEYS = ("url", "serverUrl", "httpUrl")
#: A2A Agent Card keys holding a list of interfaces, each with a `url`.
_CARD_INTERFACE_KEYS = ("additionalInterfaces", "supportedInterfaces")
#: `Launched.ecosystem` / `Declaration.ecosystem` -> the policy's registry name.
_REGISTRY = {"js": "npm", "py": "pypi", "nuget": "nuget"}
_SPEC = {"js": npm_spec, "py": py_spec, "nuget": nuget_spec}
#: How much of a server key or a URL a finding quotes.
_SHOWN = 160


def _short(text: str) -> str:
    return text if len(text) <= _SHOWN else text[:_SHOWN] + "..."


# ---- Server identities ---------------------------------------------------------------


def _tokens(server: dict[str, Any]) -> list[str]:
    command = server.get("command")
    args = server.get("args")
    words = [str(a) for a in args if isinstance(a, (str, int, float))] if isinstance(args, list) else []
    if not isinstance(command, str) or not command.strip():
        return words
    if not words and any(c.isspace() for c in command.strip()):
        return shell_tokens(command)
    return [command, *words]


def _urls(server: dict[str, Any]) -> list[str]:
    return [v for k in _URL_KEYS if isinstance(v := server.get(k), str) and v.strip()]


def _hosts(url: str) -> list[str]:
    """The hosts a URL's parser readings name, as the policy's patterns compare them."""
    from agent_audit_kit.policy.patterns import host_key

    return list(dict.fromkeys(host_key(h) for h in url_hosts(url) if h.rstrip(".")))


def server_identities(name: str, server: dict[str, Any]) -> list[tuple[str, str]]:
    """`(kind, value)` for every way a pattern may name the server, values normalized."""
    from agent_audit_kit.policy.patterns import normalize

    found: list[tuple[str, str]] = [("name", name)]
    tokens = _tokens(server)
    if tokens:
        found.append(("command", normalize("command", basename(tokens[0]))))
    for launched in launched_packages(tokens):
        registry = _REGISTRY.get(launched.ecosystem)
        spec = _SPEC[launched.ecosystem](launched.spec) if registry else None
        if registry and spec is not None and spec.kind == "registry" and spec.name:
            found.append((registry, normalize(registry, spec.name)))
    image = run_image(tokens)
    reference = image_reference(image) if image else None
    if image and reference is not None:
        found.append(("image", normalize("image", reference.name)))
        found.append(("image", normalize("image", image)))
    for url in _urls(server):
        found.extend(("host", host) for host in _hosts(url))
    return list(dict.fromkeys(found))


# ---- MCP configs: servers and their hosts ----------------------------------------------


def _config_files(project_root: Path, include_user_config: bool, surface_scope: str) -> Iterator[tuple[McpFile, str]]:
    for path in surfaces.scoped_mcp_config_files(
        project_root, reach="any", include_user_config=include_user_config, surface_scope=surface_scope,
    ):
        config = load_mcp_config(path)
        if config is not None:
            yield config, shown_path(path, project_root)


def _server_finding(policy: OrgPolicy, rel: str, name: str, identities: list[tuple[str, str]]) -> Finding | None:
    lists = policy.servers
    denied = lists.deny.match(identities)
    if denied is not None:
        return make_finding(SERVER_DENIED, rel, (
            f"Server '{_short(name)}' matches `{denied}` in servers.deny of org policy {policy.name}"
        ))
    if lists.allow and lists.allow.match(identities) is None:
        shown = ", ".join(f"{k}:{_short(v)}" for k, v in identities[:6])
        return make_finding(SERVER_UNAPPROVED, rel, (
            f"Server '{_short(name)}' matches no pattern in servers.allow of org policy {policy.name} "
            f"(identities: {shown})"
        ))
    return None


def _host_finding(policy: OrgPolicy, rel: str, what: str, url: str) -> Finding | None:
    hosts = _hosts(url)
    if not hosts:
        return None
    lists = policy.hosts
    identities = [("host", h) for h in hosts]
    denied = lists.deny.match(identities)
    if denied is not None:
        return make_finding(HOST_DENIED, rel, (
            f"{what} {_short(url)} is on a host matching `{denied}` in hosts.deny of org policy {policy.name}"
        ))
    if lists.allow and not all(lists.allow.match([pair]) is not None for pair in identities):
        return make_finding(HOST_UNAPPROVED, rel, (
            f"{what} {_short(url)} is on {', '.join(hosts)}, which matches no pattern in hosts.allow of org "
            f"policy {policy.name}"
        ))
    return None


def _config_findings(policy: OrgPolicy, config: McpFile, rel: str) -> list[Finding]:
    unplaced: list[tuple[Finding, object, str | None]] = []
    for name, server, _map in config.servers(publisher=False):
        if policy.servers:
            found = _server_finding(policy, rel, name, server_identities(name, server))
            if found is not None:
                unplaced.append((found, f'"{name}"', name))
        if policy.hosts:
            for url in _urls(server):
                found = _host_finding(policy, rel, f"Server '{_short(name)}' URL", url)
                if found is not None:
                    # The server's line: a URL may be written with escapes (`Ü`) the text does not hold.
                    unplaced.append((found, f'"{name}"', name))
    return config.place(unplaced) if unplaced else []


# ---- Agent Cards and server cards ------------------------------------------------------


def _card_urls(data: object) -> list[str]:
    if not isinstance(data, dict):
        return []
    urls = [data["url"]] if isinstance(data.get("url"), str) else []
    for key in _CARD_INTERFACE_KEYS:
        entries = data.get(key)
        if isinstance(entries, list):
            urls.extend(e["url"] for e in entries if isinstance(e, dict) and isinstance(e.get("url"), str))
    return urls


def _card_findings(policy: OrgPolicy, project_root: Path, scanned: set[str]) -> list[Finding]:
    from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES
    from agent_audit_kit.scanners.a2a_protocol import _find_agent_cards
    from agent_audit_kit.scanners.mcp_server_card import card_endpoint, committed_cards

    findings: list[Finding] = []
    for path in sorted(set(_find_agent_cards(project_root))):
        try:
            raw = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
            data = loads_json(raw, path)
        except (OSError, ValueError):
            continue
        rel = shown_path(path, project_root)
        scanned.add(rel)
        found = [(f, url) for url in _card_urls(data)
                 if (f := _host_finding(policy, rel, "Agent Card URL", url)) is not None]
        findings.extend(placed(raw, found))
    for rel, raw, data in committed_cards(project_root):
        endpoint = card_endpoint(data)
        found_card = _host_finding(policy, rel, "Server card endpoint", endpoint) if endpoint else None
        if found_card is not None:
            scanned.add(rel)
            findings.extend(placed(raw, [(found_card, endpoint)]))
    return findings


# ---- Packages -------------------------------------------------------------------------


def _entry_admits(entry: PackageEntry, version: str | None) -> bool:
    """Whether an entry names a release of `version` (None: the declaration names no
    one release, which only an entry for every release matches)."""
    from agent_audit_kit.malicious_feed import version_key

    if not entry.version:
        return True
    return version is not None and version_key(entry.ecosystem, version) == version_key(entry.ecosystem, entry.version)


def _entries_for(entries: Iterable[PackageEntry]) -> dict[tuple[str, str], list[PackageEntry]]:
    by_name: dict[tuple[str, str], list[PackageEntry]] = {}
    for entry in entries:
        by_name.setdefault((entry.registry, entry.name), []).append(entry)
    return by_name


def _declaration_findings(
    policy: OrgPolicy, rel: str, file_name: str, declared: tuple[tuple[Declaration, ...], Callable[[Declaration], int | None]],
    *, deny: bool, allow: bool,
) -> list[Finding]:
    from agent_audit_kit.policy.patterns import normalize
    from agent_audit_kit.scanners.malicious_releases import exact_pin

    denied_by = _entries_for(policy.packages.deny)
    allowed_by = _entries_for(policy.packages.allow)
    declarations, line_of = declared
    findings: list[Finding] = []
    for declaration in declarations:
        registry = _REGISTRY.get(declaration.ecosystem or "")
        if registry is None:
            continue
        name = normalize(registry, declaration.name)
        version = exact_pin(declaration)
        shown = _short(declaration.text or declaration.name)
        hit = next((e for e in denied_by.get((registry, name), ()) if _entry_admits(e, version)), None) if deny else None
        if hit is not None:
            verb = "launches" if declaration.kind == "launch" else "declares"
            findings.append(make_finding(PACKAGE_DENIED, rel, (
                f"{file_name} {verb} {shown}, which `{hit.shown}` in packages.deny of org policy {policy.name} denies"
            ), line_of(declaration)))
            continue
        if allow and declaration.kind == "launch" and not any(
            _entry_admits(e, version) for e in allowed_by.get((registry, name), ())
        ):
            findings.append(make_finding(PACKAGE_UNAPPROVED, rel, (
                f"{file_name} launches {shown}, which no entry in packages.allow of org policy {policy.name} "
                "allows" + ("" if version else " (the launch names no release)")
            ), line_of(declaration)))
    return findings


def _lockfile_findings(policy: OrgPolicy, path: Path, rel: str) -> list[Finding] | None:
    from agent_audit_kit.policy.patterns import FEED_ECOSYSTEM
    from agent_audit_kit.scanners._dependency_pins import read_text
    from agent_audit_kit.scanners._ecosystem_deps import entries, read_limit, verb
    from agent_audit_kit.scanners.malicious_releases import dependency_kind

    kind = dependency_kind(path)
    if kind is None:
        return None
    ecosystem, reader = kind
    by_name: dict[str, list[PackageEntry]] = {}
    for entry in policy.packages.deny:
        if FEED_ECOSYSTEM[entry.registry] == ecosystem:
            by_name.setdefault(entry.name, []).append(entry)
    if not by_name:
        return None
    text = read_text(path, read_limit(reader))
    if text is None:
        return None
    said = verb(reader)
    findings: list[Finding] = []
    for name, rows in sorted(entries(text, reader, set(by_name)).items()):
        reported: set[str] = set()
        for line, version in rows:
            if version in reported:
                continue
            reported.add(version)
            hit = next((e for e in by_name.get(name, ()) if _entry_admits(e, version or None)), None)
            if hit is not None:
                findings.append(make_finding(PACKAGE_DENIED, rel, (
                    f"{path.name} {said} {name}{' ' + version if version else ''}, which `{hit.shown}` in "
                    f"packages.deny of org policy {policy.name} denies"
                ), line))
    return findings


def _package_findings(
    policy: OrgPolicy, project_root: Path, include_user_config: bool, surface_scope: str, scanned: set[str],
) -> list[Finding]:
    from agent_audit_kit.scanners.malicious_releases import _declared, _dialect_declared, _files

    deny, allow = bool(policy.packages.deny), bool(policy.packages.allow)
    findings: list[Finding] = []
    project, user, system = surfaces.scope_reach(include_user_config, surface_scope)
    for path, kind in _files(project_root) if project else ():
        rel = relative_posix(path, project_root)
        found: list[Finding] | None = None
        if kind == "lockfile" and deny:
            found = _lockfile_findings(policy, path, rel)
        elif kind == "manifest":
            declared = _declared(path)
            if declared is not None:
                found = _declaration_findings(policy, rel, path.name, declared, deny=deny, allow=allow)
        elif kind == "mcp-dialect":
            config = load_mcp_config(path)
            if config is not None:
                found = _declaration_findings(policy, rel, path.name, _dialect_declared(config), deny=deny, allow=allow)
        if found is not None:
            scanned.add(rel)
            findings.extend(found)
    for located in surfaces.host_mcp_files(user=user, system=system) if user or system else ():
        rel = shown_path(located.path, project_root)
        config = load_mcp_config(located.path)
        if rel in scanned or config is None:
            continue
        scanned.add(rel)
        findings.extend(_declaration_findings(policy, rel, located.path.name, _dialect_declared(config),
                                              deny=deny, allow=allow))
    return findings


def scan(
    project_root: Path,
    org_policy: OrgPolicy | None = None,
    include_user_config: bool = False,
    surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """Report servers, hosts and packages the org policy's lists deny or leave out.

    Args:
        project_root: The root directory of the project to scan.
        org_policy: The policy in force (`aak scan --org-policy`); None reads nothing.
        include_user_config: Also read every client's user MCP config the surface table lists.
        surface_scope: `machine` reads the user's and the machine-wide MCP configs alone.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    if org_policy is None or not org_policy.has_lists:
        return [], set()
    findings: list[Finding] = []
    scanned: set[str] = set()
    if org_policy.servers or org_policy.hosts:
        for config, rel in _config_files(project_root, include_user_config, surface_scope):
            scanned.add(rel)
            findings.extend(_config_findings(org_policy, config, rel))
    if org_policy.hosts and surfaces.scope_reach(include_user_config, surface_scope)[0]:
        findings.extend(_card_findings(org_policy, project_root, scanned))
    if org_policy.packages:
        findings.extend(_package_findings(org_policy, project_root, include_user_config, surface_scope, scanned))
    return findings, scanned


__all__ = [
    "HOST_DENIED",
    "HOST_UNAPPROVED",
    "PACKAGE_DENIED",
    "PACKAGE_UNAPPROVED",
    "SERVER_DENIED",
    "SERVER_UNAPPROVED",
    "scan",
    "server_identities",
]

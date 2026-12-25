"""A2A code rules on the Python a2a-sdk: AAK-A2A-015, -016 and -017.

What code that fetches Agent Cards and sends or registers push notifications
does, read from Python files that import `a2a` (the a2a-sdk package). The
shapes are the SDK's own, read from its released wheels (0.3.x and 1.x):

* AAK-A2A-015: `A2ACardResolver.get_agent_card` (0.3.22 and later),
  `ClientFactory.create_from_url` and `create_client` (1.x),
  `ClientFactory.connect` (0.3.x) and `get_extended_agent_card` (1.x) each
  take a `signature_verifier`; without one the card is trusted as fetched.
* AAK-A2A-016: `BasePushNotificationSender` posts each task update to the
  `url` of every push config a client registered. From 1.1.4 it, and the
  `DefaultRequestHandler` and `DefaultRequestHandlerV2` that receive the
  configs, take a `push_url_validator` whose default, None, screens nothing;
  `validate_push_notification_url` is the policy A2A section 13.2 describes.
  A class that subclasses the SDK's `PushNotificationSender` and posts to a
  config's `url` itself is the custom arm.
* AAK-A2A-017: `TaskPushNotificationConfig(url=..., token=..., authentication=...)`
  (1.x, the A2A 1.0 proto's message) and `PushNotificationConfig` (0.3.x,
  where `TaskPushNotificationConfig` only wraps one).

Each file is walked once with `ast.walk`, which keeps its own queue, so a
deeply nested file costs no recursion.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import NamedTuple

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    SOURCE_MAX_BYTES,
    in_skip_dir,
    is_loopback_url,
    make_finding,
    parse_python,
    read_text_capped,
    refusing_overflow,
    relative_posix,
    url_readings,
    walk_nodes,
)

#: The SDK's calls that fetch a card, by the name the rule reports, and where
#: each takes `signature_verifier` positionally (None: keyword only).
_VERIFIER_POSITION: dict[str, int | None] = {
    "get_agent_card": 2,
    "create_from_url": 4,
    "create_client": 5,
    "ClientFactory.connect": 8,
    "get_extended_agent_card": None,
}

_SDK_SENDER = "BasePushNotificationSender"
_SENDER_BASE = "PushNotificationSender"
_HANDLERS = frozenset({"DefaultRequestHandler", "DefaultRequestHandlerV2"})
_PUSH_CONFIGS = frozenset({"PushNotificationConfig", "TaskPushNotificationConfig"})
_CREDENTIAL_FIELDS = ("token", "authentication")

#: Name fragments (lower case, underscores dropped) of a call that checks an
#: address: a validator for a URL, host or address, an allow-list, or the
#: standard library's address and resolver calls.
_CHECK_WORDS = (
    "allow", "ssrf", "isprivate", "isglobal", "isloopback", "islinklocal", "getaddrinfo",
    "gethostbyname", "ipaddress", "ipnetwork", "safeurl", "urlissafe", "checkurl",
)
_VALIDATED_THINGS = ("url", "host", "addr", "webhook", "push")


class _File(NamedTuple):
    """What one walk of a file collects."""

    imports_a2a: bool
    sdk_names: dict[str, str]      # local name -> the name the a2a module exports
    calls: list[ast.Call]
    classes: list[ast.ClassDef]
    resolvers: frozenset[str]      # names bound to an `A2ACardResolver(...)`
    credentialed: frozenset[str]   # names given a token or authentication by assignment
    assigned_to: dict[int, str]    # id of a call -> the one name it is assigned to


def _callee(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _root_name(node: ast.expr) -> str | None:
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _target_name(target: ast.expr) -> str | None:
    """`x` for `x = ...` and `self.x = ...`, the name a later use reads."""
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return None


def _is_a2a_module(module: str | None) -> bool:
    return module is not None and (module == "a2a" or module.startswith("a2a."))


def _credential_root(target: ast.expr) -> str | None:
    """`cfg` for `cfg.token = ...`, `self.cfg.authentication = ...` or
    `cfg.authentication.scheme = ...`: the name whose token or authentication
    the target sets, as `_target_name` gives the name a call is assigned to.
    None for any other target."""
    chain: list[str] = []
    node = target
    while isinstance(node, ast.Attribute):
        chain.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    names = [*chain, node.id]  # outermost attribute first, the root name last
    for i in range(len(chain) - 1, -1, -1):
        if chain[i] in _CREDENTIAL_FIELDS:
            return names[i + 1]
    return None


def _walk(tree: ast.Module) -> _File:
    imports_a2a = False
    sdk_names: dict[str, str] = {}
    calls: list[ast.Call] = []
    classes: list[ast.ClassDef] = []
    resolver_calls: list[tuple[ast.Call, str]] = []
    credentialed: set[str] = set()
    assigned_to: dict[int, str] = {}
    for node in walk_nodes(tree):
        if isinstance(node, ast.Import):
            imports_a2a = imports_a2a or any(_is_a2a_module(alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and _is_a2a_module(node.module):
                imports_a2a = True
                for alias in node.names:
                    sdk_names[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.Call):
            calls.append(node)
            root = _credential_root(node.func.value) if isinstance(node.func, ast.Attribute) else None
            if root is not None:  # cfg.authentication.CopyFrom(...)
                credentialed.add(root)
        elif isinstance(node, ast.ClassDef):
            classes.append(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                root = _credential_root(target)
                if root is not None:
                    credentialed.add(root)
            if isinstance(node.value, ast.Call) and len(targets) == 1:
                name = _target_name(targets[0])
                if name is not None:
                    assigned_to[id(node.value)] = name
                    resolver_calls.append((node.value, name))
    resolvers = frozenset(
        name for call, name in resolver_calls
        if sdk_names.get(_callee(call.func), _callee(call.func)) == "A2ACardResolver"
    )
    return _File(imports_a2a, sdk_names, calls, classes, resolvers, frozenset(credentialed), assigned_to)


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _opaque(call: ast.Call) -> bool:
    """Arguments the call's text does not show: `**kwargs` or `*args`."""
    return any(kw.arg is None for kw in call.keywords) or any(
        isinstance(arg, ast.Starred) for arg in call.args
    )


def _is_none(node: ast.expr | None) -> bool:
    return node is None or (isinstance(node, ast.Constant) and node.value in (None, ""))


def _sdk_name(func: ast.expr, file: _File) -> str | None:
    """The a2a export a call's function names: a name imported from an a2a
    module, or an attribute of a chain rooted at `a2a`."""
    if isinstance(func, ast.Name):
        return file.sdk_names.get(func.id)
    if isinstance(func, ast.Attribute) and _root_name(func) == "a2a":
        return func.attr
    return None


def _agent_is_url(call: ast.Call) -> bool:
    """Whether `create_client` or `connect` is given a URL to fetch, rather
    than a card already in hand: a call (`AgentCard(...)`) or a name that says
    `card` and not `url` is taken for a card."""
    agent = call.args[0] if call.args else _keyword(call, "agent")
    if agent is None or isinstance(agent, ast.Call):
        return False
    name = _target_name(agent)
    if name is not None:
        lowered = name.lower()
        return "url" in lowered or "card" not in lowered
    return True


def _is_resolver(receiver: ast.expr, file: _File) -> bool:
    if isinstance(receiver, ast.Call):
        return _sdk_name(receiver.func, file) == "A2ACardResolver"
    name = _target_name(receiver)
    return name is not None and (name in file.resolvers or "resolver" in name.lower())


def _card_fetch(call: ast.Call, file: _File) -> str | None:
    """The name AAK-A2A-015 reports a card-fetching call by, or None."""
    func = call.func
    name = _callee(func)
    if name in ("create_from_url", "get_extended_agent_card"):
        return name
    if name == "get_agent_card" and isinstance(func, ast.Attribute) and _is_resolver(func.value, file):
        return name
    if _sdk_name(func, file) == "create_client" and _agent_is_url(call):
        return "create_client"
    if (
        name == "connect" and isinstance(func, ast.Attribute)
        and _sdk_name(func.value, file) == "ClientFactory" and _agent_is_url(call)
    ):
        return "ClientFactory.connect"
    return None


def _check_verifier(call: ast.Call, file: _File, rel_path: str) -> list[Finding]:
    """AAK-A2A-015: a card fetched with no `signature_verifier`."""
    name = _card_fetch(call, file)
    if name is None or _opaque(call):
        return []
    verifier = _keyword(call, "signature_verifier")
    position = _VERIFIER_POSITION[name]
    if verifier is None and position is not None and len(call.args) > position:
        verifier = call.args[position]
    if not _is_none(verifier):
        return []
    return [make_finding(
        "AAK-A2A-015",
        rel_path,
        f"{name}() fetches an Agent Card with no signature_verifier, so the card is trusted as fetched",
        call.lineno,
    )]


def _is_check_name(name: str) -> bool:
    flat = name.lower().replace("_", "")
    if any(word in flat for word in _CHECK_WORDS):
        return True
    return "valid" in flat and any(thing in flat for thing in _VALIDATED_THINGS)


def _validator_given(call: ast.Call) -> bool:
    return not _is_none(_keyword(call, "push_url_validator"))


def _check_sdk_sender(call: ast.Call, handler_screens: bool, rel_path: str) -> list[Finding]:
    """AAK-A2A-016, the SDK arm: `BasePushNotificationSender` with no validator."""
    if _callee(call.func) != _SDK_SENDER or _opaque(call) or _validator_given(call) or handler_screens:
        return []
    return [make_finding(
        "AAK-A2A-016",
        rel_path,
        f"{_SDK_SENDER} is built with no push_url_validator, so it posts task updates to "
        "whatever webhook URL a client registered",
        call.lineno,
    )]


def _posts_to(call: ast.Call) -> ast.expr | None:
    """The URL a `.post(url, ...)` or `.request("POST", url, ...)` call sends to."""
    if not isinstance(call.func, ast.Attribute):
        return None
    if call.func.attr == "post":
        return call.args[0] if call.args else _keyword(call, "url")
    if call.func.attr == "request" and call.args:
        method = call.args[0]
        if isinstance(method, ast.Constant) and isinstance(method.value, str) and method.value.upper() == "POST":
            return call.args[1] if len(call.args) > 1 else _keyword(call, "url")
    return None


def _custom_posts(cls: ast.ClassDef) -> list[tuple[str, ast.Call]]:
    """Each method of a sender class that posts to a config's `url`: a `.url`
    attribute passed as the URL, or a name assigned one in the same method."""
    posts: list[tuple[str, ast.Call]] = []
    for method in cls.body:
        if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        nodes = list(walk_nodes(method))
        url_names = {
            target.id
            for node in nodes if isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Attribute) and node.value.attr == "url"
            for target in node.targets if isinstance(target, ast.Name)
        }
        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            url = _posts_to(node)
            if (isinstance(url, ast.Attribute) and url.attr == "url") or (
                isinstance(url, ast.Name) and url.id in url_names
            ):
                posts.append((method.name, node))
    return posts


def _check_custom_senders(file: _File, rel_path: str) -> list[Finding]:
    """AAK-A2A-016, the custom arm: a `PushNotificationSender` subclass that
    posts to a config's `url` in a file with no address check."""
    if any(_is_check_name(_callee(call.func)) or _validator_given(call) for call in file.calls):
        return []
    findings: list[Finding] = []
    for cls in file.classes:
        if not any(_callee(base) == _SENDER_BASE for base in cls.bases):
            continue
        for method, call in _custom_posts(cls):
            findings.append(make_finding(
                "AAK-A2A-016",
                rel_path,
                f"{cls.name}.{method} posts task updates to a push config's url with no "
                "address or allow-list check",
                call.lineno,
            ))
    return findings


def _is_cleartext(url: ast.expr | None) -> str | None:
    """The literal URL when a client reads it as http and it is not loopback."""
    if not isinstance(url, ast.Constant) or not isinstance(url.value, str):
        return None
    value = url.value
    if any(reading.scheme == "http" for reading in url_readings(value)) and not is_loopback_url(value):
        return value
    return None


def _check_push_config(call: ast.Call, file: _File, rel_path: str) -> list[Finding]:
    """AAK-A2A-017: a push config with no credential, or a cleartext webhook."""
    name = _callee(call.func)
    if name not in _PUSH_CONFIGS or _opaque(call):
        return []
    if _keyword(call, "push_notification_config") is not None or _keyword(call, "url") is None:
        return []
    problems: list[str] = []
    credentialed = file.assigned_to.get(id(call)) in file.credentialed
    if not credentialed and all(_is_none(_keyword(call, field)) for field in _CREDENTIAL_FIELDS):
        problems.append("neither a token nor authentication")
    cleartext = _is_cleartext(_keyword(call, "url"))
    if cleartext is not None:
        problems.append(f"a cleartext http webhook URL ({cleartext[:200]})")
    if not problems:
        return []
    return [make_finding(
        "AAK-A2A-017",
        rel_path,
        f"{name} is registered with " + " and ".join(problems),
        call.lineno,
    )]


def _scan_file(text: str, path: Path, rel_path: str) -> list[Finding] | None:
    """The file's findings, or None when it does not import `a2a`."""
    try:
        tree = parse_python(text, path)
    except (SyntaxError, ValueError):
        return None
    file = _walk(tree)
    if not file.imports_a2a:
        return None
    handler_screens = any(
        _callee(call.func) in _HANDLERS and _validator_given(call) for call in file.calls
    )
    findings: list[Finding] = []
    for call in file.calls:
        findings.extend(_check_verifier(call, file, rel_path))
        findings.extend(_check_sdk_sender(call, handler_screens, rel_path))
        findings.extend(_check_push_config(call, file, rel_path))
    findings.extend(_check_custom_senders(file, rel_path))
    return findings


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan Python files that import the a2a-sdk for AAK-A2A-015, -016 and -017.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path in sorted(project_root.rglob("*.py")):
        if in_skip_dir(path, project_root) or not path.is_file():
            continue
        try:
            text = read_text_capped(path, SOURCE_MAX_BYTES, errors="replace")
        except OSError:
            continue
        if "a2a" not in text:
            continue
        rel_path = relative_posix(path, project_root)
        with refusing_overflow(path):
            found = _scan_file(text, path, rel_path)
            if found is not None:
                scanned.add(rel_path)
                findings.extend(sorted(found, key=lambda f: (f.line_number or 0, f.rule_id)))
    return findings, scanned

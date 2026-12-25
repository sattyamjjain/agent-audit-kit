"""AAK-DB-DEFAULT-CRED-001: a database a compose file publishes with a password anyone can guess.

The official database images create their accounts on first start from the
container's environment: Postgres its superuser from `POSTGRES_USER` (default
`postgres`) and `POSTGRES_PASSWORD`, MySQL and MariaDB `root` from
`MYSQL_ROOT_PASSWORD` and an application user from `MYSQL_USER` and
`MYSQL_PASSWORD`, MongoDB its root user from `MONGO_INITDB_ROOT_USERNAME` and
`MONGO_INITDB_ROOT_PASSWORD`. A compose file that writes a password anyone can
guess there, and publishes the port beyond loopback, hands the database to
whoever reaches the port, and a Postgres superuser runs operating-system
commands through `COPY ... FROM PROGRAM` (Letta's `compose.yaml`,
CVE-2026-150649).

`data/database_default_creds.yaml` lists the images this rule recognises and the
variables each reads, from each image's own documentation. For each compose
service running one of them, every account the image would create is judged
from the service's `environment`, read as Compose reads it:

* a literal counts as written, and `${VAR:-x}` or `${VAR-x}` as `x`, since
  Compose uses `x` whenever `VAR` is unset; a value that needs a variable with
  no fallback (`${VAR}`, `$VAR`, `${VAR:?message}`), a key with no value (which
  Compose takes from the shell), or a `<NAME>_FILE` variable beside it (which
  the image reads from a file) is not judged;
* the password is guessable when it is empty and the image allows that (MySQL's
  and MariaDB's allow-empty switch), equals the account's user or database name
  after the same resolution, or is on the table's `weak_passwords` list,
  compared case-insensitively. An empty password the image refuses, an account
  the image does not create, a random root password and a root user kept to
  `localhost` are not reported;
* a Postgres service with `POSTGRES_HOST_AUTH_METHOD=trust` is left to
  AAK-PG-HBA-NOPASS-001, which reports it.

A service is reported when it publishes a port beyond loopback (on every
interface, a non-loopback address, or only the container port, which Docker
publishes on a random host port) or runs on the host's network; `expose:` alone
publishes nothing. A guessable superuser is CRITICAL and an application user
HIGH; a service with both is reported once, for the superuser. The evidence
prints a password only when it is empty, on the list, or the user or database
name, the only cases it reports.

A YAML file is read only when it has a `services` key and names one of the
images; `env_file` files, `.env` files, Kubernetes manifests and Helm values are
not read, and a YAML merge key (`<<:`) in a service's `environment` is not
followed.
"""

from __future__ import annotations

import dataclasses
import functools
import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    compose_ports,
    compose_yaml_all,
    is_loopback_bind,
    kept_dirs,
    load_yaml,
    make_finding,
    read_text_capped,
    relative_posix,
    yaml_fields,
)

DATABASE_RULE = "AAK-DB-DEFAULT-CRED-001"

_TABLE = Path(__file__).resolve().parent.parent / "data" / "database_default_creds.yaml"
_YAML_SUFFIXES = (".yml", ".yaml")
_NULL_TAG = "tag:yaml.org,2002:null"
#: Fallbacks nested deeper than this (`${A:-${B:-...}}`) are not judged.
MAX_FALLBACK_NESTING = 8
_NAME_OP_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(:?-)?")


@dataclass(frozen=True)
class Account:
    """One account an image creates, as a row of `accounts` describes it."""

    role: str
    user: str | None
    user_vars: tuple[str, ...]
    user_default: str | None
    password_vars: tuple[str, ...]
    database_vars: tuple[str, ...]
    empty_allowed_by: tuple[str, ...]
    random_by: tuple[str, ...]
    unjudged_by: tuple[str, ...]
    host_vars: tuple[str, ...]
    host_default: str | None


@dataclass(frozen=True)
class Engine:
    """One row of `data/database_default_creds.yaml`."""

    name: str
    images: tuple[str, ...]
    skip_when: tuple[tuple[str, frozenset[str]], ...]
    accounts: tuple[Account, ...]


@dataclass(frozen=True)
class Table:
    engines: tuple[Engine, ...]
    weak_passwords: frozenset[str]


def _names(raw: object) -> tuple[str, ...]:
    return tuple(str(name) for name in raw) if isinstance(raw, list) else ()


def _account(row: dict) -> Account:
    return Account(
        role=str(row["role"]),
        user=str(row["user"]) if row.get("user") is not None else None,
        user_vars=_names(row.get("user_vars")),
        user_default=str(row["user_default"]) if row.get("user_default") is not None else None,
        password_vars=_names(row["password_vars"]),
        database_vars=_names(row.get("database_vars")),
        empty_allowed_by=_names(row.get("empty_allowed_by")),
        random_by=_names(row.get("random_by")),
        unjudged_by=_names(row.get("unjudged_by")),
        host_vars=_names(row.get("host_vars")),
        host_default=str(row["host_default"]) if row.get("host_default") is not None else None,
    )


@functools.lru_cache(maxsize=1)
def table() -> Table:
    """The table's rows, read once."""
    data = load_yaml(_TABLE.read_text(encoding="utf-8"), _TABLE)
    engines = tuple(
        Engine(
            name=str(row["name"]),
            images=tuple(str(image).lower() for image in row["images"]),
            skip_when=tuple(
                (str(name), frozenset(str(v).lower() for v in values))
                for name, values in (row.get("skip_when") or {}).items()
            ),
            accounts=tuple(_account(account) for account in row["accounts"]),
        )
        for row in data["engines"]
    )
    return Table(engines, frozenset(str(p).lower() for p in data["weak_passwords"]))


@functools.lru_cache(maxsize=1)
def _image_re() -> re.Pattern[str]:
    names = sorted({image.rsplit("/", 1)[-1] for engine in table().engines for image in engine.images},
                   key=len, reverse=True)
    return re.compile("|".join(re.escape(name) for name in names), re.IGNORECASE)


# ---- Compose interpolation -----------------------------------------------------------


def _closing(raw: str, start: int) -> int:
    """The index of the `}` closing a `${` whose body starts at `start`, or -1."""
    depth = 0
    i = start
    while i < len(raw):
        ch = raw[i]
        if ch == "$" and raw.startswith("${", i):
            depth += 1
            i += 2
            continue
        if ch == "}":
            if depth == 0:
                return i
            depth -= 1
        i += 1
    return -1


def resolve(raw: str, depth: int = 0) -> str | None:
    """What Compose makes of `raw` when no variable it names is set, or None when
    that is not decided by the text: a variable with no fallback (`${VAR}`,
    `$VAR`), another operator (`${VAR:?message}`, `${VAR:+x}`), an unterminated
    `${`, or fallbacks nested deeper than `MAX_FALLBACK_NESTING`. `$$` is a `$`.
    """
    out: list[str] = []
    i = 0
    while i < len(raw):
        j = raw.find("$", i)
        if j < 0:
            out.append(raw[i:])
            break
        out.append(raw[i:j])
        nxt = raw[j + 1:j + 2]
        if nxt == "$":
            out.append("$")
            i = j + 2
            continue
        if nxt != "{":
            if nxt and (nxt.isalpha() or nxt == "_"):
                return None
            out.append("$")
            i = j + 1
            continue
        end = _closing(raw, j + 2)
        if end < 0 or depth >= MAX_FALLBACK_NESTING:
            return None
        inner = raw[j + 2:end]
        match = _NAME_OP_RE.match(inner)
        if match is None or match.group(2) is None:
            return None
        fallback = resolve(inner[match.end():], depth + 1)
        if fallback is None:
            return None
        out.append(fallback)
        i = end + 1
    return "".join(out)


@dataclass(frozen=True)
class Var:
    """One `environment` entry: its text as written (None for a key with no value,
    which Compose takes from the shell) and what it resolves to (None: not decided)."""

    raw: str | None
    value: str | None


def environment(node: Node | None) -> dict[str, Var]:
    """A service's `environment`, list or mapping form; a repeated key keeps its last value."""
    out: dict[str, Var] = {}
    if isinstance(node, SequenceNode):
        for item in node.value:
            if not isinstance(item, ScalarNode):
                continue
            key, eq, raw = str(item.value).partition("=")
            key = key.strip()
            if key:
                out[key] = Var(raw, resolve(raw)) if eq else Var(None, None)
    elif isinstance(node, MappingNode):
        for key_node, value in node.value:
            if not isinstance(key_node, ScalarNode):
                continue
            key = str(key_node.value)
            if isinstance(value, ScalarNode) and value.tag != _NULL_TAG:
                out[key] = Var(str(value.value), resolve(str(value.value)))
            else:
                out[key] = Var(None, None)
    return out


#: A variable the service does not set.
MISSING = "\0missing"


def _value(env: dict[str, Var], name: str) -> str | None:
    """`name`'s value, `MISSING` when unset, None when not decided (or read from `<name>_FILE`)."""
    if f"{name}_FILE" in env:
        return None
    var = env.get(name)
    return MISSING if var is None else var.value


def _first_set(env: dict[str, Var], names: tuple[str, ...]) -> tuple[str | None, str | None]:
    """The first of `names` with a non-empty value, as the entrypoints read a variable
    and its alias: (name, value); `""` when only empty ones are set, `MISSING` when
    none is, None as soon as one is not decided."""
    empty = None
    for name in names:
        value = _value(env, name)
        if value == MISSING:
            continue
        if value is None or value:
            return name, value
        empty = empty or name
    return (empty, "") if empty else (None, MISSING)


# ---- Judging an account --------------------------------------------------------------


@dataclass(frozen=True)
class Guessable:
    """An account whose password anyone can guess, and the words that say why."""

    account: Account
    user: str | None
    how: str
    why: str


def _shown(env: dict[str, Var], name: str, value: str) -> str:
    """How `name` came to hold `value`, in words the evidence redactor leaves whole."""
    raw = env[name].raw or ""
    if "$" not in raw:
        return f"{name} is `{value}`"
    single = re.fullmatch(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?-)[^${}]*\}", raw)
    if single:
        variable, op = single.group(1), single.group(2)
        when = "unset" if op == "-" else "unset or empty"
        return (f"{name} is `${{{variable}{op}...}}`, and Compose uses its fallback `{value}` "
                f"whenever {variable} is {when}")
    return f"{name} comes to `{value}` through the fallbacks in it when the variables it names are unset"


def _user(env: dict[str, Var], account: Account) -> tuple[bool, str | None]:
    """(whether the image creates the account, its user name or None when not decided)."""
    if account.user is not None:
        return True, account.user
    _, value = _first_set(env, account.user_vars)
    if value is None:
        return True, None
    if value in (MISSING, ""):
        return account.user_default is not None, account.user_default
    return True, value


def _off_network(env: dict[str, Var], account: Account) -> bool:
    if not account.host_vars:
        return False
    _, host = _first_set(env, account.host_vars)
    if host in (MISSING, ""):
        host = account.host_default
    return host is not None and host.lower() == "localhost"


def _judge(env: dict[str, Var], account: Account, weak: frozenset[str]) -> Guessable | None:
    """Why the account's password is guessable, or None when it is not, or not decided."""
    if any(_value(env, name) not in (MISSING, "") for name in account.unjudged_by):
        return None
    if account.random_by:
        _, random = _first_set(env, account.random_by)
        if random is None or random not in (MISSING, ""):
            return None
    if _off_network(env, account):
        return None
    created, user = _user(env, account)
    if not created:
        return None
    password_name, password = _first_set(env, account.password_vars)
    if password is None:
        return None
    if password in (MISSING, ""):
        if not account.empty_allowed_by:
            return None
        allow_name, allow = _first_set(env, account.empty_allowed_by)
        if allow is None or allow in (MISSING, ""):
            return None
        shown = f"{password_name} is empty" if password_name else f"{account.password_vars[0]} is not set"
        return Guessable(account, user, shown, f"and {allow_name} is set, so the image starts with no password")
    low = password.lower()
    _, database = _first_set(env, account.database_vars)
    if user is not None and low == user.lower():
        why = "the same as the user name"
    elif database is not None and database not in (MISSING, "") and low == database.lower():
        why = "the same as the database name"
    elif low in weak:
        why = "a stock password on the rule's list"
    else:
        return None
    return Guessable(account, user, _shown(env, password_name or account.password_vars[0], password), why)


# ---- Compose services -----------------------------------------------------------------


def _repository(image: str) -> str:
    """An image reference's repository, lower-cased, without registry host, `library/`, tag or digest."""
    image = image.strip().split("@", 1)[0]
    last_slash = image.rfind("/")
    colon = image.rfind(":")
    if colon > last_slash:
        image = image[:colon]
    repo = image.lower()
    first, slash, rest = repo.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        repo = rest
    for prefix in ("docker/library/", "library/"):
        if repo.startswith(prefix):
            repo = repo[len(prefix):]
            break
    return repo


def _engine_for(repo: str) -> Engine | None:
    for engine in table().engines:
        if repo in engine.images:
            return engine
    return None


def _exposure(fields: dict[str, Node]) -> tuple[str, int] | None:
    network = fields.get("network_mode")
    if isinstance(network, ScalarNode) and str(network.value) == "host":
        return "runs on the host's network", network.start_mark.line + 1
    ports = fields.get("ports")
    texts = {
        item.start_mark.line + 1: str(item.value)
        for item in (ports.value if isinstance(ports, SequenceNode) else [])
        if isinstance(item, ScalarNode)
    }
    for host, line in compose_ports(ports):
        if not is_loopback_bind(host):
            entry = f"port `{texts[line][:120]}`" if line in texts else "a port"
            where = f"on {host}" if host else "on every interface"
            return f"publishes {entry} {where}", line
    return None


def _skipped(env: dict[str, Var], engine: Engine) -> bool:
    for name, values in engine.skip_when:
        value = _value(env, name)
        if value is not None and value != MISSING and value.strip().lower() in values:
            return True
    return False


def _service_finding(service_name: str, service: MappingNode, rel: str) -> Finding | None:
    fields = yaml_fields(service)
    image_node = fields.get("image")
    if not isinstance(image_node, ScalarNode):
        return None
    image = resolve(str(image_node.value))
    if image is None:
        return None
    engine = _engine_for(_repository(image))
    if engine is None:
        return None
    exposed = _exposure(fields)
    if exposed is None:
        return None
    env = environment(fields.get("environment"))
    if _skipped(env, engine):
        return None
    weak = table().weak_passwords
    found = None
    for account in engine.accounts:
        found = _judge(env, account, weak)
        if found is not None:
            break
    if found is None:
        return None
    where, line = exposed
    superuser = found.account.role == "superuser"
    who = f"`{found.user[:80]}`" if found.user is not None else "(its name is not decided by the file)"
    finding = make_finding(
        DATABASE_RULE, rel,
        f"service `{service_name[:80]}` runs {engine.name} (`{str(image_node.value)[:120]}`) and {where}; "
        f"its {'superuser' if superuser else 'user'} {who} has a password anyone can guess: "
        f"{found.how}, {found.why}",
        line,
    )
    if not superuser:
        finding = dataclasses.replace(finding, severity=Severity.HIGH)
    return finding


def _compose_findings(text: str, path: Path, rel: str) -> list[Finding]:
    try:
        docs = compose_yaml_all(text, path)
    except yaml.YAMLError:
        return []
    out: list[Finding] = []
    for doc in docs:
        if not isinstance(doc, MappingNode):
            continue
        services = yaml_fields(doc).get("services")
        if not isinstance(services, MappingNode):
            continue
        for key, service in services.value:
            if isinstance(key, ScalarNode) and isinstance(service, MappingNode):
                finding = _service_finding(str(key.value), service, rel)
                if finding is not None:
                    out.append(finding)
    return out


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report databases a compose file publishes with a password anyone can guess.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    image_re = _image_re()
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for name in sorted(filenames):
            if not name.lower().endswith(_YAML_SUFFIXES):
                continue
            path = Path(dirpath) / name
            try:
                text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
            except OSError:
                continue
            if "services" not in text or image_re.search(text) is None:
                continue
            rel = relative_posix(path, project_root)
            scanned.add(rel)
            findings.extend(_compose_findings(text, path, rel))
    findings.sort(key=lambda f: (f.file_path, f.line_number or 0))
    return findings, scanned

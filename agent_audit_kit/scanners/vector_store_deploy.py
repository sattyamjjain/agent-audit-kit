"""AAK-RAG-VECTORDB-001: a vector store a compose file runs with no authentication and publishes.

A retrieval-augmented agent reads its context from a vector store, and writes to
it as it learns. Whoever reaches a store that asks for no credentials reads every
document embedded in it and can write what the agent will retrieve next. Most
stores start that way in a container, and a compose file that publishes the
port beyond loopback hands that to the network.

`data/vector_store_auth.yaml` lists the stores this rule recognises: the images
each ships as, and the environment variables that turn its authentication on or
off in a container. For each compose service whose image is one of them, the
service's `environment` is read and judged by its row:

* `off_when`: a variable set to one of the listed values switches
  authentication off (Weaviate's anonymous access, Elasticsearch's and
  OpenSearch's security plugin), whatever else is set;
* `on_when`: a variable set to a listed value, or to anything at all for `*`,
  switches it on (Qdrant's API key, Chroma's auth provider, Milvus'
  authorization). With `on_when_tags`, only for an image whose tag starts with
  one of them: Chroma 1.0 dropped its built-in authentication, so its variable
  counts only on a `0.` tag;
* `default_open`: what holds when neither says anything.

A store judged open is reported when the service publishes a port beyond
loopback (`ports` on every interface or a non-loopback address, including an
entry that names only the container port, which Docker publishes on a random
host port) or runs on the host's network. A service that mounts a volume at one
of the row's `config_paths` may set its credentials in a file there, so it is
not judged.

A YAML file is read only when it has a `services` key and names one of the
images; `env_file` files, Kubernetes manifests and Helm values are not read.
"""

from __future__ import annotations

import functools
import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    compose_pairs,
    compose_ports,
    compose_yaml_all,
    is_loopback_bind,
    kept_dirs,
    load_yaml,
    make_finding,
    read_text_capped,
    yaml_fields,
)

VECTOR_STORE_RULE = "AAK-RAG-VECTORDB-001"

_TABLE = Path(__file__).resolve().parent.parent / "data" / "vector_store_auth.yaml"
_YAML_SUFFIXES = (".yml", ".yaml")


@dataclass(frozen=True)
class Store:
    """One row of `data/vector_store_auth.yaml`."""

    name: str
    images: tuple[str, ...]
    on_when: tuple[tuple[str, frozenset[str]], ...]
    on_when_tags: tuple[str, ...]
    off_when: tuple[tuple[str, frozenset[str]], ...]
    default_open: bool
    config_paths: tuple[str, ...]
    how: str


def _conditions(raw: object) -> tuple[tuple[str, frozenset[str]], ...]:
    if not isinstance(raw, dict):
        return ()
    return tuple(
        (str(name), frozenset(str(v).lower() for v in (values if isinstance(values, list) else [values])))
        for name, values in raw.items()
    )


@functools.lru_cache(maxsize=1)
def stores() -> tuple[Store, ...]:
    """The table's rows, read once."""
    data = load_yaml(_TABLE.read_text(encoding="utf-8"), _TABLE)
    return tuple(
        Store(
            name=str(row["name"]),
            images=tuple(str(image).lower() for image in row["images"]),
            on_when=_conditions(row.get("on_when")),
            on_when_tags=tuple(str(tag) for tag in row.get("on_when_tags", ())),
            off_when=_conditions(row.get("off_when")),
            default_open=bool(row["default_open"]),
            config_paths=tuple(str(p).rstrip("/") for p in row.get("config_paths", ())),
            how=str(row["how"]),
        )
        for row in data["stores"]
    )


@functools.lru_cache(maxsize=1)
def _image_re() -> re.Pattern[str]:
    names = sorted({image for store in stores() for image in store.images}, key=len, reverse=True)
    return re.compile("|".join(re.escape(name) for name in names), re.IGNORECASE)


def _repository_and_tag(image: str) -> tuple[str, str]:
    """An image reference's repository, lower-cased, and its tag (`""` when untagged)."""
    image = image.strip().split("@", 1)[0]
    last_slash = image.rfind("/")
    colon = image.rfind(":")
    if colon > last_slash:
        return image[:colon].lower(), image[colon + 1:]
    return image.lower(), ""


def _store_for(repo: str) -> Store | None:
    """The row whose image the repository names, with or without a registry in front."""
    for store in stores():
        for name in store.images:
            if repo == name or repo.endswith("/" + name):
                return store
    return None


def _matches(env: dict[str, str], conditions: tuple[tuple[str, frozenset[str]], ...]) -> str | None:
    for name, values in conditions:
        value = env.get(name)
        if value is None:
            continue
        value = value.strip().strip("'\"").lower()
        if ("*" in values and value) or value in values:
            return name
    return None


def _judge(store: Store, env: dict[str, str], tag: str) -> str | None:
    """Why the store runs open, or None when its environment turns authentication on."""
    off = _matches(env, store.off_when)
    if off is not None:
        return f"`{off}` switches its authentication off"
    on = _matches(env, store.on_when)
    if on is not None:
        if not store.on_when_tags or tag.startswith(store.on_when_tags):
            return None
        return f"`{on}` does nothing in this release ({store.how})"
    if store.default_open:
        return f"nothing in its environment turns authentication on ({store.how})"
    return None


def _mounts_config(volumes: Node | None, store: Store) -> bool:
    if not isinstance(volumes, SequenceNode) or not store.config_paths:
        return False
    for item in volumes.value:
        if isinstance(item, ScalarNode):
            parts = str(item.value).split(":")
            target = parts[1] if len(parts) >= 2 else parts[0]
        elif isinstance(item, MappingNode):
            node = yaml_fields(item).get("target")
            target = str(node.value) if isinstance(node, ScalarNode) else ""
        else:
            continue
        target = target.rstrip("/")
        if any(target == p or target.startswith(p + "/") for p in store.config_paths):
            return True
    return False


def _exposure(fields: dict[str, Node]) -> tuple[str, int] | None:
    network = fields.get("network_mode")
    if isinstance(network, ScalarNode) and str(network.value) == "host":
        return "runs on the host's network", network.start_mark.line + 1
    for host, line in compose_ports(fields.get("ports"), container_only_publishes=True):
        if not is_loopback_bind(host or ""):
            where = f"publishes a port on {host}" if host else "publishes a port on every interface"
            return where, line
    return None


def _service_finding(service_name: str, service: MappingNode, rel: str) -> Finding | None:
    fields = yaml_fields(service)
    image_node = fields.get("image")
    if not isinstance(image_node, ScalarNode):
        return None
    repo, tag = _repository_and_tag(str(image_node.value))
    store = _store_for(repo)
    if store is None or _mounts_config(fields.get("volumes"), store):
        return None
    env = {key: value for key, value, _line in compose_pairs(fields.get("environment"))}
    why = _judge(store, env, tag)
    if why is None:
        return None
    exposed = _exposure(fields)
    if exposed is None:
        return None
    where, line = exposed
    return make_finding(
        VECTOR_STORE_RULE, rel,
        f"service `{service_name[:80]}` runs {store.name} (`{str(image_node.value)[:120]}`) and {where}, "
        f"and {why}: whoever reaches the port reads and writes what the agent retrieves",
        line,
    )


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
    """Report vector stores a compose file runs with no authentication on a published port.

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
            rel = path.relative_to(project_root).as_posix()
            scanned.add(rel)
            findings.extend(_compose_findings(text, path, rel))
    findings.sort(key=lambda f: (f.file_path, f.line_number or 0))
    return findings, scanned

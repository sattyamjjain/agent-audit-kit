"""AAK-LLMGW-001, -002 and -003: LLM gateway configurations and deployments.

An LLM gateway is one endpoint in front of many model providers, holding every
provider key. Two are read here, as their own documents describe them:

* the LiteLLM proxy's `config.yaml`: a `model_list` (each model's
  `litellm_params`, the provider key among them), `general_settings` (the
  master key, the database, the IP allow-list) and `litellm_settings`;
* Kong's `ai-proxy` and `ai-proxy-advanced` plugins, in a declarative `kong.yml`
  or a `KongPlugin` resource: the provider credential under `config.auth`
  (`config.targets[].auth` and `config.embeddings.auth` for the advanced one).

The rules:

* AAK-LLMGW-001: a credential written into the file instead of read from the
  environment or a vault. LiteLLM reads a value from the environment when it is
  written as `os.environ/NAME`, and Kong resolves a `{vault://...}` reference;
  anything else is the secret itself, in the repository. Read: LiteLLM's
  `general_settings.master_key` (it administers the proxy and mints every other
  key), a `general_settings.database_url` with a password in it, and each
  model's `litellm_params.api_key` and `aws_secret_access_key`; Kong's
  `header_value` and `param_value`.
* AAK-LLMGW-002: the LiteLLM proxy told to start with a weak master key, or
  none. LiteLLM 1.104.0 and later refuse to start without a master key, with an
  empty one, or with a known example key, unless `_WEAK_MASTER_SETTING` is the
  YAML boolean true in `general_settings` or `_WEAK_MASTER_ENV` is `true` in
  the environment (`master_key_boot_check.py`; `get_secret_bool`, which takes
  only `true`, in any case). The environment is read from a compose service's
  `environment` and a Kubernetes container's `env`.
* AAK-LLMGW-003: `general_settings.use_x_forwarded_for: true` beside an
  `allowed_ips` list. LiteLLM's `_check_valid_ip` then compares the whole
  `X-Forwarded-For` header, which the client writes, with the allow-list.

A file is read as a LiteLLM config when its first YAML document is a mapping
with a `model_list` list and a `general_settings` or `litellm_settings` mapping.
The other arms read any YAML file that names the plugin or the environment
variable. A value at a fixed depth is read from the composed node; the arms that
look anywhere in a document visit each node once (by `id`), so a block an alias
shares costs one visit. Evidence never repeats a value.
"""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    compose_pairs,
    compose_yaml_all,
    kept_dirs,
    make_finding,
    read_text_capped,
    relative_posix,
    yaml_fields,
)

GATEWAY_LITERAL_RULE = "AAK-LLMGW-001"
GATEWAY_WEAK_MASTER_RULE = "AAK-LLMGW-002"
GATEWAY_FORWARDED_RULE = "AAK-LLMGW-003"

_ENV_PREFIX = "os.environ/"
_WEAK_MASTER_SETTING = "dangerously_permit_weak_or_unset_master_key"
_WEAK_MASTER_ENV = "LITELLM_DANGEROUSLY_PERMIT_WEAK_OR_UNSET_MASTER_KEY"
_KONG_PLUGINS = frozenset({"ai-proxy", "ai-proxy-advanced"})
_KONG_SECRET_FIELDS = ("header_value", "param_value")
#: The credentials a LiteLLM model entry may carry, each readable as `os.environ/NAME`.
_MODEL_SECRET_FIELDS = ("api_key", "aws_secret_access_key")
_YAML_SUFFIXES = (".yml", ".yaml")
_YAML_BOOL = "tag:yaml.org,2002:bool"
#: What PyYAML's `safe_load`, which LiteLLM loads its config with, reads as True.
_YAML_TRUE = frozenset({"true", "yes", "on"})
#: A key backends that take none are given, as LiteLLM's and Kong's examples write it.
_PLACEHOLDER_KEYS = frozenset({
    "none", "null", "empty", "dummy", "fake", "fake-key", "placeholder", "not-needed", "not_needed",
    "unused", "no-key", "nokey", "sk-no-key-required", "ollama", "lm-studio", "anything", "x",
})
#: Shorter than this, a provider key is a placeholder: no provider issues one.
_SHORTEST_KEY = 8


def _scalar(node: Node | None) -> str | None:
    return str(node.value) if isinstance(node, ScalarNode) else None


def _line(node: Node) -> int:
    return node.start_mark.line + 1


def _key_line(mapping: MappingNode, key: str) -> int:
    for k, _ in mapping.value:
        if isinstance(k, ScalarNode) and k.value == key:
            return _line(k)
    return _line(mapping)


def _templated(value: str) -> bool:
    """A value a deployment or a secret store fills in: `${NAME}`, `{{ ... }}`, `{vault://...}`."""
    return "${" in value or "{{" in value or "{vault://" in value


def _literal(value: str | None) -> bool:
    """Whether a config value is a secret written in the file."""
    if value is None:
        return False
    value = value.strip()
    return bool(value) and not value.startswith(_ENV_PREFIX) and not _templated(value)


def _placeholder(value: str) -> bool:
    value = value.strip()
    if value.lower().startswith("bearer "):
        value = value[7:].strip()
    return len(value) < _SHORTEST_KEY or value.lower() in _PLACEHOLDER_KEYS


def _yaml_true(node: Node | None) -> bool:
    """A YAML boolean true: what LiteLLM's `is True` checks accept. A quoted
    `"true"` loads as a string and does not count."""
    return (isinstance(node, ScalarNode) and node.tag == _YAML_BOOL
            and str(node.value).strip().lower() in _YAML_TRUE)


def _each_node(docs: list[Node]) -> list[Node]:
    """Every node of the documents, each once."""
    out: list[Node] = []
    seen: set[int] = set()
    stack: list[Node] = list(docs)
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        out.append(node)
        if isinstance(node, MappingNode):
            for key, value in node.value:
                stack.append(value)
        elif isinstance(node, SequenceNode):
            stack.extend(node.value)
    return out


# ---- LiteLLM: AAK-LLMGW-001, -002 and -003 in the config ------------------------------


def _litellm_root(docs: list[Node]) -> MappingNode | None:
    """The config's first document, when it has LiteLLM's shape."""
    root = next((doc for doc in docs if isinstance(doc, MappingNode)), None)
    if root is None:
        return None
    fields = yaml_fields(root)
    if not isinstance(fields.get("model_list"), SequenceNode):
        return None
    if not any(isinstance(fields.get(key), MappingNode) for key in ("general_settings", "litellm_settings")):
        return None
    return root


def _url_password(url: str) -> bool:
    try:
        return bool(urlsplit(url.strip()).password)
    except ValueError:
        return False


def _general(general: MappingNode, rel: str) -> list[Finding]:
    fields = yaml_fields(general)
    out: list[Finding] = []
    if _literal(_scalar(fields.get("master_key"))):
        out.append(make_finding(
            GATEWAY_LITERAL_RULE, rel,
            "`general_settings.master_key` is written in the config, not read from the environment "
            "(`os.environ/NAME`): whoever reads the file administers the proxy and mints its keys",
            _key_line(general, "master_key"),
        ))
    database = _scalar(fields.get("database_url"))
    if _literal(database) and _url_password(database or ""):
        out.append(make_finding(
            GATEWAY_LITERAL_RULE, rel,
            "`general_settings.database_url` carries its password in the config, not read from the "
            "environment (`os.environ/NAME`): the database holds every virtual key and spend record",
            _key_line(general, "database_url"),
        ))
    if _yaml_true(fields.get(_WEAK_MASTER_SETTING)):
        out.append(make_finding(
            GATEWAY_WEAK_MASTER_RULE, rel,
            f"`general_settings.{_WEAK_MASTER_SETTING}` is true, so the proxy starts with no master key, "
            "an empty one or a known example key, and that key administers the proxy",
            _key_line(general, _WEAK_MASTER_SETTING),
        ))
    allowed = fields.get("allowed_ips")
    if _yaml_true(fields.get("use_x_forwarded_for")) and isinstance(allowed, SequenceNode) and allowed.value:
        out.append(make_finding(
            GATEWAY_FORWARDED_RULE, rel,
            "`general_settings.use_x_forwarded_for: true` beside `allowed_ips`: the IP allow-list is "
            "compared with the `X-Forwarded-For` header, which the client writes",
            _key_line(general, "use_x_forwarded_for"),
        ))
    return out


def _models(models: SequenceNode, rel: str) -> list[Finding]:
    out: list[Finding] = []
    for item in models.value:
        if not isinstance(item, MappingNode):
            continue
        item_fields = yaml_fields(item)
        params = item_fields.get("litellm_params")
        if not isinstance(params, MappingNode):
            continue
        param_fields = yaml_fields(params)
        name = (_scalar(item_fields.get("model_name")) or "a model")[:80]
        for field in _MODEL_SECRET_FIELDS:
            value = _scalar(param_fields.get(field))
            if _literal(value) and not _placeholder(value or ""):
                out.append(make_finding(
                    GATEWAY_LITERAL_RULE, rel,
                    f"`model_list` entry `{name}` writes its provider `{field}` in the config, not read "
                    "from the environment (`os.environ/NAME`)",
                    _key_line(params, field),
                ))
    return out


def _litellm_findings(root: MappingNode, rel: str) -> list[Finding]:
    fields = yaml_fields(root)
    out: list[Finding] = []
    general = fields.get("general_settings")
    if isinstance(general, MappingNode):
        out.extend(_general(general, rel))
    models = fields.get("model_list")
    if isinstance(models, SequenceNode):
        out.extend(_models(models, rel))
    return out


# ---- LiteLLM: AAK-LLMGW-002 in a deployment ------------------------------------------


def _env_entries(node: Node) -> list[tuple[str, str, int]]:
    """(name, value, line) of a compose `environment` or a Kubernetes `env` list."""
    pairs = compose_pairs(node)
    if isinstance(node, SequenceNode):
        for item in node.value:
            if isinstance(item, MappingNode):
                fields = yaml_fields(item)
                name, value = _scalar(fields.get("name")), _scalar(fields.get("value"))
                if name is not None and value is not None:
                    pairs.append((name, value, _line(item)))
    return pairs


def _deployment_findings(nodes: list[Node], rel: str) -> list[Finding]:
    """One finding per line that switches the variable on: services that share
    one block through an alias share its line, and get one finding."""
    out: list[Finding] = []
    lines: set[int] = set()
    blocks: set[int] = set()
    for node in nodes:
        if not isinstance(node, MappingNode):
            continue
        for key, value in node.value:
            if not (isinstance(key, ScalarNode) and key.value in ("environment", "env")) or id(value) in blocks:
                continue
            blocks.add(id(value))
            for name, setting, line in _env_entries(value):
                if line in lines:
                    continue
                if name == _WEAK_MASTER_ENV and setting.strip().strip("'\"").strip().lower() == "true":
                    lines.add(line)
                    out.append(make_finding(
                        GATEWAY_WEAK_MASTER_RULE, rel,
                        f"`{_WEAK_MASTER_ENV}` is `true` for the proxy: it starts with no master key, an "
                        "empty one or a known example key, and that key administers the proxy",
                        line,
                    ))
    return out


# ---- Kong: AAK-LLMGW-001 -------------------------------------------------------------


def _kong_auth_blocks(config: MappingNode) -> list[MappingNode]:
    fields = yaml_fields(config)
    blocks = [fields.get("auth")]
    embeddings = fields.get("embeddings")
    if isinstance(embeddings, MappingNode):
        blocks.append(yaml_fields(embeddings).get("auth"))
    targets = fields.get("targets")
    if isinstance(targets, SequenceNode):
        blocks.extend(yaml_fields(t).get("auth") for t in targets.value if isinstance(t, MappingNode))
    return [block for block in blocks if isinstance(block, MappingNode)]


def _kong_findings(nodes: list[Node], rel: str) -> list[Finding]:
    out: list[Finding] = []
    for node in nodes:
        if not isinstance(node, MappingNode):
            continue
        fields = yaml_fields(node)
        plugin = _scalar(fields.get("name")) or _scalar(fields.get("plugin"))
        config = fields.get("config")
        if plugin not in _KONG_PLUGINS or not isinstance(config, MappingNode):
            continue
        for auth in _kong_auth_blocks(config):
            auth_fields = yaml_fields(auth)
            for field in _KONG_SECRET_FIELDS:
                value = _scalar(auth_fields.get(field))
                if _literal(value) and not _placeholder(value or ""):
                    out.append(make_finding(
                        GATEWAY_LITERAL_RULE, rel,
                        f"Kong `{plugin}` plugin writes its provider credential in `auth.{field}`, not a "
                        "vault reference (`{vault://env/NAME}`)",
                        _key_line(auth, field),
                    ))
    return out


# ---- Entry point ---------------------------------------------------------------------


def _file_findings(text: str, path: Path, rel: str) -> tuple[list[Finding], bool]:
    """A file's findings, and whether it is a gateway file at all."""
    names_env = _WEAK_MASTER_ENV in text
    names_kong = "ai-proxy" in text
    if "model_list" not in text and not names_env and not names_kong:
        return [], False
    try:
        docs = compose_yaml_all(text, path)
    except yaml.YAMLError:
        return [], False
    root = _litellm_root(docs)
    found = _litellm_findings(root, rel) if root is not None else []
    if names_env or names_kong:
        nodes = _each_node(docs)
        if names_env:
            found.extend(_deployment_findings(nodes, rel))
        if names_kong:
            found.extend(_kong_findings(nodes, rel))
    return found, root is not None or bool(found)


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report LLM gateway configs and deployments that expose its keys or its admin routes.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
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
            rel = relative_posix(path, project_root)
            found, gateway = _file_findings(text, path, rel)
            if gateway:
                scanned.add(rel)
            findings.extend(found)
    findings.sort(key=lambda f: (f.file_path, f.line_number or 0, f.rule_id))
    return findings, scanned

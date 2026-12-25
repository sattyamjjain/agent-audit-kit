"""AAK-GUARDRAIL-001: a NeMo Guardrails configuration with models and no input or output rail.

NVIDIA NeMo Guardrails reads a configuration folder: YAML files (`config.yml` by
convention) that name the models (`models`, each with a `type` and an `engine`)
and the rails, and Colang files (`.co`) that define flows. An input rail checks
what the user sends before the model sees it, an output rail checks what the
model returns before the user sees it; both are lists of flow names under
`rails.input.flows` and `rails.output.flows`. A configuration that names models
and lists neither runs the model with only the dialog flows its Colang files
define, so a project that ships it as its guardrail has none on either side.

What is read: every `config.yml` and `config.yaml` whose `models` list holds a
mapping with both `type` and `engine`, NeMo's model entry. NeMo's `_load_path`
merges every `.yml` and `.yaml` file of the folder and its subfolders into one
configuration, so the rails may sit in another of them: before reporting, those
files (the first `_SIBLINGS_READ` in walk order) are read for a rail list too. A
configuration that sets `colang_version` to 2.x and lists no rail is not judged:
Colang 2 can activate rails in its `.co` files, which this rule does not read.

LOW: the missing rail is a gap in a defence, not an opening, and a project can
check input and output in its own code.
"""

from __future__ import annotations

import os
from pathlib import Path

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    compose_yaml_all,
    kept_dirs,
    make_finding,
    read_text_capped,
    relative_posix,
    yaml_fields,
)

GUARDRAIL_RULE = "AAK-GUARDRAIL-001"

_CONFIG_NAMES = frozenset({"config.yml", "config.yaml"})
_YAML_SUFFIXES = (".yml", ".yaml")
#: Other YAML files of a configuration folder read for its rails, in name order.
_SIBLINGS_READ = 20


def _documents(path: Path) -> list[Node] | None:
    """The composed documents of a YAML file, or None when it cannot be read."""
    try:
        text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
    except OSError:
        return None
    try:
        return compose_yaml_all(text, path)
    except yaml.YAMLError:
        return None


def _first_mapping(docs: list[Node]) -> MappingNode | None:
    return next((doc for doc in docs if isinstance(doc, MappingNode)), None)


def _is_model_entry(node: Node) -> bool:
    return isinstance(node, MappingNode) and {"type", "engine"} <= set(yaml_fields(node))


def _flows_listed(node: Node | None) -> bool:
    """Whether a `flows` value lists at least one flow."""
    if isinstance(node, SequenceNode):
        return bool(node.value)
    return isinstance(node, ScalarNode) and bool(str(node.value).strip())


def _rails(root: MappingNode) -> tuple[bool, bool]:
    """(input rail listed, output rail listed) in one file's `rails` block."""
    rails = yaml_fields(root).get("rails")
    if not isinstance(rails, MappingNode):
        return False, False
    fields = yaml_fields(rails)
    listed = []
    for side in ("input", "output"):
        block = fields.get(side)
        listed.append(isinstance(block, MappingNode) and _flows_listed(yaml_fields(block).get("flows")))
    return listed[0], listed[1]


def _colang_2(root: MappingNode) -> bool:
    version = yaml_fields(root).get("colang_version")
    return isinstance(version, ScalarNode) and str(version.value).strip().startswith("2")


def _model_names(models: SequenceNode) -> str:
    shown = []
    for item in models.value:
        if not _is_model_entry(item):
            continue
        fields = yaml_fields(item)
        parts = [str(fields[key].value) for key in ("type", "engine", "model")
                 if isinstance(fields.get(key), ScalarNode)]
        shown.append(" ".join(parts))
    return ", ".join(shown[:3]) + (", ..." if len(shown) > 3 else "")


def _folder_yaml(folder: Path, skip: Path, project_root: Path) -> list[Path]:
    """The folder's other YAML files, its subfolders' included, in walk order, at most `_SIBLINGS_READ`."""
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(folder):
        dirnames[:] = sorted(kept_dirs(dirpath, dirnames, project_root))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if name.lower().endswith(_YAML_SUFFIXES) and path != skip:
                out.append(path)
                if len(out) >= _SIBLINGS_READ:
                    return out
    return out


def _siblings_list_rails(path: Path, project_root: Path) -> bool:
    """Whether another YAML file NeMo Guardrails would merge into the configuration lists a rail."""
    for other in _folder_yaml(path.parent, path, project_root):
        docs = _documents(other)
        root = _first_mapping(docs) if docs else None
        if root is not None and any(_rails(root)):
            return True
    return False


def _check(path: Path, project_root: Path, rel: str) -> list[Finding]:
    docs = _documents(path)
    root = _first_mapping(docs) if docs else None
    if root is None:
        return []
    models = yaml_fields(root).get("models")
    if not isinstance(models, SequenceNode) or not any(_is_model_entry(item) for item in models.value):
        return []
    if _colang_2(root) or any(_rails(root)) or _siblings_list_rails(path, project_root):
        return []
    key_line = next(
        (k.start_mark.line + 1 for k, _ in root.value if isinstance(k, ScalarNode) and k.value == "models"),
        models.start_mark.line + 1,
    )
    return [make_finding(
        GUARDRAIL_RULE, rel,
        f"NeMo Guardrails configuration names models ({_model_names(models)}) but lists no input rail "
        "(`rails.input.flows`) and no output rail (`rails.output.flows`): nothing checks what reaches "
        "the model or what it returns",
        key_line,
    )]


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report NeMo Guardrails configurations that name models and no input or output rail.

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
            if name not in _CONFIG_NAMES:
                continue
            path = Path(dirpath) / name
            if not path.is_file():
                continue
            rel = relative_posix(path, project_root)
            scanned.add(rel)
            findings.extend(_check(path, project_root, rel))
    findings.sort(key=lambda f: (f.file_path, f.line_number or 0))
    return findings, scanned

#!/usr/bin/env python3
"""Regenerate, or check, the configuration and environment reference pages.

Both pages are written from one table each, so a key or a variable cannot be
added without reaching its page:

- docs/reference/configuration.md, from `agent_audit_kit.commands._config_keys`:
  `<!-- config-keys:begin -->` ... `<!-- config-keys:end -->` holds a row per key
  `.agent-audit-kit.yml` may set, `<!-- config-gate:begin -->` ... the keys under
  `gate:`;
  `<!-- config-cli-only:begin -->` ... `<!-- config-cli-only:end -->` a row per
  setting only the command line chooses, with why;
- docs/reference/environment.md, from `agent_audit_kit.envvars`:
  `<!-- env-vars:begin -->` ... `<!-- env-vars:end -->` a row per variable, and
  `<!-- env-dynamic:begin -->` ... `<!-- env-dynamic:end -->` the reads with no
  fixed variable name (`envvars.DYNAMIC_READS`);
- docs/reference/policy.md, from `schema/policy-v1.schema.json`:
  `<!-- policy-keys:begin -->` ... `<!-- policy-keys:end -->` a table per object
  of an org policy file (the top level, `floor`, `floor.waivers`) and what an
  entry of each list is.

The prose around the markers is written by hand. Each key's `scan` flag is read
from the `scan` command's own options, so a renamed flag moves the page too.

Usage:
    python scripts/gen_reference.py            # rewrite the generated regions
    python scripts/gen_reference.py --check    # exit 1 if they differ from the tables

Callers: `make reference` / `make reference-check`, the `counts` job in ci.yml,
and tests/test_gen_reference.py, which asserts the same equality.
"""

from __future__ import annotations

import argparse
import difflib
import inspect
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PAGE = REPO_ROOT / "docs" / "reference" / "configuration.md"
ENV_PAGE = REPO_ROOT / "docs" / "reference" / "environment.md"
POLICY_PAGE = REPO_ROOT / "docs" / "reference" / "policy.md"
POLICY_SCHEMA = REPO_ROOT / "schema" / "policy-v1.schema.json"

REGIONS = {
    CONFIG_PAGE: ("config-keys", "config-gate", "config-cli-only"),
    ENV_PAGE: ("env-vars", "env-dynamic"),
    POLICY_PAGE: ("policy-keys",),
}

_TYPES = {
    "bool": "boolean",
    "int": "whole number",
    "str": "text",
    "list": "list or comma-separated string",
    "map": "map",
}


def _import_path() -> None:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))


def _or_list(items: list[str]) -> str:
    if len(items) < 3:
        return " or ".join(items)
    return ", ".join(items[:-1]) + " or " + items[-1]


def _type_cell(key: Any) -> str:
    if key.value:
        return key.value
    if key.kind == "choice":
        return _or_list([f"`{c}`" for c in key.choices])
    return _TYPES[key.kind]


def _default_cell(key: Any) -> str:
    if key.default_doc:
        return key.default_doc
    value = key.default
    if value is None or value == ():
        return "none"
    if isinstance(value, bool):
        return f"`{str(value).lower()}`"
    return f"`{value}`"


def _scan_options() -> dict[str, Any]:
    _import_path()
    import click

    from agent_audit_kit.commands.scan import scan_cmd

    return {p.name: p for p in scan_cmd.params if isinstance(p, click.Option) and p.name}


def _flag_cell(option: Any, *, metavar: bool = False) -> str:
    opts = sorted(option.opts, key=lambda o: (o.startswith("--"), o))
    shown = [f"`{o}`" for o in opts]
    if metavar and option.metavar and not option.is_flag:
        shown[-1] = f"`{opts[-1]} {option.metavar}`"
    return ", ".join(shown)


def render_config_keys() -> str:
    _import_path()
    from agent_audit_kit.commands._config_keys import CONFIG_KEYS

    options = _scan_options()
    rows = [
        "| Key | Type | Default | Command line | Nested config | Since | Meaning |",
        "|---|---|---|---|---|---|---|",
    ]
    nested = {"root": "no", "any": "yes", "nested": "only"}
    for key in CONFIG_KEYS:
        if not key.repo_settable or "." in key.name:
            continue
        flag = _flag_cell(options[key.param]) if key.param else "none"
        rows.append(
            f"| `{key.name}` | {_type_cell(key)} | {_default_cell(key)} | {flag} | {nested[key.where]} "
            f"| {key.since} | {key.doc} |"
        )
    return "\n".join(rows)


def render_config_gate() -> str:
    _import_path()
    from agent_audit_kit.commands._config_keys import CONFIG_KEYS

    rows = ["| Key | Values | Default | Since | Meaning |", "|---|---|---|---|---|"]
    for key in CONFIG_KEYS:
        if key.name.startswith("gate."):
            rows.append(
                f"| `{key.name.split('.', 1)[1]}` | {_type_cell(key)} | {_default_cell(key)} | {key.since} "
                f"| {key.doc} |"
            )
    return "\n".join(rows)


def render_config_cli_only() -> str:
    _import_path()
    from agent_audit_kit.commands._config_keys import CONFIG_KEYS

    options = _scan_options()
    rows = ["| Flag | Why it has no key |", "|---|---|"]
    for key in CONFIG_KEYS:
        if key.repo_settable:
            continue
        rows.append(f"| {_flag_cell(options[key.param], metavar=True)} | {key.doc} |")
    return "\n".join(rows)


def render_env_vars() -> str:
    _import_path()
    from agent_audit_kit.envvars import ENV_VARS

    rows = ["| Variable | What it does | Network | Secret | Since |", "|---|---|---|---|---|"]
    for var in ENV_VARS:
        rows.append(
            f"| `{var.name}` | {var.purpose} | {'yes' if var.network else 'no'} | {'yes' if var.secret else 'no'} "
            f"| {var.since or 'Python'} |"
        )
    return "\n".join(rows)


def render_env_dynamic() -> str:
    _import_path()
    from agent_audit_kit.envvars import DYNAMIC_READS

    return "\n".join(f"- {read.how}" for read in sorted(DYNAMIC_READS, key=lambda r: r.how))


def _schema_type(node: dict[str, Any], defs: dict[str, Any]) -> str:
    """A property's Type cell: its enum, const or type, following one `$ref`."""
    ref = node.get("$ref")
    if isinstance(ref, str):
        node = {**defs[ref.rsplit("/", 1)[-1]], **{k: v for k, v in node.items() if k != "$ref"}}
    if "const" in node:
        return f"`{node['const']}`"
    if "enum" in node:
        return ", ".join(f"`{v}`" for v in node["enum"])
    kind = node.get("type", "")
    if kind == "array":
        cap = f", at most {node['maxItems']:,}" if "maxItems" in node else ""
        return f"list{cap}"
    if kind == "integer" and "minimum" in node:
        return f"whole number, {node['minimum']} or more"
    return {"object": "map", "string": "text", "boolean": "boolean"}.get(kind, "map" if "properties" in node else "")


def _schema_table(node: dict[str, Any], defs: dict[str, Any], required: tuple[str, ...] = ()) -> str:
    rows = ["| Key | Type | Required | Meaning |", "|---|---|---|---|"]
    for name, prop in node["properties"].items():
        ref = prop.get("$ref", "")
        target = defs.get(ref.rsplit("/", 1)[-1], {}) if ref else {}
        meaning = prop.get("description") or target.get("description", "")
        need = "yes" if name in required else "no"
        rows.append(f"| `{name}` | {_schema_type(prop, defs)} | {need} | {meaning.replace('|', '/')} |")
    return "\n".join(rows)


def render_policy_keys() -> str:
    import json

    schema = json.loads(POLICY_SCHEMA.read_text(encoding="utf-8"))
    defs = schema["$defs"]
    floor = defs["floor"]
    parts = [
        "### Top level", "", _schema_table(schema, defs, tuple(schema.get("required", ()))), "",
        "### `floor`", "", _schema_table(floor, defs), "",
        "### `floor.waivers`", "", _schema_table(floor["properties"]["waivers"], defs), "",
    ]
    for key, title in (("serverPattern", "`servers` entries"), ("hostPattern", "`hosts` entries"),
                       ("packageEntry", "`packages` entries")):
        parts += [f"### {title}", "", defs[key]["description"], ""]
    return "\n".join(parts).rstrip()


_RENDER = {
    "policy-keys": render_policy_keys,
    "config-keys": render_config_keys,
    "config-gate": render_config_gate,
    "config-cli-only": render_config_cli_only,
    "env-vars": render_env_vars,
    "env-dynamic": render_env_dynamic,
}


def _replace(page: Path, text: str, region: str, body: str) -> str:
    begin, end = f"<!-- {region}:begin -->", f"<!-- {region}:end -->"
    start = text.find(begin)
    stop = text.find(end, start + len(begin)) if start >= 0 else -1
    if start < 0 or stop < 0:
        raise SystemExit(f"gen_reference: {page.name} lost its {begin} ... {end} markers")
    return text[: start + len(begin)] + "\n" + body + "\n" + text[stop:]


def rendered(page: Path, page_text: str) -> str:
    """`page_text` with every generated region of `page` rewritten from its table."""
    for region in REGIONS[page]:
        page_text = _replace(page, page_text, region, _RENDER[region]())
    return page_text


def check(pages: list[Path]) -> int:
    """0 when every page's generated regions match the tables, else 1 with the
    first differing lines and the command that regenerates them."""
    status = 0
    for page in pages:
        try:
            have = page.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"reference-check: cannot read {page}: {exc}")
            status = 1
            continue
        want = rendered(page, have)
        if have == want:
            print(f"reference-check: {page.name} matches its table.")
            continue
        diff = difflib.unified_diff(have.splitlines(), want.splitlines(), "committed", "generated", lineterm="", n=0)
        shown = [line for line in diff if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))]
        print(f"reference-check: {page} differs from its table ({len(shown)} changed line(s)); "
              "run `make reference` and commit the result.")
        for line in shown[:12]:
            print(f"  {line}")
        if len(shown) > 12:
            print(f"  ... {len(shown) - 12} more")
        status = 1
    return status


def write(pages: list[Path]) -> int:
    for page in pages:
        page.write_text(rendered(page, page.read_text(encoding="utf-8")), encoding="utf-8")
        print(f"wrote {page}")
    return 0


def main(argv: list[str] | None = None) -> int:
    doc = inspect.getdoc(sys.modules[__name__]) or ""
    parser = argparse.ArgumentParser(description=doc.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="Fail if a generated region is stale.")
    args = parser.parse_args(argv)
    pages = list(REGIONS)
    return check(pages) if args.check else write(pages)


if __name__ == "__main__":
    raise SystemExit(main())

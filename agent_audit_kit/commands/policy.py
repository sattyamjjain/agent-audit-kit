"""`aak policy`: check an org policy file, and show the settings a scan would run with.

`aak policy validate FILE` reads a local policy as `aak scan` does and also
refuses what a scan only warns about (a rule id this release does not know);
exit 0 when the policy is usable, 2 when not. `aak policy show [PATH]` works out
every setting `aak scan PATH` would use, with where each came from (`default`,
`org-default`, `repo`, `cli`, `floor`), the clamps the floor makes, and the
locked rules, without scanning. Neither connects anywhere unless `show` is given
`--allow-policy-fetch` for a URL not in the cache.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click

from agent_audit_kit.commands._common import EXIT_ERROR, _apply_config_defaults, _load_config, _to_list

__all__ = ["policy_group"]

#: The value of `aak policy show --format json`'s `schemaVersion`.
SHOW_SCHEMA_VERSION = "policy-show-v1"


@click.group("policy")
def policy_group() -> None:
    """Check an org policy, and show the settings a scan would run with."""


@policy_group.command("validate")
@click.argument("file", type=click.Path(dir_okay=False))
def validate_cmd(file: str) -> None:
    """Check the policy FILE; exit 0 when a scan can use it, 2 when not."""
    from agent_audit_kit.policy import PolicyError, PolicyRefused, PolicySource, load_policy

    try:
        policy = load_policy(PolicySource(file, "aak policy validate", path=Path(file)))
    except (PolicyError, PolicyRefused) as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    if policy.unknown_rules:
        for where in policy.unknown_rules:
            click.echo(f"Error: {where} names no rule this release knows", err=True)
        sys.exit(EXIT_ERROR)
    lists = {
        "servers": len(policy.servers.allow.patterns) + len(policy.servers.deny.patterns),
        "hosts": len(policy.hosts.allow.patterns) + len(policy.hosts.deny.patterns),
        "packages": len(policy.packages.allow) + len(policy.packages.deny),
    }
    click.echo(
        f"{policy.label} is valid: {len(policy.defaults)} default(s), {len(policy.severity_overrides)} severity "
        f"override(s), list entries: {', '.join(f'{k} {v}' for k, v in lists.items())}."
    )


def _settings(
    config: dict[str, Any], project_root: Path, *, org_policy: str | None, config_path: str | None,
    allow_fetch: bool,
) -> dict[str, Any]:
    """What `aak scan PATH` would run with, as one document."""
    from agent_audit_kit.commands._config_keys import CONFIG_KEYS
    from agent_audit_kit.policy import chosen_source, load_policy
    from agent_audit_kit.policy import merge
    from agent_audit_kit.rules.builtin import all_rule_ids
    from agent_audit_kit.suppression import load_suppression_settings, utc_today

    source, notes = chosen_source(org_policy, config, project_root=project_root, config_path=config_path)
    policy = load_policy(source, allow_fetch=allow_fetch) if source is not None else None
    layered = merge.layered_config(config, policy)
    merged_from: dict[str, str] = {}
    merged = _apply_config_defaults(
        layered, output_format="console", min_severity="low", fail_on=None, output_file=None,
        include_user_config=False, ignore_paths=None, rules=None, exclude_rules=None, verbose=False,
        show_score=False, owasp_report=False, compliance=None, verify_secrets=False, diff_base=None,
        llm_scan=False, given=frozenset(), sources=merged_from, operator=merge.operator_settings(policy),
    )
    sources = merge.setting_sources(config, merged_from)
    clamps: list[merge.Clamp] = []
    locked: frozenset[str] = frozenset()
    if policy is not None:
        _allowed, clamps = merge.clamp_settings(merged, sources, policy, allow_scanner_failure=False,
                                                config_name=config_path or ".agent-audit-kit.yml")
        locked = merge.locked_rule_ids(policy, all_rule_ids())
        _rules, excludes, ignores, more = merge.clamp_rules(
            None, _to_list(merged["exclude_rules"]), _to_list(merged["ignore_paths"]), policy, locked, sources,
            config_name=config_path or ".agent-audit-kit.yml",
        )
        merged["exclude_rules"], merged["ignore_paths"] = excludes, ignores
        clamps += more
        waivers = load_suppression_settings(layered, project_root).waivers
        clamps += merge.clamp_waivers(waivers, policy, locked, utc_today())[1]
    rows = [
        {"key": key.name, "value": merged[key.param], "source": sources.get(key.param, "default")}
        for key in CONFIG_KEYS if key.param in merged and (key.repo_settable or key.policy_settable)
    ]
    return {
        "schemaVersion": SHOW_SCHEMA_VERSION,
        "policy": None if policy is None else {
            "name": policy.name, "source": policy.source, "sha256": policy.sha256,
        },
        "notes": notes + ([f"{where} names no rule this release knows" for where in policy.unknown_rules]
                          if policy is not None else []),
        "settings": rows,
        "clamps": [clamp.line(policy) for clamp in clamps] if policy is not None else [],
        "lockedRules": sorted(locked),
    }


@policy_group.command("show")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False))
@click.option("--org-policy", "org_policy", default=None, metavar="SOURCE",
              help="The org policy, as `aak scan --org-policy` takes it. Default: AAK_ORG_POLICY, else the "
                   "config's extends.")
@click.option("--allow-policy-fetch", "allow_policy_fetch", is_flag=True, default=False,
              help="Download a policy URL that is not in the cache, as `aak scan --allow-policy-fetch` does.")
@click.option("--config", "config_path", type=click.Path(), default=None,
              help="The .agent-audit-kit.yml to read, as `aak scan --config` takes it.")
@click.option("--format", "output_format", type=click.Choice(["text", "json"]), default="text",
              help="text for people, json for a script.")
def show_cmd(path: str, org_policy: str | None, allow_policy_fetch: bool, config_path: str | None,
             output_format: str) -> None:
    """Show every setting `aak scan PATH` would use, where each came from, and what the floor changes."""
    project_root = Path(path)
    try:
        config = _load_config(config_path, project_root)
        shown = _settings(config, project_root, org_policy=org_policy, config_path=config_path,
                          allow_fetch=allow_policy_fetch)
    except Exception as exc:  # noqa: BLE001 — every refusal is a usage error, printed as aak scan prints it
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    if output_format == "json":
        click.echo(json.dumps(shown, indent=2, default=str))
        return
    click.echo(_text(shown))


def _text(shown: dict[str, Any]) -> str:
    policy = shown["policy"]
    lines = [
        f"Org policy: {policy['name']} (sha256 {policy['sha256'][:8]}, from {policy['source']})"
        if policy else "Org policy: none (no --org-policy, AAK_ORG_POLICY or extends)"
    ]
    lines.extend(f"Note: {note}" for note in shown["notes"])
    width = max(len(row["key"]) for row in shown["settings"])
    lines.append("")
    lines.append(f"{'Setting'.ljust(width)}  {'Source'.ljust(11)}  Value")
    for row in shown["settings"]:
        value = row["value"]
        text = "" if value is None else ",".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)
        lines.append(f"{row['key'].ljust(width)}  {row['source'].ljust(11)}  {text}")
    if shown["clamps"]:
        lines.append("")
        lines.extend(shown["clamps"])
    if shown["lockedRules"]:
        lines.append("")
        lines.append(f"Locked rules ({len(shown['lockedRules'])}): {', '.join(shown['lockedRules'])}")
    return "\n".join(lines)

"""Constants and config helpers shared by ``cli`` and the command modules.

Extracted from ``cli.py`` unchanged. They live here rather than in ``cli`` so a
command module can use them without importing ``cli``, which imports the command
modules to register them — see ``agent_audit_kit.commands.__init__``.

``cli`` re-exports all of these, so existing imports from
``agent_audit_kit.cli`` continue to resolve.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Collection, Mapping
from pathlib import Path
from typing import Any

import click

from agent_audit_kit.commands._config_keys import (
    CONFIG_KEYS,
    DEFAULT_FAIL_ON,
    DEFAULT_MAX_SCAN_TIME,
    FAIL_ON_CHOICES,
    SARIF_SUPPRESSED_CHOICES,
    SCAN_FORMATS,
    cli_set,
)
from agent_audit_kit.models import Severity
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, load_yaml, read_text_capped

SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}

# FAIL_ON_CHOICES, DEFAULT_FAIL_ON and SARIF_SUPPRESSED_CHOICES are defined
# beside the config keys that take them (`_config_keys`) and re-exported here.
__all__ = [
    "DEFAULT_FAIL_ON",
    "EXIT_ERROR",
    "EXIT_FINDINGS",
    "EXIT_PASS",
    "FAIL_ON_CHOICES",
    "SARIF_SUPPRESSED_CHOICES",
    "SEVERITY_MAP",
    "write_report",
]

# Exit codes
EXIT_PASS = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def write_report(path: str | Path, data: str | bytes, project_root: Path | None) -> None:
    """Write a command's output file (`_output_file.write_output`), or say why it could
    not be written and exit 2."""
    from agent_audit_kit._output_file import write_output

    try:
        write_output(Path(path), data, project_root)
    except OSError as exc:
        click.echo(f"Error: cannot write {path}: {exc.strerror or exc}", err=True)
        sys.exit(EXIT_ERROR)


def _to_list(value: str | list[str] | None) -> list[str] | None:
    """Normalise a CLI string or YAML list into a Python list.

    Args:
        value: A comma-separated string, a list of strings, or None.

    Returns:
        A list of stripped strings, or None if the input is falsy.
    """
    if not value:
        return None
    if isinstance(value, list):
        return [str(v).strip() for v in value if v]
    return [v.strip() for v in value.split(",") if v.strip()]


def _load_config(config_path: str | None, project_root: Path) -> dict[str, Any]:
    """Load configuration from YAML file.

    Args:
        config_path: Explicit path to config file, or None for auto-detect.
        project_root: Project root directory for auto-detection.

    Returns:
        Dictionary of configuration values, empty if no config found.
    """
    if config_path:
        p = Path(config_path)
    else:
        p = project_root / ".agent-audit-kit.yml"

    if not p.is_file():
        return {}

    # The scanned repository can carry this file, so it is read the way the
    # scanners read a repository's YAML: a regular file of at most 1 MB, nested
    # no deeper than 100 levels and not grown past its bound by aliases (a
    # refusal raises a YAMLError, which `aak scan` reports as an error).
    data = load_yaml(read_text_capped(p, CONFIG_MAX_BYTES), p)

    return data if isinstance(data, dict) else {}


def _apply_config_defaults(
    config: dict[str, Any],
    output_format: str,
    min_severity: str,
    fail_on: str | None,
    output_file: str | None,
    include_user_config: bool,
    ignore_paths: str | None,
    rules: str | None,
    exclude_rules: str | None,
    verbose: bool,
    show_score: bool,
    owasp_report: bool,
    compliance: str | None,
    verify_secrets: bool,
    diff_base: str | None,
    llm_scan: bool,
    max_feed_age: int | None = None,
    fail_on_stale_feed: bool = False,
    baseline: str | None = None,
    sarif_suppressed: str | None = None,
    include_advisory: bool = False,
    max_scan_time: int | None = None,
    *,
    given: Collection[str] | None = None,
    sources: dict[str, str] | None = None,
    operator: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Merge config file defaults with CLI flags. CLI flags take priority.

    One pass over `_config_keys.CONFIG_KEYS`: for each key with a `scan`
    parameter among the arguments, the command line's value when it was set
    there (`_config_keys.cli_set`: Click says so through `given`, or code such
    as `--ci` changed it from the default), else the config's, else the built-in
    default. A key only the command line sets (`output`) never comes from the
    file. `aak scan` passes `given` from `_config_keys.given_params`, so an
    explicit `--format console` wins over a config's `format: json`; a caller
    without a Click context leaves it None and gets the compare-to-default test
    alone, as before.

    Returns:
        Merged settings dictionary, keyed by the `scan` parameter names.

    `baseline` is the `--baseline` value, else the config's `baseline`, which is
    read relative to the scanned directory (`baseline_from_config` says which).
    `waivers` and `inline-suppressions` are read by
    `suppression.load_suppression_settings`.

    `fail_on` is `--fail-on` (which `--ci` has already set to high), else the
    config's `fail-on`, else `DEFAULT_FAIL_ON`; `fail_on_default` says the last
    of the three applied, so the gate can say why a build failed that set no
    threshold.

    `sources`, when given, is filled with where each merged value came from,
    by `scan` parameter: `cli`, `file` or `default` (an org policy's clamp lines
    name who asked, `policy.merge.setting_sources`).

    `operator` is the command-line switches an org policy the operator named turns
    on (`policy.merge.operator_settings`); `config` never sets one, whatever it holds.

    Raises:
        ValueError: The config's `max-feed-age` is not a whole number of days,
            0 or more, nor its `max-scan-time` one of seconds, its `format` names no report (`SCAN_FORMATS`), its
            `baseline` is not a path, its `sarif-suppressed`
            is not include or omit, or its `fail-on` is not one of
            `FAIL_ON_CHOICES` (`aak scan` prints it and exits 2).
    """
    cli: dict[str, Any] = {
        "output_format": output_format, "min_severity": min_severity, "fail_on": fail_on,
        "output_file": output_file, "include_user_config": include_user_config, "ignore_paths": ignore_paths,
        "rules": rules, "exclude_rules": exclude_rules, "verbose": verbose, "show_score": show_score,
        "owasp_report": owasp_report, "compliance": compliance, "verify_secrets": verify_secrets,
        "diff_base": diff_base, "llm_scan": llm_scan, "max_feed_age": max_feed_age,
        "fail_on_stale_feed": fail_on_stale_feed, "baseline": baseline, "sarif_suppressed": sarif_suppressed,
        "include_advisory": include_advisory, "max_scan_time": max_scan_time,
    }
    merged: dict[str, Any] = {}
    for key in CONFIG_KEYS:
        if key.param not in cli:
            continue
        value = cli[key.param]
        from_cli = not key.repo_settable or cli_set(key, value, given)
        if key.policy_settable and not value:
            by_policy = operator is not None and operator.get(key.name) is True
            merged[key.param] = by_policy
            if sources is not None:
                sources[key.param] = "file" if by_policy else "default"
            continue
        if sources is not None:
            sources[key.param] = "cli" if from_cli else "file" if config.get(key.name) is not None else "default"
        checked = _CHECKED.get(key.param)
        if checked is not None:
            merged[key.param] = checked(value if from_cli else None, config)
        elif not from_cli:
            # The registry's own loop: every key here is a CONFIG_KEYS row the file may set.
            merged[key.param] = config.get(key.name, value)
        else:
            merged[key.param] = value
    merged["fail_on_default"] = fail_on is None and config.get("fail-on") is None
    merged["baseline_from_config"] = not baseline and _config_baseline(config) is not None
    return merged


def _fail_on(cli_value: str | None, config: dict[str, Any]) -> str:
    """`--fail-on`, else the config's `fail-on`, else `DEFAULT_FAIL_ON`.

    A `fail-on:` key with no value counts as unset. Any other value outside
    `FAIL_ON_CHOICES` is refused before the scan, rather than failing the gate
    after the report is written.
    """
    if cli_value is not None:
        return cli_value
    value = config.get("fail-on")
    if value is None:
        return DEFAULT_FAIL_ON
    if value not in FAIL_ON_CHOICES:
        raise ValueError(
            f"fail-on in the config must be one of {', '.join(FAIL_ON_CHOICES)} (got {value!r})"
        )
    return str(value)


def _config_baseline(config: dict[str, Any]) -> str | None:
    value = config.get("baseline")
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise ValueError(f"baseline in the config must be a path to a baseline file (got {value!r})")
    return value


def _output_format(cli_value: str | None, config: dict[str, Any]) -> str:
    """`--format`, else the config's `format`, else console. A config value that
    names no report is refused before the scan, not after it."""
    if cli_value is not None:
        return cli_value
    value = config.get("format", "console")
    if value not in SCAN_FORMATS:
        raise ValueError(f"format in the config must be one of {', '.join(SCAN_FORMATS)} (got {value!r})")
    return str(value)


def _sarif_suppressed(cli_value: str | None, config: dict[str, Any]) -> str:
    """`--sarif-suppressed`, else the config's `sarif-suppressed`, else include."""
    if cli_value is not None:
        return cli_value
    value = config.get("sarif-suppressed", "include")
    if value not in SARIF_SUPPRESSED_CHOICES:
        raise ValueError(f"sarif-suppressed in the config must be include or omit (got {value!r})")
    return str(value)


def _project_policy(project_root: Path) -> Any:
    """The org policy a command other than `aak scan` runs `project_root` under
    (`_policy_scan.for_project`: `AAK_ORG_POLICY`, else the config's `extends`),
    with the nested configs below the root, for `run_scan(org_policy=...,
    drop=_policy_scan.drop_filter(run))` and `_project_suppressions`. A policy or
    nested config that cannot be used is an error (exit 2), as it is for `aak scan`."""
    import sys

    import click

    from agent_audit_kit.commands import _policy_scan

    try:
        return _policy_scan.for_project(project_root, walk=True)
    except ValueError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)


def _project_scan_args(project_root: Path, policy_run: Any) -> dict[str, Any]:
    """The `run_scan` arguments that make a command other than `aak scan` (`aak
    score`, `aak notify`, `aak report`) scan what `aak scan` would with no flag
    given: the root config's `rules`, `exclude-rules` and `ignore-paths`
    (`_policy_scan.config_lists`, held to the org policy's floor), the nested
    configs' (`_policy_scan.drop_filter`) and the org policy itself. A config value
    `aak scan` refuses is an error (exit 2), as it is for `aak scan`."""
    import sys

    import click

    from agent_audit_kit.commands import _policy_scan

    try:
        rules, excludes, ignores = _policy_scan.config_lists(policy_run, _load_config(None, project_root))
    except ValueError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    return {
        "rules": rules, "exclude_rules": excludes, "ignore_paths": ignores, "org_policy": policy_run.policy,
        "drop": _policy_scan.drop_filter(policy_run),
    }


def _project_suppressions(
    result: Any, project_root: Path, *, include_advisory: bool = False, policy_run: Any = None,
) -> None:
    """Apply what `aak scan` leaves out by default in `project_root` to a result
    another command made (`aak score`, `aak notify`): its `aak-ignore` comments
    and its `.agent-audit-kit.yml` waivers and baseline, then the advisory tier
    (`rules.tiers`) unless `include_advisory` or the config's `include-advisory`
    asks for it, then the org policy's severity overrides (`policy_run`, from
    `_project_policy`; its floor's locked rules and waiver bounds apply to the
    suppressions). A malformed suppression config is an error (exit 2), as it is
    for `aak scan`."""
    import sys

    import click

    from agent_audit_kit.commands import _policy_scan

    run = policy_run if policy_run is not None else _project_policy(project_root)
    try:
        _policy_scan.settle(run, result, project_root, _load_config(None, project_root), include=include_advisory)
    except ValueError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)


def _max_feed_age(cli_value: int | None, config: dict[str, Any]) -> int:
    """`--max-feed-age`, else the config's `max-feed-age`, else
    `malicious_feed.DEFAULT_MAX_FEED_AGE_DAYS` (read here, at call time).

    The config file can sit in the scanned repository, so its value is checked
    as Click checks the option's.
    """
    from agent_audit_kit import malicious_feed

    if cli_value is not None:
        return cli_value
    value = config.get("max-feed-age", malicious_feed.DEFAULT_MAX_FEED_AGE_DAYS)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"max-feed-age in the config must be a whole number of days, 0 or more (got {value!r})")
    return value


def _max_scan_time(cli_value: int | None, config: dict[str, Any]) -> int:
    """`--max-scan-time`, else the config's `max-scan-time`, else
    `DEFAULT_MAX_SCAN_TIME`, in seconds; 0 is no limit. The config's value is
    checked as Click checks the option's."""
    if cli_value is not None:
        return cli_value
    value = config.get("max-scan-time", DEFAULT_MAX_SCAN_TIME)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"max-scan-time in the config must be a whole number of seconds, 0 or more (got {value!r})")
    return value


def _baseline_value(cli_value: str | None, config: dict[str, Any]) -> str | None:
    """`--baseline`, else the config's `baseline`."""
    return cli_value or _config_baseline(config)


def _stale_feed_gate(cli_value: bool | None, config: dict[str, Any]) -> bool:
    """`--fail-on-stale-feed`, else the config's `fail-on-stale-feed: true` (only `true`)."""
    return bool(cli_value) or config.get("fail-on-stale-feed", False) is True


#: The keys whose config value is checked before the scan, by `scan` parameter:
#: each reader takes the command line's value (None when the file decides) and
#: the config.
_CHECKED: dict[str, Callable[[Any, dict[str, Any]], Any]] = {
    "output_format": _output_format,
    "fail_on": _fail_on,
    "max_feed_age": _max_feed_age,
    "max_scan_time": _max_scan_time,
    "sarif_suppressed": _sarif_suppressed,
    "baseline": _baseline_value,
    "fail_on_stale_feed": _stale_feed_gate,
}

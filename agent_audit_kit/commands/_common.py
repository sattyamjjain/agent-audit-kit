"""Constants and config helpers shared by ``cli`` and the command modules.

Extracted from ``cli.py`` unchanged. They live here rather than in ``cli`` so a
command module can use them without importing ``cli``, which imports the command
modules to register them — see ``agent_audit_kit.commands.__init__``.

``cli`` re-exports all of these, so existing imports from
``agent_audit_kit.cli`` continue to resolve.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agent_audit_kit.models import Severity
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, load_yaml, read_text_capped

SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}

FAIL_ON_CHOICES = ["critical", "high", "medium", "low", "none"]

# What `aak scan` gates on when neither `--fail-on` (nor `--ci`) nor the
# config's `fail-on` sets a threshold. Before 0.7.0 it was "none", so a scan
# that reported a CRITICAL finding still exited 0 unless the caller asked
# otherwise; `--fail-on none` or `fail-on: none` restores that.
DEFAULT_FAIL_ON = "critical"

# Exit codes
EXIT_PASS = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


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
) -> dict[str, Any]:
    """Merge config file defaults with CLI flags. CLI flags take priority.

    Returns:
        Merged settings dictionary.

    `baseline` is the `--baseline` value, else the config's `baseline`, which is
    read relative to the scanned directory (`baseline_from_config` says which).
    `waivers` and `inline-suppressions` are read by
    `suppression.load_suppression_settings`.

    `fail_on` is `--fail-on` (which `--ci` has already set to high), else the
    config's `fail-on`, else `DEFAULT_FAIL_ON`; `fail_on_default` says the last
    of the three applied, so the gate can say why a build failed that set no
    threshold.

    Raises:
        ValueError: The config's `max-feed-age` is not a whole number of days,
            0 or more, its `baseline` is not a path, its `sarif-suppressed`
            is not include or omit, or its `fail-on` is not one of
            `FAIL_ON_CHOICES` (`aak scan` prints it and exits 2).
    """
    # Config file values serve as defaults; CLI-provided values override them.
    # We detect "CLI-provided" by checking against Click's own defaults.
    return {
        "output_format": output_format if output_format != "console" else config.get("format", output_format),
        "min_severity": min_severity if min_severity != "low" else config.get("severity", min_severity),
        "fail_on": _fail_on(fail_on, config),
        "fail_on_default": fail_on is None and config.get("fail-on") is None,
        "output_file": output_file or config.get("output", None),
        "include_user_config": include_user_config or config.get("include-user-config", False),
        "ignore_paths": ignore_paths or config.get("ignore-paths", None),
        "rules": rules or config.get("rules", None),
        "exclude_rules": exclude_rules or config.get("exclude-rules", None),
        "verbose": verbose or config.get("verbose", False),
        "show_score": show_score or config.get("score", False),
        "owasp_report": owasp_report or config.get("owasp-report", False),
        "compliance": compliance or config.get("compliance", None),
        "verify_secrets": verify_secrets or config.get("verify-secrets", False),
        "diff_base": diff_base or config.get("diff", None),
        "llm_scan": llm_scan or config.get("llm-scan", False),
        "max_feed_age": _max_feed_age(max_feed_age, config),
        "fail_on_stale_feed": fail_on_stale_feed or config.get("fail-on-stale-feed", False) is True,
        "baseline": baseline or _config_baseline(config),
        "baseline_from_config": not baseline and _config_baseline(config) is not None,
        "sarif_suppressed": _sarif_suppressed(sarif_suppressed, config),
    }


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


SARIF_SUPPRESSED_CHOICES = ("include", "omit")


def _sarif_suppressed(cli_value: str | None, config: dict[str, Any]) -> str:
    """`--sarif-suppressed`, else the config's `sarif-suppressed`, else include."""
    if cli_value is not None:
        return cli_value
    value = config.get("sarif-suppressed", "include")
    if value not in SARIF_SUPPRESSED_CHOICES:
        raise ValueError(f"sarif-suppressed in the config must be include or omit (got {value!r})")
    return str(value)


def _project_suppressions(result: Any, project_root: Path) -> None:
    """Apply what `aak scan` suppresses by default in `project_root` to a result
    another command made (`aak score`, `aak notify`): its `aak-ignore` comments
    and its `.agent-audit-kit.yml` waivers and baseline. A malformed suppression
    config is an error (exit 2), as it is for `aak scan`."""
    import sys

    import click

    from agent_audit_kit.suppression import apply_project_suppressions

    try:
        apply_project_suppressions(result, project_root)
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

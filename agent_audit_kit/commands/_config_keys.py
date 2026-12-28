"""Every `.agent-audit-kit.yml` key, and every scan setting a config file may not set.

Keys were read ad hoc (`config.get("format")` in `_common`, the suppression keys
in `suppression`, `gate:` in `gate/settings.py`, four `accepts_*` keys in their
scanners), and whether the command line had set a value was guessed by comparing
it with Click's default, so `--format console` lost to a config's `format: json`.
`CONFIG_KEYS` is the one list:

- `_common._apply_config_defaults` merges the command line and the config by
  walking it, asking Click whether a flag was given (`given_params`);
- `aak scan` warns about a key it does not know, naming the closest one, and
  about a key only the command line may set (`config_warnings`);
- `scripts/gen_reference.py` writes the key tables of
  `docs/reference/configuration.md` from it;
- `tests/test_config_keys.py` walks every module's syntax tree and fails on a
  key read from a config that has no row, or that the row says only the command
  line sets, and checks each row against the `scan` option it names.

A row with `repo_settable=False` is a setting only the command line (or the
environment) chooses: `.agent-audit-kit.yml` can come with the repository being
scanned, and that repository must not decide where a scan writes, what it
starts, what it connects to, or that its own claims are ignored. Such a key in a
config file is ignored with a warning.

A dotted name (`gate.fail-on`) is a key under a map key; only the top-level
names are keys of the file itself.

The module imports nothing heavier than the gate's settings and the framework
table, so the gate, the docs generator and a policy loader can read it first.
"""

from __future__ import annotations

import difflib
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any

from agent_audit_kit.envvars import UNRELEASED
from agent_audit_kit.gate import settings as gate_settings
from agent_audit_kit.output import FORMATTERS
from agent_audit_kit.output.frameworks import COMPLIANCE_CHOICES

__all__ = [
    "CONFIG_KEYS",
    "ConfigKey",
    "DEFAULT_AFTER_CONFIG",
    "DEFAULT_FAIL_ON",
    "DEFAULT_MAX_SCAN_TIME",
    "FAIL_ON_CHOICES",
    "KINDS",
    "SARIF_SUPPRESSED_CHOICES",
    "SCAN_FORMATS",
    "SEVERITY_CHOICES",
    "cli_set",
    "click_default",
    "config_warnings",
    "file_keys",
    "get",
    "given_params",
    "nested_config_warnings",
    "nested_keys",
    "policy_keys",
    "WHERE",
]

#: The value shapes a key can take.
KINDS: tuple[str, ...] = ("choice", "bool", "int", "str", "list", "map")
#: Which `.agent-audit-kit.yml` files read a key: the root config only (`root`, a
#: setting of the whole scan), the root's and a subdirectory's (`any`, a setting of
#: the files below the config that sets it), or a subdirectory's only (`nested`).
WHERE: tuple[str, ...] = ("root", "any", "nested")

FAIL_ON_CHOICES = ["critical", "high", "medium", "low", "none"]

# What `aak scan` gates on when neither `--fail-on` (nor `--ci`) nor the
# config's `fail-on` sets a threshold. Before 0.7.0 it was "none", so a scan
# that reported a CRITICAL finding still exited 0 unless the caller asked
# otherwise; `--fail-on none` or `fail-on: none` restores that.
DEFAULT_FAIL_ON = "critical"

SARIF_SUPPRESSED_CHOICES = ("include", "omit")

# How many seconds `aak scan` lets its scanners run when neither
# `--max-scan-time` nor the config's `max-scan-time` says (0: no limit). Set well
# above the slowest scan measured: the largest project in the adoption set, about
# 2,700 Python files, scanned in PLACEHOLDER on a loaded laptop, so only a project
# far larger, or a stalled scanner, meets it (`engine.run_scan(time_budget=...)`).
DEFAULT_MAX_SCAN_TIME = 1800
SEVERITY_CHOICES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
#: `aak scan --format` and the config's `format`: every report `output.FORMATTERS` writes.
SCAN_FORMATS: tuple[str, ...] = tuple(FORMATTERS)

#: The shipped `malicious_feed.DEFAULT_MAX_FEED_AGE_DAYS`, written out because the
#: test suite sets that module value to 0; tests/test_config_keys.py holds the two
#: equal by reading the module's source.
_MAX_FEED_AGE_DAYS = 3
#: `live.options.DEFAULT_TIMEOUT`, written out because `aak mcp serve` imports this
#: module and must never load `agent_audit_kit.live`; tests/test_config_keys.py
#: holds it to `--live-timeout`'s default.
_LIVE_TIMEOUT = 20


@dataclass(frozen=True)
class ConfigKey:
    """One setting.

    Attributes:
        name: The YAML key (`fail-on`); dotted under a map key (`gate.shell`).
        param: The `aak scan` parameter it sets (`fail_on`), or None when it has
            no flag (`waivers`, `gate`, the `accepts_*` keys).
        kind: One of `KINDS`.
        choices: The values a `choice` key takes.
        default: The value in force when neither the command line nor the file
            sets it.
        repo_settable: False for a setting only the command line or the
            environment chooses; such a key in a config file is ignored.
        floor: An org policy's `floor:` may set it, so a repository can only make
            it stricter (P1-7).
        since: The first release that read it.
        doc: What it does (for a command-line-only row, why it has no key).
        value: The reference page's Type cell, when `kind` and `choices` do not
            say it (`path`, `git ref`).
        default_doc: The page's Default cell, when `default` does not say it
            (`every rule`, `stdout`).
        where: One of `WHERE`: whether a nested config (one in a subdirectory of
            the scanned project, `config_tree`) may set it for the files below it.
        policy_settable: For a command-line-only switch, whether the `defaults` of
            an org policy the operator names (`--org-policy`, `AAK_ORG_POLICY`)
            may turn it on (`policy.merge.operator_settings`). A policy the
            repository's own `extends` names may not.
    """

    name: str
    param: str | None
    kind: str
    choices: tuple[str, ...] = ()
    default: object = None
    repo_settable: bool = True
    floor: bool = False
    since: str = ""
    doc: str = ""
    value: str = ""
    default_doc: str = ""
    where: str = "root"
    policy_settable: bool = False

    @property
    def flag(self) -> str:
        """The `aak scan` flag that sets it, `--<name>` (held to the option's spelling by a test)."""
        return f"--{self.name}" if self.param else ""


def _accepts(name: str, since: str, what: str) -> ConfigKey:
    return ConfigKey(
        name, None, "bool", default=False, since=since,
        doc=f"`true`, with a non-empty `justification`: {what}",
    )


def _cli_only(
    name: str, param: str, kind: str, since: str, why: str, default: object = None, *, policy_settable: bool = False,
) -> ConfigKey:
    return ConfigKey(name, param, kind, default=default, repo_settable=False, since=since, doc=why,
                     policy_settable=policy_settable)


_LIVE_PART = "Part of `--live`, which has no key"

CONFIG_KEYS: tuple[ConfigKey, ...] = (
    ConfigKey("format", "output_format", "choice", SCAN_FORMATS, "console", since="0.2.0",
              doc="The report format"),
    ConfigKey("severity", "min_severity", "choice", SEVERITY_CHOICES, "low", floor=True, since="0.2.0",
              doc="The lowest severity a report lists"),
    ConfigKey("fail-on", "fail_on", "choice", tuple(FAIL_ON_CHOICES), DEFAULT_FAIL_ON, floor=True, since="0.2.0",
              doc="Exit 1 when an open finding is at or above this severity; `none` never fails. The default was "
                  "`none` before 0.7.0"),
    ConfigKey("include-user-config", "include_user_config", "bool", default=False, since="0.2.0",
              doc="Also read this user's state outside the project (`~/.claude.json`, Codex's config, the launcher "
                  "caches, editor extensions, LM Studio's version)"),
    ConfigKey("ignore-paths", "ignore_paths", "list", since="0.2.0", where="any",
              doc="Paths to skip; in a nested config, relative to its directory"),
    ConfigKey("rules", "rules", "list", since="0.2.0", default_doc="every rule", doc="Run only these rules"),
    ConfigKey("exclude-rules", "exclude_rules", "list", since="0.2.0", where="any",
              doc="Turn these rules off everywhere; in a nested config, below its directory"),
    ConfigKey("custom-rules", "custom_rules", "list", default=(), since=UNRELEASED, where="any",
              value="paths, folders or globs, relative to this file",
              doc="Rule files of your own checks to run beside AAK's rules; each must resolve inside the scanned "
                  "project, and a nested config's inside its own directory, whose files alone they judge "
                  "([custom rules](../custom-rules.md))"),
    ConfigKey("verbose", "verbose", "bool", default=False, since="0.2.0",
              doc="Progress on stderr; the console report shows each finding's fingerprint"),
    ConfigKey("score", "show_score", "bool", default=False, since="0.2.0", doc="Show the security score and grade"),
    ConfigKey("owasp-report", "owasp_report", "bool", default=False, since="0.2.0",
              doc="Print the OWASP coverage matrix instead of the findings"),
    ConfigKey("compliance", "compliance", "choice", tuple(COMPLIANCE_CHOICES), since="0.2.0",
              value="framework name (as `--compliance` takes it)",
              doc="Print a compliance report instead of the findings"),
    ConfigKey("diff", "diff_base", "str", since="0.2.0", value="git ref",
              doc="Report only findings in files changed since the ref"),
    ConfigKey("max-feed-age", "max_feed_age", "int", default=_MAX_FEED_AGE_DAYS, floor=True, since="0.6.37",
              value="whole number of days, 0 or more",
              doc="When the malicious-release and advisory feeds count as stale"),
    ConfigKey("max-scan-time", "max_scan_time", "int", default=DEFAULT_MAX_SCAN_TIME, since="0.7.17",
              value="whole number of seconds, 0 or more",
              doc="Stop the scanners after this many seconds and report the scan INCOMPLETE (0: no limit)"),
    ConfigKey("fail-on-stale-feed", "fail_on_stale_feed", "bool", default=False, floor=True, since="0.6.37",
              value="`true`", doc="Exit 2 after the report when a feed is stale"),
    ConfigKey("waivers", None, "list", floor=True, since=UNRELEASED, value="list of waivers", where="any",
              doc="Accepted findings, each with a rule, a reason, an owner and an `expires` date "
                  "([waivers](../how-to/suppress-and-baseline.md#accept-a-finding-with-a-waiver))"),
    ConfigKey("baseline", "baseline", "str", since=UNRELEASED, value="path, relative to the scanned directory",
              doc="Suppress the findings recorded in this baseline file or SARIF report "
                  "([baseline](../how-to/suppress-and-baseline.md#adopt-aak-on-an-existing-repository))"),
    ConfigKey("inline-suppressions", None, "bool", default=True, since=UNRELEASED, where="any",
              doc="`false` turns `aak-ignore` comments off for this repository, or below a nested config"),
    ConfigKey("sarif-suppressed", "sarif_suppressed", "choice", SARIF_SUPPRESSED_CHOICES, "include",
              since=UNRELEASED,
              doc="Whether SARIF keeps suppressed findings as results carrying `suppressions[]`"),
    ConfigKey("include-advisory", "include_advisory", "bool", default=False, floor=True, since=UNRELEASED, where="any",
              doc="Also list the findings of advisory-tier rules, posture checks that fire on nearly every config "
                  "(AAK-MCP-ATTEST-001); without it a report counts them and leaves them out, and so do the score "
                  "and `fail-on`"),
    ConfigKey("extends", None, "str", since=UNRELEASED,
              value="path inside the project, or an https URL ending `#sha256=<hex>`",
              doc="An org policy to run under ([org policy](../how-to/org-policy.md)); `--org-policy` and "
                  "`AAK_ORG_POLICY` take precedence, and a URL is downloaded only with `--allow-policy-fetch`"),
    ConfigKey("severity-overrides", None, "map", since=UNRELEASED, value="rule id or `PREFIX-*` to a severity",
              where="any",
              doc="Every report gives these rules another severity, after the advisory tier and before the score "
                  "and `fail-on` (the hooks decide on it too); under an org policy an override may only raise one "
                  "unless the policy's floor sets `repo-may-lower-severity: true`"),
    ConfigKey("gate", None, "map", since=UNRELEASED,
              doc="The config-gate hooks' settings, in the table below; each can only make the hooks stricter "
                  "than the hook command and the environment set them "
                  "([config-gate hooks](../config-gate.md#settings))"),
    ConfigKey("gate.fail-on", None, "choice", gate_settings.FAIL_ON_LEVELS, gate_settings.DEFAULT.fail_on,
              since=UNRELEASED, doc="The hooks deny an edit that adds a finding at or above this severity"),
    ConfigKey("gate.on-failure", None, "choice", gate_settings.ON_FAILURE, gate_settings.DEFAULT.on_failure,
              since=UNRELEASED,
              doc="`block` denies an edit to a gated file the hooks cannot check; `allow` lets it through with a "
                  "note"),
    ConfigKey("gate.shell", None, "choice", gate_settings.SHELL_MODES, gate_settings.DEFAULT.shell,
              since=UNRELEASED,
              doc="`block` denies a launch or install command the feeds list, `warn` only notes it, `off` does "
                  "not look"),
    ConfigKey("owner", None, "str", since=UNRELEASED, value="text", where="nested",
              doc="Who owns the files below this nested config; reports name it on each finding there "
                  "([monorepos](../monorepo.md))"),
    ConfigKey("business-unit", None, "str", since=UNRELEASED, value="text", where="nested",
              doc="The business unit those files belong to; reports name it beside `owner`"),
    _accepts("accepts_locale_coverage_gap", "0.3.26",
             "AAK-EU-AI-ACT-ART15-LOCALE-001 reports nothing in this repository"),
    _accepts("accepts_sampling_risk", "0.3.24", "AAK-MCP-SAMPLING-001 does not report the server's source"),
    _accepts("accepts_stateless_migration_risk", "0.3.25",
             "AAK-MCP-STATELESS-001 to -004 report nothing in this repository"),
    _accepts("accepts_stdio_risk", "0.3.3", "AAK-ANTHROPIC-SDK-001 reports nothing in this repository"),
    ConfigKey("justification", None, "str", since="0.3.3", value="text",
              doc="Why the risk an `accepts_*` key accepts is acceptable; without it the key does nothing"),
    # Command line only (R13): a scanned repository must not choose these.
    _cli_only("output", "output_file", "str", "0.2.0",
              "A scanned repository must not choose where `aak scan` writes a file. The config's `output` was "
              "read before 0.7.0"),
    _cli_only("verify-secrets", "verify_secrets", "bool", "0.2.0",
              "It sends each key found in the scanned files to the service that issued it. An org policy the "
              "operator names (`--org-policy`, `AAK_ORG_POLICY`) may turn it on in its `defaults`. The config's "
              "`verify-secrets` was read through 0.7.17", default=False, policy_settable=True),
    _cli_only("llm-scan", "llm_scan", "bool", "0.2.0",
              "It sends tool descriptions and skill text to a model. An org policy the operator names "
              "(`--org-policy`, `AAK_ORG_POLICY`) may turn it on in its `defaults`. The config's `llm-scan` was "
              "read through 0.7.17", default=False, policy_settable=True),
    _cli_only("probe-tls", "probe_tls", "bool", "0.6.39", "It connects to hosts and ports the repository names",
              default=False),
    _cli_only("live", "live", "bool", UNRELEASED,
              "It starts the programs the repository's configs name and connects to its servers", default=False),
    _cli_only("yes", "yes", "bool", UNRELEASED, "It approves starting those programs without asking",
              default=False),
    _cli_only("live-server", "live_server", "list", UNRELEASED, _LIVE_PART, default=()),
    _cli_only("live-timeout", "live_timeout", "int", UNRELEASED, _LIVE_PART, default=_LIVE_TIMEOUT),
    _cli_only("live-env", "live_env", "list", UNRELEASED,
              "It chooses which of your environment variables reach a server the repository names", default=()),
    _cli_only("live-allow-private", "live_allow_private", "bool", UNRELEASED,
              "It lets `--live` reach servers at private addresses", default=False),
    _cli_only("live-out", "live_out", "str", UNRELEASED, "It writes a file"),
    _cli_only("no-suppressions", "no_suppressions", "bool", UNRELEASED,
              "It exists to ignore what the repository's own comments and config accept", default=False),
    _cli_only("create-baseline", "create_baseline", "str", UNRELEASED,
              "It writes a file and changes the exit code; it is an adoption step, not a setting"),
    _cli_only("extra-report", "extra_report", "list", UNRELEASED,
              "It writes files, and a scanned repository must not choose where `aak scan` writes one",
              default=()),
    _cli_only("airlock-policy-out", "airlock_policy_out", "str", "0.7.13",
              "It writes a file, and a scanned repository must not choose where `aak scan` writes one"),
    _cli_only("show-suppressed", "show_suppressed", "bool", UNRELEASED,
              "A console listing for the person running the scan", default=False),
    _cli_only("org-policy", "org_policy", "str", UNRELEASED,
              "The org policy is the platform team's, set outside the repository (`AAK_ORG_POLICY` too); the "
              "config's `extends` is the form a repository can delete"),
    _cli_only("allow-policy-fetch", "allow_policy_fetch", "bool", UNRELEASED,
              "It downloads the policy a URL names, and the repository's `extends` may name the URL", default=False),
    _cli_only("require-policy-sha256", "require_policy_sha256", "str", UNRELEASED,
              "It is the check that the policy in force is the platform team's"),
    _cli_only("config", "config_path", "str", "0.2.0", "It chooses the file itself"),
    _cli_only("list-configs", "list_configs", "bool", UNRELEASED,
              "A listing of the nested configs for the person running the scan; it scans nothing", default=False),
    _cli_only("split-by-config", "split_by_config", "bool", UNRELEASED,
              "It changes how many runs the SARIF file holds, which the CI step that uploads it must expect",
              default=False),
    _cli_only("ci", "ci", "bool", "0.2.0",
              "Shorthand for `--format sarif --fail-on high -o agent-audit-results.sarif`", default=False),
)

_BY_NAME = {key.name: key for key in CONFIG_KEYS}


def get(name: str) -> ConfigKey:
    """The row for `name`.

    Raises:
        KeyError: no row names it.
    """
    return _BY_NAME[name]


def file_keys() -> tuple[str, ...]:
    """The top-level keys `.agent-audit-kit.yml` may set."""
    return tuple(k.name for k in CONFIG_KEYS if k.repo_settable and "." not in k.name)


def policy_keys() -> tuple[str, ...]:
    """The command-line switches an operator's org policy may turn on in its `defaults`."""
    return tuple(k.name for k in CONFIG_KEYS if k.policy_settable)


def given_params(ctx: Any) -> frozenset[str] | None:
    """The parameters the command line (or a prompt or an environment default)
    set in `ctx`, from Click's parameter source; None without a context."""
    if ctx is None:
        return None
    import click

    defaulted = (click.core.ParameterSource.DEFAULT, click.core.ParameterSource.DEFAULT_MAP)
    given = set()
    for param in ctx.command.params:
        name = param.name
        source = ctx.get_parameter_source(name) if name else None
        if source is not None and source not in defaulted:
            given.add(name)
    return frozenset(given)


#: Keys whose `scan` option declares no default, so the merge can tell a value from
#: the file apart from the built-in default, which it applies last.
DEFAULT_AFTER_CONFIG = frozenset({"fail-on", "max-feed-age", "max-scan-time", "sarif-suppressed"})


def click_default(key: ConfigKey) -> object:
    """The default the `scan` option itself declares (held to it by a test)."""
    return None if key.name in DEFAULT_AFTER_CONFIG else key.default


def cli_set(key: ConfigKey, value: object, given: Collection[str] | None) -> bool:
    """Whether the command line's `value` for `key` wins over the config file.

    It wins when Click says the flag was given (so `--format console` beats a
    config's `format: json`), and when the value is not the flag's default
    though the flag was not given: `--ci`, a preset and `--profile` set values
    in code before the merge, and those beat the file as they always have.
    `given` None (no Click context: a library caller) leaves the second test.
    """
    if given is not None and key.param in given:
        return True
    return value != click_default(key)


def nested_keys() -> tuple[str, ...]:
    """The top-level keys a nested `.agent-audit-kit.yml` (in a subdirectory of the
    scanned project) may set for the files below it."""
    return tuple(name for name in file_keys() if _BY_NAME[name].where != "root")


def config_warnings(config: Mapping[Any, Any], source: str = ".agent-audit-kit.yml") -> list[str]:
    """One line per top-level key of `config` that `aak scan` ignores: a key no
    row names (with the closest key it might have meant), a key only the
    command line sets, and a key only a nested config reads."""
    return _warnings(config, source, nested=False)


def nested_config_warnings(config: Mapping[Any, Any], source: str) -> list[str]:
    """`config_warnings` for a nested config: also a key of the whole scan, which
    only the root config sets."""
    return _warnings(config, source, nested=True)


def _warnings(config: Mapping[Any, Any], source: str, *, nested: bool) -> list[str]:
    known = file_keys()
    lines: list[str] = []
    for raw in config:
        name = str(raw)
        row = _BY_NAME.get(name)
        if name in known and row is not None:
            if nested and row.where == "root":
                lines.append(
                    f"{source}: {name} is ignored: it applies to the whole scan, so only the root "
                    ".agent-audit-kit.yml sets it"
                )
            elif not nested and row.where == "nested":
                lines.append(
                    f"{source}: {name} is ignored: only a nested .agent-audit-kit.yml (in a subdirectory) "
                    "reads it, for the files below it"
                )
            continue
        if row is not None and not row.repo_settable:
            lines.append(
                f"{source}: {name} is ignored: only the command line sets it ({row.flag}). {row.doc}."
            )
            continue
        guess = (
            difflib.get_close_matches(name, known, n=1, cutoff=0.75)
            or difflib.get_close_matches(name.replace("_", "-"), known, n=1, cutoff=0.75)
        )
        hint = f"; did you mean {guess[0]}?" if guess else ""
        lines.append(f"{source}: {name} is not a key aak scan reads, so it is ignored{hint}")
    return lines

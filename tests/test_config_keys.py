"""`commands/_config_keys.CONFIG_KEYS` is every `.agent-audit-kit.yml` key, and the merge reads it.

Three things are held together here:

- the code: `_registry_walk` finds every read of a loaded config in the package
  (`_load_config(...)`, a `config` parameter typed `dict[...]` or `Mapping[...]`
  outside the scanners, a scanner's own `load_yaml` of the file, and helpers such
  as `check_file._config_list`), and each key it reads must be a row the file
  may set;
- the `scan` command: each row's parameter is a `scan` option whose spelling,
  choices, kind and default agree with the row;
- the merge: every key the file may set reaches `_apply_config_defaults`'s
  result, a flag given on the command line wins even when it equals its default,
  and a command-line-only key in the file is ignored with a warning.
"""

from __future__ import annotations

import inspect
import re
from pathlib import Path
from typing import Any

import click
import pytest
from click.testing import CliRunner

from _registry_walk import CONFIG, Site, Walker, package_sources
from agent_audit_kit.commands import _common, _config_keys
from agent_audit_kit.commands._config_keys import CONFIG_KEYS, KINDS, config_warnings, get
from agent_audit_kit.commands.scan import scan_cmd

REPO = Path(__file__).resolve().parent.parent

#: Reads that name no key in the code: the registry's own merge loop and the
#: unknown-key warning, which walk the table and the file.
REGISTRY_READS = {
    ("agent_audit_kit.commands._common", "_apply_config_defaults"),
    ("agent_audit_kit.commands._config_keys", "config_warnings"),
}

_DEFAULTS: dict[str, Any] = dict(
    output_format="console", min_severity="low", fail_on=None, output_file=None, include_user_config=False,
    ignore_paths=None, rules=None, exclude_rules=None, verbose=False, show_score=False, owasp_report=False,
    compliance=None, verify_secrets=False, diff_base=None, llm_scan=False,
)

#: The `scan` parameters the merge takes.
_MERGED = set(inspect.signature(_common._apply_config_defaults).parameters)


def _merge(config: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    return _common._apply_config_defaults(config, **{**_DEFAULTS, **overrides})


@pytest.fixture(scope="module")
def config_sites() -> list[Site]:
    return Walker(package_sources(REPO), CONFIG).sites()


@pytest.fixture(scope="module")
def options() -> dict[str, click.Option]:
    return {p.name: p for p in scan_cmd.params if isinstance(p, click.Option) and p.name}


# --- The code reads only registered keys -------------------------------------------------


def test_every_key_read_from_a_config_is_a_key_the_file_may_set(config_sites: list[Site]) -> None:
    file_keys = set(_config_keys.file_keys())
    wrong = [
        f"{s.module}:{s.line} reads {name}: "
        + ("only the command line sets it" if name in {k.name for k in CONFIG_KEYS} else "add a ConfigKey row")
        for s in config_sites for name in sorted(s.names) if name not in file_keys
    ]
    assert wrong == []


def test_only_the_registry_reads_keys_it_does_not_name(config_sites: list[Site]) -> None:
    unnamed = {(s.module, s.function) for s in config_sites if not s.resolved}
    assert unnamed == REGISTRY_READS


def test_every_key_the_file_may_set_is_read(config_sites: list[Site]) -> None:
    read = {name for s in config_sites for name in s.names}
    unread = [
        k.name for k in CONFIG_KEYS
        if k.repo_settable and "." not in k.name and k.name not in read and k.param not in _MERGED
    ]
    assert unread == []


def test_the_walk_sees_the_readers_it_must(config_sites: list[Site]) -> None:
    seen = {(s.module, n) for s in config_sites for n in s.names}
    assert ("agent_audit_kit.gate.settings", "gate") in seen  # Mapping[str, Any] parameter
    assert ("agent_audit_kit.gate.protect", "exclude-rules") in seen  # helper over a loop of literals
    assert ("agent_audit_kit.commands.check_file", "rules") in seen  # helper, key third
    assert ("agent_audit_kit.scanners.mcp_sdk_hardening", "accepts_stdio_risk") in seen  # scanner's own load
    assert ("agent_audit_kit.suppression", "waivers") in seen


def test_a_new_key_read_fails() -> None:
    source = (
        "from typing import Any\nfrom agent_audit_kit.commands._common import _load_config\n"
        "def f(root):\n    return _load_config(None, root).get('brand-new-key')\n"
        "def g(config: dict[str, Any]):\n    return config['another-one']\n"
    )
    sites = Walker({"agent_audit_kit.fake": source}, CONFIG).sites()
    assert sorted(n for s in sites for n in s.names) == ["another-one", "brand-new-key"]


# --- The rows agree with the scan command ------------------------------------------------


def test_rows_are_well_formed() -> None:
    names = [k.name for k in CONFIG_KEYS]
    assert len(names) == len(set(names))
    for key in CONFIG_KEYS:
        assert key.kind in KINDS, key.name
        assert bool(key.choices) == (key.kind == "choice"), key.name
        assert key.since and key.doc and "|" not in key.doc, key.name
        assert not (key.floor and not key.repo_settable), key.name
        if "." in key.name:
            parent = get(key.name.split(".", 1)[0])
            assert parent.kind == "map" and key.param is None, key.name
        if not key.repo_settable:
            assert key.param is not None, key.name


def _no_default(value: object) -> bool:
    import enum

    return value is None or (isinstance(value, enum.Enum) and type(value).__module__.startswith("click"))


def _declared(option: click.Option) -> object:
    """The value `scan` receives when the option is not given: `()` for a repeatable one."""
    if _no_default(option.default):
        return () if option.multiple else None
    return option.default


@pytest.mark.parametrize("key", [k for k in CONFIG_KEYS if k.param], ids=lambda k: k.name)
def test_each_parameter_is_the_scan_option_the_row_describes(key: _config_keys.ConfigKey, options: dict) -> None:
    option = options.get(key.param)
    assert option is not None, f"{key.name}: scan has no parameter {key.param}"
    assert key.flag in option.opts, (key.name, option.opts)
    if key.kind == "bool":
        assert option.is_flag
    elif key.kind == "choice":
        assert tuple(option.type.choices) == key.choices
    elif key.kind == "int":
        assert isinstance(option.type, (click.IntRange, type(click.INT)))
    elif key.kind == "list":
        assert option.multiple or option.type is click.STRING
    assert _config_keys.click_default(key) == _declared(option), key.name


def test_default_after_config_is_every_option_without_a_default(options: dict) -> None:
    after = {
        k.name for k in CONFIG_KEYS
        if k.param and _declared(options[k.param]) is None and k.default is not None
    }
    assert after == set(_config_keys.DEFAULT_AFTER_CONFIG)


def test_max_feed_age_default_is_the_shipped_one() -> None:
    # The suite sets malicious_feed.DEFAULT_MAX_FEED_AGE_DAYS to 0, so read the source.
    source = (REPO / "agent_audit_kit" / "malicious_feed.py").read_text(encoding="utf-8")
    shipped = re.search(r"^DEFAULT_MAX_FEED_AGE_DAYS = (\d+)$", source, re.M)
    assert shipped is not None
    assert get("max-feed-age").default == int(shipped.group(1))


def test_common_re_exports_the_constants() -> None:
    assert _common.DEFAULT_FAIL_ON is _config_keys.DEFAULT_FAIL_ON == get("fail-on").default
    assert _common.FAIL_ON_CHOICES is _config_keys.FAIL_ON_CHOICES
    assert get("sarif-suppressed").choices == _common.SARIF_SUPPRESSED_CHOICES
    assert get("severity").choices == tuple(_common.SEVERITY_MAP)


def test_gate_keys_are_the_gate_settings() -> None:
    from agent_audit_kit.gate import settings

    rows = {k.name.split(".", 1)[1]: k for k in CONFIG_KEYS if k.name.startswith("gate.")}
    assert set(rows) == set(settings._ORDER)
    for name, row in rows.items():
        assert row.choices == settings._ORDER[name], name
        assert row.default == getattr(settings.DEFAULT, settings._FIELD[name]), name


def test_command_line_only_rows_cover_the_live_options() -> None:
    live = {p.name for p in scan_cmd.params if p.name and (p.name.startswith("live") or p.name == "yes")}
    cli_only = {k.param for k in CONFIG_KEYS if not k.repo_settable}
    assert live <= cli_only
    assert {"probe_tls", "output_file", "no_suppressions", "create_baseline"} <= cli_only


# --- The merge ---------------------------------------------------------------------------

_SAMPLES: dict[str, object] = {"bool": True, "int": 7, "str": "x.json", "list": ["a", "b"]}


@pytest.mark.parametrize(
    "key", [k for k in CONFIG_KEYS if k.param in _MERGED and k.repo_settable], ids=lambda k: k.name,
)
def test_each_file_key_reaches_the_merge(key: _config_keys.ConfigKey) -> None:
    value = key.choices[1] if key.kind == "choice" else _SAMPLES[key.kind]
    merged = _merge({key.name: value})
    assert merged[key.param] == value


def test_an_explicit_default_flag_wins_over_the_config() -> None:
    config = {"format": "json", "severity": "critical"}
    assert _merge(config)["output_format"] == "json"
    merged = _merge(config, given=frozenset({"output_format", "min_severity"}))
    assert (merged["output_format"], merged["min_severity"]) == ("console", "low")


def test_a_value_code_set_before_the_merge_still_wins() -> None:
    # `--ci` sets the format, a preset the rules, before the merge; no flag was given.
    merged = _merge({"format": "json", "rules": "AAK-X-001"}, output_format="sarif", rules="AAK-Y-001",
                    given=frozenset())
    assert (merged["output_format"], merged["rules"]) == ("sarif", "AAK-Y-001")


def test_the_config_never_sets_the_output_file() -> None:
    assert _merge({"output": "report.txt"})["output_file"] is None
    assert _merge({"output": "report.txt"}, output_file="mine.txt")["output_file"] == "mine.txt"


def _project(tmp_path: Path, config: str) -> Path:
    (tmp_path / ".agent-audit-kit.yml").write_text(config, encoding="utf-8")
    return tmp_path


def test_scan_format_console_beats_the_config(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _project(tmp_path, "format: json\nfail-on: none\n")
    from_config = split_runner.invoke(scan_cmd, [str(root)])
    assert from_config.exit_code == 0, from_config.output
    assert from_config.stdout.lstrip().startswith("{")
    explicit = split_runner.invoke(scan_cmd, [str(root), "--format", "console"])
    assert explicit.exit_code == 0, explicit.output
    assert not explicit.stdout.lstrip().startswith("{")


def test_scan_warns_about_an_unknown_key_and_names_the_closest(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _project(tmp_path, "fail_on: high\nparity-dimension: model\n")
    result = split_runner.invoke(scan_cmd, [str(root), "--format", "json", "--fail-on", "none"])
    assert result.exit_code == 0, result.output
    assert "fail_on is not a key aak scan reads, so it is ignored; did you mean fail-on?" in result.stderr
    assert "parity-dimension is not a key aak scan reads, so it is ignored\n" in result.stderr


def test_scan_ignores_a_config_output_with_a_warning(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _project(tmp_path, "output: report.txt\nfail-on: none\n")
    result = split_runner.invoke(scan_cmd, [str(root), "--format", "json"])
    assert result.exit_code == 0, result.output
    assert not (root / "report.txt").exists()
    assert result.stdout.lstrip().startswith("{")
    assert "output is ignored: only the command line sets it (--output)" in result.stderr


def test_warnings_name_command_line_only_keys() -> None:
    lines = config_warnings({"probe-tls": True, "live": True}, "cfg.yml")
    assert lines[0].startswith("cfg.yml: probe-tls is ignored: only the command line sets it (--probe-tls).")
    assert "(--live)" in lines[1]


@pytest.mark.parametrize("path", [
    ".agent-audit-kit.yml",
    "tests/fixtures/eu_ai_act_art15_locale/documented_risk/.agent-audit-kit.yml",
    "tests/fixtures/incidents/ox-mcp-2026-04-15/documented-risk/.agent-audit-kit.yml",
    "tests/fixtures/mcp_sampling/documented_risk/.agent-audit-kit.yml",
    "tests/fixtures/mcp_stateless/documented_risk/.agent-audit-kit.yml",
])
def test_the_configs_in_this_repository_draw_no_warning(path: str) -> None:
    import yaml

    config = yaml.safe_load((REPO / path).read_text(encoding="utf-8"))
    assert config_warnings(config) == []


def test_given_params_reads_click_parameter_sources() -> None:
    seen: dict[str, Any] = {}

    @click.command()
    @click.option("--format", "output_format", default="console")
    @click.option("--severity", "min_severity", default="low")
    def cmd(output_format: str, min_severity: str) -> None:
        seen["given"] = _config_keys.given_params(click.get_current_context())

    CliRunner().invoke(cmd, ["--format", "console"])
    assert seen["given"] == frozenset({"output_format"})
    assert _config_keys.given_params(None) is None

"""mcp-2026-07-28 profile (the revision's checks) + --profile CLI alias."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.presets import available_presets, load_preset
from agent_audit_kit.rules.builtin import RULES

PROFILE = "mcp-2026-07-28"
#: The authorization rules the readiness report measures; the profile keeps them.
AUTH_TRIO = {"AAK-OAUTH-006", "AAK-OAUTH-007", "AAK-OAUTH-008"}
#: One rule per item of the revision's changelog that a static read can judge.
CHANGELOG_ITEMS = {
    "AAK-OAUTH-009",  # SEP-2468: metadata `issuer`
    "AAK-OAUTH-010",  # SEP-2468: `iss` compared as a plain string, required when advertised
    "AAK-MCP-TSSDK-CVE-2026-104850-001",  # SEP-2352
    "AAK-MCP-SDK-CVE-2026-115563-001",  # SEP-2352
    "AAK-MCP-STATELESS-001",  # SEP-2567
    "AAK-MCP-SCHEMA-004",  # SEP-2243
    "AAK-MCP-SCHEMA-005",  # SEP-2243
    "AAK-MCP-SCHEMA-001",  # SEP-2106
    "AAK-MCP-CACHE-SCOPE-001",  # SEP-2549
    "AAK-MCP-DEPRECATED-001",  # SEP-2577
    "AAK-MCP-DEPRECATED-004",  # SEP-2596
    "AAK-MCP-DEPRECATED-005",  # PR #2858
}


def test_profile_lists_the_revisions_checks() -> None:
    rule_ids = load_preset(PROFILE)
    assert len(rule_ids) == len(set(rule_ids)), "a rule is listed twice"
    assert AUTH_TRIO | CHANGELOG_ITEMS <= set(rule_ids), set(rule_ids)
    for rid in rule_ids:
        assert rid in RULES, f"profile references unknown rule id {rid!r}"


def test_every_spec_feature_rule_of_the_revision_is_in_the_profile() -> None:
    """A rule the per-feature table files under 2026-07-28 belongs in the profile."""
    from agent_audit_kit.output.coverage_map import SPEC_FEATURES

    profile = set(load_preset(PROFILE))
    for row in SPEC_FEATURES:
        if row.revision == "2026-07-28" and row.feature != "`server/discover` `instructions`":
            assert set(row.rule_ids) <= profile, row.feature


def test_profile_is_available() -> None:
    assert PROFILE in available_presets()


def test_cli_profile_flag_is_alias_for_preset(tmp_path: Path) -> None:
    # A remote MCP config with an embedded credential and no PRM discovery must
    # be flagged by AAK-OAUTH-008 when the profile is selected via --profile.
    (tmp_path / "server.mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "remote": {
                        "type": "http",
                        "url": "https://api.example.com/mcp",
                        "headers": {"Authorization": "Bearer ${TOKEN}"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["scan", str(tmp_path), "--profile", PROFILE, "--format", "json"],
    )
    assert result.exit_code in (0, 1), result.output
    payload = json.loads(result.stdout)
    ids = {f["ruleId"] for f in payload["findings"]}
    assert "AAK-OAUTH-008" in ids
    # The profile narrows the run to its own rules: no unrelated rules leak in.
    assert ids <= set(load_preset(PROFILE))


def test_cli_profile_and_preset_are_equivalent(tmp_path: Path) -> None:
    (tmp_path / "c.mcp.json").write_text(
        json.dumps({"mcpServers": {"r": {"type": "sse", "url": "https://x/mcp",
                                          "auth": {"type": "oauth"}}}}),
        encoding="utf-8",
    )
    runner = CliRunner()
    a = runner.invoke(cli, ["scan", str(tmp_path), "--profile", PROFILE, "--format", "json"])
    b = runner.invoke(cli, ["scan", str(tmp_path), "--preset", PROFILE, "--format", "json"])
    ids_a = {f["ruleId"] for f in json.loads(a.stdout)["findings"]}
    ids_b = {f["ruleId"] for f in json.loads(b.stdout)["findings"]}
    assert ids_a == ids_b

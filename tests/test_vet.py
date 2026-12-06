"""`aak vet` and `agent_audit_kit.vet`: a package, a command or a directory judged before install.

The feed entries are the bundled feed's own (the conftest home is empty, so no
cached copy shadows it): PyPI litellm 1.107.0 (MAL-2026-2144), PyPI agent-framework
1.26.2 (MAL-2026-20101) and npm @lemili9804/mcp-weather-server 1.0.3
(MAL-2026-19085).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit import vet
from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan

NPM_LISTED = "@lemili9804/mcp-weather-server@1.0.3"
NPM_RECORD = "MAL-2026-19085"
PY_LISTED = "litellm==1.107.0"
PY_RECORD = "MAL-2026-2144"


def _run(*args: str) -> tuple[int, str]:
    result = CliRunner().invoke(cli, ["vet", *args])
    return result.exit_code, result.output


# ---- From a command to files ------------------------------------------------------------


@pytest.mark.parametrize("command", [
    f"npx -y {NPM_LISTED}",
    f"bunx {NPM_LISTED}",
    f"pnpm dlx {NPM_LISTED}",
    f"yarn dlx {NPM_LISTED}",
    "uvx agent-framework==1.26.2",
    "uv tool run agent-framework==1.26.2",
    "pipx run agent-framework==1.26.2",
])
def test_each_launcher_form_becomes_a_server_and_blocks_a_listed_release(command: str) -> None:
    files = vet.synthetic_files(command)
    server = json.loads(files[".mcp.json"])["mcpServers"][vet.SERVER_NAME]
    assert [server["command"], *server["args"]] == command.split()
    assert command in files[f"{vet.SKILL_DIR}/SKILL.md"]
    result = vet.vet_command(command)
    assert result.verdict == "block"
    assert {r.package for r in result.reasons} <= {"@lemili9804/mcp-weather-server", "agent-framework"}


def test_an_install_verb_fills_the_manifests() -> None:
    files = vet.synthetic_files(f"pip install {PY_LISTED} requests==2.32.3 && npm install {NPM_LISTED} left-pad")
    assert files["requirements.txt"] == f"{PY_LISTED}\nrequests==2.32.3\n"
    deps = json.loads(files["package.json"])["dependencies"]
    assert deps == {"@lemili9804/mcp-weather-server": "1.0.3", "left-pad": "*"}
    assert ".mcp.json" not in files


def test_docker_run_with_a_tag_warns_and_with_a_digest_is_ok() -> None:
    tagged = vet.vet_command("docker run -i --rm ghcr.io/example/mcp-server:1.0.0")
    assert tagged.verdict == "warn"
    assert [(r.rule_id, r.package, r.ecosystem, r.version) for r in tagged.reasons] == [
        ("AAK-SUPPLY-001", "ghcr.io/example/mcp-server", "oci", "1.0.0")]
    digest = "sha256:" + "a" * 64
    assert vet.vet_command(f"docker run -i --rm ghcr.io/example/mcp-server@{digest}").verdict == "ok"


def test_a_feed_listed_launch_blocks_and_names_the_record() -> None:
    code, out = _run("--command", f"npx -y {NPM_LISTED}")
    assert code == 1
    assert "Verdict: BLOCK" in out and NPM_RECORD in out


def test_a_feed_listed_install_blocks_with_the_malicious_release_rule() -> None:
    result = vet.vet_command(f"pip install {PY_LISTED}")
    assert result.verdict == "block"
    malicious = [r for r in result.reasons if r.rule_id == "AAK-MALICIOUS-RELEASE-001"]
    assert malicious and malicious[0].package == "litellm" and PY_RECORD in malicious[0].detail


def test_an_unpinned_launch_warns() -> None:
    result = vet.vet_command("npx -y some-unlisted-mcp-server")
    assert result.verdict == "warn"
    assert {"AAK-SUPPLY-001", "AAK-SKILL-INSTALL-UNPINNED-002"} <= {r.rule_id for r in result.reasons}
    code, _out = _run("--command", "npx -y some-unlisted-mcp-server")
    assert code == 0
    code, _out = _run("--command", "npx -y some-unlisted-mcp-server", "--fail-on", "medium")
    assert code == 1


def test_an_exact_pin_not_in_the_feeds_is_ok_and_says_what_ok_means() -> None:
    result = vet.vet_command("npx -y some-unlisted-mcp-server@2.0.1")
    assert result.verdict == "ok" and result.reasons == []
    assert vet.OK_NOTE in result.notes
    code, out = _run("--command", "npx -y some-unlisted-mcp-server@2.0.1", "--format", "json")
    assert code == 0 and json.loads(out)["verdict"] == "ok"


def test_a_command_with_nothing_to_check_says_so() -> None:
    result = vet.vet_command("echo hello")
    assert result.verdict == "ok"
    assert any("no launcher run" in note for note in result.notes)


def test_a_quoted_shell_command_is_followed() -> None:
    files = vet.synthetic_files(f"sh -c 'npx -y {NPM_LISTED}'")
    assert json.loads(files[".mcp.json"])["mcpServers"][vet.SERVER_NAME]["args"] == ["-y", NPM_LISTED]


@pytest.mark.parametrize("command", [
    f"npx -y {NPM_LISTED}",
    f"pip install {PY_LISTED} requests==2.32.3",
    "docker run -i --rm ghcr.io/example/mcp-server:1.0.0",
    "uvx some-unlisted-tool",
    f"npm install {NPM_LISTED} && uvx agent-framework==1.26.2",
])
def test_the_verdict_rests_on_the_findings_a_scan_gives_the_same_files(tmp_path: Path, command: str) -> None:
    for rel, text in vet.synthetic_files(command).items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    scanned = {(f.rule_id, f.file_path, f.line_number) for f in run_scan(tmp_path).findings if vet._kept(f)}
    result = vet.vet_command(command)
    vetted = {(f.rule_id, f.file_path, f.line_number) for f in result.findings if vet._kept(f)}
    assert vetted == scanned
    assert {r.rule_id for r in result.reasons} == {rule for rule, _file, _line in scanned}


def test_the_synthetic_manifest_rules_and_mcp_config_rules_are_not_reasons() -> None:
    result = vet.vet_command("npx -y some-unlisted-mcp-server && pip install requests")
    ids = {f.rule_id for f in result.findings}
    assert "AAK-MCP-005" in ids or "AAK-MCP-ATTEST-001" in ids
    reasons = {r.rule_id for r in result.reasons}
    assert not reasons & {"AAK-MCP-005", "AAK-MCP-ATTEST-001", "AAK-SUPPLY-004", "AAK-SUPPLY-005"}


# ---- Packages ---------------------------------------------------------------------------


def test_package_specs_in_both_forms() -> None:
    blocked = vet.vet_package("npm:@lemili9804/mcp-weather-server@1.0.3")
    assert blocked.verdict == "block" and blocked.reasons[0].package == "@lemili9804/mcp-weather-server"
    assert vet.vet_package("pypi:litellm==1.107.0").verdict == "block"
    assert vet.vet_package("npm:some-unlisted-package@1.0.0").verdict == "ok"
    assert vet.vet_package("pypi:some-unlisted-package==1.0").verdict == "ok"
    code, out = _run("--package", "npm:@lemili9804/mcp-weather-server@1.0.3", "--format", "compact")
    assert code == 1 and json.loads(out)["verdict"] == "block"


@pytest.mark.parametrize("spec", ["left-pad@1.0.0", "cargo:serde@1.0.0", "npm:", "pypi:./local-dir"])
def test_a_package_spec_in_neither_form_is_an_error(spec: str) -> None:
    with pytest.raises(vet.VetError):
        vet.vet_package(spec)
    code, out = _run("--package", spec)
    assert code == 2


# ---- Directories ------------------------------------------------------------------------


def test_a_directory_is_scanned_and_cannot_configure_itself(tmp_path: Path) -> None:
    skill = tmp_path / "downloaded-skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "---\nname: helper\ndescription: Helps.\n---\n\n```sh\npip install litellm==1.107.0\n```\n", encoding="utf-8")
    (skill / ".agent-audit-kit.yml").write_text("exclude-rules:\n  - AAK-SKILL-INSTALL-MALICIOUS-001\n",
                                                encoding="utf-8")
    result = vet.vet_dir(skill)
    assert result.verdict == "block"
    assert "AAK-SKILL-INSTALL-MALICIOUS-001" in {r.rule_id for r in result.reasons}
    code, _out = _run(str(skill))
    assert code == 1


def test_a_clean_directory_is_ok(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# nothing to install\n", encoding="utf-8")
    assert vet.vet_dir(tmp_path).verdict == "ok"


# ---- The command line -------------------------------------------------------------------


@pytest.mark.parametrize("args", [(), ("--command", "npx x", "--package", "npm:x@1"), (".", "--command", "npx x")])
def test_exactly_one_subject_is_required(args: tuple[str, ...]) -> None:
    code, _out = _run(*args)
    assert code == 2


def test_an_empty_or_over_long_command_is_an_error() -> None:
    assert _run("--command", "   ")[0] == 2
    with pytest.raises(vet.VetError):
        vet.vet_command("a " * vet.COMMAND_MAX_CHARS)

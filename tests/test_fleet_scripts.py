"""The MDM scripts under deploy/mdm/: real commands only, run against the real CLI, failing closed.

They run as root (Jamf, Kandji) or in a user's session (Intune) on managed
machines, so each is held to:

- every `aak` command line in it passes only options the command has, with
  values its choices accept (the check tests/test_ci_templates.py applies to the
  CI templates);
- the two macOS scripts share one block, and the two Intune scripts another,
  byte for byte, so a fix to one reaches its twin;
- the shell scripts parse (`bash -n`, and shellcheck where it is installed), set
  PATH and a private umask, quote every expansion shellcheck would flag, and
  contain no `eval`, no download and no secret;
- on macOS, run as an ordinary account against a shim of this checkout's CLI,
  each script reports the counts `aak inventory merge` wrote, and refuses (an
  error line, never a count) a binary that is missing, has another SHA-256, sits
  in a directory others can write to, or has no SHA-256 set;
- on Windows, the detection script exits with the scan's code and the
  remediation script writes the HTML report.

The root path (`dscl`, `sudo -u`) and a real MDM tenant are not exercised here
(docs/fleet.md says so).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import click
import pytest

from agent_audit_kit.commands.discover import discover_cmd
from agent_audit_kit.commands.inventory import merge_cmd
from agent_audit_kit.commands.scan import scan_cmd
from test_ci_templates import check_argv

REPO = Path(__file__).resolve().parent.parent
MDM = REPO / "deploy" / "mdm"
SHELL_SCRIPTS = {"jamf": MDM / "jamf" / "aak-extension-attribute.sh", "kandji": MDM / "kandji" / "aak-audit.sh"}
PS_SCRIPTS = {"detect": MDM / "intune" / "aak-detect.ps1", "remediate": MDM / "intune" / "aak-remediate.ps1"}
COMMANDS: dict[str, click.Command] = {"discover": discover_cmd, "scan": scan_cmd, "inventory merge": merge_cmd}

_SHARED = re.compile(r"^# ---- shared with [^\n]*\n(.*?)^# ---- end of the shared part$", re.S | re.M)


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _shared(path: Path) -> str:
    match = _SHARED.search(_text(path))
    assert match, f"{path.name} has no shared block"
    return match.group(1)


# ---- every aak command line ------------------------------------------------------------


def _shell_commands(text: str) -> list[list[str]]:
    """Each `aak` argv in a shell script: after `"$AAK_BIN"` or `aak_as "$account"`, up to a redirect."""
    out = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        for marker in ('"$AAK_BIN" ', 'aak_as "$account" '):
            if marker not in line:
                continue
            words = shlex.split(line.split(marker, 1)[1].split(">", 1)[0].split(";", 1)[0].split(")", 1)[0])
            # A run names a command; a test such as `[ -f "$AAK_BIN" ]` or `"$AAK_BIN" "$@"` does not.
            if words and re.fullmatch(r"[a-z][a-z-]*", words[0]):
                out.append(words)
    return out


def _ps_commands(text: str) -> list[list[str]]:
    """Each `aak` argv in a PowerShell script, from its `@(...)` argument arrays."""
    arrays = [re.findall(r"'([^']*)'|\"([^\"]*)\"", body) for body in re.findall(r"@\(([^)]*)\)", text)]
    words = [[a or b for a, b in found] for found in arrays]
    commands = [w for w in words if w and w[0] in ("discover", "scan")]
    extras = [w for w in words if w and w[0].startswith("--")]
    scans = [w for w in commands if w[0] == "scan"]
    return commands + [scan + extra for scan in scans for extra in extras]


def _check(argv: list[str], where: str) -> str:
    name = "inventory merge" if argv[:2] == ["inventory", "merge"] else argv[0]
    rest = argv[2:] if name == "inventory merge" else argv[1:]
    check_argv(COMMANDS[name], ["aak", name, *rest], where)
    return name


@pytest.mark.parametrize("path", [*SHELL_SCRIPTS.values(), *PS_SCRIPTS.values()], ids=lambda p: p.name)
def test_every_aak_command_line_passes_real_options(path: Path) -> None:
    commands = (_ps_commands if path.suffix == ".ps1" else _shell_commands)(_text(path))
    used = {_check(argv, path.name) for argv in commands}
    expected = {"discover", "scan"} | ({"inventory merge"} if path.suffix == ".sh" else set())
    assert used == expected, used
    scans = [argv for argv in commands if argv[0] == "scan"]
    assert scans and all(argv[1:6] == ["--machine", "--format", "json", "--fail-on", "critical"] for argv in scans)
    assert all(argv == ["discover", "--format", "json"] for argv in commands if argv[0] == "discover")


def test_the_twins_share_their_block_byte_for_byte() -> None:
    assert _shared(SHELL_SCRIPTS["jamf"]) == _shared(SHELL_SCRIPTS["kandji"])
    assert _shared(PS_SCRIPTS["detect"]) == _shared(PS_SCRIPTS["remediate"])


@pytest.mark.parametrize("path", [*SHELL_SCRIPTS.values(), *PS_SCRIPTS.values()], ids=lambda p: p.name)
def test_no_eval_no_download_no_secret_and_ascii_only(path: Path) -> None:
    raw = path.read_bytes()
    assert raw.isascii() and not raw.startswith(b"\xef\xbb\xbf"), "UTF-8 without a byte order mark, ASCII only"
    code = "\n".join(line for line in _text(path).splitlines() if not line.lstrip().startswith("#"))
    for word in ("eval", "Invoke-Expression", "iex ", "curl", "wget", "Invoke-WebRequest", "Invoke-RestMethod",
                 "DownloadString", "DownloadFile", "pip install", "http://", "https://", "base64"):
        assert word not in code, (path.name, word)
    assert re.search(r'^(AAK_SHA256=""|\$AakSha256 = \'\')$', _text(path), re.M), "the hash ships unset"


@pytest.mark.parametrize("path", list(SHELL_SCRIPTS.values()), ids=lambda p: p.name)
def test_the_shell_scripts_parse_set_a_safe_path_and_pass_shellcheck(path: Path) -> None:
    text = _text(path)
    assert text.startswith("#!/bin/bash\n")
    assert "\nPATH=/usr/bin:/bin:/usr/sbin:/sbin\nexport PATH\numask 077\n" in text
    assert os.access(path, os.X_OK) or sys.platform == "win32"
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("no bash")
    subprocess.run([bash, "-n", str(path)], check=True)
    shellcheck = shutil.which("shellcheck")
    if shellcheck is not None:
        result = subprocess.run([shellcheck, "-s", "bash", str(path)], capture_output=True, text=True)
        assert result.returncode == 0, result.stdout


# ---- running the macOS scripts ----------------------------------------------------------

macos_only = pytest.mark.skipif(
    sys.platform != "darwin" or not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="the macOS scripts' tools (plutil, BSD find) as an ordinary account",
)

_SETTINGS = ("AAK_BIN=", "AAK_SHA256=", "OUT_DIR=")


def _shim(directory: Path) -> Path:
    """An `aak` that runs this checkout's CLI, in a directory only this account can write."""
    directory.mkdir(mode=0o755)
    shim = directory / "aak"
    shim.write_text(
        f"#!/bin/sh\nPYTHONPATH={shlex.quote(str(REPO))}\nexport PYTHONPATH\n"
        f'exec {shlex.quote(sys.executable)} -m agent_audit_kit.cli "$@"\n',
        encoding="utf-8",
    )
    shim.chmod(0o755)
    directory.chmod(0o755)
    return shim


def _configured(script: Path, target: Path, **values: str) -> Path:
    lines = _text(script).splitlines()
    for setting in _SETTINGS:
        assert sum(line.startswith(setting) for line in lines) == 1, setting
    out = [f'{line.split("=", 1)[0]}={shlex.quote(values[line.split("=", 1)[0]])}'
           if line.startswith(_SETTINGS) else line for line in lines]
    target.write_text("\n".join(out) + "\n", encoding="utf-8")
    return target


def _run(script: Path, tmp_path: Path, home: Path, **override: str) -> subprocess.CompletedProcess[str]:
    shim = tmp_path / "bin" / "aak"
    values = {"AAK_BIN": str(shim), "OUT_DIR": str(tmp_path / "out"),
              "AAK_SHA256": hashlib.sha256(shim.read_bytes()).hexdigest() if shim.exists() else "0" * 64}
    values.update(override)
    configured = _configured(script, tmp_path / f"run-{script.name}", **values)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "TMPDIR": str(tmp_path)}
    return subprocess.run(["/bin/bash", str(configured)], capture_output=True, text=True, env=env, timeout=300)


@pytest.fixture
def risky_home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {
        "remote": {"url": "http://mcp.example.com/mcp"}, "fs": {"command": "npx", "args": ["-y", "pkg"]},
    }}), encoding="utf-8")
    return home


def _host_summary(tmp_path: Path) -> dict[str, int]:
    return json.loads((tmp_path / "out" / "host.json").read_text(encoding="utf-8"))["summary"]


@macos_only
def test_the_jamf_attribute_reports_what_the_merge_counted(tmp_path: Path, risky_home: Path) -> None:
    _shim(tmp_path / "bin")
    result = _run(SHELL_SCRIPTS["jamf"], tmp_path, risky_home)
    assert result.returncode == 0, result.stderr
    summary = _host_summary(tmp_path)
    assert summary["critical"] >= 1 and summary["servers"] >= 2
    suffix = ", scan incomplete" if summary["incompleteScans"] else ""
    assert result.stdout == f"<result>{summary['servers']} servers, {summary['critical']} critical{suffix}</result>\n"
    user = (tmp_path / "out" / "users").iterdir().__next__()
    assert json.loads((user / "inventory.json").read_text(encoding="utf-8"))["schemaVersion"] == "discover-v1"
    assert json.loads((user / "scan.json").read_text(encoding="utf-8"))["scope"] == "machine"
    assert oct((tmp_path / "out").stat().st_mode & 0o777) == "0o700"


@macos_only
def test_the_kandji_audit_fails_on_a_critical_finding(tmp_path: Path, risky_home: Path) -> None:
    _shim(tmp_path / "bin")
    result = _run(SHELL_SCRIPTS["kandji"], tmp_path, risky_home)
    summary = _host_summary(tmp_path)
    assert result.returncode == 1, result.stdout + result.stderr
    assert result.stdout.startswith(f"AgentAuditKit: {summary['servers']} servers, {summary['critical']} critical")


@macos_only
def test_the_kandji_audit_follows_the_counts_on_a_home_with_no_config(tmp_path: Path) -> None:
    _shim(tmp_path / "bin")
    (tmp_path / "empty").mkdir()
    result = _run(SHELL_SCRIPTS["kandji"], tmp_path, tmp_path / "empty")
    summary = _host_summary(tmp_path)
    failing = summary["critical"] > 0 or summary["incompleteScans"] > 0
    assert result.returncode == int(failing), result.stdout + result.stderr


@macos_only
@pytest.mark.parametrize("case", ["no-hash", "wrong-hash", "missing-binary", "group-writable", "binary-is-a-link"])
def test_both_macos_scripts_fail_closed(tmp_path: Path, case: str) -> None:
    shim = _shim(tmp_path / "bin")
    override: dict[str, str] = {}
    reason = {
        "no-hash": "AAK_SHA256 is not set", "wrong-hash": "does not have the SHA-256",
        "missing-binary": "no AgentAuditKit binary", "group-writable": "another account can change",
        "binary-is-a-link": "no AgentAuditKit binary",
    }[case]
    if case == "no-hash":
        override["AAK_SHA256"] = ""
    elif case == "wrong-hash":
        override["AAK_SHA256"] = "0" * 64
    elif case == "missing-binary":
        override["AAK_BIN"] = str(tmp_path / "bin" / "nothing")
    elif case == "group-writable":
        (tmp_path / "bin").chmod(0o775)
    else:
        (tmp_path / "bin" / "aak-link").symlink_to(shim)
        override["AAK_BIN"] = str(tmp_path / "bin" / "aak-link")
    jamf = _run(SHELL_SCRIPTS["jamf"], tmp_path, tmp_path, **override)
    assert jamf.returncode == 0 and jamf.stdout.startswith("<result>error: ") and reason in jamf.stdout, jamf.stdout
    kandji = _run(SHELL_SCRIPTS["kandji"], tmp_path, tmp_path, **override)
    assert kandji.returncode == 1 and kandji.stdout.startswith("AgentAuditKit: error: ") and reason in kandji.stdout
    assert not (tmp_path / "out" / "host.json").exists(), "nothing ran"


# ---- running the Intune scripts ---------------------------------------------------------

_POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")
windows_only = pytest.mark.skipif(
    sys.platform != "win32" or _POWERSHELL is None, reason="the Intune scripts run on Windows only"
)


def _ps_run(script: Path, tmp_path: Path, home: Path, sha256: str | None = None) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    shim = bin_dir / "aak.cmd"
    shim.write_text(f'@echo off\r\nset "PYTHONPATH={REPO}"\r\n"{sys.executable}" -m agent_audit_kit.cli %*\r\n',
                    encoding="utf-8")
    digest = hashlib.sha256(shim.read_bytes()).hexdigest() if sha256 is None else sha256
    values = {"$AakBin": str(shim), "$AakSha256": digest, "$OutDir": str(tmp_path / "out")}
    lines = []
    for line in _text(script).splitlines():
        name = line.split(" = ", 1)[0]
        lines.append(f"{name} = '{values[name]}'" if name in values and " = " in line else line)
    configured = tmp_path / f"run-{script.name}"
    configured.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env = {**os.environ, "USERPROFILE": str(home), "HOME": str(home),
           "APPDATA": str(home / "AppData" / "Roaming"), "LOCALAPPDATA": str(home / "AppData" / "Local")}
    return subprocess.run([str(_POWERSHELL), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(configured)],
                          capture_output=True, text=True, env=env, timeout=300)


@windows_only
def test_the_intune_detection_exits_with_the_scans_code(tmp_path: Path, risky_home: Path) -> None:
    result = _ps_run(PS_SCRIPTS["detect"], tmp_path, risky_home)
    scan = json.loads((tmp_path / "out" / "scan.json").read_text(encoding="utf-8"))
    inventory = json.loads((tmp_path / "out" / "inventory.json").read_text(encoding="utf-8"))
    assert result.returncode == 1, result.stdout + result.stderr
    servers, critical = inventory["summary"]["mcpServers"], scan["summary"]["critical"]
    assert servers >= 2 and critical >= 1
    assert result.stdout.strip().startswith(f"AgentAuditKit: {servers} servers, {critical} critical")
    assert inventory["schemaVersion"] == "discover-v1" and scan["scope"] == "machine"


@windows_only
def test_the_intune_remediation_writes_the_html_report(tmp_path: Path, risky_home: Path) -> None:
    result = _ps_run(PS_SCRIPTS["remediate"], tmp_path, risky_home)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (tmp_path / "out" / "report.html").read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert "report in %LOCALAPPDATA%" in result.stdout


@windows_only
def test_the_intune_scripts_fail_closed_on_another_hash(tmp_path: Path, risky_home: Path) -> None:
    for script in PS_SCRIPTS.values():
        result = _ps_run(script, tmp_path, risky_home, sha256="0" * 64)
        assert result.returncode == 1 and "AgentAuditKit: error: " in result.stdout, result.stdout + result.stderr
        assert "does not have the SHA-256" in result.stdout

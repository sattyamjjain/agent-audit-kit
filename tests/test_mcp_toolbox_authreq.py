"""AAK-MCP-TOOLBOX-AUTHREQ-001 and the CVE-2026-115487 pin.

MCP Toolbox for Databases before 1.15.0 never checked `authRequired` on 25 tool types: each
overrode `Authorized()` to return true (googleapis/mcp-toolbox#4254, released in 1.15.0;
CVE-2026-115487). The scanner reads tool files in both shapes the server's parsers accept
(read at v0.26.0 and v1.14.0) and takes the severity from the release the project states.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_cve_pins_2026_07, mcp_toolbox_authreq
from agent_audit_kit.scanners.mcp_toolbox_authreq import _IGNORES_AUTH_REQUIRED, PIN_RULE, RULE, scan

HOSTS_RULE = "AAK-MCP-TOOLBOX-HOSTS-001"

# v0.26.0's shape: maps keyed by name, the type under `kind`.
NESTED_KIND = """sources:
  my-alloydb:
    kind: alloydb-admin
    useClientOAuth: false
authServices:
  google:
    kind: google
    clientId: example.apps.googleusercontent.com
tools:
  create_cluster:
    kind: alloydb-create-cluster
    source: my-alloydb
    description: Create an AlloyDB cluster.
    authRequired:
      - google
"""
# v1.14.0 also takes the type under `type` in the nested shape.
NESTED_TYPE = NESTED_KIND.replace("kind: alloydb-admin", "type: alloydb-admin").replace(
    "kind: alloydb-create-cluster", "type: alloydb-create-cluster")
# v1.14.0's flat shape: one resource per document.
FLAT = """kind: source
name: my-alloydb
type: alloydb-admin
useClientOAuth: false
---
kind: authService
name: google
type: google
clientId: example.apps.googleusercontent.com
---
kind: tool
name: create_cluster
type: alloydb-create-cluster
source: my-alloydb
description: Create an AlloyDB cluster.
authRequired: [google]
"""


def _launch(version: str = "1.14.0", *args: str) -> dict[str, Any]:
    spec = f"@toolbox-sdk/server@{version}" if version else "@toolbox-sdk/server"
    return {"mcpServers": {"toolbox": {"command": "npx", "args": ["-y", spec, *args]}}}


def _write(root: Path, files: dict[str, Any]) -> Path:
    for rel, data in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data if isinstance(data, str) else json.dumps(data, indent=2), encoding="utf-8")
    return root


def _found(root: Path, rule: str = RULE) -> list[tuple[str, int | None, Severity]]:
    findings, _ = scan(root) if rule == RULE else (run_scan(project_root=root, rules=[rule]).findings, None)
    return sorted((Path(f.file_path).as_posix(), f.line_number, f.severity) for f in findings if f.rule_id == rule)


def _line_of(text: str, key: str, nth: int = 1) -> int:
    lines = [i + 1 for i, line in enumerate(text.splitlines()) if line.strip().startswith(key)]
    return lines[nth - 1]


def _lock(version: str) -> dict[str, Any]:
    return {"name": "app", "lockfileVersion": 3, "requires": True, "packages": {
        "": {"name": "app", "dependencies": {"@toolbox-sdk/server": version}},
        "node_modules/@toolbox-sdk/server": {
            "version": version,
            "resolved": f"https://registry.npmjs.org/@toolbox-sdk/server/-/server-{version}.tgz"}}}


# ---- the measured cases -----------------------------------------------------------------


def test_the_measured_launch_at_1_14_0_is_critical_on_the_authrequired_line(tmp_path: Path) -> None:
    root = _write(tmp_path, {".mcp.json": _launch("1.14.0", "--tools-file", "tools.yaml", "--allowed-hosts",
                                                  "localhost"), "tools.yaml": NESTED_KIND})
    assert _found(root) == [("tools.yaml", _line_of(NESTED_KIND, "authRequired"), Severity.CRITICAL)]
    findings, files = scan(root)
    assert "tools.yaml" in files
    evidence = findings[0].evidence
    assert "Tool 'create_cluster' (type alloydb-create-cluster, source 'my-alloydb' with `useClientOAuth` off)" in evidence
    assert "authRequired [google]" in evidence and "CVE-2026-115487" in evidence
    assert "`@toolbox-sdk/server@1.14.0`" in evidence
    assert [p for p, _l, _s in _found(root, PIN_RULE)] == [".mcp.json"]


def test_the_same_launch_at_1_15_0_gets_neither(tmp_path: Path) -> None:
    root = _write(tmp_path, {".mcp.json": _launch("1.15.0", "--tools-file", "tools.yaml"), "tools.yaml": NESTED_KIND})
    assert _found(root) == [] and _found(root, PIN_RULE) == []


def test_a_tools_file_alone_is_high_and_says_no_release_was_found(tmp_path: Path) -> None:
    root = _write(tmp_path, {"tools.yaml": NESTED_KIND})
    assert _found(root) == [("tools.yaml", _line_of(NESTED_KIND, "authRequired"), Severity.HIGH)]
    (finding,) = scan(root)[0]
    assert "No `@toolbox-sdk/server` release was found" in finding.evidence


def test_use_client_oauth_on_the_source_is_silent(tmp_path: Path) -> None:
    root = _write(tmp_path, {"tools.yaml": NESTED_KIND.replace("useClientOAuth: false", "useClientOAuth: true")})
    assert _found(root) == []


def test_a_type_outside_the_25_is_silent(tmp_path: Path) -> None:
    text = NESTED_KIND.replace("kind: alloydb-create-cluster", "kind: postgres-sql")
    assert _found(_write(tmp_path, {"tools.yaml": text})) == []


def test_no_authrequired_is_silent(tmp_path: Path) -> None:
    text = NESTED_KIND.replace("    authRequired:\n      - google\n", "")
    assert _found(_write(tmp_path, {"tools.yaml": text})) == []


@pytest.mark.parametrize("value", ["[]", "google"])
def test_an_empty_or_scalar_authrequired_is_silent(tmp_path: Path, value: str) -> None:
    text = NESTED_KIND.replace("    authRequired:\n      - google\n", f"    authRequired: {value}\n")
    assert _found(_write(tmp_path, {"tools.yaml": text})) == []


def test_a_stdio_launch_is_silent(tmp_path: Path) -> None:
    root = _write(tmp_path, {".mcp.json": _launch("1.14.0", "--stdio", "--tools-file", "tools.yaml"),
                             "tools.yaml": NESTED_KIND})
    assert _found(root) == []


def test_one_listening_launch_beside_a_stdio_one_still_reports(tmp_path: Path) -> None:
    launches = {"mcpServers": {
        "a": _launch("1.14.0", "--stdio", "--tools-file", "tools.yaml")["mcpServers"]["toolbox"],
        "b": _launch("1.14.0", "--tools-file", "tools.yaml")["mcpServers"]["toolbox"]}}
    root = _write(tmp_path, {".mcp.json": launches, "tools.yaml": NESTED_KIND})
    assert [s for _p, _l, s in _found(root)] == [Severity.CRITICAL]


def test_a_tools_file_path_leaving_the_project_is_not_read(tmp_path: Path) -> None:
    _write(tmp_path, {"outside/toolbox.yml": NESTED_KIND})
    root = _write(tmp_path / "project", {".mcp.json": _launch("1.14.0", "--tools-file", "../outside/toolbox.yml")})
    findings, files = scan(root)
    assert findings == [] and files == set()


@pytest.mark.parametrize("value", ["${TOOLS_FILE}", "$TOOLS_FILE", "~/toolbox.yml"])
def test_a_tools_file_named_by_a_variable_or_home_is_not_read(tmp_path: Path, value: str) -> None:
    root = _write(tmp_path, {".mcp.json": _launch("1.14.0", "--tools-file", value), "toolbox.yml": NESTED_KIND})
    assert scan(root) == ([], set())


# ---- the shapes and flags the parsers accept --------------------------------------------


@pytest.mark.parametrize("text", [NESTED_KIND, NESTED_TYPE, FLAT], ids=["nested-kind", "nested-type", "flat"])
def test_each_file_shape(tmp_path: Path, text: str) -> None:
    root = _write(tmp_path, {"tools.yaml": text})
    assert _found(root) == [("tools.yaml", _line_of(text, "authRequired"), Severity.HIGH)]


def test_a_flat_file_with_the_source_elsewhere_in_the_launch(tmp_path: Path) -> None:
    """`--tools-files` merges files, so a tool's source can sit in another one."""
    source = "kind: source\nname: my-alloydb\ntype: alloydb-admin\nuseClientOAuth: true\n"
    tool = FLAT.split("---\n")[2]
    root = _write(tmp_path, {".mcp.json": _launch("1.14.0", "--tools-files", "cfg/sources.yaml,cfg/tools.yaml"),
                             "cfg/sources.yaml": source, "cfg/tools.yaml": tool})
    assert _found(root) == []
    root2 = _write(tmp_path / "off", {".mcp.json": _launch("1.14.0", "--tools-files", "cfg/sources.yaml,cfg/tools.yaml"),
                                      "cfg/sources.yaml": source.replace("true", "false"), "cfg/tools.yaml": tool})
    assert [(p, s) for p, _l, s in _found(root2)] == [("cfg/tools.yaml", Severity.CRITICAL)]


@pytest.mark.parametrize("flag", ["--tools-file", "--config"])
def test_one_file_flag(tmp_path: Path, flag: str) -> None:
    root = _write(tmp_path, {".mcp.json": _launch("1.14.0", flag, "cfg/toolbox.yml"), "cfg/toolbox.yml": NESTED_KIND})
    assert [(p, s) for p, _l, s in _found(root)] == [("cfg/toolbox.yml", Severity.CRITICAL)]


@pytest.mark.parametrize("args", [
    ("--tools-files", "a.yml,b.yml"), ("--configs", "a.yml", "--configs", "b.yml"), ("--tools-files=a.yml,b.yml",),
])
def test_a_file_list_flag(tmp_path: Path, args: tuple[str, ...]) -> None:
    root = _write(tmp_path, {".mcp.json": _launch("1.14.0", *args), "a.yml": NESTED_KIND, "b.yml": FLAT})
    assert [(p, s) for p, _l, s in _found(root)] == [("a.yml", Severity.CRITICAL), ("b.yml", Severity.CRITICAL)]


@pytest.mark.parametrize("flag", ["--tools-folder", "--config-folder"])
def test_a_folder_flag_reads_its_yaml_files_and_no_deeper(tmp_path: Path, flag: str) -> None:
    root = _write(tmp_path, {".mcp.json": _launch("1.14.0", flag, "toolbox"), "toolbox/a.yaml": NESTED_KIND,
                             "toolbox/b.yml": FLAT, "toolbox/notes.txt": NESTED_KIND,
                             "toolbox/deeper/c.yaml": NESTED_KIND})
    assert [(p, s) for p, _l, s in _found(root)] == [("toolbox/a.yaml", Severity.CRITICAL),
                                                    ("toolbox/b.yml", Severity.CRITICAL)]


def test_a_launch_naming_no_file_reads_tools_yaml_beside_the_config(tmp_path: Path) -> None:
    root = _write(tmp_path, {".mcp.json": _launch("1.14.0"), "tools.yaml": NESTED_KIND})
    assert [s for _p, _l, s in _found(root)] == [Severity.CRITICAL]


def test_a_prebuilt_launch_names_no_default_file(tmp_path: Path) -> None:
    """`--prebuilt` with no file flag reads no tools.yaml beside the config. A tools.yaml the
    walk finds by name is judged by the release the project states, here the launch's."""
    root = _write(tmp_path, {".mcp.json": _launch("1.14.0", "--prebuilt", "alloydb-postgres-admin"),
                             "tools.yaml": NESTED_KIND.replace("create_cluster", "beside"),
                             "sub/tools.yaml": NESTED_KIND})
    assert [(p, s) for p, _l, s in _found(root)] == [("sub/tools.yaml", Severity.CRITICAL),
                                                    ("tools.yaml", Severity.CRITICAL)]
    (_one, two) = sorted(scan(root)[0], key=lambda f: f.file_path)
    assert "The project states a `@toolbox-sdk/server` release from 0.26.0 below 1.15.0." in two.evidence
    assert "A launch starts" not in two.evidence


def test_a_tool_without_a_source_is_reported(tmp_path: Path) -> None:
    text = "tools:\n  pause:\n    kind: wait\n    description: Wait.\n    timeout: 30s\n    authRequired: [google]\n"
    root = _write(tmp_path, {"tools.yaml": text})
    (finding,) = scan(root)[0]
    assert "type wait, no source" in finding.evidence


def test_a_source_not_in_the_files_read_is_reported_as_unknown(tmp_path: Path) -> None:
    text = NESTED_KIND.split("authServices:")[0].replace("my-alloydb", "other") + "tools:" + NESTED_KIND.split("tools:")[1]
    (finding,) = scan(_write(tmp_path, {"tools.yaml": text}))[0]
    assert "source 'my-alloydb', not found in the files read, so `useClientOAuth` is unknown" in finding.evidence


def test_every_one_of_the_25_types_is_read(tmp_path: Path) -> None:
    assert len(_IGNORES_AUTH_REQUIRED) == 25
    tools = "".join(f"  t{i}:\n    kind: {t}\n    source: my-alloydb\n    authRequired: [google]\n"
                    for i, t in enumerate(sorted(_IGNORES_AUTH_REQUIRED)))
    root = _write(tmp_path, {"tools.yaml": NESTED_KIND.split("tools:")[0] + "tools:\n" + tools})
    assert len(_found(root)) == 25


def test_an_unparseable_file_is_skipped(tmp_path: Path) -> None:
    assert scan(_write(tmp_path, {"tools.yaml": "tools: [\n  - : :\n"})) == ([], set())


# ---- the release the project states ------------------------------------------------------


@pytest.mark.parametrize(("version", "severity"), [
    ("1.14.0", Severity.CRITICAL), ("0.26.0", Severity.CRITICAL), ("1.15.0", None), ("0.25.0", None),
])
def test_a_lockfile_release_decides_a_file_no_launch_names(tmp_path: Path, version: str, severity: Severity | None) -> None:
    root = _write(tmp_path, {"package-lock.json": _lock(version), "tools.yaml": NESTED_KIND})
    assert [s for _p, _l, s in _found(root)] == ([severity] if severity else [])


def test_a_package_json_range_admitting_an_affected_release_is_critical(tmp_path: Path) -> None:
    root = _write(tmp_path, {"package.json": {"dependencies": {"@toolbox-sdk/server": "^1.10.0"}},
                             "tools.yaml": NESTED_KIND})
    assert [s for _p, _l, s in _found(root)] == [Severity.CRITICAL]


def test_a_launch_stating_no_release_falls_back_to_the_lockfile(tmp_path: Path) -> None:
    root = _write(tmp_path, {".mcp.json": _launch(""), "package-lock.json": _lock("1.15.0"), "tools.yaml": NESTED_KIND})
    assert _found(root) == []
    root2 = _write(tmp_path / "b", {".mcp.json": _launch(""), "tools.yaml": NESTED_KIND})
    assert [s for _p, _l, s in _found(root2)] == [Severity.HIGH]


def test_the_launch_release_beats_the_lockfile(tmp_path: Path) -> None:
    root = _write(tmp_path, {".mcp.json": _launch("1.15.0"), "package-lock.json": _lock("1.14.0"),
                             "tools.yaml": NESTED_KIND})
    assert _found(root) == []


# ---- the pin row -------------------------------------------------------------------------


def test_the_pin_row() -> None:
    (pin,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == PIN_RULE]
    assert (pin.names, pin.floor, pin.introduced, pin.requires_version, pin.ecosystem) == (
        ("@toolbox-sdk/server",), (1, 15, 0), (0, 26, 0), True, "js")
    assert RULES[PIN_RULE].severity is Severity.CRITICAL
    assert RULES[RULE].severity is Severity.CRITICAL
    assert RULES[RULE].cve_references == ["CVE-2026-115487"]
    # CVE-2026-158188 (fixed in the same 1.15.0) joined the pin on 2026-12-24.
    assert RULES[PIN_RULE].cve_references == ["CVE-2026-115487", "CVE-2026-158188"]


def test_a_lockfile_at_1_14_0_fires_the_115487_row(tmp_path: Path) -> None:
    root = _write(tmp_path, {"package-lock.json": _lock("1.14.0")})
    assert [p for p, _l, _s in _found(root, PIN_RULE)] == ["package-lock.json"]
    assert _found(root, HOSTS_RULE) == []


def test_a_lockfile_at_0_24_0_fires_the_hosts_pin_and_not_the_115487_row(tmp_path: Path) -> None:
    root = _write(tmp_path, {"package-lock.json": _lock("0.24.0")})
    assert _found(root, PIN_RULE) == []
    assert [p for p, _l, _s in _found(root, HOSTS_RULE)] == ["package-lock.json"]


def test_the_module_names_the_pin_it_reads() -> None:
    assert mcp_toolbox_authreq.PIN_RULE in {p.rule_id for p in mcp_cve_pins_2026_07._PINS}


def test_only_the_listed_type_is_reported_in_a_mixed_file(tmp_path: Path) -> None:
    text = NESTED_KIND + ("  run_sql:\n    kind: postgres-sql\n    source: my-alloydb\n    statement: SELECT 1\n"
                          "    authRequired:\n      - google\n")
    (finding,) = scan(_write(tmp_path, {"tools.yaml": text}))[0]
    assert "Tool 'create_cluster'" in finding.evidence


def test_a_variable_reference_is_not_read_as_a_file_name(tmp_path: Path) -> None:
    """The client expands `$TOOLS_FILE` before the server sees it, so a file of that
    literal name is not the one that runs."""
    root = _write(tmp_path, {".mcp.json": _launch("1.14.0", "--tools-file", "$TOOLS_FILE"),
                             "$TOOLS_FILE": NESTED_KIND})
    assert scan(root) == ([], set())


@pytest.mark.parametrize("version", ["0.25.0", "0.21.0"])
def test_a_launch_below_0_26_0_is_not_reported(tmp_path: Path, version: str) -> None:
    root = _write(tmp_path, {".mcp.json": _launch(version, "--tools-file", "tools.yaml"), "tools.yaml": NESTED_KIND})
    assert _found(root) == []


def _path_hashes(root: Path) -> int:
    """Calls of pathlib's `__hash__` while `scan` reads `root`."""
    calls = 0

    def count(frame: Any, event: str, _arg: Any) -> None:
        nonlocal calls
        if event == "call" and frame.f_code.co_name == "__hash__" and "pathlib" in frame.f_code.co_filename:
            calls += 1

    previous = sys.getprofile()
    sys.setprofile(count)
    try:
        scan(root)
    finally:
        sys.setprofile(previous)
    return calls


def test_a_launch_naming_many_files_hashes_each_path_a_bounded_number_of_times(tmp_path: Path) -> None:
    """A launch naming n files merges their sources once for the launch, not once per file,
    and caches that map by the launch, not by its tuple of n paths: either slip hashes paths
    n squared times. Counted, not timed, so a slow runner neither passes the slip nor fails
    the fix; the toolbox rows in test_stalls_line_lookups.py check the time."""
    source = "sources:\n  db:\n    kind: alloydb-admin\n    useClientOAuth: false\n"
    tool = "tools: {t: {kind: alloydb-get-cluster, source: db, authRequired: [google]}}\n"
    counts = []
    for n in (40, 160):
        files: dict[str, Any] = {f"t/f{i}.yml": tool for i in range(n)}
        files["t/f0.yml"] = source + tool
        files[".mcp.json"] = _launch("1.14.0", "--tools-files", ",".join(f"t/f{i}.yml" for i in range(n)))
        root = _write(tmp_path / str(n), files)
        assert len(scan(root)[0]) == n
        counts.append(_path_hashes(root))
    assert counts[1] < 6 * counts[0], counts

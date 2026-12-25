"""AAK-MCP-STDIO-CMD-INJ-001 — Python config-to-spawn taint."""

from __future__ import annotations

from pathlib import Path

from agent_audit_kit.scanners.mcp_stdio_params import scan

FIXTURES = Path(__file__).parent / "fixtures" / "cves" / "ox-mcp-stdio-class"


def test_vulnerable_python_fires(tmp_path: Path) -> None:
    (tmp_path / "vulnerable_py.py").write_text(
        (FIXTURES / "vulnerable_py.py").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    findings, _ = scan(tmp_path)
    assert any(f.rule_id == "AAK-MCP-STDIO-CMD-INJ-001" for f in findings)


def test_patched_python_passes(tmp_path: Path) -> None:
    (tmp_path / "patched_py.py").write_text(
        (FIXTURES / "patched_py.py").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    findings, _ = scan(tmp_path)
    assert not any(f.rule_id == "AAK-MCP-STDIO-CMD-INJ-001" for f in findings)


def test_env_var_taint_fires(tmp_path: Path) -> None:
    (tmp_path / "env.py").write_text(
        "import os\n"
        "from mcp.client.stdio import StdioServerParameters\n"
        "def f():\n"
        "    cmd = os.environ['MCP_CMD']\n"
        "    return StdioServerParameters(command=cmd, args=[])\n",
        encoding="utf-8",
    )
    findings, _ = scan(tmp_path)
    assert any(f.rule_id == "AAK-MCP-STDIO-CMD-INJ-001" for f in findings)


def test_constant_command_passes(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text(
        "from mcp.client.stdio import StdioServerParameters\n"
        "def f():\n"
        "    return StdioServerParameters(command='/usr/bin/server', args=[])\n",
        encoding="utf-8",
    )
    findings, _ = scan(tmp_path)
    assert not any(f.rule_id == "AAK-MCP-STDIO-CMD-INJ-001" for f in findings)


def test_constant_command_with_config_arg_passes(tmp_path: Path) -> None:
    """FP guard: a builder function with a generic `config`/`data` arg but a
    constant command/args must not fire — the old heuristic flagged any
    StdioServerParameters(...) inside a function with such an arg name."""
    (tmp_path / "builder.py").write_text(
        "from mcp.client.stdio import StdioServerParameters\n"
        "def make_server(config, data):\n"
        "    return StdioServerParameters(command='python', args=['-m', 'server'])\n",
        encoding="utf-8",
    )
    findings, _ = scan(tmp_path)
    assert not any(f.rule_id == "AAK-MCP-STDIO-CMD-INJ-001" for f in findings)


def test_config_indexed_command_without_taint_passes(tmp_path: Path) -> None:
    """A command pulled from a trusted config object (not a request/env/json
    source and not a suspicious param) must not fire."""
    (tmp_path / "b.py").write_text(
        "from mcp.client.stdio import StdioServerParameters\n"
        "def make_server(config):\n"
        "    return StdioServerParameters(command=config['bin'], args=[])\n",
        encoding="utf-8",
    )
    findings, _ = scan(tmp_path)
    assert not any(f.rule_id == "AAK-MCP-STDIO-CMD-INJ-001" for f in findings)


# A function's walk takes in the functions nested in it, so a call inside a
# nested function was judged for each function around it, and through 0.7.16
# each judgement could report it: one call, two findings on the same line.
_NESTED = (
    "import os\n"
    "from mcp.client.stdio import StdioServerParameters\n"
    "def outer():\n"
    "    def inner(extra):\n"
    "        return StdioServerParameters(command=os.environ['MCP_CMD'], args=extra)\n"
    "    return inner\n"
)


def _cmd_inj_lines(tmp_path: Path, text: str) -> list[int | None]:
    (tmp_path / "nested.py").write_text(text, encoding="utf-8")
    return sorted(f.line_number for f in scan(tmp_path)[0] if f.rule_id == "AAK-MCP-STDIO-CMD-INJ-001")


def test_a_call_in_a_nested_function_is_reported_once(tmp_path: Path) -> None:
    assert _cmd_inj_lines(tmp_path, _NESTED) == [5]


def test_a_nested_function_still_reports_its_own_other_call(tmp_path: Path) -> None:
    """The outer function reports the first call and stops there; the nested
    function's second call is a finding of its own."""
    text = _NESTED.replace(
        "    return inner\n",
        "    return inner\n",
    ).replace(
        "        return StdioServerParameters(command=os.environ['MCP_CMD'], args=extra)\n",
        "        a = StdioServerParameters(command=os.environ['MCP_CMD'], args=extra)\n"
        "        b = StdioServerParameters(command=os.environ['MCP_OTHER'], args=extra)\n"
        "        return a, b\n",
    )
    assert _cmd_inj_lines(tmp_path, text) == [5, 6]


def test_a_nested_launcher_is_reported_once(tmp_path: Path) -> None:
    text = (
        "import shlex\nimport subprocess\n\n\nclass McpStdioManager:\n"
        "    def start(self, server_cfg):\n"
        "        def spawn():\n"
        "            return subprocess.run(shlex.split(server_cfg['command']), check=True)\n"
        "        return spawn()\n"
    )
    assert _cmd_inj_lines(tmp_path, text) == [8]


def test_a_function_reports_its_first_tainted_call_only(tmp_path: Path) -> None:
    """The limitation: one call per function."""
    from agent_audit_kit.rules.builtin import RULES

    text = (
        "import os\n"
        "from mcp.client.stdio import StdioServerParameters\n"
        "def f():\n"
        "    a = StdioServerParameters(command=os.environ['MCP_CMD'], args=[])\n"
        "    b = StdioServerParameters(command=os.environ['MCP_OTHER'], args=[])\n"
        "    return a, b\n"
    )
    assert _cmd_inj_lines(tmp_path, text) == [4]
    assert "a second tainted call in the same function is not reported" in RULES[
        "AAK-MCP-STDIO-CMD-INJ-001"].limitations

"""AAK-MCP-STDIO-CMD-INJ-001 — Python config-to-spawn taint."""

from __future__ import annotations

from pathlib import Path

import pytest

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


RULE = "AAK-MCP-STDIO-CMD-INJ-001"
_HEAD = "import json, os\nfrom flask import request\nfrom mcp.client.stdio import StdioServerParameters\n"
_LAUNCH = "def launch():\n    return StdioServerParameters(command=os.environ['MCP_CMD'], args=[])\n"


def _fires(tmp_path: Path, text: str) -> bool:
    (tmp_path / "env.py").write_text(_HEAD + text, encoding="utf-8")
    findings, _ = scan(tmp_path)
    return any(f.rule_id == RULE for f in findings)


def test_an_env_var_alone_is_not_network_input(tmp_path: Path) -> None:
    """Whoever deploys or runs the program sets the environment, not a request: a
    test fixture's `os.environ.get("BINARY_PATH", "../dist/server")` is the path to
    a binary built beside it. The rule read every env var as network input until
    the read below was ruled not to be one (the pinned test this replaces)."""
    assert not _fires(tmp_path, "def f():\n    cmd = os.environ['MCP_CMD']\n"
                                "    return StdioServerParameters(command=cmd, args=[])\n")
    assert not _fires(tmp_path, "def f():\n    return StdioServerParameters(\n"
                                "        command=os.environ.get('MCP_PATH', '../dist/server'), args=['-t', 'stdio'])\n")


@pytest.mark.parametrize(
    ("label", "writer"),
    [
        ("a-request-expression", "def store():\n    os.environ['MCP_CMD'] = request.json['cmd']\n"),
        ("a-network-named-parameter", "def store(body):\n    os.environ['MCP_CMD'] = body['cmd']\n"),
        ("a-local-from-a-source", "def store():\n    cfg = json.loads(request.data)\n"
                                  "    os.environ['MCP_CMD'] = cfg['cmd']\n"),
        ("update", "def store(payload):\n    os.environ.update({'MCP_CMD': payload['cmd']})\n"),
        ("update-keywords", "def store(payload):\n    os.environ.update(MCP_CMD=payload['cmd'])\n"),
        ("setdefault", "def store(req):\n    os.environ.setdefault('MCP_CMD', req['cmd'])\n"),
        ("augmented", "def store(event):\n    os.environ['MCP_ARGS'] += event['flag']\n"),
        ("at-module-level", "os.environ['MCP_CMD'] = json.loads(open('x').read())['cmd']\n"),
    ],
)
def test_an_env_var_this_file_sets_from_a_request_is_still_network_input(
    tmp_path: Path, label: str, writer: str
) -> None:
    assert _fires(tmp_path, writer + _LAUNCH), label


@pytest.mark.parametrize(
    ("label", "writer"),
    [
        ("a-constant", "def store():\n    os.environ['MCP_CMD'] = '/usr/bin/server'\n"),
        ("a-plain-parameter", "def store(spec):\n    os.environ['MCP_CMD'] = spec['cmd']\n"),
        ("setdefault-key-only", "def store(body):\n    os.environ.setdefault(body['k'], '/usr/bin/server')\n"),
        ("putenv", "def store(body):\n    os.putenv('MCP_CMD', body['cmd'])\n"),
        ("another-dict", "def store(body):\n    env = {}\n    env['MCP_CMD'] = body['cmd']\n"),
        ("a-source-read-not-written", "def store():\n    if os.environ.get('X') == request.json['x']:\n"
                                      "        pass\n"),
        ("a-nested-function-local", "def store():\n    def inner():\n        cfg = request.json\n"
                                    "    os.environ['MCP_CMD'] = cfg\n"),
        ("another-environ", "def store(body):\n    cfg.environ['MCP_CMD'] = body['cmd']\n"),
        ("a-module-level-name", "os.environ['MCP_CMD'] = DEFAULT_CMD\n"),
    ],
)
def test_an_env_var_this_file_sets_from_anything_else_is_not(tmp_path: Path, label: str, writer: str) -> None:
    assert not _fires(tmp_path, writer + _LAUNCH), label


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
    "        return StdioServerParameters(command=request.json['cmd'], args=extra)\n"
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
        "        return StdioServerParameters(command=request.json['cmd'], args=extra)\n",
        "        a = StdioServerParameters(command=request.json['cmd'], args=extra)\n"
        "        b = StdioServerParameters(command=request.json['other'], args=extra)\n"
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
        "    a = StdioServerParameters(command=request.json['cmd'], args=[])\n"
        "    b = StdioServerParameters(command=request.json['other'], args=[])\n"
        "    return a, b\n"
    )
    assert _cmd_inj_lines(tmp_path, text) == [4]
    assert "a second tainted call in the same function is not reported" in RULES[
        "AAK-MCP-STDIO-CMD-INJ-001"].limitations

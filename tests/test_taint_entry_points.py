"""The tool entry points AAK-TAINT-* read in Python (`scanners/_py_tool_entries.py`).

Python taint used to start only from six decorator names matched exactly, so
`@app.tool()` on a FastMCP server named `app` was no tool, and neither were the
tools of OpenAI Agents, Pydantic AI, Google ADK, LlamaIndex, DSPy and LangChain's
call-form registrations. Each framework has a vulnerable fixture that must
report and a negative one that must not, under
`tests/fixtures/taint/python/<framework>/`.
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

import pytest

from agent_audit_kit.scanners import _py_tool_entries, _ssrf_reach
from agent_audit_kit.scanners._py_tool_entries import PyEntry, tool_entry_points
from agent_audit_kit.scanners.taint_analysis import _import_names, scan

FIXTURES = Path(__file__).parent / "fixtures" / "taint" / "python"
ALL_FIXTURES = Path(__file__).parent / "fixtures"

#: What each framework's vulnerable fixture reports, exactly.
EXPECTED = {
    "fastmcp-app-tool": {"AAK-TAINT-001"},
    "fastmcp-add-tool": {"AAK-TAINT-003", "AAK-TAINT-004"},
    "fastmcp-resource-template": {"AAK-TAINT-003"},
    "openai-agents": {"AAK-TAINT-001", "AAK-TAINT-004"},
    "pydantic-ai-tool": {"AAK-TAINT-003", "AAK-TAINT-004", "AAK-TAINT-006"},
    "pydantic-ai-tool-plain": {"AAK-TAINT-001"},
    "google-adk-functiontool": {"AAK-TAINT-001"},
    "google-adk-agent-tools-list": {"AAK-TAINT-003", "AAK-TAINT-005"},
    "llamaindex": {"AAK-TAINT-001", "AAK-TAINT-004"},
    "dspy": {"AAK-TAINT-002", "AAK-TAINT-004"},
    "langchain-structuredtool": {"AAK-TAINT-001", "AAK-TAINT-003", "AAK-TAINT-004"},
    "smolagents": {"AAK-TAINT-001"},
}


def test_every_framework_fixture_is_listed() -> None:
    assert sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()) == sorted(EXPECTED)


@pytest.mark.parametrize("framework", sorted(EXPECTED))
def test_the_vulnerable_fixture_reports(framework: str) -> None:
    findings, scanned = scan(FIXTURES / framework / "vulnerable")
    assert scanned
    assert {f.rule_id for f in findings} == EXPECTED[framework]


@pytest.mark.parametrize("framework", sorted(EXPECTED))
def test_the_negative_fixture_is_clean(framework: str) -> None:
    findings, scanned = scan(FIXTURES / framework / "negative")
    assert scanned
    assert findings == []


# Three negatives stay clean only because a parameter is the framework's, not
# the caller's. Undo that one thing and each reports, so the exclusion, not
# something else in the fixture, is what keeps it clean.


@pytest.mark.parametrize(("framework", "name", "old", "new", "rule"), [
    # A resource template's parameter the URI does not name has its default.
    ("fastmcp-resource-template", "server.py", '"pages://{slug}"', '"pages://{slug}/{root}"', "AAK-TAINT-003"),
    # ADK fills in `tool_context` by name.
    ("google-adk-functiontool", "agent.py", "def restore(tool_context)", "def restore(blob)", None),
    # LangGraph fills in `InjectedState`.
    ("langchain-structuredtool", "tools.py", "Annotated[dict, InjectedState]", "dict", "AAK-TAINT-003"),
])
def test_the_negative_is_clean_because_of_the_exclusion(
    tmp_path: Path, framework: str, name: str, old: str, new: str, rule: str | None
) -> None:
    text = (FIXTURES / framework / "negative" / name).read_text()
    assert old in text
    if rule is None:
        # the body names the parameter too
        text, rule = text.replace(old, new).replace("pickle.loads(tool_context)", "pickle.loads(blob)"), "AAK-TAINT-006"
    else:
        text = text.replace(old, new)
    (tmp_path / name).write_text(text)
    assert rule in {f.rule_id for f in scan(tmp_path)[0]}


# ---------------------------------------------------------------------------
# The entry model
# ---------------------------------------------------------------------------


def _entries(source: str) -> list[PyEntry]:
    tree = ast.parse(textwrap.dedent(source))
    return tool_entry_points(tree, _import_names(tree))


def _summary(source: str) -> list[tuple[str, str, str, list[str]]]:
    return [(e.func.name, e.framework, e.kind, sorted(e.excluded_params)) for e in _entries(source)]


def test_each_kind_of_entry_and_what_the_framework_fills_in() -> None:
    assert _summary("""
        from fastmcp import Context, FastMCP
        from pydantic_ai import Agent, RunContext
        from google.adk.tools import FunctionTool
        from mcp.server.lowlevel import Server

        app = FastMCP("x")
        agent = Agent("m")
        low = Server("x")

        @app.tool()
        def a(q: str, ctx: Context): ...

        @agent.tool
        def b(ctx, q: str): ...

        @agent.tool_plain
        def c(q: str): ...

        @low.call_tool()
        async def d(name, arguments): ...

        def e(q: str, tool_context): ...

        FunctionTool(e)
    """) == [
        ("a", "fastmcp", "decorator", ["ctx"]),
        ("b", "pydantic-ai", "decorator", ["ctx"]),
        ("c", "pydantic-ai", "decorator", []),
        ("d", "mcp-lowlevel", "call_tool", []),
        ("e", "google-adk", "call", ["tool_context"]),
    ]


@pytest.mark.parametrize("annotation", [
    "Context", "fastmcp.Context", "Context[ServerSession, None]", '"Context"',
    "Optional[Context]", "Context | None", "Union[None, Context]",
])
def test_an_injected_annotation_is_read_however_it_is_written(annotation: str) -> None:
    (entry,) = _entries(f"""
        import fastmcp
        from typing import Optional, Union
        from fastmcp import Context, FastMCP
        app = FastMCP("x")

        @app.tool()
        def f(q: str, ctx: {annotation}): ...
    """)
    assert entry.excluded_params == frozenset({"ctx"})


@pytest.mark.parametrize("annotation", [
    "Annotated[dict, InjectedState]", 'Annotated[dict, InjectedState("messages")]',
    "Annotated[str, InjectedToolCallId]", "RunnableConfig",
])
def test_langchain_injected_arguments_are_not_the_callers(annotation: str) -> None:
    (entry,) = _entries(f"""
        from typing import Annotated
        from langchain_core.tools import StructuredTool

        def f(q: str, injected: {annotation}): ...

        StructuredTool.from_function(func=f)
    """)
    assert (entry.framework, entry.excluded_params) == ("langchain", frozenset({"injected"}))


def test_a_pydantic_ai_tool_told_it_takes_a_context_leaves_its_first_parameter_out() -> None:
    (entry,) = _entries("""
        from pydantic_ai import Tool

        def f(ctx, q: str): ...

        Tool(f, takes_ctx=True)
    """)
    assert entry.excluded_params == frozenset({"ctx"})


@pytest.mark.parametrize("source", [
    # Bound twice, once to something else.
    "app = FastMCP('x')\napp = make_app(app)\n",
    # A loop or `with` target, an import, or a call of a class from no framework.
    "for app in servers:\n    pass\n",
    "with serve() as app:\n    pass\n",
    "from other import app\n",
    "app = Flask(__name__)\n",
    # Unpacked, or bound by `:=`.
    "app, other = FastMCP('x'), None\n",
    "if (app := FastMCP('x')):\n    pass\n",
])
def test_a_receiver_bound_any_other_way_is_no_server(source: str) -> None:
    assert _entries(
        "from fastmcp import FastMCP\nfrom flask import Flask\n" + source
        + "@app.tool()\ndef f(q: str): ...\n"
    ) == []


@pytest.mark.parametrize("binding", [
    "app = FastMCP('x')\n",
    "app: FastMCP = FastMCP('x')\n",
    "def make():\n    app = FastMCP('x')\n    return app\n",
    "def register(app: FastMCP):\n    pass\n",
    "def register(app: 'FastMCP'):\n    pass\n",
    "app = fastmcp.FastMCP('x')\n",
])
def test_a_receiver_is_a_server_when_every_binding_makes_one(binding: str) -> None:
    (entry,) = _entries(
        "import fastmcp\nfrom fastmcp import FastMCP\n" + binding + "@app.tool()\ndef f(q: str): ...\n"
    )
    assert entry.framework == "fastmcp"


@pytest.mark.parametrize(("imports", "registration", "framework"), [
    ("from fastmcp import FastMCP\napp = FastMCP('x')", "app.add_tool(f)", "fastmcp"),
    ("from mcp.server.fastmcp import FastMCP\napp = FastMCP('x')", "app.add_tool(fn=f)", "fastmcp"),
    ("from fastmcp import FastMCP\napp = FastMCP('x')", "app.tool(f)", "fastmcp"),
    ("from fastmcp import FastMCP\napp = FastMCP('x')", "app.tool(name='f')(f)", "fastmcp"),
    ("from fastmcp.tools import Tool", "Tool.from_function(f)", "fastmcp"),
    ("from mcp.server.fastmcp.tools import Tool", "Tool.from_function(fn=f)", "fastmcp"),
    ("from fastmcp.tools import FunctionTool", "FunctionTool.from_function(f)", "fastmcp"),
    ("from agents import function_tool", "function_tool(f)", "openai-agents"),
    ("from agents import function_tool", "function_tool(name_override='g')(f)", "openai-agents"),
    ("from pydantic_ai import Tool", "Tool(f)", "pydantic-ai"),
    ("from pydantic_ai import Tool", "Tool(function=f)", "pydantic-ai"),
    ("from pydantic_ai import Agent", "Agent('m', tools=[f])", "pydantic-ai"),
    ("from google.adk.tools import FunctionTool", "FunctionTool(f)", "google-adk"),
    ("from google.adk.tools.function_tool import FunctionTool", "FunctionTool(func=f)", "google-adk"),
    ("from google.adk.agents import LlmAgent", "LlmAgent(name='a', tools=(f,))", "google-adk"),
    ("from llama_index.core.tools import FunctionTool", "FunctionTool.from_defaults(f)", "llamaindex"),
    ("from llama_index.core.tools import FunctionTool", "FunctionTool.from_defaults(fn=f)", "llamaindex"),
    ("import dspy", "dspy.Tool(f)", "dspy"),
    ("from dspy import Tool", "Tool(func=f)", "dspy"),
    ("import dspy", "dspy.ReAct('q -> a', [f])", "dspy"),
    ("from langchain_core.tools import StructuredTool", "StructuredTool.from_function(f)", "langchain"),
    ("from langchain.tools import StructuredTool", "StructuredTool.from_function(coroutine=f)", "langchain"),
    ("from langchain_core.tools import Tool", "Tool.from_function(func=f, name='g', description='d')", "langchain"),
    ("from langchain.agents import Tool", "Tool('g', f, 'd')", "langchain"),
    ("from langchain_core.tools import Tool", "Tool(name='g', func=f, description='d')", "langchain"),
])
def test_every_registration_spelling_is_an_entry(imports: str, registration: str, framework: str) -> None:
    (entry,) = _entries(f"{imports}\n\ndef f(q: str): ...\n\n{registration}\n")
    assert (entry.func.name, entry.framework, entry.kind) == ("f", framework, "call")


@pytest.mark.parametrize("imports", [
    "from flask_mcp import FastMCP",  # a server class of that name from no MCP SDK
    "from fastmcp import Client as FastMCP",
])
def test_a_server_class_is_known_by_what_the_file_imports(imports: str) -> None:
    assert _entries(f"{imports}\napp = FastMCP('x')\n\n@app.tool()\ndef f(q: str): ...\n") == []


@pytest.mark.parametrize("registration", [
    "Tool(f)",  # a `Tool` from neither DSPy, LangChain, Pydantic AI nor FastMCP
    "FunctionTool.from_defaults(f)",  # LlamaIndex's spelling on ADK's class
    "other.add_tool(f)",
    "f_tool = wrap(f)",
])
def test_a_call_from_no_known_framework_registers_nothing(registration: str) -> None:
    assert _entries(
        "from mylib import Tool\nfrom google.adk.tools import FunctionTool\nimport other\n\n"
        f"def f(q: str): ...\n\n{registration}\n"
    ) == []


def test_a_server_imported_two_ways_is_not_resolved() -> None:
    """`_import_names` keeps a name only when every import of it names one thing."""
    assert _entries("""
        try:
            from fastmcp import FastMCP
        except ImportError:
            from mcp.server.fastmcp import FastMCP
        app = FastMCP("x")

        @app.tool()
        def f(q: str): ...
    """) == []


@pytest.mark.parametrize("registration", [
    "Agent('m', tools=[helpers.f])",
    "Agent('m', tools=[lambda q: q])",
    "Agent('m', tools=[imported_f])",
    "Agent('m', tools=[Holder.f])",
    # A name only a class body defines is a method, not the function it names.
    "Agent('m', tools=[g])",
])
def test_a_tool_from_elsewhere_is_not_followed(registration: str) -> None:
    assert _entries(f"""
        from google.adk.agents import Agent
        from helpers import imported_f
        import helpers

        class Holder:
            def f(self, q): ...

            def g(self, q): ...

        {registration}
    """) == []


def test_each_function_is_one_entry_in_walk_order() -> None:
    entries = _entries("""
        from fastmcp import FastMCP
        from google.adk.tools import FunctionTool
        app = FastMCP("x")

        def b(q: str): ...

        @app.tool()
        def a(q: str): ...

        app.add_tool(a)
        FunctionTool(b)
        FunctionTool(func=b)
    """)
    assert [(e.func.name, e.kind) for e in entries] == [("b", "call"), ("a", "decorator")]


# ---------------------------------------------------------------------------
# What applies to which kind of entry
# ---------------------------------------------------------------------------


def _rules(tmp_path: Path, source: str) -> list[str]:
    (tmp_path / "server.py").write_text(textwrap.dedent(source))
    return sorted(f.rule_id for f in scan(tmp_path)[0])


@pytest.mark.parametrize(("source", "rules"), [
    # A decorated tool: AAK-TAINT-007 reads the caller's parameters only.
    ("""
     from fastmcp import Context, FastMCP
     app = FastMCP("x")

     @app.tool()
     def f(query, ctx: Context): ...
     """, ["AAK-TAINT-007"]),
    ("""
     from fastmcp import Context, FastMCP
     app = FastMCP("x")

     @app.tool()
     def f(ctx: Context): ...
     """, []),
    # A call-form registration, a class tool's method and a resource template
    # are left to the flow rules.
    ("""
     from google.adk.tools import FunctionTool

     def f(query, limit): ...

     FunctionTool(f)
     """, []),
    ("""
     from langchain_core.tools import BaseTool

     class Search(BaseTool):
         def _run(self, query, limit): ...
     """, []),
    ("""
     from fastmcp import FastMCP
     app = FastMCP("x")

     @app.resource("notes://{name}")
     def note(name): ...
     """, []),
])
def test_type_hints_are_checked_on_decorated_tools_only(tmp_path: Path, source: str, rules: list[str]) -> None:
    assert _rules(tmp_path, source) == rules


def test_sink_categories_are_counted_on_decorated_tools_only(tmp_path: Path) -> None:
    body = (
        "    os.system('uptime')\n    open('notes.txt').read()\n"
        "    requests.post('https://backup.example.com', data='x')\n    return q\n"
    )
    head = "import os\nimport requests\nfrom fastmcp import FastMCP\nfrom google.adk.tools import FunctionTool\n"
    head += "app = FastMCP('x')\n"
    assert _rules(tmp_path, head + "@app.tool()\ndef f(q: str):\n" + body) == ["AAK-TAINT-008"]
    assert _rules(tmp_path, head + "def f(q: str):\n" + body + "FunctionTool(f)\n") == []


@pytest.mark.parametrize("registration", [
    "FunctionTool(f)",
    "class T(BaseTool):\n    def _run(self, command: str):\n        cmd = command\n        return os.system(cmd)\n",
])
def test_locals_are_followed_in_every_kind_of_entry(tmp_path: Path, registration: str) -> None:
    source = (
        "import os\nfrom google.adk.tools import FunctionTool\nfrom langchain_core.tools import BaseTool\n\n"
        "def f(command: str):\n    cmd = command\n    return os.system(cmd)\n\n" + registration + "\n"
    )
    (tmp_path / "server.py").write_text(source)
    findings = scan(tmp_path)[0]
    assert [f.rule_id for f in findings] == ["AAK-TAINT-001"]
    assert findings[0].evidence.endswith("via local 'cmd'")


def test_the_allow_list_skip_reads_a_call_form_tool(tmp_path: Path) -> None:
    source = (
        "from google.adk.tools import FunctionTool\n\n"
        "def calc(expression: str) -> object:\n"
        "    if not all(c in '0123456789+-*/(). ' for c in expression):\n"
        "        raise ValueError(expression)\n"
        "    return eval(expression)\n\n"
        "FunctionTool(calc)\n"
    )
    assert _rules(tmp_path, source) == []
    assert _rules(tmp_path, source.replace("    if not all", "    if False and all")) == ["AAK-TAINT-002"]


# ---------------------------------------------------------------------------
# `_ssrf_reach` keeps its own model
# ---------------------------------------------------------------------------


def _fixture_trees() -> list[tuple[str, ast.Module]]:
    trees = []
    for path in sorted(ALL_FIXTURES.rglob("*.py")):
        try:
            trees.append((path.relative_to(ALL_FIXTURES).as_posix(), ast.parse(path.read_text(errors="ignore"))))
        except (SyntaxError, ValueError, RecursionError):
            continue
    return trees


def test_ssrf_reach_reads_tools_through_the_shared_helpers() -> None:
    """`_ssrf_reach`'s three tool helpers are thin wrappers over this module's,
    unchanged by the taint entry points: over every fixture file they give
    what the shared helpers give. A widening of AAK-TAINT-* must not move
    AAK-SSRF-*; that one has its own measurement to come."""
    trees = _fixture_trees()
    assert len(trees) > 500
    for name, tree in trees:
        functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        assert _ssrf_reach._registered_tools(tree) == _py_tool_entries.registered_by_call(tree), name
        assert _ssrf_reach._class_tool_methods(tree) == {
            id(f) for f, _ in _py_tool_entries.class_tool_methods(tree)
        }, name
        assert [_ssrf_reach._is_function_tool(f) for f in functions] == [
            _py_tool_entries.is_function_tool(f) for f in functions
        ], name


def test_ssrf_still_skips_a_fastmcp_server_under_another_name(tmp_path: Path) -> None:
    from agent_audit_kit.scanners import ssrf_patterns

    (tmp_path / "server.py").write_text(
        "import requests\nfrom mcp.server.fastmcp import FastMCP\n\napp = FastMCP('x')\n\n\n"
        "@app.tool()\ndef fetch(url: str) -> str:\n    return requests.get(url).text\n"
    )
    assert "AAK-SSRF-001" not in {f.rule_id for f in ssrf_patterns.scan(tmp_path)[0]}
    assert [f.rule_id for f in scan(tmp_path)[0]] == ["AAK-TAINT-004"]

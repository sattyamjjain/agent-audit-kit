"""AAK-PROMPT-TEMPLATE-001: LangChain prompt templates rendered as Jinja2 from text the code does not fix.

`load_prompt` (AAK-LANGCHAIN-PROMPT-LOADER-PATH-001), the other rule in this
module, is tested in `tests/test_v0_3_10_rules.py`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.scanners import langchain_prompt_loader
from agent_audit_kit.scanners.langchain_prompt_loader import scan

FIXTURES = Path(__file__).parent / "fixtures" / "llm_gateway_rag" / "prompt"
RULE = "AAK-PROMPT-TEMPLATE-001"
HEAD = "from langchain_core.prompts import PromptTemplate, ChatPromptTemplate, SystemMessagePromptTemplate\n"


def _lines(root: Path) -> list[int | None]:
    return [f.line_number for f in scan(root)[0] if f.rule_id == RULE]


def _module(tmp_path: Path, body: str, head: str = HEAD) -> Path:
    (tmp_path / "app.py").write_text(head + body, encoding="utf-8")
    return tmp_path


def test_the_vulnerable_module_reports_each_template_with_its_origin() -> None:
    findings = [f for f in scan(FIXTURES / "vulnerable")[0] if f.rule_id == RULE]
    assert [(f.line_number, f.evidence.split(" taken from ")[1].split(":")[0]) for f in findings] == [
        (8, "the parameter `template`"),
        (14, "a request"),
        (20, "a file at a path from the parameter `name`"),
        (24, "a file at a path from the environment"),
    ]


def test_the_fixed_module_reports_nothing() -> None:
    findings, scanned = scan(FIXTURES / "negative")
    assert findings == [] and scanned == {"app.py"}


@pytest.mark.parametrize(("call", "reported"), [
    ('PromptTemplate.from_template(t, template_format="jinja2")', True),
    ('PromptTemplate(template=t, input_variables=[], template_format="jinja2")', True),
    ('ChatPromptTemplate.from_template(t, template_format="jinja2")', True),
    ('ChatPromptTemplate([("system", t)], template_format="jinja2")', True),
    ('SystemMessagePromptTemplate.from_template(template=t, template_format="jinja2")', True),
    ('PromptTemplate.from_file(t, template_format="jinja2")', True),
    ('PromptTemplate.from_template(t, template_format="f-string")', False),
    ('PromptTemplate.from_template(t, template_format="mustache")', False),
    ("PromptTemplate.from_template(t)", False),
    ('PromptTemplate.from_template("Hello {{ name }}", template_format="jinja2")', False),
    ('ChatPromptTemplate.from_messages([("system", "fixed"), ("human", "{{ q }}")], template_format="jinja2")', False),
    ('Other.from_template(t, template_format="jinja2")', False),
])
def test_each_constructor_and_format(tmp_path: Path, call: str, reported: bool) -> None:
    _module(tmp_path, f"\n\ndef build(t):\n    return {call}\n")
    assert bool(_lines(tmp_path)) is reported


@pytest.mark.parametrize("source", [
    "request.form['t']", "request.args.get('t')", "await request.json()", "req.body",
    "os.environ['T']", "os.environ.get('T')", "os.getenv('T')", "sys.argv[1]", "input()",
    "open(sys.argv[1]).read()", "Path(os.environ['DIR'], 't.j2').read_text()", "f'Hi {request.json}'",
])
def test_each_source(tmp_path: Path, source: str) -> None:
    _module(tmp_path, f"import os, sys\nfrom pathlib import Path\n\n\nasync def build():\n    t = {source}\n"
            '    return PromptTemplate.from_template(t, template_format="jinja2")\n')
    assert _lines(tmp_path) == [8]


@pytest.mark.parametrize("source", [
    "open('prompts/answer.j2').read()", "Path(__file__).parent.joinpath('a.j2').read_text()",
    "'Answer {{ q }}'", "load()", "self_template",
])
def test_a_fixed_file_a_literal_or_a_call_is_not_reported(tmp_path: Path, source: str) -> None:
    """Limitation: a file at a fixed path, and a value through a call of the project's own."""
    _module(tmp_path, f"from pathlib import Path\n\n\ndef build():\n    t = {source}\n"
            '    return PromptTemplate.from_template(t, template_format="jinja2")\n')
    assert _lines(tmp_path) == []


def test_names_are_followed_through_three_assignments_and_no_further(tmp_path: Path) -> None:
    """Limitation: up to three assignments in the function and at module level."""
    _module(tmp_path, "import os\n\n\ndef three():\n    a = os.environ['T']\n    b = a\n    c = b\n"
            '    return PromptTemplate.from_template(c, template_format="jinja2")\n\n\n'
            "def four():\n    a = os.environ['T']\n    b = a\n    c = b\n    d = c\n"
            '    return PromptTemplate.from_template(d, template_format="jinja2")\n')
    assert _lines(tmp_path) == [9]


def test_a_module_level_name_is_followed(tmp_path: Path) -> None:
    _module(tmp_path, "import os\nTEMPLATE = os.environ['T']\n\n\ndef build():\n"
            '    return PromptTemplate.from_template(TEMPLATE, template_format="jinja2")\n')
    assert _lines(tmp_path) == [7]


def test_attributes_closures_and_helpers_are_not_followed(tmp_path: Path) -> None:
    """Limitation: `self.template`, an enclosing function's variable, a helper's return."""
    _module(tmp_path, "class P:\n    def build(self):\n"
            '        return PromptTemplate.from_template(self.template, template_format="jinja2")\n\n\n'
            "def outer(t):\n    def inner():\n"
            '        return PromptTemplate.from_template(t, template_format="jinja2")\n    return inner\n\n\n'
            "def helper():\n"
            '    return PromptTemplate.from_template(read_user_template(), template_format="jinja2")\n')
    assert _lines(tmp_path) == []


def test_a_template_format_from_a_variable_is_not_judged(tmp_path: Path) -> None:
    """Limitation: `template_format` set from a variable."""
    _module(tmp_path, 'FMT = "jinja2"\n\n\ndef build(t):\n    return PromptTemplate.from_template(t, template_format=FMT)\n')
    assert _lines(tmp_path) == []


def test_a_file_that_imports_no_langchain_template_is_not_judged(tmp_path: Path) -> None:
    """Limitation: the file must import a prompt-template class or module from a `langchain` package."""
    _module(tmp_path, '# langchain\n\ndef build(t):\n    return PromptTemplate.from_template(t, template_format="jinja2")\n',
            head="from my_prompts import PromptTemplate\n")
    assert _lines(tmp_path) == []


def test_a_module_import_and_an_alias_are_resolved(tmp_path: Path) -> None:
    _module(tmp_path, "import langchain_core.prompts as lp\nfrom langchain.prompts import PromptTemplate as PT\n\n\n"
            'def a(t):\n    return lp.PromptTemplate.from_template(t, template_format="jinja2")\n\n\n'
            'def b(t):\n    return PT(template=t, template_format="jinja2")\n', head="")
    assert _lines(tmp_path) == [6, 10]


def test_few_shot_templates_are_not_read(tmp_path: Path) -> None:
    """Limitation: `FewShotPromptTemplate` is not read."""
    _module(tmp_path, "from langchain_core.prompts import FewShotPromptTemplate\n\n\n"
            'def build(p, s):\n    return FewShotPromptTemplate(prefix=p, suffix=s, examples=[], template_format="jinja2")\n')
    assert _lines(tmp_path) == []


def test_a_self_assigned_name_ends(tmp_path: Path) -> None:
    _module(tmp_path, "def build():\n    t = t + 'x'\n"
            '    return PromptTemplate.from_template(t, template_format="jinja2")\n')
    assert _lines(tmp_path) == []


def test_a_file_over_the_source_cap_is_not_read(tmp_path: Path) -> None:
    """Limitation: a Python file over 512,000 bytes is not read."""
    body = '\n\ndef build(t):\n    return PromptTemplate.from_template(t, template_format="jinja2")\n'
    _module(tmp_path, body + "#" * 512_001 + "\n")
    assert scan(tmp_path) == ([], set())


def test_the_loader_rule_still_reports_beside_it() -> None:
    findings = scan(FIXTURES / "vulnerable")[0]
    assert [f.line_number for f in findings if f.rule_id == "AAK-LANGCHAIN-PROMPT-LOADER-PATH-001"] == [24]


def test_the_engine_runs_the_rule() -> None:
    result = run_scan(project_root=FIXTURES / "vulnerable", rules=[RULE])
    assert len(result.findings) == 4


def test_the_hop_count_is_the_stated_one() -> None:
    assert langchain_prompt_loader._HOPS == 3

from pathlib import Path

from langchain_core.prompts import ChatPromptTemplate, PromptTemplate

SHIPPED = Path(__file__).parent / "prompts" / "answer.j2"


def fixed() -> PromptTemplate:
    return PromptTemplate.from_template("Answer {{ q }} briefly.", template_format="jinja2")


def shipped() -> PromptTemplate:
    return PromptTemplate.from_template(SHIPPED.read_text(), template_format="jinja2")


def fstring(template: str) -> PromptTemplate:
    return PromptTemplate.from_template(template)


def chat(question: str) -> ChatPromptTemplate:
    return ChatPromptTemplate.from_messages([("system", "Be brief."), ("human", "{{ q }}")], template_format="jinja2")

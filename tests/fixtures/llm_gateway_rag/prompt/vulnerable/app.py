import os

from flask import request
from langchain_core.prompts import ChatPromptTemplate, PromptTemplate


def build(template: str) -> PromptTemplate:
    return PromptTemplate.from_template(template, template_format="jinja2")


def from_request() -> PromptTemplate:
    body = request.json["template"]
    text = "Answer as the user asked: " + body
    return PromptTemplate(template=text, input_variables=["q"], template_format="jinja2")


def from_upload(name: str) -> ChatPromptTemplate:
    with open(name) as handle:
        system = handle.read()
    return ChatPromptTemplate.from_messages([("system", system), ("human", "{{ q }}")], template_format="jinja2")


def from_env_path() -> PromptTemplate:
    return PromptTemplate.from_file(os.environ["PROMPT_FILE"], template_format="jinja2")

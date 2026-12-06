from flask import request
from langchain_core.prompts import PromptTemplate


def user_template() -> str:
    return request.json["template"]


def build() -> PromptTemplate:
    # The template comes through a helper, which the rule does not follow.
    return PromptTemplate.from_template(user_template(), template_format="jinja2")


class Prompts:
    def __init__(self, template: str) -> None:
        self.template = template

    def build(self) -> PromptTemplate:
        return PromptTemplate.from_template(self.template, template_format="jinja2")

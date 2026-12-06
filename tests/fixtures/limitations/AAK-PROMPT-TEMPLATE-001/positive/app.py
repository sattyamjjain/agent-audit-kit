from langchain_core.prompts import PromptTemplate


def build(template: str) -> PromptTemplate:
    return PromptTemplate.from_template(template, template_format="jinja2")

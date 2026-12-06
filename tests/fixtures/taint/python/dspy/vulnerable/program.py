import dspy
import requests


def evaluate(expression: str) -> str:
    """Evaluate a Python expression."""
    return str(eval(expression))


def search(url: str) -> str:
    """Fetch a page."""
    return requests.get(url).text


react = dspy.ReAct("question -> answer", tools=[evaluate, dspy.Tool(search)])

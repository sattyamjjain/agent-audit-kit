import dspy


def evaluate(expression: str) -> str:
    """No program is given this one."""
    return str(eval(expression))


def word_count(text: str) -> int:
    """Count the words in a text."""
    return len(text.split())


react = dspy.ReAct("question -> answer", tools=[word_count])

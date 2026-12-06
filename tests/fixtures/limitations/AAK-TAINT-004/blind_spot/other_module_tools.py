import requests


def fetch(url: str) -> str:
    """Fetch a page."""
    return requests.get(url).text

"""A module with none of the words the rule reads a file for."""
import httpx


def load_client(client_id: str) -> dict:
    return httpx.get(client_id).json()

"""An OAuth client: its own client_id goes in the query of a fixed authorization URL."""
import httpx

AUTHORIZATION_ENDPOINT = "https://auth.example.com/authorize"
CLIENT_ID = "https://app.example.com/oauth/client.json"


def start_authorization(state: str) -> httpx.Response:
    url = f"https://auth.example.com/authorize?client_id={CLIENT_ID}&state={state}"
    return httpx.get(url)

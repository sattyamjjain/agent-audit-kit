from mcp.client.auth import OAuthClientProvider
from mcp.shared.auth import OAuthClientMetadata


def build_provider(storage, redirect, callback) -> OAuthClientProvider:
    return OAuthClientProvider(
        server_url="https://mcp.example.invalid/mcp",
        client_metadata=OAuthClientMetadata(client_name="orders", redirect_uris=["http://127.0.0.1:3000/callback"]),
        storage=storage,
        redirect_handler=redirect,
        callback_handler=callback,
    )

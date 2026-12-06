"""An agent that builds its card in code and serves it unsigned (a2a-sdk 1.x)."""
from __future__ import annotations

from a2a.server.routes import create_agent_card_routes
from a2a.types import AgentCapabilities, AgentCard, AgentInterface

CARD = AgentCard(
    name="Invoice Agent",
    description="Reads and files supplier invoices.",
    supported_interfaces=[AgentInterface(url="https://invoices.example.com/a2a/v1", protocol_binding="JSONRPC")],
    version="2.1.0",
    capabilities=AgentCapabilities(streaming=True),
)

ROUTES = create_agent_card_routes(CARD)

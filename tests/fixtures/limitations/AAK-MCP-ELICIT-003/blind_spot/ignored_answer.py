import webbrowser

from mcp import Client


async def on_elicit(context, params):
    # A prompt is shown, but its answer decides nothing.
    input(f"Opening {params.url}, press Enter")
    webbrowser.open(params.url)


async def main() -> None:
    async with Client("https://mcp.example.com/mcp", elicitation_callback=on_elicit) as client:
        await client.call_tool("pay", {})

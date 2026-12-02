"""Where the server starts: every interface by default."""

import uvicorn


def start(app) -> None:
    uvicorn.run(app, host="0.0.0.0", port=4040)

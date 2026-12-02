"""FastAPI serving MCP at /mcp, with the JWT checked by middleware under /api/ only."""

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .jwt import decode_token
from .mcp_handler import handle_mcp

app = FastAPI()


def verify_jwt(token: str) -> bool:
    return decode_token(token) is not None


@app.middleware("http")
async def jwt_guard(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if not verify_jwt(token):
            return JSONResponse({"detail": "invalid token"}, status_code=401)
    return await call_next(request)


@app.get("/api/profile")
async def profile():
    return {"name": "me"}


@app.post("/mcp")
async def mcp_endpoint(request: Request):
    return await handle_mcp(await request.json())


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)

"""An MCP endpoint in the shape of AIDB's edb-endpoints before 7.9.0 (CVE-2026-141488)."""
import base64

import psycopg
from fastapi import FastAPI, HTTPException, Request

app = FastAPI()


def _basic_credentials(request: Request) -> tuple[str, str]:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("basic "):
        raise HTTPException(status_code=401, detail="basic auth required")
    decoded = base64.b64decode(header[6:]).decode("utf-8")
    user, _, password = decoded.partition(":")
    return user, password


@app.post("/mcp")
async def mcp(request: Request) -> dict:
    user, password = _basic_credentials(request)
    try:
        conn = psycopg.connect(host="/var/run/postgresql", dbname="postgres", user=user, password=password)
    except psycopg.OperationalError:
        raise HTTPException(status_code=401, detail="invalid credentials")
    body = await request.json()
    with conn.cursor() as cur:
        cur.execute("SELECT aidb.run_tool(%s)", (body["params"]["name"],))
        return {"rows": cur.fetchall()}

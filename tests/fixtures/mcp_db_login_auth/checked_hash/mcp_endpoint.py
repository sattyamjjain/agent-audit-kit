import base64
import hashlib
import hmac
import os

import psycopg
from fastapi import FastAPI, HTTPException, Request

app = FastAPI()
STORED = {"agent": bytes.fromhex(os.environ.get("AGENT_PASSWORD_SHA256", "00" * 32))}


@app.post("/mcp")
async def mcp(request: Request) -> dict:
    header = request.headers.get("authorization", "")
    decoded = base64.b64decode(header[6:]).decode("utf-8")
    user, _, password = decoded.partition(":")
    expected = STORED.get(user)
    if expected is None or not hmac.compare_digest(hashlib.sha256(password.encode()).digest(), expected):
        raise HTTPException(status_code=401, detail="invalid credentials")
    conn = psycopg.connect(host="/var/run/postgresql", dbname="postgres", user=user, password=password)
    body = await request.json()
    with conn.cursor() as cur:
        cur.execute("SELECT aidb.run_tool(%s)", (body["params"]["name"],))
        return {"rows": cur.fetchall()}

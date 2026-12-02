"""A route kept to local callers by the Host header, on a listener bound to every interface."""

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()
LOCAL = ("localhost", "127.0.0.1", "::1")


@app.post("/admin/reset")
async def reset(request: Request):
    if request.headers.get("host", "").split(":")[0] not in LOCAL:
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return {"reset": True}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)

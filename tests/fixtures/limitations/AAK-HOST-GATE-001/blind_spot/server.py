"""The same gate, with the loopback comparison in another module: a value passed to a
function in another file is not followed."""

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from gates import is_local

app = FastAPI()


@app.post("/admin/reset")
async def reset(request: Request):
    if not is_local(request.headers.get("host", "")):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return {"reset": True}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)

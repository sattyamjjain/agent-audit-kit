"""The same middleware, with the route on a router registered in another file: a router this
file includes but does not build sits under a prefix it cannot see."""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from routes import router

app = FastAPI()


@app.middleware("http")
async def require_token(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        if request.headers.get("authorization") != "Bearer expected":
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
    return await call_next(request)


app.include_router(router)

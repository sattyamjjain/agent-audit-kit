from fastapi import APIRouter

router = APIRouter()


@router.post("/run")
async def run(payload: dict):
    return {"ran": payload.get("task")}

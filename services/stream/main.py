import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

import models  # noqa: F401
from database import init_db
from router_events import router as events_router

logging.basicConfig(level=logging.INFO)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(title="PID Stream Service", version="2.0.0", lifespan=lifespan)
app.include_router(events_router)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "stream"}

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

import models  # noqa: F401 — ensure models are imported before create_all
from database import init_db
from router_records import router as records_router
from router_stats import router as stats_router

logging.basicConfig(level=logging.INFO)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(title="PID Audit Service", version="2.0.0", lifespan=lifespan)
app.include_router(records_router)
app.include_router(stats_router)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "audit"}

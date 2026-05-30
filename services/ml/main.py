import logging

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

import detector
from schemas import ClassifyRequest, ClassifyResponse

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="PID ML Service", version="2.0.0")


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "ml"}


@app.post("/classify", response_model=ClassifyResponse)
async def classify(req: ClassifyRequest) -> ClassifyResponse:
    try:
        return await detector.classify(req)
    except Exception as exc:
        logger.exception("classify failed")
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.exception_handler(Exception)
async def global_handler(request, exc):
    logger.error("unhandled: %s", exc)
    return JSONResponse(status_code=500, content={"detail": "internal error"})

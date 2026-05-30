import asyncio
import hashlib
import logging
import time
import uuid

from fastapi import APIRouter, Depends, HTTPException

import clients
from auth import TokenPayload, require_auth
from rate_limiter import limiter
from detection_schemas import (
    AnalyzeOptions,
    AnalyzeRequest,
    AnalyzeResponse,
    BatchAnalyzeRequest,
    Severity,
    ThreatInfo,
    ThreatType,
)

logger = logging.getLogger(__name__)
router = APIRouter(tags=["analyze"])


def _input_hash(text: str) -> str:
    normalized = " ".join(text.lower().split())
    return hashlib.sha256(normalized.encode()).hexdigest()


def _build_response(request_id: str, ml: dict, degraded: bool = False) -> AnalyzeResponse:
    threat: ThreatInfo | None = None
    if not ml.get("is_safe", True):
        threat = ThreatInfo(
            type=ThreatType(ml.get("threat_type", "SAFE")),
            confidence=ml.get("confidence", 0.0),
            evidence=ml.get("evidence", ""),
            severity=Severity(ml.get("severity", "NONE")),
        )
    return AnalyzeResponse(
        request_id=request_id,
        is_safe=ml.get("is_safe", True),
        risk_score=ml.get("risk_score", 0.0),
        threat=threat,
        sanitized_input=ml.get("sanitized_input"),
        processing_ms=ml.get("processing_ms", 0),
        degraded=degraded,
    )


async def _orchestrate(
    text: str,
    context: str,
    options: AnalyzeOptions,
    request_id: str,
    client_id: str,
) -> AnalyzeResponse:
    start = time.monotonic()
    degraded = False

    # ── 1. Call ML service ─────────────────────────────────────
    try:
        ml = await clients.ml_classify(text, context, options.sanitize)
    except Exception as exc:
        logger.error("ml unavailable, degraded response: %s", exc)
        ml = {
            "threat_type": "SAFE",
            "is_safe": True,
            "risk_score": 0.0,
            "confidence": 0.0,
            "severity": "NONE",
            "evidence": "",
            "processing_ms": 0,
        }
        degraded = True

    # ── 2. Persist (fire-and-forget) ───────────────────────────
    record = {
        "request_id": request_id,
        "client_id": client_id,
        "input_hash": _input_hash(text),
        "context": context,
        **{k: ml[k] for k in (
            "is_safe", "risk_score", "threat_type", "confidence",
            "evidence", "severity", "processing_ms",
        )},
        "sanitized_input": ml.get("sanitized_input"),
        "degraded": degraded,
    }
    asyncio.create_task(clients.audit_save(record))

    # ── 3. Publish threat event (fire-and-forget) ──────────────
    if not ml.get("is_safe", True):
        asyncio.create_task(clients.stream_publish({
            "request_id": request_id,
            "threat_type": ml.get("threat_type", "SAFE"),
            "severity": ml.get("severity", "NONE"),
            "context": context,
            "client_id": client_id,
        }))

    response = _build_response(request_id, ml, degraded)
    response.processing_ms = int((time.monotonic() - start) * 1000)
    return response


@router.post("/v1/analyze", response_model=AnalyzeResponse)
async def analyze(
    req: AnalyzeRequest,
    token: TokenPayload = Depends(require_auth),
) -> AnalyzeResponse:
    # rate limit
    if not await limiter.is_allowed(token.sub, token.rate_limit):
        raise HTTPException(status_code=429, detail="rate limit exceeded")

    request_id = req.request_id or str(uuid.uuid4())

    # idempotency: return stored result if request_id already processed
    if req.request_id:
        existing = await clients.audit_get(request_id)
        if existing:
            return _build_response(request_id, {
                "is_safe": existing["is_safe"],
                "risk_score": existing["risk_score"],
                "threat_type": existing["threat_type"],
                "confidence": existing["confidence"],
                "evidence": existing.get("evidence", ""),
                "severity": existing["severity"],
                "sanitized_input": existing.get("sanitized_input"),
                "processing_ms": existing["processing_ms"],
            }, existing.get("degraded", False))

    return await _orchestrate(
        req.input, req.context, req.options, request_id, token.sub
    )


@router.post("/v1/analyze/batch", response_model=list[AnalyzeResponse])
async def analyze_batch(
    req: BatchAnalyzeRequest,
    token: TokenPayload = Depends(require_auth),
) -> list[AnalyzeResponse]:
    if not await limiter.is_allowed(token.sub, token.rate_limit * 10):
        raise HTTPException(status_code=429, detail="rate limit exceeded")

    tasks = [
        _orchestrate(text, req.context, req.options, str(uuid.uuid4()), token.sub)
        for text in req.inputs
    ]
    return list(await asyncio.gather(*tasks))

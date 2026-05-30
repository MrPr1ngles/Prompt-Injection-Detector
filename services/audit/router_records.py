from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_session
from models import AnalysisRecord

router = APIRouter(prefix="/records", tags=["records"])


class SaveRecordRequest(BaseModel):
    request_id: str
    client_id: str
    input_hash: str
    context: str = "default"
    is_safe: bool
    risk_score: float
    threat_type: str
    confidence: float = 0.0
    evidence: str | None = None
    severity: str = "NONE"
    sanitized_input: str | None = None
    processing_ms: int = 0
    degraded: bool = False


class RecordResponse(BaseModel):
    request_id: str
    client_id: str
    input_hash: str
    context: str
    is_safe: bool
    risk_score: float
    threat_type: str
    confidence: float
    evidence: str | None
    severity: str
    sanitized_input: str | None
    processing_ms: int
    degraded: bool
    created_at: datetime

    class Config:
        from_attributes = True


@router.post("", response_model=RecordResponse, status_code=201)
async def save_record(
    req: SaveRecordRequest,
    db: AsyncSession = Depends(get_session),
) -> AnalysisRecord:
    existing = await db.scalar(
        select(AnalysisRecord).where(AnalysisRecord.request_id == req.request_id)
    )
    if existing:
        return existing

    record = AnalysisRecord(**req.model_dump())
    db.add(record)
    await db.commit()
    await db.refresh(record)
    return record


@router.get("/{request_id}", response_model=RecordResponse)
async def get_record(
    request_id: str,
    db: AsyncSession = Depends(get_session),
) -> AnalysisRecord:
    record = await db.scalar(
        select(AnalysisRecord).where(AnalysisRecord.request_id == request_id)
    )
    if not record:
        raise HTTPException(status_code=404, detail="not found")
    return record


@router.get("", response_model=list[RecordResponse])
async def list_records(
    client_id: str | None = Query(default=None),
    threat_type: str | None = Query(default=None),
    limit: int = Query(default=50, le=200),
    db: AsyncSession = Depends(get_session),
) -> list[AnalysisRecord]:
    query = select(AnalysisRecord).order_by(AnalysisRecord.created_at.desc()).limit(limit)
    if client_id:
        query = query.where(AnalysisRecord.client_id == client_id)
    if threat_type:
        query = query.where(AnalysisRecord.threat_type == threat_type)
    result = await db.execute(query)
    return list(result.scalars().all())
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_session
from models import SEVERITIES, ThreatEvent

router = APIRouter(prefix="/events", tags=["events"])


class PublishRequest(BaseModel):
    request_id: str
    threat_type: str
    severity: str
    context: str = "default"
    client_id: str


class EventResponse(BaseModel):
    event_id: str
    request_id: str
    threat_type: str
    severity: str
    context: str
    client_id: str
    created_at: datetime

    class Config:
        from_attributes = True


@router.post("", response_model=EventResponse, status_code=201)
async def publish_event(
    req: PublishRequest,
    db: AsyncSession = Depends(get_session),
) -> ThreatEvent:
    event = ThreatEvent(event_id=str(uuid.uuid4()), **req.model_dump())
    db.add(event)
    await db.commit()
    await db.refresh(event)
    return event


@router.get("", response_model=list[EventResponse])
async def poll_events(
    since: datetime | None = Query(default=None, description="ISO-8601 timestamp"),
    context: str | None = Query(default=None),
    min_severity: str = Query(default="NONE"),
    limit: int = Query(default=50, le=200),
    db: AsyncSession = Depends(get_session),
) -> list[ThreatEvent]:
    # build severity threshold filter
    try:
        sev_index = SEVERITIES.index(min_severity)
    except ValueError:
        sev_index = 0
    allowed_sevs = SEVERITIES[sev_index:]

    query = (
        select(ThreatEvent)
        .where(ThreatEvent.severity.in_(allowed_sevs))
        .order_by(ThreatEvent.created_at.desc())
        .limit(limit)
    )
    if since:
        since_utc = since.replace(tzinfo=timezone.utc) if since.tzinfo is None else since
        query = query.where(ThreatEvent.created_at > since_utc)
    if context:
        query = query.where(ThreatEvent.context == context)

    result = await db.execute(query)
    return list(result.scalars().all())

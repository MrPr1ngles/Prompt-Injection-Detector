from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_session
from models import AnalysisRecord

router = APIRouter(prefix="/stats", tags=["stats"])


class StatsResponse(BaseModel):
    total: int
    threats: int
    safe: int
    by_threat_type: dict[str, int]
    by_severity: dict[str, int]
    avg_risk_score: float
    degraded_rate: float


@router.get("", response_model=StatsResponse)
async def get_stats(db: AsyncSession = Depends(get_session)) -> StatsResponse:
    total = await db.scalar(select(func.count()).select_from(AnalysisRecord)) or 0
    threats = await db.scalar(
        select(func.count()).select_from(AnalysisRecord).where(AnalysisRecord.is_safe == False)  # noqa: E712
    ) or 0
    avg_risk = await db.scalar(select(func.avg(AnalysisRecord.risk_score))) or 0.0
    degraded = await db.scalar(
        select(func.count()).select_from(AnalysisRecord).where(AnalysisRecord.degraded == True)  # noqa: E712
    ) or 0

    # counts by threat type
    rows = await db.execute(
        select(AnalysisRecord.threat_type, func.count().label("cnt"))
        .group_by(AnalysisRecord.threat_type)
    )
    by_type = {row.threat_type: row.cnt for row in rows}

    # counts by severity
    rows = await db.execute(
        select(AnalysisRecord.severity, func.count().label("cnt"))
        .group_by(AnalysisRecord.severity)
    )
    by_sev = {row.severity: row.cnt for row in rows}

    return StatsResponse(
        total=total,
        threats=threats,
        safe=total - threats,
        by_threat_type=by_type,
        by_severity=by_sev,
        avg_risk_score=round(float(avg_risk), 4),
        degraded_rate=round(degraded / total, 4) if total else 0.0,
    )

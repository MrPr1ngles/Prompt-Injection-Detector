from enum import Enum

from pydantic import BaseModel, Field


class ThreatType(str, Enum):
    SAFE = "SAFE"
    INJECTION = "INJECTION"
    JAILBREAK = "JAILBREAK"
    EXTRACTION = "EXTRACTION"


class Severity(str, Enum):
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AnalyzeOptions(BaseModel):
    sanitize: bool = False


class AnalyzeRequest(BaseModel):
    input: str = Field(..., min_length=1, max_length=32768)
    context: str = Field(default="default", max_length=255)
    request_id: str | None = Field(default=None, max_length=36)
    options: AnalyzeOptions = Field(default_factory=AnalyzeOptions)


class ThreatInfo(BaseModel):
    type: ThreatType
    confidence: float
    evidence: str
    severity: Severity


class AnalyzeResponse(BaseModel):
    request_id: str
    is_safe: bool
    risk_score: float
    threat: ThreatInfo | None = None
    sanitized_input: str | None = None
    processing_ms: int
    degraded: bool = False


class BatchAnalyzeRequest(BaseModel):
    inputs: list[str] = Field(..., min_length=1, max_length=50)
    context: str = Field(default="default")
    options: AnalyzeOptions = Field(default_factory=AnalyzeOptions)


# ── Token issued by /token endpoint ───────────────────────────
class TokenRequest(BaseModel):
    client_id: str
    secret: str  # in production: validate against a secrets store


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int

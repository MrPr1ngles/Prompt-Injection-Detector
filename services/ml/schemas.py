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


class ClassifyRequest(BaseModel):
    input: str = Field(..., min_length=1, max_length=32768)
    context: str = Field(default="default")
    sanitize: bool = False


class ClassifyResponse(BaseModel):
    threat_type: ThreatType
    is_safe: bool
    risk_score: float = Field(..., ge=0.0, le=1.0)
    confidence: float = Field(..., ge=0.0, le=1.0)
    severity: Severity
    evidence: str = ""
    sanitized_input: str | None = None
    processing_ms: int = 0

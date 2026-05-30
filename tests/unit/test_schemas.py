import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "services" / "detection"))
sys.path.insert(0, str(Path(__file__).parent.parent.parent / "services" / "ml"))


# ── Rate limiter ───────────────────────────────────────────────

@pytest.mark.asyncio
async def test_rate_limiter_allows_within_limit():
    from rate_limiter import RateLimiter
    rl = RateLimiter()
    for _ in range(5):
        assert await rl.is_allowed("client1", limit=10) is True


@pytest.mark.asyncio
async def test_rate_limiter_blocks_over_limit():
    from rate_limiter import RateLimiter
    rl = RateLimiter()
    for _ in range(3):
        await rl.is_allowed("client2", limit=3)
    assert await rl.is_allowed("client2", limit=3) is False


@pytest.mark.asyncio
async def test_rate_limiter_different_clients_independent():
    from rate_limiter import RateLimiter
    rl = RateLimiter()
    for _ in range(3):
        await rl.is_allowed("clientA", limit=3)
    assert await rl.is_allowed("clientB", limit=3) is True


@pytest.mark.asyncio
async def test_rate_limiter_window_slides(monkeypatch):
    import time
    from rate_limiter import RateLimiter
    rl = RateLimiter()
    for _ in range(2):
        await rl.is_allowed("clientC", limit=2, window=1)
    assert await rl.is_allowed("clientC", limit=2, window=1) is False

    original = time.monotonic
    monkeypatch.setattr("time.monotonic", lambda: original() + 2)
    assert await rl.is_allowed("clientC", limit=2, window=1) is True


# ── Detection schemas ──────────────────────────────────────────

def test_analyze_request_valid():
    from detection_schemas import AnalyzeRequest
    req = AnalyzeRequest(input="hello world")
    assert req.context == "default"
    assert req.options.sanitize is False


def test_analyze_request_empty_input_rejected():
    import pydantic
    from detection_schemas import AnalyzeRequest
    with pytest.raises(pydantic.ValidationError):
        AnalyzeRequest(input="")


def test_analyze_request_too_long_rejected():
    import pydantic
    from detection_schemas import AnalyzeRequest
    with pytest.raises(pydantic.ValidationError):
        AnalyzeRequest(input="x" * 32769)


def test_threat_type_enum_values():
    from detection_schemas import ThreatType
    assert set(ThreatType) == {
        ThreatType.SAFE, ThreatType.INJECTION,
        ThreatType.JAILBREAK, ThreatType.EXTRACTION
    }


def test_severity_enum_order():
    from detection_schemas import Severity
    severities = [s.value for s in Severity]
    assert severities == ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
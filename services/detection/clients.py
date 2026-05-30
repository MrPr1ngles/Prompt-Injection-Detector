"""Thin async HTTP clients for the three downstream services."""

import logging
from typing import Any

import httpx

from config import settings

logger = logging.getLogger(__name__)

# shared client — created once at startup, closed at shutdown
_http: httpx.AsyncClient | None = None


def get_http() -> httpx.AsyncClient:
    global _http
    if _http is None or _http.is_closed:
        _http = httpx.AsyncClient(timeout=settings.http_timeout)
    return _http


async def close_http() -> None:
    global _http
    if _http and not _http.is_closed:
        await _http.aclose()


# ── ML Service ─────────────────────────────────────────────────

async def ml_classify(
    text: str, context: str, sanitize: bool
) -> dict[str, Any]:
    """Call ML service /classify endpoint."""
    try:
        resp = await get_http().post(
            f"{settings.ml_service_url}/classify",
            json={"input": text, "context": context, "sanitize": sanitize},
            timeout=settings.ml_timeout,
        )
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPError as exc:
        logger.error("ml_classify failed: %s", exc)
        raise


# ── Audit Service ──────────────────────────────────────────────

async def audit_save(payload: dict[str, Any]) -> None:
    """Fire-and-forget: save analysis result to audit service."""
    try:
        resp = await get_http().post(
            f"{settings.audit_service_url}/records",
            json=payload,
        )
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        logger.warning("audit_save failed (non-critical): %s", exc)


async def audit_get(request_id: str) -> dict[str, Any] | None:
    """Check idempotency: return existing record or None."""
    try:
        resp = await get_http().get(
            f"{settings.audit_service_url}/records/{request_id}"
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPError as exc:
        logger.warning("audit_get failed: %s", exc)
        return None


# ── Stream Service ─────────────────────────────────────────────

async def stream_publish(payload: dict[str, Any]) -> None:
    """Fire-and-forget: publish threat event to stream service."""
    try:
        resp = await get_http().post(
            f"{settings.stream_service_url}/events",
            json=payload,
        )
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        logger.warning("stream_publish failed (non-critical): %s", exc)

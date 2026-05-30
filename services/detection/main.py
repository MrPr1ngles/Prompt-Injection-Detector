import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

import clients
from auth import TokenPayload, create_token
from router_analyze import router as analyze_router
from router_mcp import router as mcp_router
from detection_schemas import TokenRequest, TokenResponse

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Detection service starting")
    yield
    await clients.close_http()
    logger.info("Detection service stopped")


app = FastAPI(
    title="PID Detection Service",
    version="2.0.0",
    description="Prompt Injection Detector — main entry point",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(analyze_router)
app.include_router(mcp_router)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "detection"}


@app.post("/token", response_model=TokenResponse, tags=["auth"])
async def issue_token(req: TokenRequest) -> TokenResponse:
    """Development token endpoint.
    In production replace with a real secrets store check.
    """
    # naive validation — swap for real auth in prod
    if not req.client_id or not req.secret:
        raise HTTPException(status_code=400, detail="client_id and secret required")

    token = create_token(client_id=req.client_id)
    from config import settings
    return TokenResponse(
        access_token=token,
        expires_in=settings.jwt_expire_minutes * 60,
    )


@app.get("/v1/history", tags=["history"])
async def history(
    client_id: str | None = None,
    threat_type: str | None = None,
    limit: int = 50,
) -> list:
    """Proxy to audit service history."""
    params: dict = {"limit": limit}
    if client_id:
        params["client_id"] = client_id
    if threat_type:
        params["threat_type"] = threat_type
    try:
        resp = await clients.get_http().get(
            f"{clients.settings.audit_service_url}/records",
            params=params,
        )
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail="audit service unavailable") from exc


@app.get("/v1/events", tags=["events"])
async def events(
    since: str | None = None,
    context: str | None = None,
    min_severity: str = "NONE",
    limit: int = 50,
) -> list:
    """Proxy to stream service polling endpoint."""
    params: dict = {"min_severity": min_severity, "limit": limit}
    if since:
        params["since"] = since
    if context:
        params["context"] = context
    try:
        resp = await clients.get_http().get(
            f"{clients.settings.stream_service_url}/events",
            params=params,
        )
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail="stream service unavailable") from exc

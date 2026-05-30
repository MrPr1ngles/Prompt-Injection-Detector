"""MCP (Model Context Protocol) tool interface.

Exposes the PID service as a set of tools that any MCP-compatible
LLM client (Claude Desktop, Claude Code, etc.) can call.

Protocol: JSON-RPC 2.0
Spec ref: https://spec.modelcontextprotocol.io/specification/2024-11-05/
"""

import uuid
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel

import clients
from detection_schemas import AnalyzeOptions

router = APIRouter(prefix="/mcp", tags=["mcp"])

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "prompt-injection-detector"
SERVER_VERSION = "2.0.0"

# ── Tool definitions ───────────────────────────────────────────

TOOLS = [
    {
        "name": "analyze_text",
        "description": (
            "Analyze a text string for prompt injection, jailbreak, or "
            "system-prompt extraction attempts. Returns threat classification, "
            "risk score, and optionally a sanitized version of the input."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "input": {
                    "type": "string",
                    "description": "Text to analyze (max 32 768 chars)",
                },
                "context": {
                    "type": "string",
                    "description": "Identifier for the deployment context, e.g. 'customer-support'",
                    "default": "default",
                },
                "sanitize": {
                    "type": "boolean",
                    "description": "If true, return a sanitized version with threats removed",
                    "default": False,
                },
            },
            "required": ["input"],
        },
    },
    {
        "name": "get_recent_threats",
        "description": (
            "Poll recent threat events. Useful for monitoring or for an LLM "
            "to build situational awareness about ongoing attack patterns."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "since": {
                    "type": "string",
                    "description": "ISO-8601 datetime; return events after this timestamp",
                },
                "context": {
                    "type": "string",
                    "description": "Filter by deployment context",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    "default": "LOW",
                },
                "limit": {
                    "type": "integer",
                    "default": 20,
                    "maximum": 100,
                },
            },
        },
    },
    {
        "name": "get_threat_stats",
        "description": "Return aggregated statistics: total requests, threats by type and severity, average risk score.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]

# ── JSON-RPC helpers ───────────────────────────────────────────


def _ok(req_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _err(req_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _text_content(data: Any) -> dict:
    import json
    return {
        "content": [{"type": "text", "text": json.dumps(data, default=str)}],
        "isError": False,
    }


# ── Request schema ─────────────────────────────────────────────


class MCPRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: int | str | None = None
    method: str
    params: dict[str, Any] | None = None


# ── Endpoint ───────────────────────────────────────────────────


@router.post("")
async def mcp_endpoint(req: MCPRequest) -> dict:
    rid = req.id
    params = req.params or {}

    # ── initialize ─────────────────────────────────────────────
    if req.method == "initialize":
        return _ok(rid, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        })

    # ── tools/list ─────────────────────────────────────────────
    if req.method == "tools/list":
        return _ok(rid, {"tools": TOOLS})

    # ── tools/call ─────────────────────────────────────────────
    if req.method == "tools/call":
        tool_name = params.get("name")
        args: dict = params.get("arguments", {})

        if tool_name == "analyze_text":
            return await _tool_analyze(rid, args)
        if tool_name == "get_recent_threats":
            return await _tool_recent_threats(rid, args)
        if tool_name == "get_threat_stats":
            return await _tool_stats(rid)

        return _err(rid, -32601, f"unknown tool: {tool_name}")

    return _err(rid, -32601, f"method not found: {req.method}")


# ── Tool implementations ───────────────────────────────────────


async def _tool_analyze(rid: Any, args: dict) -> dict:
    text = args.get("input", "")
    if not text:
        return _err(rid, -32602, "input is required")

    try:
        ml = await clients.ml_classify(
            text=text,
            context=args.get("context", "mcp"),
            sanitize=args.get("sanitize", False),
        )
    except Exception as exc:
        return _err(rid, -32603, f"ml service error: {exc}")

    result = {
        "request_id": str(uuid.uuid4()),
        "is_safe": ml.get("is_safe", True),
        "risk_score": ml.get("risk_score", 0.0),
        "threat_type": ml.get("threat_type", "SAFE"),
        "confidence": ml.get("confidence", 0.0),
        "severity": ml.get("severity", "NONE"),
        "evidence": ml.get("evidence", ""),
        "sanitized_input": ml.get("sanitized_input"),
        "processing_ms": ml.get("processing_ms", 0),
    }
    return _ok(rid, _text_content(result))


async def _tool_recent_threats(rid: Any, args: dict) -> dict:
    try:
        params: dict[str, Any] = {
            "min_severity": args.get("min_severity", "LOW"),
            "limit": min(int(args.get("limit", 20)), 100),
        }
        if "since" in args:
            params["since"] = args["since"]
        if "context" in args:
            params["context"] = args["context"]

        resp = await clients.get_http().get(
            f"{clients.settings.stream_service_url}/events",
            params=params,
        )
        resp.raise_for_status()
        events = resp.json()
    except Exception as exc:
        return _err(rid, -32603, f"stream service error: {exc}")

    return _ok(rid, _text_content({"events": events, "count": len(events)}))


async def _tool_stats(rid: Any) -> dict:
    try:
        resp = await clients.get_http().get(
            f"{clients.settings.audit_service_url}/stats"
        )
        resp.raise_for_status()
        stats = resp.json()
    except Exception as exc:
        return _err(rid, -32603, f"audit service error: {exc}")

    return _ok(rid, _text_content(stats))

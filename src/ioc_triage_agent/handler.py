"""Handler de AWS Lambda detrás de API Gateway (integración proxy).

POST /triage  {"indicator": "8.8.8.8"}
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from typing import Any

import httpx
import openai
from agents import InputGuardrailTripwireTriggered, MaxTurnsExceeded

from .agent import ReportNotProduced, triage
from .config import load_settings
from .models import AppContext

logging.getLogger().setLevel(os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger("ioc_triage_agent")

HTTP_TIMEOUT = httpx.Timeout(8.0, connect=3.0)


def _response(status: int, body: dict[str, Any]) -> dict[str, Any]:
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body, ensure_ascii=False),
    }


async def _run(indicator: str) -> dict[str, Any]:
    started = time.perf_counter()
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as http:
        ctx = AppContext(http=http, settings=load_settings())
        try:
            report, usage = await triage(indicator, ctx)
        except InputGuardrailTripwireTriggered:
            return _response(400, {"error": "La entrada debe ser un único indicador: IP, dominio, URL o hash."})
        except (MaxTurnsExceeded, ReportNotProduced) as exc:
            log.warning(json.dumps({"event": "no_report", "reason": type(exc).__name__}))
            return _response(502, {"error": "El agente no llegó a un veredicto."})
        except openai.APIStatusError as exc:
            # Error del proveedor del LLM (cuota, 429, esquema rechazado...).
            log.warning(json.dumps({"event": "llm_error", "status": exc.status_code, "message": str(exc)[:300]}))
            return _response(502, {"error": "El proveedor del modelo devolvió un error."})

    # Log estructurado para CloudWatch Logs Insights. No se registra el
    # indicador completo para no volcar datos potencialmente sensibles.
    log.info(json.dumps({
        "event": "triage_done",
        "kind": report.kind,
        "verdict": report.verdict,
        "confidence": report.confidence,
        "latency_ms": round((time.perf_counter() - started) * 1000),
        **usage,
    }))
    return _response(200, report.model_dump())


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "Body JSON no válido."})
    indicator = body.get("indicator") if isinstance(body, dict) else None
    if not isinstance(indicator, str) or not indicator.strip():
        return _response(400, {"error": "Falta el campo 'indicator'."})

    try:
        return asyncio.run(_run(indicator))
    except Exception:
        log.exception("unhandled_error")
        return _response(500, {"error": "Error interno."})

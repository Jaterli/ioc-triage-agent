"""Herramientas del agente: consultas a fuentes de threat intelligence.

Cada herramienta devuelve un dict compacto. Nunca lanza excepciones hacia el
modelo: los fallos se devuelven como status="error" para que el agente los
tenga en cuenta en el veredicto en lugar de reintentar sin fin.
"""

from __future__ import annotations

import base64
import logging
from typing import Any

import httpx
from agents import RunContextWrapper, function_tool

from .indicators import is_public_ip, normalize
from .models import AppContext, TriageReport

log = logging.getLogger(__name__)

VT_BASE = "https://www.virustotal.com/api/v3"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
# Valores de query_status que significan "no está"; cualquier otro distinto de "ok"
# (illegal_search_term, illegal_hash, unknown_auth_key...) es un error de la consulta.
THREATFOX_NOT_FOUND = {"no_result", "hash_not_found"}


def _skipped(source: str, reason: str) -> dict[str, Any]:
    return {"source": source, "status": "skipped", "detail": reason}


def _not_found(source: str) -> dict[str, Any]:
    # Texto fijo: sin él, el modelo inventa uno distinto en cada informe (y a veces en inglés).
    return {"source": source, "status": "not_found", "detail": "Indicador no encontrado en la fuente."}


def _error(source: str, exc: Exception) -> dict[str, Any]:
    log.warning("tool_error source=%s error=%s", source, type(exc).__name__)
    return {"source": source, "status": "error", "detail": type(exc).__name__}


def _vt_path(indicator: str, kind: str) -> str:
    if kind == "ip":
        return f"/ip_addresses/{indicator}"
    if kind == "domain":
        return f"/domains/{indicator}"
    if kind == "hash":
        return f"/files/{indicator}"
    url_id = base64.urlsafe_b64encode(indicator.encode()).decode().rstrip("=")
    return f"/urls/{url_id}"


async def virustotal_lookup(ctx: AppContext, indicator: str) -> dict[str, Any]:
    n = normalize(indicator)
    if n is None:
        return _skipped("virustotal", "indicador no reconocido")
    kind, indicator = n
    if kind == "ip" and not is_public_ip(indicator):
        return _skipped("virustotal", "IP privada o reservada: no se envía a terceros")
    if not ctx.settings.vt_api_key:
        return _skipped("virustotal", "sin API key")
    try:
        r = await ctx.http.get(
            VT_BASE + _vt_path(indicator, kind),
            headers={"x-apikey": ctx.settings.vt_api_key},
        )
        if r.status_code == 404:
            return _not_found("virustotal")
        r.raise_for_status()
        attrs = r.json()["data"]["attributes"]
        return {
            "source": "virustotal",
            "status": "ok",
            "last_analysis_stats": attrs.get("last_analysis_stats", {}),
            "reputation": attrs.get("reputation"),
            "tags": attrs.get("tags", [])[:10],
        }
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        return _error("virustotal", exc)


async def abuseipdb_lookup(ctx: AppContext, ip: str) -> dict[str, Any]:
    n = normalize(ip)
    if n is None or n[0] != "ip":
        return _skipped("abuseipdb", "solo admite direcciones IP")
    ip = n[1]
    if not is_public_ip(ip):
        return _skipped("abuseipdb", "IP privada o reservada: no se envía a terceros")
    if not ctx.settings.abuseipdb_api_key:
        return _skipped("abuseipdb", "sin API key")
    try:
        r = await ctx.http.get(
            ABUSEIPDB_URL,
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": ctx.settings.abuseipdb_api_key, "Accept": "application/json"},
        )
        r.raise_for_status()
        d = r.json()["data"]
        return {
            "source": "abuseipdb",
            "status": "ok",
            "abuse_confidence_score": d.get("abuseConfidenceScore"),
            "total_reports": d.get("totalReports"),
            "country": d.get("countryCode"),
            "isp": d.get("isp"),
            "usage_type": d.get("usageType"),
        }
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        return _error("abuseipdb", exc)


async def threatfox_lookup(ctx: AppContext, indicator: str) -> dict[str, Any]:
    n = normalize(indicator)
    if n is None:
        return _skipped("threatfox", "indicador no reconocido")
    kind, indicator = n
    if kind == "ip" and not is_public_ip(indicator):
        return _skipped("threatfox", "IP privada o reservada: no se envía a terceros")
    if not ctx.settings.threatfox_auth_key:
        return _skipped("threatfox", "sin Auth-Key")
    query = (
        {"query": "search_hash", "hash": indicator}
        if kind == "hash"
        else {"query": "search_ioc", "search_term": indicator}
    )
    try:
        r = await ctx.http.post(
            THREATFOX_URL, json=query, headers={"Auth-Key": ctx.settings.threatfox_auth_key}
        )
        r.raise_for_status()
        body = r.json()
        status = body.get("query_status")
        if status in THREATFOX_NOT_FOUND:
            return _not_found("threatfox")
        if status != "ok":
            log.warning("tool_error source=threatfox query_status=%s", status)
            return {"source": "threatfox", "status": "error", "detail": f"query_status: {status}"}
        return {
            "source": "threatfox",
            "status": "ok",
            "matches": [
                {
                    "threat_type": m.get("threat_type"),
                    "malware": m.get("malware_printable"),
                    "confidence_level": m.get("confidence_level"),
                    "first_seen": m.get("first_seen"),
                }
                for m in body.get("data", [])[:5]
            ],
        }
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        return _error("threatfox", exc)


# --- Envoltorios expuestos al modelo -------------------------------------


@function_tool
async def check_virustotal(ctx: RunContextWrapper[AppContext], indicator: str) -> dict[str, Any]:
    """Consulta la reputación de una IP, dominio, URL o hash en VirusTotal.

    Args:
        indicator: El indicador exacto a consultar.
    """
    return await virustotal_lookup(ctx.context, indicator)


@function_tool
async def check_abuseipdb(ctx: RunContextWrapper[AppContext], ip: str) -> dict[str, Any]:
    """Consulta los reportes de abuso de una dirección IP en AbuseIPDB (solo IPs).

    Args:
        ip: Dirección IPv4 o IPv6.
    """
    return await abuseipdb_lookup(ctx.context, ip)


@function_tool
async def check_threatfox(ctx: RunContextWrapper[AppContext], indicator: str) -> dict[str, Any]:
    """Busca si el indicador aparece en ThreatFox (abuse.ch) asociado a malware.

    Args:
        indicator: IP, dominio, URL o hash.
    """
    return await threatfox_lookup(ctx.context, indicator)


@function_tool
def submit_report(ctx: RunContextWrapper[AppContext], report: TriageReport) -> str:
    """Entrega el informe final de triaje. Llamar una sola vez, al terminar.

    Args:
        report: Informe con veredicto, confianza, hallazgos y acciones.
    """
    # El SDK serializa a texto la salida de las herramientas; el objeto validado
    # se guarda en el contexto para recuperarlo tipado.
    ctx.context.report = report
    return "Informe registrado."


ALL_TOOLS = [check_virustotal, check_abuseipdb, check_threatfox]

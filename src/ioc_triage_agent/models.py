"""Contexto de ejecución y esquema de salida del agente."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

import httpx
from pydantic import BaseModel, Field


@dataclass
class Settings:
    vt_api_key: str = ""
    abuseipdb_api_key: str = ""
    threatfox_auth_key: str = ""
    # Proveedor del LLM. Sin llm_base_url se usa la API de OpenAI directamente.
    model: str = ""
    llm_base_url: str = ""
    llm_api_key: str = ""


@dataclass
class AppContext:
    """Se inyecta en cada herramienta; el LLM nunca ve las claves."""

    http: httpx.AsyncClient
    settings: Settings = field(default_factory=Settings)
    # Lo rellena la herramienta submit_report con el informe ya validado.
    report: "TriageReport | None" = None


class SourceFinding(BaseModel):
    source: Literal["virustotal", "abuseipdb", "threatfox"]
    status: Literal["ok", "not_found", "skipped", "error"]
    detail: str = Field(description="Dato relevante en una frase, sin inventar cifras.")


class TriageReport(BaseModel):
    indicator: str
    kind: Literal["ip", "domain", "url", "hash"]
    verdict: Literal["malicious", "suspicious", "clean", "unknown"]
    confidence: int = Field(ge=0, le=100)
    findings: list[SourceFinding]
    summary: str = Field(description="Resumen en español, 2-3 frases.")
    recommended_actions: list[str] = Field(max_length=4)

"""Detección y normalización deterministas de indicadores (sin LLM).

Las reglas de normalización son las de VeriThreat (`ai/src/loaders.py`,
`normalize_value`) y se comprueban con sus mismos casos compartidos
(`tests/data/normalization_cases.json`), así ambos proyectos dan lo mismo.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Literal

IndicatorKind = Literal["ip", "domain", "url", "hash"]

_HEX = {"sha256": 64, "sha1": 40, "md5": 32}
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
_URL_RE = re.compile(r"^[a-z][a-z0-9+.-]*://\S+$", re.IGNORECASE)


def refang(value: str) -> str:
    """Revierte el 'defang' habitual en informes: hxxp, [.], (.) y [:]."""
    v = (value or "").strip()
    v = re.sub(r"^hxxp", "http", v, flags=re.IGNORECASE)
    return v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def normalize_as(typ: str, value: str) -> str:
    """Valor normalizado para un tipo concreto; ValueError si no es válido.

    typ: ip | domain | url | md5 | sha1 | sha256 (los tipos de VeriThreat que
    tienen sentido consultar a una fuente externa).
    """
    v = (value or "").strip()
    if not v:
        raise ValueError("empty value")
    if typ in _HEX:
        v = v.lower()
        if not re.fullmatch(rf"[0-9a-f]{{{_HEX[typ]}}}", v):
            raise ValueError(f"not a {typ}")
        return v
    if typ == "domain":
        v = v.lower().rstrip(".")
        try:
            v = v.encode("idna").decode("ascii")
        except UnicodeError as e:
            raise ValueError("invalid domain") from e
        if not _DOMAIN_RE.match(v):
            raise ValueError("invalid domain")
        return v
    if typ == "url":
        if not _URL_RE.match(v):
            raise ValueError("invalid url")
        return v
    if typ == "ip":
        if "%" in v:  # IPv6 con zona (fe80::1%eth0): local a un equipo
            raise ValueError("scoped IPv6 not accepted")
        try:
            a = ipaddress.ip_address(v)
        except ValueError as e:
            raise ValueError("invalid ip") from e
        if a.version == 6 and a.ipv4_mapped is not None:
            raise ValueError("IPv4-mapped IPv6 not accepted")
        return a.compressed
    raise ValueError(f"unknown type: {typ!r}")


def normalize(value: str) -> tuple[IndicatorKind, str] | None:
    """Deduce el tipo y devuelve (tipo, valor normalizado), o None si no es un indicador."""
    v = refang(value)
    # Orden: IP antes que dominio; hash antes que dominio (un hash no tiene puntos,
    # pero así no depende de la regex de dominio); URL antes que dominio.
    for typ, kind in (("ip", "ip"), ("sha256", "hash"), ("sha1", "hash"), ("md5", "hash"),
                      ("url", "url"), ("domain", "domain")):
        try:
            return kind, normalize_as(typ, v)  # type: ignore[return-value]
        except ValueError:
            continue
    return None


def classify(value: str) -> IndicatorKind | None:
    n = normalize(value)
    return n[0] if n else None


def is_public_ip(value: str) -> bool:
    """Las IP privadas o reservadas no se envían a servicios de terceros."""
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False

"""Carga de secretos: Secrets Manager en AWS, variables de entorno en local."""

from __future__ import annotations

import json
import os
from functools import lru_cache

from .models import Settings

# Claves que se leen del secreto JSON o del entorno.
_KEYS = (
    "OPENAI_API_KEY",
    "LLM_API_KEY",
    "VT_API_KEY",
    "ABUSEIPDB_API_KEY",
    "THREATFOX_AUTH_KEY",
)


@lru_cache(maxsize=1)
def load_settings() -> Settings:
    """Se ejecuta una vez por contenedor (cold start) y queda en caché."""
    values = {k: os.getenv(k, "") for k in _KEYS}

    secret_arn = os.getenv("SECRET_ARN")
    if secret_arn:
        import boto3  # incluido en el runtime de Lambda

        raw = boto3.client("secretsmanager").get_secret_value(SecretId=secret_arn)["SecretString"]
        values.update({k: v for k, v in json.loads(raw).items() if k in _KEYS and v})

    if values["OPENAI_API_KEY"]:
        # El SDK de OpenAI lo lee del entorno.
        os.environ["OPENAI_API_KEY"] = values["OPENAI_API_KEY"]

    return Settings(
        vt_api_key=values["VT_API_KEY"],
        abuseipdb_api_key=values["ABUSEIPDB_API_KEY"],
        threatfox_auth_key=values["THREATFOX_AUTH_KEY"],
        model=os.getenv("MODEL", ""),
        llm_base_url=os.getenv("LLM_BASE_URL", ""),
        llm_api_key=values["LLM_API_KEY"],
    )

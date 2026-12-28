import asyncio
import json

import httpx
import openai
import pytest

from ioc_triage_agent import handler
from ioc_triage_agent.handler import lambda_handler


def test_missing_indicator():
    r = lambda_handler({"body": "{}"}, None)
    assert r["statusCode"] == 400


def test_invalid_json():
    assert lambda_handler({"body": "{no"}, None)["statusCode"] == 400


def test_guardrail_maps_to_400(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-used")
    r = lambda_handler({"body": json.dumps({"indicator": "cuéntame un chiste"})}, None)
    assert r["statusCode"] == 400
    assert "único indicador" in json.loads(r["body"])["error"]


# --- Errores del proveedor del LLM y plazo total (triage sustituido: sin modelo ni red) ---

_REQ = httpx.Request("POST", "https://llm.example/v1/chat/completions")


def _invoke(monkeypatch, fake_triage):
    monkeypatch.setattr(handler, "triage", fake_triage)
    return lambda_handler({"body": json.dumps({"indicator": "8.8.8.8"})}, None)


def test_llm_rate_limit_maps_to_503_with_retry_after(monkeypatch):
    async def fake(indicator, ctx):
        raise openai.RateLimitError(
            "rate limited", response=httpx.Response(429, headers={"retry-after": "7"}, request=_REQ), body=None)

    r = _invoke(monkeypatch, fake)
    assert r["statusCode"] == 503
    assert r["headers"]["Retry-After"] == "7"


def test_deadline_maps_to_504(monkeypatch):
    async def slow(indicator, ctx):
        await asyncio.sleep(5)

    monkeypatch.setattr(handler, "TRIAGE_DEADLINE_S", 0.05)
    assert _invoke(monkeypatch, slow)["statusCode"] == 504


def test_llm_call_timeout_maps_to_504(monkeypatch):
    async def fake(indicator, ctx):
        raise openai.APITimeoutError(request=_REQ)

    assert _invoke(monkeypatch, fake)["statusCode"] == 504


@pytest.mark.parametrize("exc", [
    openai.APIConnectionError(request=_REQ),
    openai.AuthenticationError("bad key", response=httpx.Response(401, request=_REQ), body=None),
])
def test_other_llm_errors_map_to_502(monkeypatch, exc):
    async def fake(indicator, ctx):
        raise exc

    assert _invoke(monkeypatch, fake)["statusCode"] == 502

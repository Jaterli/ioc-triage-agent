import json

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

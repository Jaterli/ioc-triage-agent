import os

os.environ.setdefault("OPENAI_AGENTS_DISABLE_TRACING", "1")

import json

import httpx
import pytest

from ioc_triage_agent.models import AppContext, Settings

VT_MALICIOUS = {"data": {"attributes": {
    "last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 50, "undetected": 20},
    "reputation": -40, "tags": ["c2"],
}}}


def _router(request: httpx.Request) -> httpx.Response:
    host = request.url.host
    if host == "www.virustotal.com":
        if "/domains/notfound.example" in request.url.path:
            return httpx.Response(404)
        return httpx.Response(200, json=VT_MALICIOUS)
    if host == "api.abuseipdb.com":
        return httpx.Response(200, json={"data": {
            "abuseConfidenceScore": 100, "totalReports": 321, "countryCode": "NL",
            "isp": "Example BV", "usageType": "Data Center/Web Hosting/Transit",
        }})
    if host == "threatfox-api.abuse.ch":
        body = json.loads(request.content)
        if body.get("search_term") == "1.2.3.4":
            return httpx.Response(200, json={"query_status": "ok", "data": [{
                "threat_type": "botnet_cc", "malware_printable": "Cobalt Strike",
                "confidence_level": 100, "first_seen": "2026-11-30 10:00:00 UTC",
            }]})
        if body.get("search_term") == "9.9.9.9":
            return httpx.Response(200, json={"query_status": "illegal_search_term"})
        if body.get("query") == "search_hash":
            return httpx.Response(200, json={"query_status": "hash_not_found"})
        return httpx.Response(200, json={"query_status": "no_result"})
    return httpx.Response(500)


@pytest.fixture
async def ctx():
    async with httpx.AsyncClient(transport=httpx.MockTransport(_router)) as http:
        yield AppContext(http=http, settings=Settings("vt", "abuse", "tf"))


@pytest.fixture
async def ctx_no_keys():
    async with httpx.AsyncClient(transport=httpx.MockTransport(_router)) as http:
        yield AppContext(http=http, settings=Settings())

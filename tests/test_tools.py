from ioc_triage_agent.tools import abuseipdb_lookup, threatfox_lookup, virustotal_lookup


async def test_virustotal_ok(ctx):
    r = await virustotal_lookup(ctx, "1.2.3.4")
    assert r["status"] == "ok"
    assert r["last_analysis_stats"]["malicious"] == 12


async def test_virustotal_not_found(ctx):
    result = await virustotal_lookup(ctx, "notfound.example")
    assert result["status"] == "not_found"
    assert result["detail"] == "Indicador no encontrado en la fuente."


async def test_private_ip_never_leaves(ctx):
    for fn in (virustotal_lookup, abuseipdb_lookup, threatfox_lookup):
        r = await fn(ctx, "192.168.1.10")
        assert r["status"] == "skipped"


async def test_missing_keys_are_skipped(ctx_no_keys):
    assert (await virustotal_lookup(ctx_no_keys, "1.2.3.4"))["status"] == "skipped"
    assert (await abuseipdb_lookup(ctx_no_keys, "1.2.3.4"))["status"] == "skipped"


async def test_abuseipdb_rejects_non_ip(ctx):
    assert (await abuseipdb_lookup(ctx, "evil.example.com"))["status"] == "skipped"


async def test_abuseipdb_ok(ctx):
    r = await abuseipdb_lookup(ctx, "1.2.3.4")
    assert r["abuse_confidence_score"] == 100


async def test_threatfox_match_and_miss(ctx):
    hit = await threatfox_lookup(ctx, "1.2.3.4")
    assert hit["matches"][0]["malware"] == "Cobalt Strike"
    result = await threatfox_lookup(ctx, "5.6.7.8")
    assert result["status"] == "not_found"
    assert result["detail"] == "Indicador no encontrado en la fuente."


async def test_threatfox_hash_not_found(ctx):
    r = await threatfox_lookup(ctx, "d41d8cd98f00b204e9800998ecf8427e")
    assert r["status"] == "not_found"


async def test_threatfox_query_error_is_not_not_found(ctx):
    # illegal_search_term es un error de la consulta, no "no encontrado".
    r = await threatfox_lookup(ctx, "9.9.9.9")
    assert r == {"source": "threatfox", "status": "error", "detail": "query_status: illegal_search_term"}


async def test_http_error_is_reported_not_raised(ctx):
    # Host desconocido en el router -> 500 -> status "error", sin excepción.
    from ioc_triage_agent import tools
    tools.VT_BASE, old = "https://down.invalid/api/v3", tools.VT_BASE
    try:
        r = await virustotal_lookup(ctx, "1.2.3.4")
    finally:
        tools.VT_BASE = old
    assert r == {"source": "virustotal", "status": "error", "detail": "HTTPStatusError"}

import pytest
from fastapi.testclient import TestClient

from app import main, tls_probe
from app.tls_probe import Handshake, ProbeSet


@pytest.fixture()
def client(monkeypatch):
    calls = {"n": 0}

    async def fake_probe(t):
        calls["n"] += 1
        return ProbeSet(
            default=Handshake(ok=True, protocol="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256", group="X25519MLKEM768", verify_code=0),
            hybrid={"X25519MLKEM768": Handshake(ok=True)},
            versions={"tls1_3": Handshake(ok=True), "tls1_2": Handshake(ok=False)},
        )

    monkeypatch.setattr(tls_probe, "probe", fake_probe)
    monkeypatch.setattr(main, "resolve", lambda t, allow: type(t)(t.host, t.port, "93.184.216.34"))
    main.cache.data.clear()
    main.limiter.hits.clear()
    c = TestClient(main.app)
    c.calls = calls
    return c


def test_scan_and_cache(client):
    r = client.get("/api/v1/tls", params={"target": "https://example.com/"})
    assert r.status_code == 200
    body = r.json()
    assert body["source"]["label"] == "example.com:443"
    assert {f["ruleId"] for f in body["findings"]} >= {"HYBRID-TLS-GROUP", "TLS-13"}
    r2 = client.get("/api/v1/tls", params={"target": "example.com"})
    assert r2.json()["cached"] is True and client.calls["n"] == 1


def test_bad_target(client):
    assert client.get("/api/v1/tls", params={"target": "http://example.com"}).status_code == 400
    assert client.get("/api/v1/tls", params={"target": "localhost"}).status_code == 400


def test_rate_limit(client):
    codes = [client.get("/api/v1/tls", params={"target": f"site{i}.example.com"}).status_code for i in range(7)]
    assert codes[:5] == [200] * 5 and codes[5] == 429


def test_cors_and_headers(client):
    r = client.get("/health", headers={"Origin": "https://brevitech.github.io"})
    assert r.headers["access-control-allow-origin"] == "https://brevitech.github.io"
    assert r.headers["x-content-type-options"] == "nosniff"
    r = client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers

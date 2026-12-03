from fastapi.testclient import TestClient

from app.main import app


def test_security_headers_present_on_http():
    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("referrer-policy") == "no-referrer"
    assert resp.headers.get("permissions-policy") == "geolocation=(), microphone=(), camera=()"
    assert "strict-transport-security" not in resp.headers


def test_hsts_added_when_https_forwarded():
    client = TestClient(app)
    resp = client.get("/health", headers={"X-Forwarded-Proto": "https"})
    assert resp.status_code == 200
    assert resp.headers.get("strict-transport-security") == "max-age=31536000; includeSubDomains"

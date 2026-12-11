"""API integration tests: scans, history, stats and security headers."""

SUSPICIOUS_URL = "https://paypal-secure.login-verification.top/verify?email=test@example.com"
SCAM_MESSAGE = (
    "DEAR USER: You have won a cash prize. Wire transfer a processing fee and "
    "send your bank account number and password. Act now, urgent!"
)


def test_health_and_status(client):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert client.get("/health").json()["status"] == "ok"

    status = client.get("/api/status").json()
    assert [p["name"] for p in status["providers"]] == [
        "Google Safe Browsing", "VirusTotal", "URLhaus"
    ]
    assert status["providers"][0]["configured"] is False
    assert "SECRET" not in str(status).upper()


def test_scan_url_and_history_crud(client):
    response = client.post("/api/scan/url", json={"input": SUSPICIOUS_URL})
    assert response.status_code == 200, response.text
    report = response.json()["report"]
    assert response.json()["saved"] is True
    assert report["scan_type"] == "url"
    assert report["classification"] in {"Suspicious", "Malicious"}
    assert report["risk_score"] > 0

    listing = client.get("/api/history").json()
    assert listing["total"] == 1
    assert listing["items"][0]["classification"] == report["classification"]

    detail = client.get(f"/api/history/{report['id']}")
    assert detail.status_code == 200
    body = detail.json()
    assert body["raw_content"] == SUSPICIOUS_URL
    assert body["report"]["id"] == report["id"]

    rescan = client.post("/api/scan/url", json={"input": body["raw_content"]})
    assert rescan.status_code == 200
    assert client.get("/api/history").json()["total"] == 2

    assert client.get("/api/history?classification=Safe").json()["total"] == 0
    assert client.get("/api/history?search=paypal").json()["total"] == 2

    assert client.delete(f"/api/history/{report['id']}").status_code == 200
    assert client.get(f"/api/history/{report['id']}").status_code == 404
    assert client.delete("/api/history").json()["deleted"] == 1
    assert client.get("/api/history").json()["total"] == 0


def test_message_scan_and_stats(client):
    response = client.post("/api/scan/message", json={"input": SCAM_MESSAGE})
    assert response.status_code == 200, response.text
    report = response.json()["report"]
    assert report["classification"] == "Malicious"
    assert any(i["id"] == "msg.credential_request" for i in report["indicators"])

    stats = client.get("/api/history/stats").json()
    assert stats["total"] == 1
    assert stats["by_classification"]["Malicious"] == 1


def test_invalid_inputs_and_filters(client):
    assert client.post("/api/scan/url", json={"input": "   "}).status_code == 422
    assert client.post("/api/scan/message", json={"input": ""}).status_code == 422
    assert client.get("/api/history?classification=Bogus").status_code == 422
    assert client.get("/api/history?scan_type=virus").status_code == 422
    assert client.post("/api/scan/url", json={"input": "x" * 3000}).status_code == 422


def test_no_save_and_security_headers(client):
    response = client.post("/api/scan/url", json={"input": "https://example.com", "save": False})
    assert response.status_code == 200
    assert response.json()["saved"] is False
    assert client.get("/api/history").json()["total"] == 0
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["referrer-policy"] == "no-referrer"


def test_batch_scan_and_docs_csp(client):
    batch = client.post(
        "/api/scan/batch",
        json={"inputs": ["https://example.com", "https://paypa1-support.com/login"], "save": False},
    )
    assert batch.status_code == 200, batch.text
    data = batch.json()
    assert data["total"] == 2
    assert len(data["results"]) == 2
    assert data["results"][1]["report"]["classification"] in {"Suspicious", "Malicious"}

    docs = client.get("/api/docs")
    assert docs.status_code == 200
    assert "content-security-policy" not in docs.headers

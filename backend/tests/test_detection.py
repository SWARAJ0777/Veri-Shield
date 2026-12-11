"""Unit tests for the heuristic detection engine."""

import asyncio

from app.detection.engine import scan_message, scan_url
from app.detection.message_analysis import analyze_message, message_preview
from app.detection.models import ParsedUrl
from app.detection.network import validate_target
from app.detection.url_analysis import analyze_url, extract_urls, parse_url, split_registrable


class _Settings:
    enable_network_checks = False
    max_redirects = 5
    request_timeout_seconds = 1
    store_raw_content = True
    max_links_per_message = 5
    safe_browsing_configured = False
    virustotal_configured = False
    urlhaus_enabled = False
    google_safe_browsing_key = ""
    virustotal_api_key = ""
    cache_ttl_seconds = 60


class _Client:
    """No-op client: all network checks are disabled in tests."""


def test_parse_and_registrable_domain():
    p = parse_url("www.example.co.uk/login?email=a@b.com")
    assert p.valid
    assert p.scheme == "https"
    assert p.host_ascii == "www.example.co.uk"
    assert p.registrable_domain == "example.co.uk"
    assert p.suffix == "co.uk"
    assert p.subdomain == "www"
    assert split_registrable("a.b.example.com") == ("example.com", "com", "a.b")


def test_dangerous_scheme_is_rejected():
    p = parse_url("javascript:alert(1)")
    assert not p.valid
    ids = {i.id for i in analyze_url(p)}
    assert "url.invalid" in ids


def test_ip_literal_and_credentials_detected():
    p = parse_url("http://user:pass@192.168.1.10:8080/admin")
    assert p.is_ip
    ids = {i.id for i in analyze_url(p)}
    assert {"url.ip_literal", "url.credentials_in_authority", "url.no_tls"} <= ids


def test_brand_impersonation_detected():
    p = parse_url("https://paypal-secure.login-verification.top/verify?email=test@example.com")
    ids = {i.id for i in analyze_url(p)}
    assert "url.brand_impersonation" in ids
    assert "url.credential_query_params" in ids


def test_url_shortener_detected():
    p = parse_url("https://bit.ly/3abcXYZ")
    assert p.is_shortener
    assert "url.shortener" in {i.id for i in analyze_url(p)}


def test_extract_links_and_deobfuscation():
    text = "Visit hxxps://paypa1-example[.]top/verify or www.example.com now"
    urls = extract_urls(text)
    assert any("paypa1-example.top" in u for u in urls)
    assert any("www.example.com" in u for u in urls)


def test_message_scam_patterns():
    text = (
        "DEAR USER: You have won a cash prize! Wire transfer processing fee "
        "and send your bank account number and password. Act now, urgent!"
    )
    ids = {i.id for i in analyze_message(text, [])}
    assert {"msg.too_good_to_be_true", "msg.financial_request", "msg.credential_request", "msg.urgency"} <= ids


def test_message_preview_redacts_personal_data():
    preview = message_preview("Contact john.doe@example.com or +1 415 555 0137 now")
    assert "john.doe@example.com" not in preview
    assert "[email]" in preview
    assert "[number]" in preview


def test_ssrf_blocked_targets():
    for url in [
        "http://127.0.0.1:80/",
        "http://localhost/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "file:///etc/passwd",
        "http://user:pass@example.com/",
        "http://example.com:8080/",
    ]:
        error, _ = validate_target(url)
        assert error, f"{url} should be blocked"


def test_url_scan_report_shape():
    report = asyncio.run(scan_url("https://paypal-secure.login-verification.top/verify", _Client(), _Settings()))
    for key in (
        "id", "classification", "risk_score", "confidence", "indicators", "target",
        "threat_intel", "network", "recommendations", "explanation", "checks_performed",
        "checks_unavailable", "disclaimer", "created_at",
    ):
        assert key in report
    assert report["classification"] in {"Safe", "Suspicious", "Malicious", "Unknown"}
    assert 0 <= report["risk_score"] <= 100
    assert report["indicators"]


def test_message_scan_extracts_and_analyses_links():
    report = asyncio.run(scan_message(
        "Urgent: verify your account password at https://bit.ly/suspicious-login",
        _Client(),
        _Settings(),
    ))
    assert report["scan_type"] == "message"
    assert report["message"]["extracted_urls"]
    assert report["message"]["link_findings"]
    assert any(i["id"].startswith("msg.") for i in report["indicators"])


def test_clean_message_does_not_claim_absolute_safety():
    report = asyncio.run(scan_message("Meeting moved to 3pm. See you there!", _Client(), _Settings()))
    assert "not a guarantee" in report["disclaimer"].lower()


def test_blocked_inspection_is_unknown_not_safe():
    class NetworkSettings(_Settings):
        enable_network_checks = True

    report = asyncio.run(scan_url("http://127.0.0.1/admin", _Client(), NetworkSettings()))
    assert report["network"]["status"] == "blocked"
    assert report["classification"] == "Unknown"
    assert report["confidence"] == "low"


def test_typosquatting_and_homoglyph_detection():
    p = parse_url("https://paypa1-support.com/account/login")
    ids = {i.id for i in analyze_url(p)}
    assert "url.typosquatting" in ids


def test_email_header_forensics_detects_spoofing():
    raw_email = (
        'From: "PayPal Security" <alerts@random-mailer.top>\n'
        'Reply-To: collect@scam-inbox.xyz\n'
        'Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\n'
        'Subject: Verify your account\n\n'
        'Please confirm your password.'
    )
    report = asyncio.run(scan_message(raw_email, _Client(), _Settings()))
    ids = {i["id"] for i in report["indicators"]}
    assert "msg.email_auth_fail" in ids
    assert "msg.reply_to_mismatch" in ids
    assert "msg.display_name_spoof" in ids
    headers = report["message"]["email_headers"]
    assert headers["detected"] is True
    assert headers["spf"] == "fail"
    assert headers["dkim"] == "fail"
    assert headers["dmarc"] == "fail"


def test_word_boundary_prevents_false_positives():
    ids = {i.id for i in analyze_message("I bought a new laptop and appreciated your courtesy.", [])}
    assert "msg.credential_request" not in ids
    assert "msg.threat" not in ids


def test_message_highlights_and_rdap_tls_indicators():
    from app.detection.engine import _network_indicators
    from app.detection.models import NetworkResult

    report = asyncio.run(scan_message(
        "Urgent: confirm your password at https://paypa1-support.com/login",
        _Client(),
        _Settings(),
    ))
    highlights = report["message"]["highlights"]
    assert len(highlights) >= 3
    assert any(h["category"] == "credential" for h in highlights)
    assert any(h["category"] == "link" for h in highlights)

    net = NetworkResult(
        status="ok",
        initial_url="https://fresh-phish.top",
        final_url="https://fresh-phish.top",
        final_scheme="https",
        tls_info={"valid": False, "error": "self-signed certificate"},
        rdap_info={"domain": "fresh-phish.top", "age_days": 4, "registrar": "TestReg"},
    )
    net_ids = {i.id for i in _network_indicators(net, "fresh-phish.top")}
    assert "network.tls_cert_invalid" in net_ids
    assert "network.newly_registered_domain" in net_ids

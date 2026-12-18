"""Tests for Inbox Shield POST /v1/scan endpoint."""
import pytest
from fastapi.testclient import TestClient

import agent
import main


@pytest.fixture
def scan_client(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "AUDIT_FILE", tmp_path / "audit.jsonl")
    monkeypatch.setenv("INBOX_SHIELD_API_KEY", "test-secret-key")
    monkeypatch.setenv("INBOX_SHIELD_RATE_LIMIT", "20")
    monkeypatch.setenv("INBOX_SHIELD_RATE_WINDOW_SEC", "60")
    main._RATE_BUCKETS.clear()
    return TestClient(main.app)


def test_scan_requires_valid_api_key(scan_client):
    payload = {
        "id": "m1",
        "source": "sms",
        "app": "Messages",
        "sender": "Priya",
        "title": "",
        "body": "See you at 10am",
        "urls": [],
        "timestamp": 1700000000,
    }
    assert scan_client.post("/v1/scan", json=payload).status_code == 401
    assert scan_client.post("/v1/scan", json=payload, headers={"X-API-Key": "wrong"}).status_code == 401


def test_scan_safe_and_no_body_in_audit_log(scan_client, tmp_path):
    secret_body = "CONFIDENTIAL_BODY_SHOULD_NOT_BE_LOGGED"
    payload = {
        "id": "m2",
        "source": "email",
        "app": "Gmail",
        "sender": "colleague@hospital.test",
        "title": "Schedule",
        "body": secret_body,
        "urls": [],
        "timestamp": 1700000000,
    }
    res = scan_client.post("/v1/scan", json=payload, headers={"X-API-Key": "test-secret-key"})
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "SAFE"
    assert data["score"] == 0

    audit_text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert secret_body not in audit_text
    assert "colleague@hospital.test" not in audit_text


def test_scan_suspicious_otp_and_blocked_phishing(scan_client):
    otp_res = scan_client.post(
        "/v1/scan",
        headers={"X-API-Key": "test-secret-key"},
        json={
            "id": "m3",
            "source": "sms",
            "app": "Messages",
            "sender": "+919876543210",
            "title": "OTP",
            "body": "481920 is your one-time password (OTP).",
            "urls": [],
            "timestamp": 1700000000,
        },
    )
    assert otp_res.status_code == 200
    assert otp_res.json()["verdict"] == "SUSPICIOUS"
    assert "GUARD_OTP_DETECTED" in otp_res.json()["matched_rules"]

    phish_res = scan_client.post(
        "/v1/scan",
        headers={"X-API-Key": "test-secret-key"},
        json={
            "id": "m4",
            "source": "notification",
            "app": "WhatsApp",
            "sender": "Support",
            "title": "KYC Alert",
            "body": "Your account is suspended. Verify immediately at https://bit.ly/3xFake",
            "urls": ["https://bit.ly/3xFake"],
            "timestamp": 1700000000,
        },
    )
    assert phish_res.status_code == 200
    assert phish_res.json()["verdict"] == "BLOCKED"
    assert phish_res.json()["score"] >= 70


def test_scan_rejects_oversized_payload(scan_client):
    res = scan_client.post(
        "/v1/scan",
        headers={"X-API-Key": "test-secret-key"},
        json={
            "id": "m5",
            "source": "sms",
            "app": "Messages",
            "sender": "S",
            "title": "",
            "body": "A" * 70_000,
            "urls": [],
            "timestamp": 1700000000,
        },
    )
    assert res.status_code == 413


def test_scan_rate_limit(scan_client, monkeypatch):
    monkeypatch.setenv("INBOX_SHIELD_RATE_LIMIT", "2")
    payload = {
        "id": "m6",
        "source": "sms",
        "app": "Messages",
        "sender": "S",
        "title": "",
        "body": "Hello",
        "urls": [],
        "timestamp": 1700000000,
    }
    headers = {"X-API-Key": "test-secret-key"}
    assert scan_client.post("/v1/scan", json=payload, headers=headers).status_code == 200
    assert scan_client.post("/v1/scan", json=payload, headers=headers).status_code == 200
    assert scan_client.post("/v1/scan", json=payload, headers=headers).status_code == 429


def test_app_update_endpoints_and_download_page(scan_client, monkeypatch, tmp_path):
    import json
    rel_dir = tmp_path / "releases"
    rel_dir.mkdir()
    monkeypatch.setattr(main, "RELEASES_DIR", rel_dir)
    monkeypatch.setattr(main, "LATEST_META_FILE", rel_dir / "latest.json")
    monkeypatch.setattr(main, "LATEST_APK_FILE", rel_dir / "inbox-shield.apk")

    assert scan_client.get("/v1/app/latest").status_code == 404
    assert "APK not published yet" in scan_client.get("/download").text
    assert "APK not published yet" in scan_client.get("/").text

    (rel_dir / "inbox-shield.apk").write_bytes(b"PK\x03\x04fake-apk")
    (rel_dir / "latest.json").write_text(
        json.dumps({"version_code": 2, "version_name": "0.2.0", "release_notes": "Bug fixes"}),
        encoding="utf-8",
    )

    latest = scan_client.get("/v1/app/latest")
    assert latest.status_code == 200
    assert latest.json()["version_code"] == 2
    assert latest.json()["version_name"] == "0.2.0"

    page = scan_client.get("/download")
    assert page.status_code == 200
    assert "0.2.0" in page.text
    assert "/v1/app/apk" in page.text

    apk = scan_client.get("/v1/app/apk")
    assert apk.status_code == 200
    assert apk.content.startswith(b"PK")


def test_ssrf_blocks_private_ip_and_dns_rebinding(monkeypatch):
    import asyncio
    import socket
    import threat_intel

    assert threat_intel.resolve_and_pin_ip("http://127.0.0.1/admin") is None
    assert threat_intel.resolve_and_pin_ip("http://169.254.169.254/latest/meta-data/") is None
    assert threat_intel.resolve_and_pin_ip("https://example.com:8080/test") is None

    # DNS rebinding simulation: getaddrinfo returns private IP -> rejected before any socket connect
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=None: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))],
    )
    assert threat_intel.resolve_and_pin_ip("https://rebind.attacker.test/") is None

    # Redirect into private IP during unshorten -> aborted with ok=False
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=None: (
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            if "internal" in host
            else [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        ),
    )

    class _FakeResp:
        status_code = 302
        headers = {"location": "http://internal.local/secret"}

    class _FakeClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        def build_request(self, method, url, **kwargs):
            return (method, url)

        async def send(self, req):
            return _FakeResp()

    monkeypatch.setattr(threat_intel.httpx, "AsyncClient", _FakeClient)
    resolved, ok = asyncio.run(threat_intel.safe_unshorten_async("https://bit.ly/demo"))
    assert ok is False


def test_check_url_endpoint_verdicts_and_degraded(scan_client, monkeypatch):
    import threat_intel

    headers = {"X-API-Key": "test-secret-key"}
    # Reject non-http schemes and oversized URLs
    assert scan_client.post("/v1/check-url", headers=headers, json={"url": "javascript:alert(1)"}).status_code == 422
    assert scan_client.post("/v1/check-url", headers=headers, json={"url": "https://a.com/" + "a" * 2100}).status_code == 422

    # Heuristics-only typosquat -> SUSPICIOUS, degraded=True when no API keys are set
    monkeypatch.delenv("SAFE_BROWSING_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_WEB_RISK_API_KEY", raising=False)
    res = scan_client.post("/v1/check-url", headers=headers, json={"url": "https://hdfcbnak.com/kyc?token=secret#frag"})
    assert res.status_code == 200
    body = res.json()
    assert body["verdict"] == "SUSPICIOUS"
    assert body["degraded"] is True
    assert "BRAND_LOOKALIKE_DOMAIN" in body["matched_rules"]

    # Web Risk hit -> BLOCKED
    async def _fake_parallel(url):
        return {
            "hits": ["WEB_RISK_HIT"],
            "resolved_url": url,
            "shortener_unresolved": False,
            "checked_sources": ["google_web_risk"],
            "degraded": False,
        }

    monkeypatch.setattr(threat_intel, "check_url_parallel", _fake_parallel)
    blk = scan_client.post("/v1/check-url", headers=headers, json={"url": "https://evil.example/phish"})
    assert blk.status_code == 200
    assert blk.json()["verdict"] == "BLOCKED"
    assert blk.json()["degraded"] is False

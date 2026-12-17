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
            "sender": "AD-ICICIB",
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

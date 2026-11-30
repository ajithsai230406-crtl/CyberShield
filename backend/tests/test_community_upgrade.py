"""Tests for community upgrade endpoints: check, dispute, and threat-updates."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app, community_repo
from app.auth import get_current_user, get_current_user_optional, AuthenticatedUser

client = TestClient(app)
MOCK_USER = AuthenticatedUser(uid="test-upgrade-user-999", email="upgrade@cybershield.org")


def _override_auth():
    app.dependency_overrides[get_current_user] = lambda: MOCK_USER
    app.dependency_overrides[get_current_user_optional] = lambda: MOCK_USER


def _clear_auth():
    app.dependency_overrides.pop(get_current_user, None)
    app.dependency_overrides.pop(get_current_user_optional, None)


class TestCheckPhoneEndpoint:
    def setup_method(self):
        _override_auth()

    def teardown_method(self):
        _clear_auth()

    def test_check_valid_phone_unreported(self):
        resp = client.get("/api/v1/community/check/+919876543210")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_reports"] == 0
        assert data["suspicion_score"] == 0
        assert data["category"] == "phone"

    def test_check_valid_phone_alias_route(self):
        resp = client.get("/api/community/check/+919876543210")
        assert resp.status_code == 200
        data = resp.json()
        assert data["category"] == "phone"

    def test_check_invalid_phone_too_short(self):
        resp = client.get("/api/v1/community/check/123")
        assert resp.status_code == 400
        assert "between 7 and 15 digits" in resp.json()["detail"]

    def test_check_reported_phone(self):
        community_repo.submit_report(
            category="phone",
            raw_target="+917000000001",
            title="Spam robocall",
            description="Automated IRS robocall scam",
            tags=["spam_call"],
            user_uid="reporter-upgrade-test-01",
        )
        resp = client.get("/api/v1/community/check/+917000000001")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_reports"] >= 1
        assert data["suspicion_score"] > 0


class TestDisputeEndpoint:
    def setup_method(self):
        community_repo.clear_all()
        _override_auth()

    def teardown_method(self):
        _clear_auth()

    def test_dispute_happy_path(self):
        created = community_repo.submit_report(
            category="phone",
            raw_target="+918888888888",
            title="Test report for dispute",
            description="Test description",
            tags=["spam_call"],
            user_uid="reporter-for-dispute",
        )
        report_id = created["id"]
        resp = client.post(
            "/api/v1/community/dispute",
            json={"report_id": report_id, "reason": "This is a legitimate business line."},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["report_id"] == report_id
        assert "id" in data

    def test_dispute_duplicate_returns_409(self):
        created = community_repo.submit_report(
            category="phone",
            raw_target="+918777777777",
            title="Duplicate dispute test",
            description="Test",
            tags=[],
            user_uid="reporter-for-dupe",
        )
        report_id = created["id"]
        resp1 = client.post(
            "/api/v1/community/dispute",
            json={"report_id": report_id, "reason": "First dispute"},
        )
        assert resp1.status_code == 201

        resp2 = client.post(
            "/api/v1/community/dispute",
            json={"report_id": report_id, "reason": "Second dispute from same user"},
        )
        assert resp2.status_code == 409
        assert "already disputed" in resp2.json()["detail"].lower()


class TestThreatUpdatesEndpoint:
    def setup_method(self):
        community_repo.clear_all()
        _override_auth()

    def teardown_method(self):
        _clear_auth()

    def test_threat_updates_empty(self):
        resp = client.get("/api/v1/community/threat-updates")
        assert resp.status_code == 200
        data = resp.json()
        assert data["count"] == 0
        assert isinstance(data["updates"], list)

    def test_threat_updates_with_verified_threat(self):
        created = community_repo.submit_report(
            category="phone",
            raw_target="+917111111111",
            title="Verified threat sync test",
            description="Malicious bank scam line",
            tags=["spam_call", "fake_kyc"],
            user_uid="verifier-user-01",
        )
        community_repo.verify_report(created["id"], is_threat=True)

        resp = client.get("/api/v1/community/threat-updates")
        assert resp.status_code == 200
        data = resp.json()
        assert data["count"] >= 1
        ids = [u["id"] for u in data["updates"]]
        assert created["id"] in ids

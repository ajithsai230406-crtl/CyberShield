"""Regression tests verifying Call Spam Detection, Automatic SMS Detection, and Real APK Analyzer accuracy."""

from __future__ import annotations

import base64
import os
import zipfile
from fastapi.testclient import TestClient
import pytest

from app.auth import AuthenticatedUser, get_current_user
from app.main import app, communication_repo, community_repo
from app.services.apk_detector import APKSecurityAnalyzer
from app.services.axml_parser import extract_permissions_dual_encoding, parse_axml_manifest
from app.services.permission_detector import PermissionAnalyzer
from app.services.sms_detector import SMSThreatDetector

client = TestClient(app)


def _set_user(uid: str = "acc-test-user-01"):
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid=uid, email="acc@cybershield.dev", email_verified=True
    )


@pytest.fixture(autouse=True)
def cleanup():
    _set_user()
    communication_repo.delete_records("acc-test-user-01")
    yield
    communication_repo.delete_records("acc-test-user-01")
    app.dependency_overrides.clear()


class TestCallSpamDetectionAccuracy:
    def test_jio_spam_alert_never_marked_safe_or_known_contact(self):
        """Carrier CNAP labels like 'Spam Alert From Jio' must override stale is_known_contact and score High/Critical."""
        resp = client.post(
            "/api/v1/communications/ingest",
            json={
                "communication_type": "call",
                "source_app": "Phone Call",
                "sender_identifier": "+918886196201",
                "caller_name": "(🚫 Spam Alert From Jio) AMAZE TELECALLING",
                "is_known_contact": True,
                "call_status": "rejected",
                "external_id": "call_jio_spam_1",
            },
        )
        assert resp.status_code == 200
        d = resp.json()
        assert d["risk_score"] >= 80
        assert d["classification"] in ("High Risk", "Critical")
        assert d["is_known_contact"] is False
        assert "carrier_spam_alert" in d["threat_categories"]

    def test_cloud_telephony_unknown_spam_flagged_suspicious(self):
        resp = client.post(
            "/api/v1/communications/ingest",
            json={
                "communication_type": "call",
                "source_app": "Phone Call",
                "sender_identifier": "+918068849620",
                "is_known_contact": False,
                "call_status": "rejected",
                "external_id": "call_cloud_1",
            },
        )
        assert resp.status_code == 200
        d = resp.json()
        assert d["risk_score"] >= 45
        assert d["classification"] in ("Suspicious", "High Risk", "Critical")

    def test_normal_known_contact_remains_safe(self):
        resp = client.post(
            "/api/v1/communications/ingest",
            json={
                "communication_type": "call",
                "source_app": "Phone Call",
                "sender_identifier": "+918639359117",
                "caller_name": "Rohith Mcet",
                "is_known_contact": True,
                "call_status": "missed",
                "external_id": "call_normal_1",
            },
        )
        assert resp.status_code == 200
        d = resp.json()
        assert d["risk_score"] == 0
        assert d["classification"] == "Safe"
        assert d["is_known_contact"] is True

    def test_community_phone_variant_matching(self):
        """Reporting 10-digit Indian number matches +91 E.164 incoming call check."""
        community_repo.submit_report(
            category="phone",
            raw_target="8037071470",
            title="Telemarketing Fraud",
            description="Automated loan spam caller",
            tags=["spam_call"],
            user_uid="variant-reporter-01",
        )
        rep = community_repo.get_reputation("phone", "+918037071470")
        assert rep["total_reports"] >= 1
        assert rep["suspicion_score"] > 0

    def test_stale_unanalyzed_record_upgrades_on_resync(self):
        """Existing unanalyzed call record upgrades cleanly when re-ingested."""
        record, _ = communication_repo.upsert_record(
            user_id="acc-test-user-01",
            communication_type="call",
            source_app="Phone Call",
            sender_identifier="+918037071470",
            caller_name="🚫 Spam Alert From Jio",
            message_preview="Incoming call",
            timestamp=None,
            risk_score=0,
            classification="Unavailable",
            threat_categories=[],
            findings=[],
            explanation="Offline",
            recommended_action="Sync",
            analysis_status="unanalyzed",
            is_known_contact=True,
            external_id="call_stale_upgrade_1",
        )
        assert record["risk_score"] == 0

        resp = client.post(
            "/api/v1/communications/ingest",
            json={
                "communication_type": "call",
                "source_app": "Phone Call",
                "sender_identifier": "+918037071470",
                "caller_name": "🚫 Spam Alert From Jio",
                "is_known_contact": True,
                "call_status": "rejected",
                "external_id": "call_stale_upgrade_1",
            },
        )
        assert resp.status_code == 200
        upgraded = resp.json()
        assert upgraded["risk_score"] >= 80
        assert upgraded["analysis_status"] == "analyzed"
        assert upgraded["is_known_contact"] is False


class TestSmsDetectionAccuracy:
    def setup_method(self):
        self.detector = SMSThreatDetector()

    def test_electricity_disconnection_and_schemeless_shortener(self):
        res = self.detector.analyze(
            "Dear consumer, your electricity power will be disconnected tonight at 9:30 PM because bill not updated. Update immediately at bit.ly/power-kyc"
        )
        assert res.classification in ("Suspicious", "Malicious")
        assert res.risk_score >= 60
        assert len(res.embedded_urls) >= 1

    def test_sim_block_and_reward_points_scams(self):
        res = self.detector.analyze(
            "Your SIM card will be blocked today! Your reward points expiring tonight. Redeem points now at tinyurl.com/sim-upd"
        )
        assert res.classification == "Malicious"
        assert res.risk_score >= 70

    def test_temporarily_suspended_unusual_activity_phishing_sms(self):
        res = self.detector.analyze(
            "URGENT: Your bank account has been temporarily suspended due to unusual activity. Verify your identity within 12 hours or your access will be permanently locked: [example-link]"
        )
        assert res.classification == "Malicious"
        assert res.risk_score >= 70

    def test_automatic_safe_and_risky_call_sms_stored_in_audit_history(self):
        # 1. Safe incoming call
        call_resp = client.post(
            "/api/v1/calls/screen",
            json={"phone_number": "+919876500112", "caller_name": "Alex"},
        )
        assert call_resp.status_code == 200
        assert call_resp.json()["classification"] == "Safe"

        # 2. Safe incoming Google Messages SMS/RCS
        safe_sms_resp = client.post(
            "/api/v1/notifications/analyze",
            json={
                "package_name": "com.google.android.apps.messaging",
                "title": "Alex",
                "text": "Hey, lunch at 1pm today?",
            },
        )
        assert safe_sms_resp.status_code == 200
        assert safe_sms_resp.json()["classification"] == "Safe"

        # 3. Risky incoming Google Messages RCS phishing
        risky_sms_resp = client.post(
            "/api/v1/notifications/analyze",
            json={
                "package_name": "com.google.android.apps.messaging",
                "title": "Rohith Mcet",
                "text": "URGENT: Your bank account has been temporarily suspended due to unusual activity. Verify your identity within 12 hours or your access will be permanently locked: [example-link]",
            },
        )
        assert risky_sms_resp.status_code == 200
        assert risky_sms_resp.json()["risk_score"] >= 70
        assert risky_sms_resp.json()["classification"] in ("Critical", "High Risk")

        hist_calls = client.get("/api/v1/history?scan_type=CALL&limit=20").json()
        assert any("+919876500112" in s["target"] and s["classification"] == "Safe" for s in hist_calls["scans"])

        hist_sms = client.get("/api/v1/history?scan_type=SMS&limit=20").json()
        assert any("Alex" in s["target"] and s["classification"] == "Safe" for s in hist_sms["scans"])
        assert any("Rohith Mcet" in s["target"] and s["risk_score"] >= 70 for s in hist_sms["scans"])


class TestRealApkBinaryAnalyzer:
    def test_utf16le_permission_extraction(self):
        u16_payload = (
            "android.permission.READ_SMS".encode("utf-16le")
            + b"\x00\x00"
            + "android.permission.BIND_ACCESSIBILITY_SERVICE".encode("utf-16le")
            + b"\x00\x00"
        )
        perms = extract_permissions_dual_encoding(u16_payload)
        assert "android.permission.READ_SMS" in perms
        assert "android.permission.BIND_ACCESSIBILITY_SERVICE" in perms

    def test_real_cybershield_release_apk_extraction_if_present(self):
        apk_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..", "CyberShield-release.apk")
        )
        if not os.path.exists(apk_path):
            pytest.skip("CyberShield-release.apk not present in root workspace")

        with open(apk_path, "rb") as f:
            apk_bytes = f.read()

        analyzer = APKSecurityAnalyzer()
        res = analyzer.analyze_bytes(apk_bytes, "CyberShield-release.apk")
        assert res.package_name == "com.example.mobile"
        assert res.min_sdk == 24
        assert res.target_sdk >= 34
        assert "android.permission.READ_SMS" in res.permissions
        assert "android.permission.READ_CALL_LOG" in res.permissions
        assert res.risk_score >= 60
        assert res.classification == "High Risk"

        # Verify lightweight manifest metadata endpoint produces accurate analysis
        with zipfile.ZipFile(apk_path) as zf:
            manifest_b64 = base64.b64encode(zf.read("AndroidManifest.xml")).decode("ascii")

        resp = client.post(
            "/api/v1/apk/analyze-metadata",
            json={
                "filename": "CyberShield-release.apk",
                "manifest_base64": manifest_b64,
                "dex_count": 1,
                "has_native_libs": True,
                "is_signed": True,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["package_name"] == "com.example.mobile"
        assert "android.permission.READ_SMS" in data["permissions"]
        assert data["risk_score"] >= 60

    def test_permission_analyzer_real_axml(self):
        apk_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..", "CyberShield-release.apk")
        )
        if not os.path.exists(apk_path):
            pytest.skip("CyberShield-release.apk not present")
        with open(apk_path, "rb") as f:
            apk_bytes = f.read()
        pa = PermissionAnalyzer()
        pres = pa.analyze_apk_bytes(apk_bytes, "CyberShield-release.apk")
        assert pres.package_name == "com.example.mobile"
        assert pres.dangerous_permissions_count >= 5

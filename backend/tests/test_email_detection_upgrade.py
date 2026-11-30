"""Comprehensive Tests for CyberShield Advanced Automatic Email Phishing Detection Upgrade.

Verifies:
- All 15 phishing categories:
  1. Phishing emails
  2. Fake bank notifications
  3. Fake KYC/PAN update requests
  4. Account suspension scams
  5. Fake payment and refund messages
  6. UPI and banking fraud
  7. OTP theft attempts
  8. Password reset scams
  9. Impersonation and spoofed sender indicators
  10. Suspicious shortened URLs
  11. Malicious redirect URLs
  12. Urgent financial demands
  13. Fake delivery and parcel notifications
  14. Lottery and prize scams
  15. Suspicious attachment references
- Sender spoofing and freemail impersonation
- Notification analysis endpoint routing for Gmail/Outlook/Yahoo
- Benign safe email preservation without false positives
"""

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.services.email_detector import EmailThreatDetector, EmailAnalysisResult

client = TestClient(app)
detector = EmailThreatDetector()


class Test15EmailThreatCategories:
    """Verify each of the 15 required email detection categories."""

    def test_category_1_phishing_email_general(self):
        result = detector.analyze(
            sender="support@secure-account-verification.xyz",
            subject="Action Required: Identity Verification",
            body="Please verify your identity immediately to keep your account active.",
        )
        assert result.risk_score >= 35
        assert "Phishing Email" in result.threat_categories or result.classification in ["Suspicious", "High Risk", "Critical"]

    def test_category_2_fake_bank_notification(self):
        result = detector.analyze(
            sender="alerts@online-sbi-portal.top",
            subject="SBI Alert: Unauthorized Transaction Detected",
            body="Your SBI NetBanking account had an unauthorized debit transaction of Rs 49,999. Verify immediately.",
        )
        assert "Fake Bank Notification" in result.threat_categories
        assert result.risk_score >= 40

    def test_category_3_fake_kyc_pan_update(self):
        result = detector.analyze(
            sender="kyc-desk@bank-update.in",
            subject="Urgent: Your PAN card update is pending",
            body="Dear customer, your Aadhaar and PAN card link has expired. Update your KYC within 24 hours to avoid account block.",
        )
        assert "Fake KYC / PAN Update" in result.threat_categories
        assert result.risk_score >= 40

    def test_category_4_account_suspension_scam(self):
        result = detector.analyze(
            sender="security@account-access.org",
            subject="Notice: Account Suspended",
            body="Your account will be suspended and services will be terminated unless you verify your password right now.",
        )
        assert any("Suspension" in cat for cat in result.threat_categories)
        assert result.risk_score >= 35

    def test_category_5_fake_payment_and_refund(self):
        result = detector.analyze(
            sender="tax-refund@income-tax-dept.com",
            subject="Income Tax Refund Approved",
            body="Your tax refund of Rs 28,450 has been approved and processed. Claim your refund credit by clicking below.",
        )
        assert "Fake Payment & Refund Lure" in result.threat_categories
        assert result.risk_score >= 20

    def test_category_6_upi_and_banking_fraud(self):
        result = detector.analyze(
            sender="cashback@rewards-online.com",
            subject="GPay Cashback Reward Received",
            body="You have won a PhonePe cashback reward! Approve collect request and enter UPI PIN to receive the cash directly.",
        )
        assert "UPI & Banking Fraud" in result.threat_categories
        assert result.risk_score >= 40

    def test_category_7_otp_theft_attempt(self):
        result = detector.analyze(
            sender="verify@quick-auth.net",
            subject="Security Code Verification",
            body="Do not share this OTP with anyone, please enter your OTP and CVV code to receive the pending settlement.",
        )
        assert "OTP Theft Attempt" in result.threat_categories or "2FA Interception" in result.threat_categories
        assert result.risk_score >= 40

    def test_category_8_password_reset_scam(self):
        result = detector.analyze(
            sender="support@microsoft-online-help.com",
            subject="Urgent: Password reset request received",
            body="A single-use code was requested for your corporate mailbox. Someone accessed your account. Reset your password immediately.",
        )
        assert "Password Reset Scam" in result.threat_categories or "Credential Reset Lure" in result.threat_categories
        assert result.risk_score >= 35

    def test_category_9_impersonation_and_spoofed_sender(self):
        result = detector.analyze(
            sender='"PayPal Support Team" <fraud-alert992@gmail.com>',
            subject="Security Notice",
            body="Please review your recent account activities.",
        )
        assert "Brand Display Name Spoofing" in result.threat_categories
        assert "Impersonation and Spoofed Sender" in result.threat_categories
        assert result.risk_score >= 30

    def test_category_10_suspicious_shortened_url(self):
        result = detector.analyze(
            sender="newsletter@promotions.org",
            subject="Special Deals",
            body="Access your exclusive discount package here: https://bit.ly/3xY90Pq",
        )
        assert "Suspicious Shortened URL" in result.threat_categories
        assert result.risk_score >= 20

    def test_category_11_malicious_redirect_url(self):
        result = detector.analyze(
            sender="billing@service.com",
            subject="Invoice Statement",
            body="Review your billing invoice: https://safe-portal.com/redirect?url=https://evil-credential-stealer.xyz/login",
        )
        assert "Malicious Redirect URL" in result.threat_categories
        assert result.risk_score >= 25

    def test_category_12_urgent_financial_demand(self):
        result = detector.analyze(
            sender="vendor-relations@supplier-portal.com",
            subject="Urgent Payment Due",
            body="Urgent payment required. Settle overdue balance today or immediate legal action will be initiated.",
        )
        assert "Urgent Financial Demand" in result.threat_categories or "Urgency Coercion" in result.threat_categories
        assert result.risk_score >= 35

    def test_category_13_fake_delivery_parcel_notification(self):
        result = detector.analyze(
            sender="tracking@indiapost-speedpost.top",
            subject="India Post: Package delivery failed",
            body="Your package could not be delivered due to unpaid customs fee. Update your address immediately.",
        )
        assert "Courier Phishing Lure" in result.threat_categories
        assert result.risk_score >= 30

    def test_category_14_lottery_and_prize_scam(self):
        result = detector.analyze(
            sender="rewards@international-jackpot.org",
            subject="Congratulations! You have won the lucky draw",
            body="You are the lucky winner of a $500,000 lottery prize. Claim your prize money right now.",
        )
        assert "Lottery & Prize Scam" in result.threat_categories or "Advance-Fee / Lottery Lure" in result.threat_categories
        assert result.risk_score >= 35

    def test_category_15_suspicious_attachment_reference(self):
        result = detector.analyze(
            sender="accounting@external-partner.com",
            subject="Overdue Invoice",
            body="Please see attached invoice remittance details in the attached invoice_doc.zip file.",
        )
        assert "Suspicious Attachment Reference" in result.threat_categories
        assert result.risk_score >= 30


class TestSenderAndURLAnalysis:
    """Detailed validation for sender spoofing and URL destinations."""

    def test_bare_ip_address_detection(self):
        result = detector.analyze(
            sender="admin@corp.com",
            subject="Login link",
            body="Click here: http://192.168.1.100/secure-login",
        )
        assert "Suspicious IP-Based URL" in result.threat_categories
        assert result.risk_score >= 30

    def test_mismatched_reply_to_address(self):
        result = detector.analyze(
            sender="support@paypal.com",
            subject="Payment Notice",
            body="Please acknowledge receipt.",
            reply_to="attacker-mailbox@external-hacker.ru",
        )
        assert "Mismatched Reply-To Address" in result.threat_categories
        assert "Impersonation and Spoofed Sender" in result.threat_categories

    def test_benign_safe_email(self):
        result = detector.analyze(
            sender="sarah.jenkins@company.com",
            subject="Weekly Project Status Update",
            body="Hi team, attached are the meeting minutes from our morning call. Let me know if you have any questions regarding next sprint milestones.",
        )
        assert result.classification == "Safe"
        assert result.risk_score < 25
        assert len(result.threat_categories) == 0


class TestNotificationAnalysisRouting:
    """Verify that Android email notifications route to email detection engine."""

    def test_gmail_notification_analysis(self):
        payload = {
            "package_name": "com.google.android.gm",
            "title": "HDFC Bank Alert: Suspicious Debit",
            "text": "Your account has an unauthorized debit of Rs 15,000. Verify KYC at http://bit.ly/hdfc-kyc-fix",
            "sub_text": "alerts@hdfc-security-desk.top",
        }
        response = client.post("/api/v1/notifications/analyze", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert data["risk_score"] >= 50
        assert data["classification"] in ["High Risk", "Critical"]
        assert "Fake Bank Notification" in data["threat_types"] or "Suspicious Shortened URL" in data["threat_types"]
        assert len(data["recommended_action"]) > 0

    def test_outlook_notification_analysis(self):
        payload = {
            "package_name": "com.microsoft.office.outlook",
            "title": "IT Service Desk: Password Expired",
            "text": "Your Microsoft Office 365 password has expired. Reset your password immediately.",
            "sub_text": "it-support@freemail-corp.xyz",
        }
        response = client.post("/api/v1/notifications/analyze", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert data["risk_score"] >= 40
        assert data["classification"] in ["Suspicious", "High Risk", "Critical"]

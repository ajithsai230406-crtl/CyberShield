// Unit and integration tests for CyberShield Email Phishing Detection Upgrade
import 'package:flutter_test/flutter_test.dart';
import 'package:cybershield/core/services/local_email_detector.dart';
import 'package:cybershield/core/services/api_service.dart';

void main() {
  group('LocalEmailDetector - 15 Phishing Categories', () {
    test('Category 1: Phishing Email (general deceptive lure)', () {
      final res = LocalEmailDetector.analyze(
        body: 'Please verify your identity immediately to prevent account closure.',
        sender: 'security@unverified-service.xyz',
        subject: 'Action Required',
      );
      expect(res.riskScore, greaterThanOrEqualTo(30));
      expect(res.threatCategories.contains('Phishing Email'), isTrue);
    });

    test('Category 2: Fake Bank Notification', () {
      final res = LocalEmailDetector.analyze(
        body: 'SBI NetBanking alert: unauthorized debit transaction of Rs 25,000 recorded.',
        sender: 'alerts@sbi-online.top',
        subject: 'SBI Alert: Transaction Warning',
      );
      expect(res.threatCategories.contains('Fake Bank Notification'), isTrue);
      expect(res.riskScore, greaterThanOrEqualTo(35));
    });

    test('Category 3: Fake KYC/PAN Update Request', () {
      final res = LocalEmailDetector.analyze(
        body: 'Your Aadhaar PAN card link has expired. Update your KYC within 24 hours to keep account active.',
        sender: 'kyc-desk@bank.in',
        subject: 'KYC Update Pending',
      );
      expect(res.threatCategories.contains('Fake KYC / PAN Update'), isTrue);
      expect(res.riskScore, greaterThanOrEqualTo(40));
    });

    test('Category 4: Account Suspension Scam', () {
      final res = LocalEmailDetector.analyze(
        body: 'Your account is suspended and services will be terminated right now.',
        sender: 'support@corp.com',
        subject: 'Account Suspended Notice',
      );
      expect(res.threatCategories.contains('Account Suspension Threat'), isTrue);
    });

    test('Category 5: Fake Payment and Refund Message', () {
      final res = LocalEmailDetector.analyze(
        body: 'Your tax refund of Rs 15,200 is approved and processed. Claim your refund credit today.',
        sender: 'refunds@tax-desk.com',
        subject: 'Tax Refund Approved',
      );
      expect(res.threatCategories.contains('Fake Payment & Refund Lure'), isTrue);
    });

    test('Category 6: UPI and Banking Fraud', () {
      final res = LocalEmailDetector.analyze(
        body: 'You won GPay cashback reward! Approve collect request and enter UPI PIN to receive money.',
        sender: 'rewards@paytm-gpay.com',
        subject: 'Cashback Reward',
      );
      expect(res.threatCategories.contains('UPI & Banking Fraud'), isTrue);
    });

    test('Category 7: OTP Theft Attempt', () {
      final res = LocalEmailDetector.analyze(
        body: 'Do not share this OTP with anyone, please forward this OTP and enter your CVV code.',
        sender: 'auth@quick-portal.com',
        subject: 'Verification Code',
      );
      expect(res.threatCategories.contains('OTP Theft Attempt'), isTrue);
    });

    test('Category 8: Password Reset Scam', () {
      final res = LocalEmailDetector.analyze(
        body: 'A single-use code was generated. Someone accessed your account. Reset your password immediately.',
        sender: 'alerts@portal.com',
        subject: 'Password Reset Request',
      );
      expect(res.threatCategories.contains('Password Reset Scam'), isTrue);
    });

    test('Category 9: Impersonation and Spoofed Sender', () {
      final res = LocalEmailDetector.analyze(
        body: 'Please review your monthly statement.',
        sender: '"PayPal Security" <fraud-alert19@gmail.com>',
        subject: 'Statement',
      );
      expect(res.threatCategories.contains('Brand Display Name Spoofing'), isTrue);
      expect(res.threatCategories.contains('Impersonation and Spoofed Sender'), isTrue);
    });

    test('Category 10: Suspicious Shortened URL', () {
      final res = LocalEmailDetector.analyze(
        body: 'Click here for the documents: https://bit.ly/3x89Yq',
        sender: 'info@news.com',
        subject: 'Docs',
      );
      expect(res.threatCategories.contains('Suspicious Shortened URL'), isTrue);
    });

    test('Category 11: Malicious Redirect URL', () {
      final res = LocalEmailDetector.analyze(
        body: 'View file: https://portal.com/login?redirect=https://evil-harvest.xyz/account',
        sender: 'billing@portal.com',
        subject: 'Invoice',
      );
      expect(res.threatCategories.contains('Malicious Redirect URL'), isTrue);
    });

    test('Category 12: Urgent Financial Demand', () {
      final res = LocalEmailDetector.analyze(
        body: 'Urgent payment required. Wire transfer funds immediately to avoid litigation.',
        sender: 'ceo@external.com',
        subject: 'Urgent Payment',
      );
      expect(res.threatCategories.contains('Urgent Financial Demand'), isTrue);
    });

    test('Category 13: Fake Delivery and Parcel Notification', () {
      final res = LocalEmailDetector.analyze(
        body: 'Your package could not be delivered due to unpaid customs fee. Update your address.',
        sender: 'tracking@delivery.com',
        subject: 'Delivery Failed',
      );
      expect(res.threatCategories.contains('Courier Phishing Lure'), isTrue);
    });

    test('Category 14: Lottery and Prize Scam', () {
      final res = LocalEmailDetector.analyze(
        body: 'Congratulations you have won the lottery jackpot! Claim your prize money right now.',
        sender: 'promo@jackpot.com',
        subject: 'Lottery Winner',
      );
      expect(res.threatCategories.contains('Lottery & Prize Scam'), isTrue);
    });

    test('Category 15: Suspicious Attachment Reference', () {
      final res = LocalEmailDetector.analyze(
        body: 'Find attached your invoice details in the attached invoice_file.zip archive.',
        sender: 'vendor@corp.com',
        subject: 'Invoice Attached',
      );
      expect(res.threatCategories.contains('Suspicious Attachment Reference'), isTrue);
    });

    test('Bare IP-based destination detection', () {
      final res = LocalEmailDetector.analyze(
        body: 'Login to your bank: http://192.168.1.50/login',
        sender: 'admin@corp.com',
        subject: 'System Login',
      );
      expect(res.threatCategories.contains('Suspicious IP-Based URL'), isTrue);
      expect(res.riskScore, greaterThanOrEqualTo(30));
    });

    test('Benign safe email verification', () {
      final res = LocalEmailDetector.analyze(
        body: 'Hi Sarah, thank you for sending over the project timeline. Let us sync on Tuesday morning.',
        sender: 'john.smith@company.com',
        subject: 'Project Timeline',
      );
      expect(res.classification, 'Safe');
      expect(res.riskScore, lessThan(30));
      expect(res.threatCategories.isEmpty, isTrue);
    });

    test('Offline fallback via ApiService.scanEmail', () async {
      // When network call fails, ApiService.scanEmail falls back to LocalEmailDetector
      final res = await ApiService.scanEmail(
        body: 'Your HDFC debit card has been blocked. Update your KYC at http://bit.ly/hdfc-kyc',
        sender: '"HDFC Bank" <security@portal.top>',
        subject: 'Urgent: Card Blocked',
      );
      expect(res.isError, isFalse);
      expect(res.riskScore, greaterThanOrEqualTo(50));
      expect(res.threatCategories.contains('Fake Bank Notification') || res.threatCategories.contains('Fake KYC / PAN Update'), isTrue);
    });
  });
}

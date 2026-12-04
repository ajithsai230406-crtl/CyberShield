import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:cybershield/core/services/community_cache_service.dart';
import 'package:cybershield/core/services/local_communication_detector.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Call Spam & Carrier CNAP Accuracy Tests', () {
    test('Carrier Spam Alert From Jio is flagged High/Critical even offline', () {
      final res = LocalCommunicationDetector.evaluateCallSync(
        phoneNumber: '+918886196201',
        callerName: '(🚫 Spam Alert From Jio) AMAZE TELECALLING',
      );
      expect(res.riskScore, greaterThanOrEqualTo(80));
      expect(res.classification, anyOf('High Risk', 'Critical'));
      expect(res.hasCarrierSpamLabel, isTrue);
    });

    test('Cloud telephony bulk dialer prefix is flagged Suspicious', () {
      final res = LocalCommunicationDetector.evaluateCallSync(
        phoneNumber: '+918068849620',
      );
      expect(res.riskScore, greaterThanOrEqualTo(45));
      expect(res.classification, 'Suspicious');
    });

    test('Normal contact remains Safe 0%', () {
      final res = LocalCommunicationDetector.evaluateCallSync(
        phoneNumber: '+918639359117',
        callerName: 'Rohith Mcet',
      );
      expect(res.riskScore, 0);
      expect(res.classification, 'Safe');
    });

    test('CommunityCacheService matches +91, 0-prefix, and 10-digit formats', () async {
      SharedPreferences.setMockInitialValues({});
      await CommunityCacheService.instance.cachePhone('8886196201', true);
      expect(await CommunityCacheService.instance.checkPhone('+918886196201'), isTrue);
      expect(await CommunityCacheService.instance.checkPhone('08886196201'), isTrue);
      expect(await CommunityCacheService.instance.checkPhone('918886196201'), isTrue);
    });
  });

  group('Local SMS Smishing Detection Tests', () {
    test('Detects electricity disconnection + shortener SMS scam', () {
      final res = LocalCommunicationDetector.analyzeSms(
        'Dear customer, your electricity power will be disconnected tonight. Update KYC at bit.ly/bill-fix',
      );
      expect(res.riskScore, greaterThanOrEqualTo(70));
      expect(res.classification, 'Malicious');
    });

    test('Detects temporarily suspended / permanently locked bank phishing SMS', () {
      final res = LocalCommunicationDetector.analyzeSms(
        'URGENT: Your bank account has been temporarily suspended due to unusual activity. Verify your identity within 12 hours or your access will be permanently locked: [example-link]',
      );
      expect(res.riskScore, greaterThanOrEqualTo(70));
      expect(res.classification, 'Malicious');
    });

    test('Normal SMS stays Safe', () {
      final res = LocalCommunicationDetector.analyzeSms(
        'Hey Alex, see you tomorrow at 10am at the office!',
      );
      expect(res.riskScore, lessThan(30));
      expect(res.classification, 'Safe');
    });
  });

  group('Local APK Metadata Offline Fallback Tests', () {
    test('Flags banking trojan permissions offline accurately', () {
      final res = LocalCommunicationDetector.analyzeApkMetadataOffline(
        filename: 'trojan.apk',
        packageName: 'com.evil.trojan',
        appName: 'Flash Update',
        versionName: '1.0',
        versionCode: '1',
        minSdk: 19,
        targetSdk: 33,
        permissions: [
          'android.permission.READ_SMS',
          'android.permission.RECEIVE_SMS',
          'android.permission.BIND_ACCESSIBILITY_SERVICE',
          'android.permission.SYSTEM_ALERT_WINDOW',
        ],
        fileCount: 120,
        dexCount: 1,
        hasNativeLibs: false,
        isSigned: false,
      );
      expect(res.riskScore, greaterThanOrEqualTo(80));
      expect(res.classification, 'High Risk');
      expect(res.comboFindings, contains('SMS + Accessibility Combo'));
    });
  });
}

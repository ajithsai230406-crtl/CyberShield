// CyberShield On-Device Call, SMS & APK Fallback Threat Engine
// Ensures accurate spam call detection, smishing detection, and APK security inspection
// even when the FastAPI backend is offline, timed out, or on cellular fallback.

import 'package:cybershield/core/models/apk_scan_result.dart';
import 'package:cybershield/core/models/communication_models.dart';
import 'package:cybershield/core/models/sms_scan_result.dart';
import 'package:cybershield/core/services/community_cache_service.dart';
import 'package:cybershield/core/services/local_email_detector.dart';

class CallHeuristicResult {
  final int riskScore;
  final String classification;
  final List<String> threatCategories;
  final List<String> findings;
  final String explanation;
  final String recommendedAction;
  final String spamReputation;
  final bool hasCarrierSpamLabel;

  const CallHeuristicResult({
    required this.riskScore,
    required this.classification,
    required this.threatCategories,
    required this.findings,
    required this.explanation,
    required this.recommendedAction,
    required this.spamReputation,
    required this.hasCarrierSpamLabel,
  });
}

class LocalCommunicationDetector {
  static const List<String> _cloudTelephonyPrefixes = [
    '80370', '80371', '80688', '80689', '80690', '80458', '80459',
    '79690', '79691', '79480', '22690', '22691', '12068',
  ];

  static const List<String> _wangiriPrefixes = [
    '234', '224', '252', '216', '371', '375', '381', '881', '882', '883', '1900', '900',
  ];

  /// Evaluate incoming call reputation locally using community cache + carrier CNAP + telecom heuristics
  static Future<CallHeuristicResult> evaluateCall({
    required String phoneNumber,
    String? callerName,
  }) async {
    final cachedThreat = await CommunityCacheService.instance.checkPhone(phoneNumber);
    return evaluateCallSync(
      phoneNumber: phoneNumber,
      callerName: callerName,
      isCachedThreat: cachedThreat == true,
    );
  }

  /// Synchronous call heuristic evaluator
  static CallHeuristicResult evaluateCallSync({
    required String phoneNumber,
    String? callerName,
    bool isCachedThreat = false,
  }) {
    int score = isCachedThreat ? 85 : 0;
    final cats = <String>[];
    final findings = <String>[];
    bool hasCarrierSpam = false;

    if (isCachedThreat) {
      cats.add('community_cached_spam');
      findings.add('Matched locally synced community spam threat database.');
    }

    // 1. Check Carrier CNAP / Call Log label (e.g., "🚫 Spam Alert From Jio", "Suspected Spam")
    if (callerName != null && callerName.trim().isNotEmpty) {
      final lowName = callerName.toLowerCase();
      final isExplicitCarrierSpam = lowName.contains('spam alert') ||
          lowName.contains('suspected spam') ||
          lowName.contains('likely spam') ||
          lowName.contains('verified spam') ||
          lowName.contains('🚫') ||
          lowName.contains('⚠️') ||
          (lowName.contains('spam') &&
              (lowName.contains('jio') ||
                  lowName.contains('airtel') ||
                  lowName.contains('vi ') ||
                  lowName.contains('alert') ||
                  lowName.contains('caller')));
      final isGenericSpamLabel = lowName.contains('spam') ||
          lowName.contains('scam') ||
          lowName.contains('fraud') ||
          lowName.contains('telemarket') ||
          lowName.contains('telecaller') ||
          lowName.contains('loan offer') ||
          lowName.contains('robocall') ||
          lowName.contains('promotional') ||
          lowName.contains('amaze te');

      if (isExplicitCarrierSpam) {
        hasCarrierSpam = true;
        if (score < 85) score = 85;
        cats.add('carrier_spam_alert');
        cats.add('suspicious_caller_label');
        findings.add("Carrier/Telecom Caller ID flagged '$callerName' as active spam.");
      } else if (isGenericSpamLabel) {
        hasCarrierSpam = true;
        if (score < 65) score = 65;
        cats.add('suspicious_caller_label');
        findings.add("Caller label '$callerName' contains known spam/telemarketing indicators.");
      }
    }

    // 2. Telecom Numbering & Prefix Heuristics
    final rawTrimmed = phoneNumber.trim();
    final digits = phoneNumber.replaceAll(RegExp(r'\D'), '');
    String national = digits;
    if (digits.startsWith('91') && digits.length >= 11) {
      national = digits.substring(2);
    } else if (digits.startsWith('0') && digits.length >= 10) {
      national = digits.substring(1);
    }

    if (national.startsWith('140') && national.length >= 9 && national.length <= 11) {
      if (score < 75) score = 75;
      cats.add('trai_140_telemarketing_spam');
      findings.add('Matches Indian TRAI 140 commercial telemarketing spam series.');
    } else if (national.startsWith('160') && national.length >= 9 && national.length <= 11) {
      final s = (national.startsWith('16000') || national.substring(0, national.length.clamp(0, 6)).contains('000')) ? 65 : 55;
      if (score < s) score = s;
      cats.add('trai_1600_commercial_spam');
      findings.add('Matches Indian TRAI 160/1600 commercial automated calling series.');
    } else if ((national.startsWith('1800') || national.startsWith('1860')) && national.length >= 10) {
      if (score < 50) score = 50;
      cats.add('toll_free_outbound_spoof_risk');
      findings.add('Toll-free prefix (1800/1860) appearing as outbound caller ID.');
    } else if (national.length == 10 && _cloudTelephonyPrefixes.any((p) => national.startsWith(p))) {
      if (score < 50) score = 50;
      cats.add('commercial_cloud_telephony_series');
      findings.add('Matches commercial cloud-telephony bulk dialer numbering series often used by telemarketers.');
    }

    if (rawTrimmed.startsWith('+') || rawTrimmed.startsWith('00')) {
      final intlDigits = rawTrimmed.startsWith('00') ? digits.substring(2) : digits;
      if (_wangiriPrefixes.any((p) => intlDigits.startsWith(p))) {
        if (score < 70) score = 70;
        cats.add('wangiri_international_premium_risk');
        findings.add('Originates from a high-risk international premium-rate or Wangiri scam prefix.');
      }
    }

    if ((digits.isNotEmpty && digits.length < 7) ||
        digits.length > 15 ||
        RegExp(r'(\d)\1{4,}').hasMatch(digits)) {
      if (score < 65) score = 65;
      cats.add('spoofed_voip_pattern');
      findings.add('Abnormal or repetitive digit pattern consistent with spoofed VoIP caller IDs.');
    }

    final clamped = score.clamp(0, 100);
    String classification;
    if (clamped <= 20) {
      classification = 'Safe';
    } else if (clamped <= 40) {
      classification = 'Low Risk';
    } else if (clamped <= 60) {
      classification = 'Suspicious';
    } else if (clamped <= 80) {
      classification = 'High Risk';
    } else {
      classification = 'Critical';
    }

    final reputation = clamped >= 70
        ? (isCachedThreat ? 'verified_spam' : 'carrier_or_heuristic_spam')
        : (clamped >= 41 ? 'reported_suspicious' : 'clean');

    final explanation = clamped >= 41
        ? 'Caller $phoneNumber flagged ($clamped% risk): ${findings.join(' ')} Note: Caller reputation only — call audio is never analyzed.'
        : 'No spam reputation or telecom risk signals found for $phoneNumber. Note: Caller reputation only — call audio is never analyzed.';

    final recommendedAction = clamped >= 61
        ? 'Silence or reject call. Do not share OTPs or financial credentials.'
        : (clamped >= 41
            ? 'Exercise caution if answering. Verify caller identity independently.'
            : 'Allow normally.');

    return CallHeuristicResult(
      riskScore: clamped,
      classification: classification,
      threatCategories: cats.toSet().toList(),
      findings: findings,
      explanation: explanation,
      recommendedAction: recommendedAction,
      spamReputation: reputation,
      hasCarrierSpamLabel: hasCarrierSpam,
    );
  }

  /// On-device SMS & Smishing Threat Analyzer mirroring backend SMSThreatDetector
  static SmsScanResult analyzeSms(String rawMessage) {
    final text = rawMessage.trim();
    if (text.isEmpty) {
      return SmsScanResult.error('SMS message cannot be empty.');
    }

    int score = 0;
    final categories = <String>{};
    final indicators = <String>[];
    final explanations = <SmsFindingDetail>[];
    bool isSevere = false;

    final rules = <_SmsRule>[
      _SmsRule(
        RegExp(r'\b(within\s+\d+\s*(?:hours?|hrs?|mins?|minutes?)|immediately|urgent(?:ly)?|act\s+now|action\s+required|right\s+now)\b', caseSensitive: false),
        'urgency_and_coercion',
        'Urgency & Psychological Coercion',
        'Urgent deadline or time-pressure coercion language detected',
        20,
        'Medium',
        'Scammers impose artificial deadlines to prevent victims from verifying claims.',
      ),
      _SmsRule(
        RegExp(r'\b((?:access|account)\s+will\s+be\s+(?:permanently\s+)?(?:blocked|suspended|closed|terminated|deactivated|locked)|(?:temporarily|permanently)\s+(?:locked|suspended|blocked|closed)|last\s+warning|final\s+notice|permanent\s+closure)\b', caseSensitive: false),
        'urgency_and_coercion',
        'Account Suspension Threat',
        'Severe penalty and account suspension ultimatum detected',
        25,
        'High',
        'Threats of imminent suspension or closure are classic social engineering scare tactics.',
      ),
      _SmsRule(
        RegExp(r'\b((?:kyc|pan|aadhaar)\s+(?:pending|expired|verification|update|incomplete|suspended)|(?:pending|update|incomplete)\s+(?:your\s+)?(?:kyc|pan|aadhaar)|pan\s+card\s+(?:[a-z]+\s+)?(?:blocked|linked|unlinked))\b', caseSensitive: false),
        'fake_bank_kyc_alert',
        'Fake Bank / KYC Alert',
        'Unsolicited KYC or identity verification alert detected',
        35,
        'High',
        'Fraudsters impersonate banks demanding urgent KYC/PAN updates to harvest credentials.',
        severe: true,
      ),
      _SmsRule(
        RegExp(r'\b(bank\s+account\s+(?:[a-z]+\s+){0,4}(?:blocked|suspended|frozen|debited|locked)|(?:bank\s+)?account\s+(?:has\s+been\s+|is\s+)(?:temporarily\s+|permanently\s+)?(?:blocked|suspended|frozen|locked)|verify\s+(?:your\s+)?(?:identity|account|details|credentials)|(?:unusual|suspicious)\s+activity|debit\s+card\s+(?:[a-z]+\s+){0,3}(?:blocked|expired|restricted)|credit\s+card\s+(?:[a-z]+\s+){0,3}(?:blocked|suspended|limit)|unauthorized\s+(?:transaction|access|charge|withdrawal|login)|reward\s+points?\s+(?:expir(?:ing|e)|redeem))\b', caseSensitive: false),
        'fake_bank_kyc_alert',
        'Fabricated Banking / Reward Alert',
        'Fabricated banking alert, account suspension, or unauthorized access warning detected',
        30,
        'High',
        'Fake card block, account suspension, or unauthorized debit alerts lure users into phishing portals.',
        severe: true,
      ),
      _SmsRule(
        RegExp(r'\b(electricity\s+(?:power|supply|connection|bill)\s+(?:will\s+be\s+)?(?:disconnected|cut|not\s+updated)|sim\s+(?:card\s+)?(?:will\s+be\s+)?(?:blocked|deactivated|suspended)|e-?challan|traffic\s+challan|fastag\s+(?:blocked|kyc|suspended)|pm\s+kisan|epfo\s+(?:kyc|claim))\b', caseSensitive: false),
        'fake_bank_kyc_alert',
        'Utility / Telecom / Gov Scam',
        'Utility disconnection, SIM block, Fastag, or e-Challan scam lure detected',
        35,
        'High',
        'Fake power disconnection, SIM block, or traffic challan SMS urges immediate payment or callback.',
        severe: true,
      ),
      _SmsRule(
        RegExp(r'\b((?:share|send|provide|forward|enter)\s+(?:your\s+)?(?:otp|one\s+time\s+password|pin|password|cvv)|otp\s+to\s+(?:cancel|reverse|stop|refund|claim)|upi\s+(?:pin|collect|mandate))\b', caseSensitive: false),
        'credential_harvesting',
        'Credential / OTP Harvesting',
        'Explicit solicitation for OTP, PIN, password, CVV, or UPI collect approval detected',
        45,
        'High',
        'Legitimate institutions never ask you to share OTPs, PINs, or approve UPI collect requests to receive funds.',
        severe: true,
      ),
      _SmsRule(
        RegExp(r'\b(congratulations!?(?:\s+you\s+(?:have\s+)?won)?|lottery\s+winner|claim\s+(?:your\s+)?(?:prize|reward|cash|voucher|jackpot)|pre-?approved\s+loan|instant\s+(?:personal\s+)?loan|rummy|teen\s+patti|bonus\s+cash|work\s+from\s+home|part-?time\s+job)\b', caseSensitive: false),
        'prize_lottery_scam',
        'Lottery / Loan / Job Spam',
        'Unsolicited lottery, loan, betting, or job scam lure detected',
        35,
        'High',
        'Unsolicited monetary rewards, betting bonuses, and instant loan links commonly lead to advance-fee or malware fraud.',
        severe: true,
      ),
      _SmsRule(
        RegExp(r'\b(fedex|usps|ups|dhl|india\s+post|bluedart|delhivery|dtdc|ekart|royal\s+mail)\b(?=.*?\b(?:delivery\s+failed|package\s+(?:detained|on\s+hold|pending)|update\s+(?:address|delivery)|customs\s+duty|incomplete\s+address)\b)', caseSensitive: false),
        'entity_impersonation',
        'Courier Impersonation',
        'Postal / package courier delivery failure impersonation detected',
        30,
        'High',
        'Fake delivery notifications ask for small fee payments or address confirmation via phishing links.',
      ),
    ];

    for (final rule in rules) {
      if (rule.regex.hasMatch(text)) {
        score += rule.weight;
        categories.add(rule.category);
        indicators.add(rule.indicator);
        if (rule.severe) isSevere = true;
        explanations.add(
          SmsFindingDetail(
            indicator: rule.indicator,
            title: rule.title,
            riskLevel: rule.riskLevel,
            explanation: rule.explanation,
          ),
        );
      }
    }

    // Embedded URL Extraction & Scoring
    final urlRegex = RegExp(
      r'https?://[^\s]+|(?:www\.)?[a-zA-Z0-9.\-]+\.(?:ly|gd|gy|me|co|top|xyz|tk|ml|ga|cf|gq|ru|pw|cc|vip|click|work|in|com|org|net)(?:/[^\s]*)?',
      caseSensitive: false,
    );
    final urls = <String>[];
    for (final m in urlRegex.allMatches(text)) {
      final candidate = (m.group(0) ?? '').replaceAll(RegExp(r"[.,;:)'\x22]+$"), '');
      if (candidate.contains('.') && candidate.length > 4 && !candidate.contains('@') && !urls.contains(candidate)) {
        urls.add(candidate);
      }
    }

    final shortenersOrRiskyTlds = [
      '192.168.', '10.', '.xyz', '.top', '.ru', '.tk', '.ml', '.ga', '.cf', '.gq',
      'bit.ly', 'tinyurl.', 'cutt.ly', 'rb.gy', 'is.gd', 'shorturl.', 't.co/', 't.me/', 'wa.me/',
    ];

    for (final u in urls) {
      categories.add('embedded_url');
      final lu = u.toLowerCase();
      if (RegExp(r'^https?://(?:\d{1,3}\.){3}\d{1,3}').hasMatch(lu)) {
        score += 40;
        isSevere = true;
        indicators.add('High-risk bare IPv4 URL detected in SMS: $u');
      } else if (shortenersOrRiskyTlds.any((t) => lu.contains(t))) {
        score += 30;
        indicators.add('Suspicious shortened or high-risk TLD URL detected in SMS: $u');
      } else {
        score += 5;
      }
    }

    if ((categories.contains('urgency_and_coercion') || categories.contains('fake_bank_kyc_alert')) &&
        categories.contains('embedded_url')) {
      score += 20;
      isSevere = true;
    }

    int finalScore = score.clamp(0, 100);
    String classification;
    if (isSevere || finalScore >= 70) {
      classification = 'Malicious';
      if (finalScore < 70) finalScore = 70;
    } else if (finalScore >= 30 || indicators.isNotEmpty) {
      classification = 'Suspicious';
      if (finalScore < 30) finalScore = 30;
    } else {
      classification = 'Safe';
      if (finalScore > 25) finalScore = 25;
    }

    final findings = indicators.isNotEmpty
        ? List<String>.from(indicators)
        : [
            'No smishing, urgency, credential harvesting, or suspicious links detected',
            'Standard conversational language verified (${text.length} characters)',
          ];

    final explanation = classification == 'Malicious'
        ? 'This message scored $finalScore/100 (on-device heuristic) and presents severe cyber threat indicators: ${indicators.take(2).join("; ")}.'
        : (classification == 'Suspicious'
            ? 'This message scored $finalScore/100 (on-device heuristic) and exhibits warning indicators: ${indicators.take(2).join("; ")}.'
            : 'The SMS contains no recognized smishing indicators, coercion patterns, or high-risk URLs.');

    final recommendation = classification == 'Malicious'
        ? 'Do NOT click any links, do NOT reply, and do NOT share any OTPs, PINs, or banking details.'
        : (classification == 'Suspicious'
            ? 'Do not open links directly from this message. Verify the sender through an official app or published helpline.'
            : 'Message appears benign. Always exercise standard vigilance.');

    return SmsScanResult(
      status: 'inspected',
      scanType: 'sms',
      target: text,
      scannedMessage: text,
      riskScore: finalScore,
      classification: classification,
      threatCategories: categories.toList()..sort(),
      findings: findings,
      detectedIndicators: indicators,
      explanation: explanation,
      findingExplanations: explanations,
      recommendation: recommendation,
      embeddedUrls: urls,
      metadata: {
        'offline_analysis': true,
        'engine': 'local_sms_detector',
        'embedded_urls_count': urls.length,
      },
      timestamp: DateTime.now().toIso8601String(),
      engineStatus: 'local_sms_threat_detector_active',
    );
  }

  /// Build an analyzed CommunicationRecord locally when backend is unreachable
  static Future<CommunicationRecord> evaluateOfflineCommunication({
    required String userId,
    required String communicationType,
    required String sourceApp,
    required String senderIdentifier,
    String? callerName,
    String? subject,
    String? content,
    required DateTime timestamp,
    bool storePreview = true,
    bool? isKnownContact,
    String? callStatus,
    Map<String, dynamic>? metadata,
  }) async {
    final type = communicationType.trim().toLowerCase();
    final id = 'comm-local-${timestamp.millisecondsSinceEpoch}-${senderIdentifier.hashCode.abs()}';

    if (type == 'call') {
      final callRes = await evaluateCall(phoneNumber: senderIdentifier, callerName: callerName);
      final effectiveKnown = callRes.hasCarrierSpamLabel ? false : isKnownContact;
      return CommunicationRecord(
        recordId: id,
        userId: userId,
        communicationType: 'call',
        sourceApp: sourceApp,
        senderIdentifier: senderIdentifier,
        callerName: callerName,
        messagePreview:
            'Incoming call (${callStatus ?? 'incoming'}) • ${effectiveKnown == true ? 'Known contact' : (effectiveKnown == false ? 'Unknown caller' : 'Caller')}',
        timestamp: timestamp,
        riskScore: callRes.riskScore,
        classification: callRes.classification,
        threatCategories: callRes.threatCategories,
        findings: callRes.findings.isNotEmpty
            ? callRes.findings
            : const ['No local spam or carrier threat indicators detected.'],
        explanation: callRes.explanation,
        recommendedAction: callRes.recommendedAction,
        analysisStatus: 'analyzed',
        isKnownContact: effectiveKnown,
        callStatus: callStatus,
        spamReputation: callRes.spamReputation,
        metadata: {
          ...?metadata,
          'offline_heuristic': true,
          'audio_analyzed': false,
        },
      );
    }

    if (type == 'email') {
      final combinedBody = (content ?? '').trim().isNotEmpty ? content!.trim() : (subject ?? '').trim();
      final eRes = LocalEmailDetector.analyze(
        body: combinedBody.isNotEmpty ? combinedBody : senderIdentifier,
        sender: senderIdentifier,
        subject: subject,
      );
      final prev = storePreview ? '${subject ?? ''} ${content ?? ''}'.trim() : '';
      return CommunicationRecord(
        recordId: id,
        userId: userId,
        communicationType: 'email',
        sourceApp: sourceApp,
        senderIdentifier: senderIdentifier,
        callerName: callerName,
        messagePreview: prev.length > 220 ? prev.substring(0, 220) : prev,
        timestamp: timestamp,
        riskScore: eRes.riskScore,
        classification: _normalizeCommClass(eRes.riskScore),
        threatCategories: eRes.threatCategories,
        findings: eRes.findings,
        explanation: eRes.explanation,
        recommendedAction: eRes.recommendation,
        analysisStatus: 'analyzed',
        metadata: {
          ...?metadata,
          'offline_heuristic': true,
        },
      );
    }

    // SMS, WhatsApp, or generic notification
    final combined = '${subject ?? ''} ${content ?? ''}'.trim();
    if (combined.isEmpty) {
      return CommunicationRecord(
        recordId: id,
        userId: userId,
        communicationType: type,
        sourceApp: sourceApp,
        senderIdentifier: senderIdentifier,
        callerName: callerName,
        messagePreview: '',
        timestamp: timestamp,
        riskScore: 0,
        classification: 'Unavailable',
        threatCategories: const [],
        findings: const ['Notification received without analyzable text content.'],
        explanation: 'No text payload available for offline analysis.',
        recommendedAction: 'No action needed.',
        analysisStatus: 'unanalyzed',
        metadata: {...?metadata, 'offline_heuristic': true},
      );
    }

    final smsRes = analyzeSms(combined);
    final prev = storePreview ? combined : '';
    return CommunicationRecord(
      recordId: id,
      userId: userId,
      communicationType: type,
      sourceApp: sourceApp,
      senderIdentifier: senderIdentifier,
      callerName: callerName,
      messagePreview: prev.length > 220 ? prev.substring(0, 220) : prev,
      timestamp: timestamp,
      riskScore: smsRes.riskScore,
      classification: _normalizeCommClass(smsRes.riskScore),
      threatCategories: smsRes.threatCategories,
      findings: smsRes.findings,
      explanation: smsRes.explanation,
      recommendedAction: smsRes.recommendation,
      analysisStatus: 'analyzed',
      metadata: {...?metadata, 'offline_heuristic': true},
    );
  }

  /// Offline APK security analysis fallback using Android PackageManager extracted metadata
  static ApkScanResult analyzeApkMetadataOffline({
    required String filename,
    required String packageName,
    required String appName,
    required String versionName,
    required String versionCode,
    required int minSdk,
    required int targetSdk,
    required List<String> permissions,
    required int fileCount,
    required int dexCount,
    required bool hasNativeLibs,
    required bool isSigned,
  }) {
    const weights = <String, int>{
      'android.permission.BIND_ACCESSIBILITY_SERVICE': 25,
      'android.permission.REQUEST_INSTALL_PACKAGES': 25,
      'android.permission.READ_SMS': 20,
      'android.permission.RECEIVE_SMS': 20,
      'android.permission.SEND_SMS': 20,
      'android.permission.SYSTEM_ALERT_WINDOW': 20,
      'android.permission.ACCESS_BACKGROUND_LOCATION': 20,
      'android.permission.READ_CALL_LOG': 20,
      'android.permission.WRITE_SECURE_SETTINGS': 20,
      'android.permission.READ_CONTACTS': 15,
      'android.permission.ACCESS_FINE_LOCATION': 15,
      'android.permission.RECORD_AUDIO': 15,
      'android.permission.READ_PHONE_STATE': 15,
      'android.permission.RECEIVE_BOOT_COMPLETED': 15,
      'android.permission.GET_ACCOUNTS': 15,
      'android.permission.MANAGE_EXTERNAL_STORAGE': 15,
      'android.permission.WRITE_CALL_LOG': 15,
      'android.permission.PROCESS_OUTGOING_CALLS': 15,
      'android.permission.CAMERA': 10,
      'android.permission.ACCESS_COARSE_LOCATION': 10,
    };

    final permSet = permissions.toSet();
    final dangerous = <String>[];
    final findings = <String>[];
    final indicators = <String>[];
    final combos = <String>[];
    final details = <ApkFindingDetail>[];
    int rawScore = 0;

    for (final entry in weights.entries) {
      if (permSet.contains(entry.key)) {
        dangerous.add(entry.key);
        final short = entry.key.replaceFirst('android.permission.', '');
        rawScore += entry.value;
        findings.add('Dangerous permission: $short');
        indicators.add(short);
        details.add(
          ApkFindingDetail(
            indicator: short,
            category: 'Sensitive Permission',
            explanation: 'Requests $short which grants elevated access to sensitive user data or system controls.',
          ),
        );
      }
    }

    if (permSet.contains('android.permission.READ_SMS') &&
        permSet.contains('android.permission.BIND_ACCESSIBILITY_SERVICE')) {
      rawScore += 20;
      combos.add('SMS + Accessibility Combo');
      findings.add('High-risk permission combination: SMS + Accessibility Combo');
    }
    if (permSet.contains('android.permission.READ_SMS') &&
        permSet.contains('android.permission.SYSTEM_ALERT_WINDOW')) {
      rawScore += 15;
      combos.add('SMS + Overlay Combo');
      findings.add('High-risk permission combination: SMS + Overlay Combo');
    }
    if (permSet.contains('android.permission.REQUEST_INSTALL_PACKAGES') &&
        permSet.contains('android.permission.BIND_ACCESSIBILITY_SERVICE')) {
      rawScore += 20;
      combos.add('Dropper + Accessibility Combo');
      findings.add('High-risk permission combination: Dropper + Accessibility Combo');
    }
    if (!isSigned) {
      rawScore += 20;
      findings.add('APK lacks a valid cryptographic v1/v2 signature.');
      indicators.add('UNSIGNED_APK');
    }
    if (minSdk > 0 && minSdk < 21) {
      rawScore += 10;
      findings.add('Legacy minimum SDK target: API $minSdk.');
    }

    final score = rawScore.clamp(0, 100);
    final classification = score >= 60 ? 'High Risk' : (score >= 30 ? 'Suspicious' : 'Safe');

    return ApkScanResult(
      status: 'inspected',
      scanType: 'apk',
      filename: filename,
      packageName: packageName,
      appName: appName,
      versionName: versionName,
      versionCode: versionCode,
      minSdk: minSdk,
      targetSdk: targetSdk,
      permissions: permissions,
      dangerousPermissions: dangerous,
      comboFindings: combos,
      riskScore: score,
      classification: classification,
      findings: findings,
      detectedIndicators: indicators,
      explanation:
          'Inspected on-device via native Android PackageManager (offline fallback): $appName ($packageName) requests ${dangerous.length} sensitive permission(s) with risk score $score/100.',
      findingExplanations: details,
      recommendation: classification == 'High Risk'
          ? 'Do not install unless you trust the source and understand why these sensitive permissions are required.'
          : (classification == 'Suspicious'
              ? 'Review permissions carefully before installation.'
              : 'Permission profile appears normal. Install only from trusted stores.'),
      metadata: {
        'file_count': fileCount,
        'dex_count': dexCount,
        'has_native_libs': hasNativeLibs,
        'offline_analysis': true,
      },
      timestamp: DateTime.now().toIso8601String(),
      engineStatus: 'local_apk_security_inspector_active',
    );
  }

  static String _normalizeCommClass(int score) {
    if (score <= 20) return 'Safe';
    if (score <= 40) return 'Low Risk';
    if (score <= 60) return 'Suspicious';
    if (score <= 80) return 'High Risk';
    return 'Critical';
  }
}

class _SmsRule {
  final RegExp regex;
  final String category;
  final String title;
  final String indicator;
  final int weight;
  final String riskLevel;
  final String explanation;
  final bool severe;

  const _SmsRule(
    this.regex,
    this.category,
    this.title,
    this.indicator,
    this.weight,
    this.riskLevel,
    this.explanation, {
    this.severe = false,
  });
}

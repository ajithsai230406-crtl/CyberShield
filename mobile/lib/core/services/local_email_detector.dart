// CyberShield Local Offline Email Threat Detection Engine
// Provides immediate on-device heuristic detection for email phishing, spoofing,
// and social engineering vectors when the network/backend is unavailable.

import 'package:cybershield/core/models/email_scan_result.dart';

class LocalEmailDetector {
  static const Set<String> _freeEmailDomains = {
    'gmail.com',
    'yahoo.com',
    'hotmail.com',
    'outlook.com',
    'aol.com',
    'protonmail.com',
    'proton.me',
    'icloud.com',
    'mail.com',
    'zoho.com',
    'yandex.com',
    'yandex.ru',
    'gmx.com',
    'tutanota.com',
    'live.com',
  };

  static const Map<String, List<String>> _impersonatedBrands = {
    'PayPal': ['paypal', 'pay-pal', 'paypal-security', 'paypal-service', 'paypa1'],
    'Microsoft': ['microsoft', 'office365', 'm365', 'outlook-team', 'onedrive-share', 'micros0ft'],
    'Google': ['google', 'google-security', 'gmail-support', 'google-workspace'],
    'Apple': ['apple', 'icloud-security', 'apple-id', 'itunes-support', 'appleid'],
    'Amazon': ['amazon', 'amazon-billing', 'prime-service', 'amaz0n'],
    'Netflix': ['netflix', 'netflix-billing', 'netflix-update'],
    'Banking Institution': [
      'sbi', 'hdfc', 'icici', 'axis', 'pnb', 'rbi', 'bank of baroda', 'canara',
      'kotak', 'chase', 'wellsfargo', 'bankofamerica', 'citi', 'barclays', 'hsbc'
    ],
    'Delivery / Courier': ['indiapost', 'bluedart', 'fedex', 'ups', 'usps', 'dhl', 'postal-service'],
    'Tax Authority': ['incometax', 'irs', 'hmrc', 'cra', 'ato'],
  };

  static const Set<String> _knownShorteners = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'cutt.ly', 'rb.gy',
    'is.gd', 'shorturl.at', 'ow.ly', 'buff.ly', 'tiny.cc'
  };

  static const Set<String> _suspiciousTlds = {
    '.xyz', '.top', '.ru', '.tk', '.ml', '.ga', '.cf', '.gq',
    '.work', '.click', '.loan', '.stream', '.date', '.racing', '.win'
  };

  static final RegExp _urlRegex = RegExp(
    r'https?://(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::\d+)?(?:/[^\s"<>]*)?',
    caseSensitive: false,
  );

  static final RegExp _ipRegex = RegExp(
    r'^https?://(?:\d{1,3}\.){3}\d{1,3}',
    caseSensitive: false,
  );

  /// Performs full offline heuristic analysis of email content, sender, and subject
  static EmailScanResult analyze({
    required String body,
    String? sender,
    String? subject,
    String? replyTo,
  }) {
    final cleanBody = body.trim();
    final cleanSender = (sender ?? '').trim();
    final cleanSubject = (subject ?? '').trim();
    final cleanReplyTo = (replyTo ?? '').trim();

    if (cleanBody.isEmpty && cleanSubject.isEmpty) {
      return EmailScanResult.error('Email body or subject must be provided for analysis.');
    }

    final combinedText = '$cleanSubject $cleanBody'.toLowerCase();
    int rawScore = 0;
    final Set<String> categories = {};
    final List<String> indicators = [];
    final List<String> findings = [];
    final List<EmailFindingExplanation> details = [];

    // 1. Sender Identity & Spoofing Analysis
    if (cleanSender.isNotEmpty) {
      String displayName = '';
      String emailAddr = '';

      final match = RegExp(r'^(.*?)(?:<([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})>)?$')
          .firstMatch(cleanSender);
      if (match != null) {
        displayName = (match.group(1) ?? '').trim().replaceAll('"', '').replaceAll("'", '');
        emailAddr = (match.group(2) ?? '').trim().toLowerCase();
      }
      if (emailAddr.isEmpty && cleanSender.contains('@')) {
        emailAddr = cleanSender.trim().toLowerCase();
      }

      final senderDomain = emailAddr.contains('@') ? emailAddr.split('@').last : '';

      // Check Brand Display Name Spoofing
      if (displayName.isNotEmpty) {
        for (final entry in _impersonatedBrands.entries) {
          final brandName = entry.key;
          final variations = entry.value;
          final matchesBrand = variations.any((v) => displayName.toLowerCase().contains(v));
          if (matchesBrand) {
            final matchesDomain = senderDomain.isNotEmpty &&
                variations.any((v) => senderDomain.contains(v));
            if (!matchesDomain) {
              rawScore += 30;
              categories.add('Brand Display Name Spoofing');
              categories.add('Impersonation and Spoofed Sender');
              indicators.add('Spoofed $brandName');
              findings.add("Sender display name claims to be '$brandName', but actual domain is '$senderDomain'.");
              details.add(
                EmailFindingExplanation(
                  indicator: 'Spoofed Brand: $brandName',
                  title: 'Display Name Impersonation',
                  riskLevel: 'High',
                  explanation: "The sender pretends to be '$brandName' in the display name, but sends from unrelated domain '$senderDomain'.",
                ),
              );
              break;
            }
          }
        }
      }

      // Check Freemail provider abusing corporate/banking communication
      if (_freeEmailDomains.contains(senderDomain)) {
        if (combinedText.contains('invoice') ||
            combinedText.contains('bank') ||
            combinedText.contains('kyc') ||
            combinedText.contains('payroll') ||
            combinedText.contains('wire transfer') ||
            combinedText.contains('paypal') ||
            combinedText.contains('microsoft')) {
          rawScore += 20;
          categories.add('Freemail Corporate Impersonation');
          categories.add('Impersonation and Spoofed Sender');
          indicators.add('Public Freemail Provider: $senderDomain');
          findings.add("Sender uses free public email provider ($senderDomain) for official/corporate communication.");
          details.add(
            EmailFindingExplanation(
              indicator: 'Public Freemail: $senderDomain',
              title: 'Free Email Provider Abuse',
              riskLevel: 'Medium',
              explanation: 'Official organizations and financial institutions do not conduct corporate business from free consumer email addresses.',
            ),
          );
        }
      }

      // Check Suspicious TLD
      if (senderDomain.isNotEmpty) {
        final tld = '.${senderDomain.split('.').last}';
        if (_suspiciousTlds.contains(tld)) {
          rawScore += 15;
          categories.add('Suspicious Sender Domain TLD');
          categories.add('Impersonation and Spoofed Sender');
          indicators.add('High-Risk TLD: $tld');
          findings.add("Sender domain '$senderDomain' uses high-risk TLD ($tld).");
          details.add(
            EmailFindingExplanation(
              indicator: 'High-Risk TLD: $tld',
              title: 'Suspicious Domain Top-Level Domain',
              riskLevel: 'Medium',
              explanation: 'The sender address uses a top-level domain frequently associated with spam and phishing campaigns.',
            ),
          );
        }
      }

      // Check Mismatched Reply-To
      if (cleanReplyTo.isNotEmpty && senderDomain.isNotEmpty) {
        final replyDomain = cleanReplyTo.contains('@') ? cleanReplyTo.split('@').last.toLowerCase() : '';
        if (replyDomain.isNotEmpty && replyDomain != senderDomain) {
          rawScore += 15;
          categories.add('Mismatched Reply-To Address');
          categories.add('Impersonation and Spoofed Sender');
          indicators.add('Mismatched Reply-To: $replyDomain');
          findings.add("Reply-To address ($cleanReplyTo) routes replies to a different domain than sender ($senderDomain).");
          details.add(
            EmailFindingExplanation(
              indicator: 'Mismatched Reply-To',
              title: 'Reply-To Routing Anomaly',
              riskLevel: 'Medium',
              explanation: 'Incoming replies will be routed to an alternate mailbox, a common tactic used to bypass sender verification.',
            ),
          );
        }
      }
    }

    // 2. Pattern Groups (15 Categories)
    final patternChecks = [
      // Fake Bank Notification
      _PatternRule(
        RegExp(r'\b(sbi|hdfc|icici|axis\s*bank|pnb|rbi|bank\s+of\s+baroda|canara\s+bank|kotak|chase|wellsfargo)\b.*?\b(debit|credit|account\s+statement|unauthorized|blocked|alert|transaction)\b'),
        'Fake Bank Notification',
        20,
        'Fake Bank Notification Trigger',
        'High',
        'Mimics official banking alerts or unauthorized transaction advisories.',
      ),
      // Fake KYC / PAN Update
      _PatternRule(
        RegExp(r'\b(kyc\s+(?:update|expired|verification|pending|incomplete)|pan\s+(?:card|update|blocked|linked)|aadhaar\s+(?:link|verify|update)|c-kyc|update\s+your\s+kyc)\b'),
        'Fake KYC / PAN Update',
        25,
        'KYC / Identity Renewal Lure',
        'Critical',
        'Urges urgent KYC, PAN card, or identity renewal, a prominent vector for account takeover.',
      ),
      // Account Suspension Threat
      _PatternRule(
        RegExp(r'\b(account\s+(?:suspended|blocked|frozen|disabled|temporarily\s+locked|deactivated)|services\s+will\s+be\s+terminated|final\s+notice)\b'),
        'Account Suspension Threat',
        20,
        'Account Suspension Threat',
        'High',
        'Coerces the recipient with threats of imminent account suspension or service termination.',
      ),
      // Fake Payment & Refund Lure
      _PatternRule(
        RegExp(r'\b(refund\s+(?:approved|processed|pending|credit|issued)|tax\s+refund|overpayment\s+reimbursement|claim\s+your\s+refund)\b'),
        'Fake Payment & Refund Lure',
        20,
        'Fake Refund / Rebate Lure',
        'High',
        'Promises unverified refunds or rebates to bait recipient into clicking phishing portals.',
      ),
      // UPI & Banking Fraud
      _PatternRule(
        RegExp(r'\b(upi\s+(?:pin|id|collect|request|mandate)|gpay|phonepe|paytm\s+(?:cashback|reward|kyc)|enter\s+upi\s+pin|approve\s+collect)\b'),
        'UPI & Banking Fraud',
        25,
        'UPI Fraud Trigger',
        'Critical',
        'Solicits UPI PIN or collect request approvals, which debit funds directly from victim accounts.',
      ),
      // OTP Theft Attempt
      _PatternRule(
        RegExp(r'\b(share\s+(?:your\s+)?(?:otp|code|pin)|do\s+not\s+share\s+this\s+otp|forward\s+this\s+(?:otp|sms)|enter\s+otp\s+to\s+receive|enter\s+your\s+cvv|security\s+code)\b'),
        'OTP Theft Attempt',
        25,
        'OTP Theft / 2FA Interception',
        'Critical',
        'Attempts to trick victim into disclosing authentication OTPs or authorization codes.',
      ),
      // Password Reset Scam
      _PatternRule(
        RegExp(r'\b(password\s+(?:reset\s+request|has\s+expired|changed\s+successfully)|single-use\s+code|unusual\s+login\s+attempt|someone\s+accessed\s+your\s+account)\b'),
        'Password Reset Scam',
        20,
        'Password Reset Lure',
        'High',
        'Fabricates a password reset or security breach lure to trick user into submitting credentials.',
      ),
      // Urgent Financial Demand
      _PatternRule(
        RegExp(r'\b(urgent(?:ly)?\s+(?:pay|wire|send|transfer)|immediate\s+payment\s+required|send\s+funds\s+(?:now|immediately)|wire\s+transfer|gift\s+card|bitcoin|crypto\s+wallet)\b'),
        'Urgent Financial Demand',
        20,
        'Urgent Financial Demand',
        'High',
        'Commands immediate financial transfers or settlements under high-pressure coercion.',
      ),
      // Courier Phishing Lure
      _PatternRule(
        RegExp(r'\b(package\s+(?:could\s+not\s+be\s+delivered|pending|on\s+hold)|unpaid\s+customs\s+fee|delivery\s+failed|parcel\s+tracking)\b'),
        'Courier Phishing Lure',
        15,
        'Delivery Scam Lure',
        'Medium',
        'Impersonates postal delivery services claiming parcel delivery issues.',
      ),
      // Lottery & Prize Scam
      _PatternRule(
        RegExp(r'\b(lottery\s+winner|won\s+(?:a\s+)?(?:lottery|jackpot|cash\s+prize|reward)|claim\s+(?:your\s+)?(?:prize|reward|winnings)|congratulations\s+you\s+(?:have\s+)?won|lucky\s+(?:draw|winner))\b'),
        'Lottery & Prize Scam',
        25,
        'Lottery / Prize Scam Lure',
        'High',
        'Lures recipient with fraudulent prize or lottery claims requiring fee advances.',
      ),
      // Suspicious Attachment Reference
      _PatternRule(
        RegExp(r'\b(?:attached|attachment|find\s+attached|see\s+attached)\b.*?\b(?:\.exe|\.scr|\.vbs|\.iso|\.zip|\.rar|\.bat|\.cmd|\.js|\.hta|\.apk|\.docm|\.xlsm)\b'),
        'Suspicious Attachment Reference',
        30,
        'Dangerous Attachment Reference',
        'Critical',
        'References potentially hazardous executable, script, or macro-enabled attachments (.exe, .scr, .vbs, .iso, .zip).',
      ),
      // Urgency Coercion
      _PatternRule(
        RegExp(r'\b(within\s+(?:24|12|48|2)\s+hours?|immediately|right\s+now|urgent(?:ly)?|final\s+warning)\b'),
        'Urgency Coercion',
        15,
        'Urgency / Time Coercion Trigger',
        'Medium',
        'Imposes artificial deadlines to force hasty user action before verification.',
      ),
    ];

    for (final rule in patternChecks) {
      final m = rule.regex.firstMatch(combinedText);
      if (m != null) {
        rawScore += rule.weight;
        categories.add(rule.category);
        final matchStr = m.group(0) ?? '';
        indicators.add(matchStr);
        findings.add("Detected ${rule.category}: '$matchStr'");
        details.add(
          EmailFindingExplanation(
            indicator: matchStr,
            title: rule.category,
            riskLevel: rule.riskLevel,
            explanation: rule.explanation,
          ),
        );
      }
    }

    // 3. Embedded URL Inspection
    final extractedUrls = <String>[];
    for (final m in _urlRegex.allMatches(cleanBody)) {
      final u = m.group(0)?.replaceAll(RegExp(r"['\.,;!?:>\)]+$"), '');
      if (u != null && u.isNotEmpty && !extractedUrls.contains(u)) {
        extractedUrls.add(u);
      }
    }

    final urlScanResults = <Map<String, dynamic>>[];
    int maxUrlScore = 0;

    for (final url in extractedUrls.take(8)) {
      int thisUrlScore = 0;
      final uri = Uri.tryParse(url);
      final host = uri?.host.toLowerCase() ?? '';

      // Check Shorteners
      if (_knownShorteners.contains(host) ||
          _knownShorteners.any((s) => host.endsWith('.$s'))) {
        thisUrlScore = 25;
        categories.add('Suspicious Shortened URL');
        indicators.add('Shortener: $host');
        findings.add("Contains link using URL shortening service ($host) that conceals destination.");
        details.add(
          EmailFindingExplanation(
            indicator: 'Shortener: $host',
            title: 'Suspicious Shortened URL',
            riskLevel: 'Medium',
            explanation: 'URL shorteners obscure the real final landing page, commonly used in phishing campaigns.',
          ),
        );
      }

      // Check Malicious Open Redirects
      if (RegExp(r'(?:[?&](?:url|redirect|dest|destination|link|target|next|r)=https?(?:%3A%2F%2F|://))', caseSensitive: false).hasMatch(url) ||
          url.toLowerCase().split('http').length > 2) {
        thisUrlScore = 25;
        categories.add('Malicious Redirect URL');
        indicators.add('Open Redirect Pattern');
        findings.add('Link contains open redirect or bounce parameter: $url');
        details.add(
          EmailFindingExplanation(
            indicator: 'Redirect Link: ${url.length > 40 ? '${url.substring(0, 40)}...' : url}',
            title: 'Malicious Redirect URL Pattern',
            riskLevel: 'High',
            explanation: 'The link contains nested redirect parameters which can redirect victims away from legitimate domains to phishing portals.',
          ),
        );
      }

      // Check Bare IP Hosts
      if (_ipRegex.hasMatch(url)) {
        thisUrlScore = 30;
        categories.add('Suspicious IP-Based URL');
        indicators.add('IP Host: $host');
        findings.add("Destination uses raw IP address instead of domain: $host");
        details.add(
          EmailFindingExplanation(
            indicator: 'IP Host: $host',
            title: 'Suspicious IP-Based Destination',
            riskLevel: 'High',
            explanation: 'Legitimate services use registered domain names, whereas direct IP hosts are characteristic of attack infrastructure.',
          ),
        );
      }

      // Check Suspicious TLD
      if (host.isNotEmpty) {
        final tld = '.${host.split('.').last}';
        if (_suspiciousTlds.contains(tld)) {
          thisUrlScore = 20;
          categories.add('Suspicious Embedded Link');
          indicators.add('High-Risk URL TLD: $tld');
        }
      }

      if (thisUrlScore > maxUrlScore) {
        maxUrlScore = thisUrlScore;
      }

      urlScanResults.add({
        'url': url,
        'risk_score': thisUrlScore,
        'classification': thisUrlScore >= 25 ? 'Suspicious' : 'Safe',
        'detected_indicators': thisUrlScore > 0 ? ['Suspicious URL Destination'] : [],
        'explanation': thisUrlScore > 0
            ? 'Destination link exhibits suspicious characteristics.'
            : 'Standard external web destination.',
      });
    }

    rawScore += maxUrlScore;

    // 4. Targeted Synergies & General Phishing Classification
    if (categories.contains('Brand Display Name Spoofing') &&
        (categories.contains('OTP Theft Attempt') ||
            categories.contains('Fake KYC / PAN Update') ||
            categories.contains('Password Reset Scam'))) {
      rawScore += 25;
      findings.add('Critical Phishing Combo: Brand display name spoofing paired with credential/KYC lure.');
    }

    if (rawScore >= 30 ||
        categories.contains('Fake Bank Notification') ||
        categories.contains('Fake KYC / PAN Update') ||
        categories.contains('Account Suspension Threat') ||
        categories.contains('OTP Theft Attempt') ||
        categories.contains('UPI & Banking Fraud') ||
        categories.contains('Brand Display Name Spoofing') ||
        categories.contains('Impersonation and Spoofed Sender') ||
        categories.contains('Suspicious Sender Domain TLD')) {
      categories.add('Phishing Email');
    }

    final riskScore = rawScore.clamp(0, 100);

    // 5. Tier Classification
    String classification;
    if (riskScore >= 75) {
      classification = 'Critical';
    } else if (riskScore >= 50) {
      classification = 'High Risk';
    } else if (riskScore >= 30) {
      classification = 'Suspicious';
    } else {
      classification = 'Safe';
    }

    // 6. Actionable Advice
    String explanation;
    String recommendation;
    List<String> recommendations;

    if (classification == 'Critical') {
      explanation =
          'Critical email threat detected (Risk Score: $riskScore/100). This email contains multiple severe phishing indicators, deceptive sender spoofing, or credential theft vectors.';
      recommendation = 'Do NOT click links, download attachments, or reply to this email.';
      recommendations = [
        'Do NOT click any links or download attachments from this email.',
        'Never disclose passwords, UPI PINs, or OTPs.',
        'Report this message as Phishing in your email client.',
        'If you entered credentials, change your password immediately directly on the official website.',
      ];
    } else if (classification == 'High Risk') {
      explanation =
          'High-risk email detected (Risk Score: $riskScore/100). Identified risks: ${categories.join(', ')}. The email appears engineered to coerce hasty actions.';
      recommendation = 'Verify the sender identity through an independent official channel before taking action.';
      recommendations = [
        'Verify the sender identity through a trusted independent channel (e.g. official app or phone).',
        'Never send funds, gift cards, or UPI payments based on email requests.',
        'Inspect embedded links carefully rather than tapping.',
      ];
    } else if (classification == 'Suspicious') {
      explanation =
          'Suspicious email characteristics detected (Risk Score: $riskScore/100). Contains unverified links or social engineering cues.';
      recommendation = 'Exercise caution. Do not disclose personal or financial details.';
      recommendations = [
        'Check sender domain carefully to verify official origin.',
        'Avoid clicking shortened or unexpected links.',
      ];
    } else {
      explanation = 'No significant phishing indicators or malicious patterns detected (Risk Score: $riskScore/100).';
      recommendation = 'Safe to view. Maintain normal cybersecurity awareness.';
      recommendations = [
        'No suspicious phishing triggers detected.',
        'Always remain vigilant regarding unexpected requests for sensitive data.',
      ];
    }

    return EmailScanResult(
      status: 'inspected',
      scanType: 'email',
      sender: cleanSender,
      subject: cleanSubject,
      body: cleanBody,
      riskScore: riskScore,
      classification: classification,
      threatCategories: categories.toList()..sort(),
      detectedIndicators: indicators,
      findings: findings,
      findingExplanations: details,
      explanation: explanation,
      recommendation: recommendation,
      recommendations: recommendations,
      embeddedUrls: extractedUrls,
      urlScanResults: urlScanResults,
      metadata: {
        'offline_analysis': true,
        'engine': 'local_email_detector',
        'extracted_url_count': extractedUrls.length,
      },
      engineStatus: 'local_email_threat_detector_active',
      timestamp: DateTime.now().toIso8601String(),
      isError: false,
    );
  }
}

class _PatternRule {
  final RegExp regex;
  final String category;
  final int weight;
  final String label;
  final String riskLevel;
  final String explanation;

  const _PatternRule(
    this.regex,
    this.category,
    this.weight,
    this.label,
    this.riskLevel,
    this.explanation,
  );
}

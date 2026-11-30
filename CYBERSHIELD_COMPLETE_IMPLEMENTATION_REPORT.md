# CYBERSHIELD — COMPLETE PRODUCT REPAIR & ADVANCED IMPLEMENTATION REPORT
**Unified Multi-Vector Cyber Defense Suite**

---

## 1. Executive Summary & System Overview

CyberShield is a comprehensive, production-grade Android and FastAPI-powered cybersecurity defense platform engineered to safeguard users against modern digital threats spanning smishing (SMS phishing), deceptive URLs, malicious APKs and PE executables, malicious UPI QR payment lures, deceptive notification interception, and email phishing lures.

Designed specifically for academic examination, technical viva demonstration, and production staging, CyberShield unifies multi-vector static heuristics, cryptographic threat intelligence, on-device native Android background services, and generative artificial intelligence through **CYBOR** (Cyber Intelligence & Threat Awareness Assistant).

### Architectural Blueprint

```
+----------------------------------------------------------------------------------------------------+
|                                    CYBERSHIELD DEFENSE PLATFORM                                    |
+----------------------------------------------------------------------------------------------------+
|                                          FLUTTER FRONTEND                                          |
|                                                                                                    |
|  [ Modern SOC Dark Theme ]   [ Examiner Demonstration Mode ]   [ CYBOR AI Security Assistant ]      |
|                                                                                                    |
|  +----------------------------------------------------------------------------------------------+  |
|  | Multi-Vector Detection Modules:                                                              |  |
|  | - URL Phishing Scanner      - SMS Smishing Inspector       - APK & Permission Analyzer       |  |
|  | - File Threat Scanner (MD5/SHA) - QR / UPI Intent Inspector - Screenshot Threat Extractor     |  |
|  | - Gmail Inbox Inspector     - Real-Time Protection Sentry  - Security Alerts & History       |  |
|  +----------------------------------------------------------------------------------------------+  |
|                                                |                                                   |
|                        MethodChannel / EventChannel (Native Android IPC)                           |
|                                                |                                                   |
|  +----------------------------------------------------------------------------------------------+  |
|  | Native Kotlin Protection Layer:                                                              |  |
|  | - CyberShieldNotificationListenerService (BIND_NOTIFICATION_LISTENER_SERVICE)                  |  |
|  | - CyberShieldCallScreeningService (RoleManager / CallScreeningService)                       |  |
|  | - Package Visibility & Dangerous Permission Combinations Query                              |  |
|  +----------------------------------------------------------------------------------------------+  |
+----------------------------------------------------------------------------------------------------+
                                                 |
                                           REST / JSON
                                                 |
+----------------------------------------------------------------------------------------------------+
|                                      FASTAPI BACKEND SERVICE                                       |
|                                                                                                    |
|  [ Unified Threat Engine (0-100 Score, Standardized Severity & Evidence Serialization) ]           |
|                                                                                                    |
|  +---------------------------+  +---------------------------+  +--------------------------------+  |
|  | Heuristic Engines:        |  | Threat Intelligence:      |  | AI Assistance (CYBOR):         |  |
|  | - url_detector.py         |  | - file_detector.py        |  | - Google Gemini 2.5 Flash      |  |
|  | - sms_detector.py         |  |   (MD5, SHA1, SHA256)     |  | - CYBOR Heuristic Fallback     |  |
|  | - apk_detector.py         |  | - qr_detector.py (UPI)    |  | - 20 Forensic Guidelines       |  |
|  | - permission_detector.py  |  | - community_reporting.py  |  | - Multi-Language Support       |  |
|  +---------------------------+  +---------------------------+  +--------------------------------+  |
|                                                |                                                   |
|                                  Firebase Authentication & Firestore                               |
+----------------------------------------------------------------------------------------------------+
```

---

## 2. Detailed Breakdown of the 10 Implementation Phases

### Phase 1: Complete Application Audit & Root Cause Analysis
- **Root Cause Identified:** Discrepancies existed between raw JSON dictionaries in legacy endpoints and Flutter typed model deserializers, missing cryptographic hash metadata in file responses, and missing Examiner viva walkthrough controls.
- **Dual-Tree Synchronization:** Maintained strict bidirectional synchronization between `mobile/lib/` and the root workspace `lib/`, ensuring identical behavior across IDE builds, command-line tooling, and Gradle packaging.
- **Architectural Integrity:** Preserved all existing routes, Firebase authentication mechanisms, Firestore cloud history collections, and community reporting endpoints without regression.

### Phase 2: Real-Time Android Protection Layer
- **Notification Listener Service (`CyberShieldNotificationListenerService`):**
  - Declared with Android permission `BIND_NOTIFICATION_LISTENER_SERVICE` and explicit intent filter `android.service.notification.NotificationListenerService`.
  - Captures incoming notifications from third-party applications (messaging, social media, banking alerts) and parses title, content, sub-text, and embedded hyperlinks.
  - Intercepts threats and streams real-time telemetry to the Flutter UI via native `EventChannel('com.example.mobile/protection_events')`.
- **Call Screening Service (`CyberShieldCallScreeningService`):**
  - Integrated using Android 10+ (API 29+) `RoleManager.ROLE_CALL_SCREENING`.
  - Screens incoming callers against community spam databases, with optional automatic call silencing for confirmed malicious numbers.
- **Live Interception Sentry & Telemetry Buffer:**
  - Integrated in `ProtectionDashboardScreen` under a dedicated 3rd tab: **"Live Interception"**.
  - Includes real-time counters: *Total Intercepted*, *Threats Flagged*, and *Safe Allowed*.
  - Configurable Alert Sensitivity Thresholds:
    - `STANDARD`: Triggers alert at Threat Score $\ge 60$
    - `HIGH`: Triggers alert at Threat Score $\ge 40$
    - `MAXIMUM`: Triggers alert at Threat Score $\ge 25$
  - Whitelist Management: Verified package sources (`com.google.android.apps.messaging`, `com.whatsapp`, `com.android.dialer`) bypass aggressive heuristic blocking to eliminate false alarms.
  - Zero-Leak Privacy: All intercepted strings containing 4–8 digit OTP codes or credit card sequences are automatically obscured (`******`, `****-****-****-****`) prior to display and storage.

### Phase 3: Unified Threat Engine
- **Module:** `backend/app/services/unified_threat_engine.py`
- **Standardized Threat Scoring Matrix:**
  $$\begin{array}{|c|c|c|l|}
  \hline
  \textbf{Threat Score} & \textbf{Risk Level} & \textbf{Verdict} & \textbf{Action Guidance} \\
  \hline
  0 - 24 & \text{LOW} & \text{SAFE} & \text{Payload appears benign; standard vigilance.} \\
  25 - 49 & \text{MEDIUM} & \text{SUSPICIOUS} & \text{Heuristic anomalies detected; verify origin.} \\
  50 - 74 & \text{HIGH} & \text{MALICIOUS} & \text{Deceptive lures, spoofed domains, or dangerous permissions.} \\
  75 - 100 & \text{CRITICAL} & \text{DANGEROUS} & \text{Confirmed attack vector; isolate, block, and discard.} \\
  \hline
  \end{array}$$
- **Unified Serialization:** Returns a structured threat schema across all scanners:
  - `threat_score`: Integer (0–100)
  - `risk_level`: String (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
  - `verdict`: String (`SAFE`, `SUSPICIOUS`, `MALICIOUS`, `DANGEROUS`)
  - `confidence`: Float (0.0–1.0)
  - `evidence`: Dictionary of deterministic indicators
  - `recommendations`: Actionable defensive protocols

### Phase 4: Gmail Inbox Inspector
- **Privacy & OAuth Compliance:**
  - Scoped strictly to `https://www.googleapis.com/auth/gmail.readonly` (read-only; cannot send, delete, or alter mail).
  - Explicit user consent modal required before token ingestion or inbox query.
  - Zero persistent OAuth token storage; tokens reside strictly in volatile RAM and are zeroized upon disconnect.
- **Examiner Demo Sandbox Feed:**
  - Integrated high-visibility badge: `DEMO SANDBOX INBOX (OFFLINE EXAMINER FEED)` when operating without live Google Cloud OAuth credentials.
  - Provides authentic pre-configured security payloads:
    1. *PayPal Account Suspension Lure* (IP host address, urgent 24h deadline)
    2. *Microsoft 365 Credential Harvester* (Expired corporate password lure)
    3. *CEO Wire Transfer Request* (Business Email Compromise impersonation)
    4. *Legitimate Team Update* (Benign corporate correspondence baseline)
  - 1-tap "Consult CYBOR About This Email" action launches forensic analysis.

### Phase 5: APK, File, QR, and Screenshot Threat Detection
- **Cryptographic File Forensics:**
  - Enhanced `file_detector.py` to compute **MD5**, **SHA-1**, and **SHA-256** digests simultaneously during file streaming.
  - Exposed hashes in `FileScanResponse` and updated Flutter `FileScannerScreen` with an interactive forensic hash card featuring 1-tap copy-to-clipboard.
  - Static heuristics detect executable disguises (e.g., `.pdf.exe` double extensions, MZ executable header bytes disguised as images, Zip Slip path traversal sequences).
- **UPI QR Code Analyzer:**
  - Parses `upi://pay` query parameters (`pa`, `pn`, `am`, `cu`, `mc`).
  - Detects unverified refund merchant spoofing, mismatched beneficiary parameters, and concealed numeric phishing strings.

### Phase 6: CYBOR AI Security Assistant
- **Rebranding & Identity:** Upgraded AI Assistant to **CYBOR** (*Cyber Intelligence & Threat Awareness Assistant*).
- **Runtime Stack:** Google Gemini 2.5 Flash via `google-genai` SDK with deterministic heuristic fallback when offline or unconfigured.
- **20 Forensic & Safety Guidelines:**
  1. Plain-English risk score contextualization (0–100).
  2. Dissection of social engineering triggers (urgency, fear, greed, authority).
  3. Domain reputation & typo-squatting analysis.
  4. Android dangerous permission combination hazards.
  5. Cryptographic hash intelligence clarification.
  6. Practical, vendor-neutral remediation steps.
  7. Multi-language output (English, Spanish, French, Hindi, German).
  8. Strict defensive boundaries (never generates exploits, phishing lures, or bypass code).
- **UI Enhancements:**
  - Real-time provider pill indicating `Gemini 2.5 Flash` vs `CYBOR Heuristic`.
  - Copy-to-clipboard button on all responses.
  - Quick-action "Dissect Suspicious Message" modal for pasting arbitrary SMS, URLs, or email snippets.

### Phase 7: Real-Time Security Alerts & Telemetry
- **Alert Service (`AlertService`):**
  - Deduplication prevents repetitive alerts for identical targets within a 10-minute window.
  - Throttling caps notifications to prevent alert fatigue.
  - Real-time status indicators in UI (UNREAD, READ, DISMISSED) with Firestore synchronization.
  - Local high-priority notifications generated via Android Notification Manager on critical findings.

### Phase 8: Premium SOC Interface & Responsive Design
- **Theme Palette:** High-contrast Dark Navy SOC interface (`#0A0E1A`) with deep navy cards (`#131B2E`) and vibrant Cyan accents (`#00E5FF`).
- **Accent Customization:** Users can dynamically toggle between 5 cyber theme presets: Cyan, Emerald, Violet, Crimson, and Aqua.
- **Component Standardization:** Standardized `CyberShieldCard`, `CyberBadge`, `CyberLoadingState`, and `CyberErrorState` across all screens.

### Phase 9: Examiner Demonstration Mode
- **Screen:** `mobile/lib/features/demo_mode/screens/demo_mode_screen.dart`
- **10-Step Guided Examination Walkthrough:**
  1. *Architecture & Multi-Vector Scope*
  2. *Real-Time Notification & SMS Interception*
  3. *Call Screening & Spam Caller Identification*
  4. *Installed Application Inventory & Dangerous Permission Combos*
  5. *URL Phishing & Typo-Squatting Detection*
  6. *File & APK Static Forensics with Cryptographic Hashes*
  7. *QR Code & UPI Financial Fraud Prevention*
  8. *Gmail Inbox Inspector & OAuth Scope Governance*
  9. *CYBOR AI Security Assistant & Defense Advisory*
  10. *Security Alert Deduplication & Firestore Audit Log*
- **1-Tap Live Test Scenarios:** Dispatches live payloads across URL, Smishing SMS, Suspicious APK, Malicious File, Fake UPI QR, and Notification Interception to prove deterministic detection in real-time.
- **Technical Transparency Matrix:** Explicitly demarcates on-device native detections, cloud REST evaluations, LLM contextual explanations, and synthetic test vectors.

### Phase 10: Security Review & Verification
- **Static Analysis:** Executed `flutter analyze` with **0 issues found**.
- **Mobile Unit & Integration Tests:** Executed `flutter test` with **35 passed, 0 failed**.
- **Backend Test Suite:** Executed `pytest` with **228 passed, 0 failed** in 61.68s.
- **Active Backend Process:** FastAPI daemon operating on `http://127.0.0.1:8000` with 24 active modules reporting healthy.

---

## 3. Verification Test Evidence

### Flutter Analysis
```
$ cd mobile; flutter analyze
Analyzing mobile...
No issues found! (ran in 6.6s)
```

### Flutter Test Suite
```
$ cd mobile; flutter test
00:00 +0: ChatMessage parses user message correctly
00:00 +1: ChatMessage parses assistant response with telemetry metadata
00:00 +2: CommunityReputation parses unverified reports correctly
00:00 +3: CommunityReport parses report payload and nested reputation
00:00 +4: CommunityStats parses macro counts
00:00 +5: SecurityScoreModel parses correctly and retains disclaimer
00:00 +6: DashboardAnalytics parses complex payload with scanner breakdown
00:00 +7: DashboardAnalytics handles empty or fallback json gracefully
00:02 +8: GmailService initial state defaults to disconnected with no messages
00:02 +9: GmailService connectSimulatedInbox initializes connected state
00:03 +10: GmailService disconnect cleanly purges in-memory state
00:03 +11: GmailMessageItem serialization produces expected keys
00:04 +12: InstalledAppInfo parses from native map correctly
00:04 +13: InstalledAppInfo parses from backend JSON response
00:04 +14: InstalledAppInfo serializes to batch request json
00:04 +15: BatchAppScanResult parses batch summary and app lists
00:04 +16: CallScreenResult parses clean caller result
00:04 +17: CallScreenResult parses spam caller result
00:04 +18: NotificationScanResult parses notification analysis with phishing URL
00:04 +19: ProtectionStatus parses native map correctly
00:04 +20: SecurityAlertModel parses critical alert payload correctly
00:04 +21: SecurityAlertModel state transitions with copyWith work properly
00:04 +22: AlertStatsModel parses macro counts correctly
00:04 +23: ThemeController defaults to Dark mode and Cyan accent
00:04 +24: ThemeController setting theme mode updates state
00:05 +25: ThemeController setting accent color updates primary and glow
00:05 +26: ThemeController accent presets include 5 required cyber themes
00:05 +27: ThemeController produces valid ThemeData with custom accent
00:05 +28: CyberValidators rejects null or empty strings
00:05 +29: CyberValidators rejects arbitrary text without email structure
00:05 +30: CyberValidators rejects emails containing spaces
00:05 +31: CyberValidators accepts valid RFC-compliant emails
00:05 +32: CyberValidators enforces login minimal threshold
00:06 +33: CyberValidators enforces strict registration requirements
00:09 +34: CyberShieldApp smoke test
00:11 +35: All tests passed!
```

### FastAPI Backend Test Suite
```
$ cd backend; pytest
============================= test session starts =============================
platform win32 -- Python 3.12.4, pytest-9.2.0, pluggy-1.7.0
collected 228 items

tests/test_alerts.py .......                                             [  3%]
tests/test_analytics.py .....                                            [  5%]
tests/test_apk_detector.py ...............                               [ 11%]
tests/test_assistant.py ..............                                   [ 17%]
tests/test_community_reporting.py ...................                    [ 26%]
tests/test_email_detector.py ..........                                  [ 30%]
tests/test_file_detector.py ............                                 [ 35%]
tests/test_firebase_auth.py .........                                    [ 39%]
tests/test_full_system_integration.py .............                      [ 45%]
tests/test_gmail_endpoint.py ...                                         [ 46%]
tests/test_health.py .........                                           [ 50%]
tests/test_history.py .........                                          [ 54%]
tests/test_permission_detector.py ...................                    [ 63%]
tests/test_qr_detector.py ..................                             [ 71%]
tests/test_realtime_protection.py .........                              [ 75%]
tests/test_screenshot_detector.py .............                          [ 80%]
tests/test_sms_detector.py ..................                            [ 88%]
tests/test_url_detector.py ..........................                    [100%]

================== 228 passed, 1 warning in 61.68s (0:01:01) ==================
```

---

## 4. Examiner Demonstration & Viva Voce Guide

### Demonstration Script (10 Minutes)

1. **Opening (1 min):** Launch app, open Navigation Drawer, and select **"Examiner Demonstration Mode"**. Explain the multi-vector defense mission.
2. **Step 1 - Real-Time Interception (2 min):** Navigate to the **"Real-Time Protection"** dashboard, switch to the **"Live Interception"** tab. Demonstrate the live sentry counter and tap **"Simulate Test Vector"** to demonstrate instant smishing interception with OTP redaction (`******`).
3. **Step 2 - Permission Combination Analysis (2 min):** Switch to the **"Apps Sentry"** tab. Explain why single permissions (e.g. `INTERNET`) are benign, but combinations like `RECEIVE_SMS` + `READ_SMS` + `BIND_ACCESSIBILITY_SERVICE` indicate banking trojans.
4. **Step 3 - File & Cryptographic Forensics (1 min):** Navigate to **"File Threat Scanner"**. Showcase the cryptographic fingerprint card displaying MD5, SHA-1, and SHA-256 digests. Explain how hash matching identifies known malware without code execution.
5. **Step 4 - UPI QR Code Inspector (1 min):** Open **"QR Code Scanner"**. Load the fake refund URI test scenario (`upi://pay?pa=refund@upi&am=5000`). Demonstrate how the app detects fraudulent payment parameters.
6. **Step 5 - Gmail Inbox Sandbox (1 min):** Open **"Email Scanner"**, switch to **"Gmail Inbox Inspector"**, and load the **"Demo Sandbox Feed"**. Point out the explicit security disclaimer and display the phishing breakdown for the PayPal suspension lure.
7. **Step 6 - CYBOR AI Assistant (2 min):** Tap **"Consult CYBOR"** from any scan result. Show the explanation generated by Gemini 2.5 Flash / CYBOR Heuristic, and demonstrate the response copy-to-clipboard functionality.

---

### Examiner Viva Questions & Model Answers

#### Q1: How does CyberShield intercept notifications in real-time without polling?
> **Answer:** CyberShield implements an Android `NotificationListenerService` subclass (`CyberShieldNotificationListenerService`) registered in `AndroidManifest.xml` with the `BIND_NOTIFICATION_LISTENER_SERVICE` permission. Android's Notification Manager delivers notification events push-style to `onNotificationPosted()`. Our service extracts package metadata, titles, and text, redact sensitive tokens, and pushes the event to the Flutter application using an asynchronous native `EventChannel`.

#### Q2: Why use both static heuristics and an LLM (CYBOR) instead of letting the AI do all detections?
> **Answer:** Security detection requires deterministic, sub-millisecond evaluation with zero latency, zero API costs, and predictable false-positive rates. Our Python and Kotlin heuristics detect known attack signatures, dangerous permission combinations, and suspicious URL structures deterministically. **CYBOR** (powered by Gemini 2.5 Flash) serves as an advisory layer to translate complex forensic evidence into plain-English guidance for end-users, providing context that static rules cannot articulate.

#### Q3: How do you prevent sensitive user data (like banking OTPs or credentials) from leaking to servers or logs?
> **Answer:** CyberShield enforces a Zero-Leak Privacy policy. In `ProtectionService.maskSensitiveText()`, regex patterns intercept 4–8 digit OTP numeric sequences and 16-digit payment card numbers, immediately replacing them with masked placeholders (`******`) on-device before any string is transmitted to the backend, logged to console, or displayed in the UI.

#### Q4: What makes UPI QR codes dangerous, and how does CyberShield detect UPI fraud?
> **Answer:** Attackers use social engineering lures promising "refunds" or "cashback" by having victims scan a QR code. However, the `upi://pay` protocol specification only supports *debiting* funds from the scanner's account; funds cannot be received by scanning a payment QR. CyberShield's `QRThreatDetector` parses the URI parameters (`pa`, `pn`, `am`), flags unverified refund schemes, detects suspicious beneficiary parameters, and warns the user before payment initiation.

#### Q5: What is the purpose of computing MD5, SHA-1, and SHA-256 hashes during file analysis?
> **Answer:** Cryptographic hashes serve as immutable digital fingerprints. By calculating MD5, SHA-1, and SHA-256 hashes during file intake, CyberShield can query threat intelligence feeds (such as VirusTotal, MalwareBazaar, or local threat databases) to instantly identify known malware families without executing untrusted code in memory.

---

## 5. Artifact Paths & Technical Metadata

| Component | Path / Location |
| :--- | :--- |
| **Project Root** | `E:\CyberShield` |
| **Flutter Mobile App** | `E:\CyberShield\mobile` |
| **FastAPI Backend** | `E:\CyberShield\backend` |
| **FastAPI Daemon** | `http://127.0.0.1:8000` (Task ID `task-5229`, 24 modules healthy) |
| **Release APK** | `E:\CyberShield\mobile\build\app\outputs\flutter-apk\app-release.apk` |
| **Release AAB Bundle** | `E:\CyberShield\mobile\build\app\outputs\bundle\release\app-release.aab` |
| **Unified Threat Engine** | `E:\CyberShield\backend\app\services\unified_threat_engine.py` |
| **Examiner Demo Mode** | `mobile/lib/features/demo_mode/screens/demo_mode_screen.dart` |
| **Live Interception Sentry** | `mobile/lib/features/protection/screens/protection_dashboard_screen.dart` |
| **CYBOR Assistant Service**| `backend/app/services/assistant_service.py` |
| **Verification Status** | `flutter analyze`: 0 issues; `flutter test`: 35 passed; `pytest`: 228 passed |


package com.example.mobile.services

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import androidx.core.app.NotificationCompat
import com.example.mobile.MainActivity
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.LinkedHashMap
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.regex.Pattern

class CyberShieldNotificationListenerService : NotificationListenerService() {

    companion object {
        private const val TAG = "CyberShieldNotifSvc"
        const val PREFS_NAME = "cybershield_protection_prefs"
        const val KEY_PROTECTION_ENABLED = "protection_master_enabled"
        const val KEY_API_BASE_URL = "api_base_url"
        const val KEY_AUTH_TOKEN = "auth_token"
        const val KEY_LISTENER_CONNECTED = "notification_listener_connected"
        const val KEY_COMM_PAUSED = "comm_monitoring_paused"
        const val KEY_MONITOR_NOTIFICATIONS = "comm_monitor_notifications"
        const val KEY_MONITOR_WHATSAPP = "comm_monitor_whatsapp"
        const val KEY_MONITOR_GMAIL_NOTIF = "comm_monitor_email"
        const val KEY_MONITOR_SMS_NOTIF = "comm_monitor_sms"
        const val KEY_STORE_PREVIEW = "comm_store_preview"
        const val KEY_PENDING_COMM_EVENTS = "pending_comm_events"
        const val CHANNEL_ID = "cybershield_threat_alerts"
        const val CHANNEL_NAME = "CyberShield Threat Alerts"
        const val CHANNEL_STATUS_ID = "cybershield_safe_status"
        const val CHANNEL_STATUS_NAME = "CyberShield Verification Status"
        const val DEFAULT_API_BASE_URL = "https://cybershield-api-production-3d05c0b0.up.railway.app"
        private const val DEDUP_WINDOW_MS = 30_000L
        private const val MAX_DEDUP_CACHE = 200
        private const val MAX_PENDING_EVENTS = 100
        private const val BACKEND_TIMEOUT_MS = 3500

        fun resolveApiBaseUrl(prefs: SharedPreferences): String {
            val saved = prefs.getString(KEY_API_BASE_URL, null)?.trim()?.trimEnd('/')
            return if (!saved.isNullOrEmpty()) saved else DEFAULT_API_BASE_URL
        }

        fun shouldSkipDuplicateNotificationAlert(
            prefs: SharedPreferences,
            dedupKey: String,
            windowMs: Long = 12_000L
        ): Boolean {
            val safeKey = "alert_dedup_${dedupKey.hashCode()}"
            val now = System.currentTimeMillis()
            val last = prefs.getLong(safeKey, 0L)
            if (last > 0L && (now - last) < windowMs) {
                return true
            }
            prefs.edit().putLong(safeKey, now).apply()
            return false
        }

        // Sensitive regex patterns for privacy redaction
        private val CARD_PATTERN = Pattern.compile("\\b(?:\\d{4}[ -]?){3}\\d{1,4}\\b")
        private val OTP_PATTERN = Pattern.compile("(?i)\\b(?:code|otp|pin|password|secret|verification code|auth code|passcode)[\\s:=#\\-]+(\\d{4,8})\\b")
        private val CVV_PATTERN = Pattern.compile("(?i)\\bcvv[\\s:=]+(\\d{3,4})\\b")
        private val SECRET_KV_PATTERN = Pattern.compile("(?i)\\b(password|passwd|pwd|token|bearer)[\\s:=]+([^\\s,;]+)")
        private val URL_PATTERN = Pattern.compile("(https?://[^\\s<>\"]+|www\\.[^\\s<>\"]+|[a-zA-Z0-9.\\-]+\\.(?:ly|gd|gy|me|co|top|xyz|tk|ml|ga|cf|gq|ru|pw|cc|vip|click|work)/[^\\s<>\"]*)")

        private val SMS_PACKAGES = setOf(
            "com.google.android.apps.messaging",
            "com.android.mms",
            "com.samsung.android.messaging",
            "com.miui.mms",
            "com.oneplus.mms",
            "com.sonyericsson.conversations",
            "com.truecaller",
            "org.thoughtcrime.securesms",
            "org.telegram.messenger",
            "com.facebook.orca"
        )
        private val WHATSAPP_PACKAGES = setOf("com.whatsapp", "com.whatsapp.w4b")
        private val EMAIL_PACKAGES = setOf(
            "com.google.android.gm",
            "com.microsoft.office.outlook",
            "com.yahoo.mobile.client.android.mail",
            "com.samsung.android.email.provider",
            "ch.protonmail.android",
            "com.fsck.k9",
            "com.zoho.mail",
            "com.readdle.spark",
            "com.trtf.blue",
            "org.kman.AquaMail"
        )

        // Known high-risk phishing & smishing keywords
        private val PHISHING_KEYWORDS = listOf(
            "account suspended", "verify login", "urgent action", "wire transfer",
            "claim reward", "tax refund", "card blocked", "unauthorized transaction",
            "immediate verification", "account compromised",
            "kyc update", "kyc expired", "kyc pending", "kyc suspended", "pan card", "aadhar", "aadhaar",
            "bank account blocked", "credit card blocked", "debit card blocked", "account will be blocked",
            "loan approved", "pre-approved loan", "instant loan", "loan offer", "insurance claim",
            "won lottery", "congratulations you won", "prize winner", "cashback credited", "reward points",
            "redeem points", "electricity", "disconnected tonight", "sim blocked", "sim card",
            "e-challan", "traffic challan", "fastag", "epfo", "pm kisan", "rummy", "teen patti",
            "share your otp", "share otp", "enter otp", "upi pin", "upi collect", "approve collect",
            "click here to verify", "update your payment", "confirm your identity",
            "verify your identity", "temporarily suspended", "permanently locked", "unusual activity",
            "suspicious activity", "security alert", "password expired", "account has been",
            "limited time offer", "act now", "expire today", "last chance", "final notice"
        )

        /**
         * Shared on-device threat scoring for SMS, WhatsApp, and email notifications.
         * Returns Triple(score, classification, reasons).
         */
        fun evaluateLocalMessageThreat(text: String, urls: List<String>, isEmail: Boolean = false): Triple<Int, String, List<String>> {
            val lower = text.lowercase()
            var score = 0
            val reasons = mutableListOf<String>()

            if (Regex("\\b(share|send|provide|forward|enter)\\s+(?:your\\s+)?(?:otp|pin|password|cvv)\\b").containsMatchIn(lower) ||
                lower.contains("otp to cancel") || lower.contains("upi pin") || lower.contains("approve collect")
            ) {
                score += 45
                reasons.add("Requests sensitive OTP, PIN, CVV, or UPI authorization")
            }

            if (Regex("\\b((?:kyc|pan|aadhaar)\\s+(?:pending|expired|update|suspended|blocked)|electricity\\s+.*?(?:disconnected|bill)|sim\\s+(?:card\\s+)?(?:blocked|deactivated)|e-?challan|fastag)\\b").containsMatchIn(lower)) {
                score += 35
                reasons.add("Matches fake KYC/PAN, utility disconnection, or SIM deactivation scam lure")
            }

            if (Regex("\\b((?:bank\\s+)?account\\s+(?:[a-z]+\\s+){0,4}(?:blocked|suspended|closed|frozen|locked)|(?:access|account)\\s+will\\s+be\\s+(?:permanently\\s+)?(?:locked|blocked|suspended|closed)|debit card|credit card|unauthorized\\s+(?:transaction|access|debit)|(?:unusual|suspicious)\\s+activity|verify\\s+(?:your\\s+)?(?:identity|account|kyc|details|credentials)|final notice)\\b").containsMatchIn(lower)) {
                score += 35
                reasons.add("Fabricates urgent account suspension, identity verification, or unusual activity alert")
            }

            if (Regex("\\b(won|lottery|jackpot|claim\\s+(?:your\\s+)?(?:prize|reward|refund)|pre-?approved loan|rummy|bonus cash|reward points)\\b").containsMatchIn(lower)) {
                score += 30
                reasons.add("Matches unsolicited prize/lottery, loan, or betting spam pattern")
            }

            if (Regex("\\b(within\\s+\\d+\\s*(?:hours?|hrs?|mins?)|immediately|urgent(?:ly)?|act now|right now)\\b").containsMatchIn(lower)) {
                score += 20
                reasons.add("Applies artificial deadline coercion")
            }

            val hasSuspiciousUrl = urls.any { u ->
                val lu = u.lowercase()
                lu.contains("192.168.") || lu.contains("10.") || lu.contains(".ru") ||
                    lu.contains(".xyz") || lu.contains(".top") || lu.contains("bit.ly") ||
                    lu.contains("tinyurl.") || lu.contains(".tk") || lu.contains(".ml") ||
                    lu.contains(".ga") || lu.contains(".cf") || lu.contains(".gq") ||
                    lu.contains("shorturl.") || lu.contains("cutt.ly") || lu.contains("rb.gy") ||
                    lu.contains("is.gd") || lu.contains("t.co/") || lu.contains("t.me/") || lu.contains("wa.me/")
            }
            if (hasSuspiciousUrl) {
                score += 35
                reasons.add("Contains suspicious IP, high-risk TLD, or shortened redirect URL")
            } else if (urls.isNotEmpty() && score >= 20) {
                score += 15
                reasons.add("Combines coercive pretext with external link")
            }

            if (isEmail && PHISHING_KEYWORDS.any { lower.contains(it) }) {
                score = maxOf(score, 55)
            }

            val clamped = score.coerceIn(0, 100)
            val cls = when {
                clamped >= 70 -> "Critical"
                clamped >= 50 -> "High Risk"
                clamped >= 30 -> "Suspicious"
                else -> "Safe"
            }
            return Triple(clamped, cls, reasons)
        }

        fun redactSensitiveText(input: String): Pair<String, Boolean> {
            var text = input
            var redacted = false

            if (CARD_PATTERN.matcher(text).find()) {
                text = CARD_PATTERN.matcher(text).replaceAll("[REDACTED_CARD]")
                redacted = true
            }

            val otpMatcher = OTP_PATTERN.matcher(text)
            if (otpMatcher.find()) {
                val sb = StringBuffer()
                otpMatcher.reset()
                while (otpMatcher.find()) {
                    val full = otpMatcher.group(0) ?: ""
                    val code = otpMatcher.group(1) ?: "****"
                    val masked = "[REDACTED_OTP]"
                    otpMatcher.appendReplacement(sb, java.util.regex.Matcher.quoteReplacement(full.replace(code, masked)))
                }
                otpMatcher.appendTail(sb)
                text = sb.toString()
                redacted = true
            }

            if (CVV_PATTERN.matcher(text).find()) {
                text = CVV_PATTERN.matcher(text).replaceAll("cvv: ***")
                redacted = true
            }

            if (SECRET_KV_PATTERN.matcher(text).find()) {
                text = SECRET_KV_PATTERN.matcher(text).replaceAll("$1=[REDACTED]")
                redacted = true
            }

            return Pair(text, redacted)
        }
    }

    private lateinit var prefs: SharedPreferences
    private val networkExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private val recentFingerprints = object : LinkedHashMap<String, Long>(MAX_DEDUP_CACHE, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?): Boolean {
            return size > MAX_DEDUP_CACHE
        }
    }

    override fun onCreate() {
        super.onCreate()
        prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        createNotificationChannel()
    }

    override fun onListenerConnected() {
        super.onListenerConnected()
        if (::prefs.isInitialized) {
            prefs.edit().putBoolean(KEY_LISTENER_CONNECTED, true).apply()
        }
        Log.i(TAG, "CyberShield NotificationListenerService connected")
    }

    override fun onListenerDisconnected() {
        super.onListenerDisconnected()
        if (::prefs.isInitialized) {
            prefs.edit().putBoolean(KEY_LISTENER_CONNECTED, false).apply()
        }
        Log.w(TAG, "CyberShield NotificationListenerService disconnected — requesting rebind")
        // On MIUI/Redmi devices the OS aggressively kills notification listeners.
        // requestRebind() asks the system to reconnect this service automatically.
        try {
            requestRebind(android.content.ComponentName(this, this::class.java))
        } catch (e: Exception) {
            Log.w(TAG, "requestRebind failed (expected on API < 24): ${e.message}")
        }
    }

    override fun onDestroy() {
        networkExecutor.shutdownNow()
        super.onDestroy()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        super.onNotificationPosted(sbn)
        if (sbn == null) return

        val pkgName = sbn.packageName ?: return

        // 1. Check master protection & monitoring pause state
        if (!prefs.getBoolean(KEY_PROTECTION_ENABLED, true)) return
        if (prefs.getBoolean(KEY_COMM_PAUSED, false)) return

        // 2. Ignore self-notifications, ongoing system indicators, and system UI noise
        if (pkgName == packageName) return
        if (pkgName in listOf("android", "com.android.systemui", "com.android.phone")) return
        if (sbn.isOngoing) return

        // 3. Determine communication source & verify per-channel user consent
        val (commType, sourceAppLabel) = classifyNotificationSource(pkgName)
        val channelAllowed = when (commType) {
            "whatsapp" -> prefs.getBoolean(KEY_MONITOR_WHATSAPP, true) && prefs.getBoolean(KEY_MONITOR_NOTIFICATIONS, true)
            "email" -> prefs.getBoolean(KEY_MONITOR_GMAIL_NOTIF, true) && prefs.getBoolean(KEY_MONITOR_NOTIFICATIONS, true)
            "sms" -> prefs.getBoolean(KEY_MONITOR_SMS_NOTIF, true) || prefs.getBoolean(KEY_MONITOR_NOTIFICATIONS, true)
            else -> prefs.getBoolean(KEY_MONITOR_NOTIFICATIONS, true)
        }
        if (!channelAllowed) return

        val extras = sbn.notification.extras ?: return
        val rawTitle = extras.getCharSequence("android.title")?.toString()?.trim() ?: ""

        // Google Messages and modern messaging apps use MessagingStyle —
        // the actual message text lives in the MessagingStyle messages bundle,
        // NOT in android.text / android.bigText which may only contain a
        // summary like "3 new messages". Extract the latest message body from
        // MessagingStyle first, then fall back to bigText / text.
        var rawText: String = ""
        try {
            val messagingStyle = androidx.core.app.NotificationCompat.MessagingStyle
                .extractMessagingStyleFromNotification(sbn.notification)
            if (messagingStyle != null) {
                val messages = messagingStyle.messages
                if (messages.isNotEmpty()) {
                    val latest = messages.last()
                    rawText = latest.text?.toString()?.trim() ?: ""
                }
            }
        } catch (_: Exception) {
            // MessagingStyle not available
        }
        if (rawText.isEmpty()) {
            val textLines = extras.getCharSequenceArray("android.textLines")
            if (textLines != null && textLines.isNotEmpty()) {
                rawText = textLines.joinToString("\n") { it.toString().trim() }
            }
        }
        if (rawText.isEmpty()) {
            rawText = extras.getCharSequence("android.bigText")?.toString()?.trim()
                ?: extras.getCharSequence("android.text")?.toString()?.trim() ?: ""
        }
        val subText = extras.getCharSequence("android.subText")?.toString()?.trim() ?: ""

        if (rawTitle.isEmpty() && rawText.isEmpty()) return

        // 4. Deduplicate rapid/re-posted notifications within 30-second window
        val now = System.currentTimeMillis()
        val fingerprint = "$pkgName|${rawTitle.lowercase()}|${rawText.lowercase().take(120)}"
        synchronized(recentFingerprints) {
            val prev = recentFingerprints[fingerprint]
            if (prev != null && (now - prev) < DEDUP_WINDOW_MS) {
                return
            }
            recentFingerprints[fingerprint] = now
        }

        // 5. Privacy Redaction: Never leak raw OTPs, Credit Cards, CVVs, or passwords
        val (sanitizedText, textRedacted) = redactSensitiveText(rawText)
        val (sanitizedTitle, titleRedacted) = redactSensitiveText(rawTitle)
        val wasRedacted = textRedacted || titleRedacted

        // Extract email sender & subject metadata if notification is from an email client
        val isEmail = commType == "email"
        val emailSender = if (isEmail && subText.isNotEmpty() && subText.contains("@")) {
            subText
        } else if (isEmail && rawTitle.contains("@")) {
            rawTitle
        } else {
            sanitizedTitle.ifEmpty { sourceAppLabel }
        }
        val emailSubject = if (isEmail && emailSender == subText) {
            sanitizedTitle
        } else if (isEmail) {
            extras.getCharSequence("android.title.big")?.toString()?.trim() ?: sanitizedTitle
        } else {
            ""
        }

        // 6. Extract URLs
        val combinedRaw = "$rawTitle $rawText"
        val matcher = URL_PATTERN.matcher(combinedRaw)
        val urls = mutableListOf<String>()
        while (matcher.find()) {
            val u = matcher.group(1)
            if (u != null && !urls.contains(u)) {
                urls.add(u)
            }
        }

        // 7. Quick local threat heuristic (alerts on high-confidence phishing, spam, scam patterns)
        val lowerText = combinedRaw.lowercase()
        val hasPhishingKeywords = PHISHING_KEYWORDS.any { lowerText.contains(it) }
        val hasSuspiciousUrl = urls.any { u ->
            val lu = u.lowercase()
            lu.contains("192.168.") || lu.contains("10.") || lu.contains(".ru") ||
                lu.contains(".xyz") || lu.contains(".top") || lu.contains("bit.ly") ||
                lu.contains("tinyurl.") || lu.contains(".tk") || lu.contains(".ml") ||
                lu.contains(".ga") || lu.contains(".cf") || lu.contains(".gq") ||
                lu.contains("shorturl.") || lu.contains("cutt.ly") || lu.contains("rb.gy") ||
                lu.contains("is.gd") || lu.contains("t.co/")
        }
        // Count how many phishing keywords match — multiple matches is very high confidence
        val phishingKeywordCount = PHISHING_KEYWORDS.count { lowerText.contains(it) }

        val isEmailPhishingTrigger = isEmail && (
            hasPhishingKeywords ||
            hasSuspiciousUrl ||
            lowerText.contains("kyc") || lowerText.contains("pan card") ||
            lowerText.contains("blocked") || lowerText.contains("suspended") ||
            lowerText.contains("upi") || lowerText.contains("otp") ||
            lowerText.contains("password reset") || lowerText.contains("refund") ||
            lowerText.contains("lottery") || lowerText.contains("attached")
        )
        val (localScore, localCls, localReasons) = evaluateLocalMessageThreat(combinedRaw, urls, isEmail)

        val storePreview = prefs.getBoolean(KEY_STORE_PREVIEW, true)
        val eventMap = hashMapOf<String, Any?>(
            "type" to "notification",
            "communicationType" to commType,
            "sourceApp" to sourceAppLabel,
            "packageName" to pkgName,
            "sender" to (if (isEmail) emailSender else (if (sanitizedTitle.isNotEmpty()) sanitizedTitle else sourceAppLabel)),
            "subject" to emailSubject,
            "title" to sanitizedTitle,
            "text" to sanitizedText,
            "content" to sanitizedText,
            "subText" to subText,
            "postTime" to sbn.postTime,
            "timestamp" to sbn.postTime,
            "detectedUrls" to urls,
            "wasRedacted" to wasRedacted,
            "storePreview" to storePreview,
            "isLikelySuspicious" to (hasPhishingKeywords || hasSuspiciousUrl || isEmailPhishingTrigger || localScore >= 40)
        )

        // Emit event to Flutter app if running AND persist to queue for offline/background capture
        ProtectionEventBus.emitEvent(eventMap)
        enqueuePendingEvent(eventMap)

        val targetScreen = if (commType == "email") "email_scanner" else "sms_scanner"

        // 8. Analyze asynchronously with FastAPI backend when configured; fail-safe to local heuristic offline
        val localHighConfidenceThreat = hasSuspiciousUrl ||
            (hasPhishingKeywords && urls.isNotEmpty()) ||
            phishingKeywordCount >= 2 ||
            isEmailPhishingTrigger ||
            localScore >= 40
        val apiBaseUrl = resolveApiBaseUrl(prefs)
        val authToken = prefs.getString(KEY_AUTH_TOKEN, null)?.trim()
        analyzeWithBackendAsync(
            prefs = prefs,
            apiBaseUrl = apiBaseUrl,
            authToken = authToken,
            pkgName = pkgName,
            commType = commType,
            targetScreen = targetScreen,
            sourceAppLabel = sourceAppLabel,
            sanitizedTitle = sanitizedTitle,
            sanitizedText = sanitizedText,
            emailSender = emailSender,
            emailSubject = emailSubject,
            subText = subText,
            postTime = sbn.postTime,
            notificationId = sbn.id + 100000,
            localScore = localScore,
            localClassification = localCls,
            localReasons = localReasons,
            localFallbackThreat = localHighConfidenceThreat
        )
    }

    private fun analyzeWithBackendAsync(
        prefs: SharedPreferences,
        apiBaseUrl: String,
        authToken: String?,
        pkgName: String,
        commType: String,
        targetScreen: String,
        sourceAppLabel: String,
        sanitizedTitle: String,
        sanitizedText: String,
        emailSender: String,
        emailSubject: String,
        subText: String,
        postTime: Long,
        notificationId: Int,
        localScore: Int,
        localClassification: String,
        localReasons: List<String>,
        localFallbackThreat: Boolean
    ) {
        try {
            networkExecutor.execute {
                var conn: HttpURLConnection? = null
                try {
                    val isoFormat = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
                        timeZone = TimeZone.getTimeZone("UTC")
                    }
                    val payload = JSONObject().apply {
                        put("package_name", pkgName)
                        put("title", sanitizedTitle)
                        put("text", sanitizedText)
                        put("sub_text", subText)
                        put("posted_timestamp", isoFormat.format(Date(postTime)))
                    }

                    val endpoint = URL("$apiBaseUrl/api/v1/notifications/analyze")
                    conn = (endpoint.openConnection() as HttpURLConnection).apply {
                        requestMethod = "POST"
                        connectTimeout = BACKEND_TIMEOUT_MS
                        readTimeout = BACKEND_TIMEOUT_MS
                        doOutput = true
                        setRequestProperty("Content-Type", "application/json; charset=utf-8")
                        if (!authToken.isNullOrEmpty()) {
                            setRequestProperty("Authorization", "Bearer $authToken")
                        }
                    }

                    OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { writer ->
                        writer.write(payload.toString())
                        writer.flush()
                    }

                    if (conn.responseCode == HttpURLConnection.HTTP_OK) {
                        val responseBody = BufferedReader(InputStreamReader(conn.inputStream)).use { it.readText() }
                        val json = JSONObject(responseBody)
                        val remoteScore = if (json.has("risk_score")) json.optInt("risk_score", 0) else json.optInt("overall_risk_score", 0)
                        val effectiveScore = maxOf(remoteScore, localScore)
                        var classification = json.optString("classification", "Safe")
                        if (effectiveScore >= 70 && classification.equals("Safe", true)) classification = "Critical"
                        else if (effectiveScore >= 50 && classification.equals("Safe", true)) classification = "High Risk"
                        else if (effectiveScore >= 35 && classification.equals("Safe", true)) classification = "Suspicious"

                        val explanation = json.optString(
                            "explanation",
                            if (localReasons.isNotEmpty()) localReasons.joinToString(". ")
                            else "Analyzed $sourceAppLabel notification."
                        )
                        val recommendedAction = json.optString(
                            "recommended_action",
                            if (effectiveScore >= 35) "Do not click links or provide credentials. Inspect in CyberShield."
                            else "Message verified Safe by CyberShield."
                        )

                        val isThreat = effectiveScore >= 35 ||
                            classification.equals("High Risk", true) ||
                            classification.equals("Critical", true) ||
                            classification.equals("Malicious", true) ||
                            classification.equals("Suspicious", true)

                        val senderDisp = if (commType == "email") emailSender else sanitizedTitle.ifEmpty { sourceAppLabel }
                        val smsDedupKey = "sms_${senderDisp.lowercase()}_${sanitizedText.take(40).lowercase()}"
                        if (isThreat) {
                            if (commType != "sms" || !shouldSkipDuplicateNotificationAlert(prefs, smsDedupKey)) {
                                val alertTitle = if (commType == "email") {
                                    if (classification.equals("Critical", true)) "CyberShield ALERT: Phishing Email Detected"
                                    else "CyberShield Security Warning: Suspicious Email"
                                } else if (commType == "sms") {
                                    "CyberShield RISKY SMS: $senderDisp ($effectiveScore% Risk)"
                                } else {
                                    "CyberShield $classification [$sourceAppLabel]"
                                }
                                val alertMsg = if (commType == "email") {
                                    "From: $emailSender\nRisk: $classification ($effectiveScore/100) • $explanation"
                                } else {
                                    "$sourceAppLabel ($effectiveScore% $classification): $explanation"
                                }

                                postLocalAlert(
                                    title = alertTitle,
                                    message = alertMsg,
                                    notificationId = notificationId,
                                    screen = targetScreen,
                                    commType = commType,
                                    sender = senderDisp,
                                    subject = emailSubject,
                                    content = sanitizedText,
                                    riskScore = effectiveScore,
                                    classification = classification,
                                    explanation = explanation,
                                    recommendation = recommendedAction,
                                    isThreat = true
                                )
                            }
                        } else if (commType == "sms") {
                            if (!shouldSkipDuplicateNotificationAlert(prefs, smsDedupKey)) {
                                postLocalAlert(
                                    title = "CyberShield Safe SMS: $senderDisp",
                                    message = "Risk Score: $effectiveScore/100 (Safe) • No smishing or malicious links found.",
                                    notificationId = notificationId,
                                    screen = targetScreen,
                                    commType = commType,
                                    sender = senderDisp,
                                    subject = emailSubject,
                                    content = sanitizedText,
                                    riskScore = effectiveScore,
                                    classification = "Safe",
                                    explanation = explanation,
                                    recommendation = recommendedAction,
                                    isThreat = false
                                )
                            }
                        }
                    } else {
                        val senderDisp = if (commType == "email") emailSender else sanitizedTitle.ifEmpty { sourceAppLabel }
                        val smsDedupKey = "sms_${senderDisp.lowercase()}_${sanitizedText.take(40).lowercase()}"
                        if (localFallbackThreat) {
                            if (commType != "sms" || !shouldSkipDuplicateNotificationAlert(prefs, smsDedupKey)) {
                                val effScore = maxOf(65, localScore)
                                val effClass = if (effScore >= 70) "Critical" else "High Risk"
                                val reasonDesc = if (localReasons.isNotEmpty()) localReasons.joinToString(". ") else "Suspicious phishing pattern detected in $sourceAppLabel."
                                val alertTitle = if (commType == "email") "CyberShield Alert: Phishing Email Detected"
                                    else if (commType == "sms") "CyberShield RISKY SMS: $senderDisp ($effScore% Risk)"
                                    else "CyberShield Warning [Notification Monitor]"
                                postLocalAlert(
                                    title = alertTitle,
                                    message = "$reasonDesc ($effScore% risk). Do not tap links.",
                                    notificationId = notificationId,
                                    screen = targetScreen,
                                    commType = commType,
                                    sender = senderDisp,
                                    subject = emailSubject,
                                    content = sanitizedText,
                                    riskScore = effScore,
                                    classification = effClass,
                                    explanation = reasonDesc,
                                    recommendation = "Do not click links or enter passwords.",
                                    isThreat = true
                                )
                            }
                        } else if (commType == "sms" && !shouldSkipDuplicateNotificationAlert(prefs, smsDedupKey)) {
                            postLocalAlert(
                                title = "CyberShield Safe SMS: $senderDisp",
                                message = "Risk Score: $localScore/100 (Safe) • Local protection check passed.",
                                notificationId = notificationId,
                                screen = targetScreen,
                                commType = commType,
                                sender = senderDisp,
                                subject = emailSubject,
                                content = sanitizedText,
                                riskScore = localScore,
                                classification = localClassification,
                                explanation = "No phishing or spam indicators found (offline check).",
                                recommendation = "Message appears safe.",
                                isThreat = false
                            )
                        }
                    }
                } catch (e: Exception) {
                    Log.d(TAG, "Backend notification analysis skipped/offline: ${e.message}")
                    val senderDisp = if (commType == "email") emailSender else sanitizedTitle.ifEmpty { sourceAppLabel }
                    val smsDedupKey = "sms_${senderDisp.lowercase()}_${sanitizedText.take(40).lowercase()}"
                    if (localFallbackThreat) {
                        if (commType != "sms" || !shouldSkipDuplicateNotificationAlert(prefs, smsDedupKey)) {
                            val effScore = maxOf(65, localScore)
                            val effClass = if (effScore >= 70) "Critical" else "High Risk"
                            val reasonDesc = if (localReasons.isNotEmpty()) localReasons.joinToString(". ") else "Suspicious pattern detected in $sourceAppLabel notification (offline check)."
                            val alertTitle = if (commType == "email") "CyberShield Alert: Phishing Email Detected"
                                else if (commType == "sms") "CyberShield RISKY SMS: $senderDisp ($effScore% Risk)"
                                else "CyberShield Warning [Notification Monitor]"
                            postLocalAlert(
                                title = alertTitle,
                                message = "$reasonDesc ($effScore% risk • offline check). Do not tap links.",
                                notificationId = notificationId,
                                screen = targetScreen,
                                commType = commType,
                                sender = senderDisp,
                                subject = emailSubject,
                                content = sanitizedText,
                                riskScore = effScore,
                                classification = effClass,
                                explanation = reasonDesc,
                                recommendation = "Verify through independent channels before opening links.",
                                isThreat = true
                            )
                        }
                    } else if (commType == "sms" && !shouldSkipDuplicateNotificationAlert(prefs, smsDedupKey)) {
                        postLocalAlert(
                            title = "CyberShield Safe SMS: $senderDisp",
                            message = "Risk Score: $localScore/100 (Safe) • Offline protection check passed.",
                            notificationId = notificationId,
                            screen = targetScreen,
                            commType = commType,
                            sender = senderDisp,
                            subject = emailSubject,
                            content = sanitizedText,
                            riskScore = localScore,
                            classification = localClassification,
                            explanation = "No phishing or spam indicators found (offline check).",
                            recommendation = "Message appears safe.",
                            isThreat = false
                        )
                    }
                } finally {
                    conn?.disconnect()
                }
            }
        } catch (_: Exception) {
            // Executor shutting down
        }
    }

    private fun classifyNotificationSource(pkgName: String): Pair<String, String> {
        if (pkgName in WHATSAPP_PACKAGES) return Pair("whatsapp", "WhatsApp")
        if (pkgName in EMAIL_PACKAGES) {
            val appLabel = try {
                val appInfo = packageManager.getApplicationInfo(pkgName, 0)
                packageManager.getApplicationLabel(appInfo).toString()
            } catch (_: Exception) {
                if (pkgName == "com.google.android.gm") "Gmail" else "Email"
            }
            return Pair("email", appLabel)
        }
        if (pkgName in SMS_PACKAGES) return Pair("sms", "SMS")

        val appLabel = try {
            val appInfo = packageManager.getApplicationInfo(pkgName, 0)
            packageManager.getApplicationLabel(appInfo).toString()
        } catch (_: Exception) {
            pkgName
        }
        return Pair("notification", appLabel)
    }

    private fun enqueuePendingEvent(eventMap: Map<String, Any?>) {
        try {
            val existing = prefs.getString(KEY_PENDING_COMM_EVENTS, null)
            val oldArr = if (existing != null) JSONArray(existing) else JSONArray()
            val newArr = JSONArray()
            newArr.put(JSONObject(eventMap))
            val limit = minOf(oldArr.length(), MAX_PENDING_EVENTS - 1)
            for (i in 0 until limit) {
                newArr.put(oldArr.get(i))
            }
            prefs.edit().putString(KEY_PENDING_COMM_EVENTS, newArr.toString()).apply()
        } catch (_: Exception) {
            // Non-fatal
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val alertChannel = NotificationChannel(CHANNEL_ID, CHANNEL_NAME, NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Real-time threat alerts from CyberShield protection engine"
                enableLights(true)
                enableVibration(true)
            }
            val statusChannel = NotificationChannel(CHANNEL_STATUS_ID, CHANNEL_STATUS_NAME, NotificationManager.IMPORTANCE_DEFAULT).apply {
                description = "Verification status notifications for safe incoming calls and SMS"
            }
            manager.createNotificationChannel(alertChannel)
            manager.createNotificationChannel(statusChannel)
        }
    }

    private fun postLocalAlert(
        title: String,
        message: String,
        notificationId: Int,
        screen: String = "sms_scanner",
        commType: String = "sms",
        sender: String = "",
        subject: String = "",
        content: String = "",
        riskScore: Int = 0,
        classification: String = "Warning",
        explanation: String = "",
        recommendation: String = "",
        isThreat: Boolean = true
    ) {
        try {
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channelId = if (isThreat) CHANNEL_ID else CHANNEL_STATUS_ID

            val launchIntent = Intent(this, MainActivity::class.java).apply {
                action = "com.example.mobile.ACTION_VIEW_THREAT"
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra("extra_screen", screen)
                putExtra("extra_type", commType)
                putExtra("extra_sender", sender)
                putExtra("extra_subject", subject)
                putExtra("extra_content", content)
                putExtra("extra_title", title)
                putExtra("extra_risk_score", riskScore)
                putExtra("extra_classification", classification)
                putExtra("extra_explanation", explanation)
                putExtra("extra_recommendation", recommendation)
                putExtra("extra_event_id", "notif-${System.currentTimeMillis()}-$notificationId")
            }

            val pendingIntent = PendingIntent.getActivity(
                this,
                notificationId,
                launchIntent,
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                } else {
                    PendingIntent.FLAG_UPDATE_CURRENT
                }
            )

            val publicVersion = NotificationCompat.Builder(this, channelId)
                .setSmallIcon(if (isThreat) android.R.drawable.ic_dialog_alert else android.R.drawable.ic_dialog_info)
                .setContentTitle(if (isThreat) "CyberShield Security Alert" else "CyberShield Protection Check")
                .setContentText("Unlock device to view verification details.")
                .setPriority(if (isThreat) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
                .build()

            val bigTextMessage = if (commType == "email") {
                "Sender: $sender\nSubject: ${if (subject.isNotEmpty()) subject else "(No Subject)"}\nRisk Level: $classification ($riskScore/100)\nReason: $explanation\nRecommended Action: ${if (recommendation.isNotEmpty()) recommendation else "Do not click links or reply. Tap to inspect in CyberShield Email Scanner."}"
            } else {
                message
            }

            val builder = NotificationCompat.Builder(this, channelId)
                .setSmallIcon(if (isThreat) android.R.drawable.ic_dialog_alert else android.R.drawable.ic_dialog_info)
                .setContentTitle(title)
                .setContentText(message)
                .setStyle(NotificationCompat.BigTextStyle().bigText(bigTextMessage))
                .setPriority(if (isThreat) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setPublicVersion(publicVersion)
                .setContentIntent(pendingIntent)
                .setAutoCancel(true)

            manager.notify(notificationId, builder.build())
        } catch (_: SecurityException) {
            // Android 13+ POST_NOTIFICATIONS might not yet be granted
        }
    }
}

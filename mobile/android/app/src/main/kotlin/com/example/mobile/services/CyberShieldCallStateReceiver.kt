package com.example.mobile.services

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.ContactsContract
import android.telephony.TelephonyManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.example.mobile.MainActivity
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

/**
 * Permission-based incoming call metadata receiver (Android 9+ compatible).
 * Complements Android 10+ CallScreeningService so Android 9 devices (e.g. Redmi Y2)
 * can still record, screen against TRAI spam heuristics, and alert on fraudulent callers
 * when the user grants READ_PHONE_STATE + READ_CALL_LOG and enables call monitoring.
 *
 * Strictly metadata only — NEVER records or accesses call audio.
 */
class CyberShieldCallStateReceiver : BroadcastReceiver() {

    companion object {
        const val PREFS_NAME = "cybershield_protection_prefs"
        const val KEY_PROTECTION_ENABLED = "protection_master_enabled"
        const val KEY_COMM_PAUSED = "comm_monitoring_paused"
        const val KEY_MONITOR_CALLS = "comm_monitor_calls"
        const val KEY_API_BASE_URL = "api_base_url"
        const val KEY_AUTH_TOKEN = "auth_token"
        const val KEY_PENDING_COMM_EVENTS = "pending_comm_events"
        const val CHANNEL_ID = "cybershield_threat_alerts"
        const val CHANNEL_NAME = "CyberShield Threat Alerts"
        private const val MAX_PENDING_EVENTS = 100
        private const val BACKEND_TIMEOUT_MS = 3000

        @Volatile
        private var lastNumber: String? = null
        @Volatile
        private var lastTimestamp: Long = 0L

        /**
         * Quick local heuristic check for known spam caller patterns
         * (Carrier CNAP spam alerts, TRAI 140 / 1600 telemarketing, commercial cloud telephony,
         *  toll-free outbound spoofing, Wangiri international prefixes, synthetic VoIP).
         */
        fun evaluatePhoneHeuristic(rawNumber: String, callerName: String? = null): Pair<Int, String?> {
            // 1. Check Carrier CNAP / Dialer spam label first (e.g. "🚫 Spam Alert From Jio")
            if (!callerName.isNullOrBlank()) {
                val lowName = callerName.lowercase()
                if (lowName.contains("spam alert") ||
                    lowName.contains("suspected spam") ||
                    lowName.contains("likely spam") ||
                    lowName.contains("verified spam") ||
                    lowName.contains("🚫") ||
                    lowName.contains("⚠️") ||
                    (lowName.contains("spam") && (lowName.contains("jio") || lowName.contains("airtel") || lowName.contains("alert") || lowName.contains("caller")))
                ) {
                    return Pair(85, "Carrier/Telecom Caller ID flagged '$callerName' as spam.")
                }
                if (lowName.contains("spam") ||
                    lowName.contains("scam") ||
                    lowName.contains("fraud") ||
                    lowName.contains("telemarket") ||
                    lowName.contains("telecaller") ||
                    lowName.contains("loan offer") ||
                    lowName.contains("robocall") ||
                    lowName.contains("amaze te")
                ) {
                    return Pair(65, "Caller label '$callerName' contains telemarketing/spam indicators.")
                }
            }

            val digits = rawNumber.replace(Regex("[^0-9]"), "")
            var national = digits
            if (digits.startsWith("91") && digits.length >= 11) {
                national = digits.substring(2)
            } else if (digits.startsWith("0") && digits.length >= 10) {
                national = digits.substring(1)
            }

            if (national.startsWith("140") && national.length in 9..11) {
                return Pair(75, "Matches Indian TRAI 140 telemarketing spam series.")
            }
            if (national.startsWith("160") && national.length in 9..11) {
                return Pair(65, "Matches Indian TRAI 160/1600 automated tele-calling/commercial series.")
            }
            if ((national.startsWith("1800") || national.startsWith("1860")) && national.length >= 10) {
                return Pair(50, "Toll-free prefix appearing as outbound caller ID (vishing/spoof risk).")
            }
            val cloudPrefixes = listOf(
                "80370", "80371", "80688", "80689", "80690", "80458", "80459",
                "79690", "79691", "79480", "22690", "22691", "12068"
            )
            if (national.length == 10 && cloudPrefixes.any { national.startsWith(it) }) {
                return Pair(50, "Matches commercial cloud-telephony bulk dialer prefix often used by telemarketers.")
            }
            val trimmed = rawNumber.trim()
            if (trimmed.startsWith("+") || trimmed.startsWith("00")) {
                val intlDigits = if (trimmed.startsWith("00")) digits.drop(2) else digits
                val wangiriPrefixes = listOf("234", "224", "252", "216", "371", "375", "381", "881", "882", "883", "1900", "900")
                if (wangiriPrefixes.any { intlDigits.startsWith(it) }) {
                    return Pair(70, "High-risk international premium/Wangiri callback scam prefix.")
                }
            }
            if (digits.length in 1..6 || digits.length > 15 || Regex("(\\d)\\1{4,}").containsMatchIn(digits)) {
                return Pair(65, "Abnormal or repetitive digit pattern consistent with spoofed VoIP caller IDs.")
            }
            return Pair(0, null)
        }

        /**
         * Check BOTH native protection prefs and synced Flutter Community Threat Cache
         * across normalized phone variants (+91..., 91..., 0..., raw 10-digit).
         */
        fun isPhoneInLocalSpamCache(context: Context, prefs: SharedPreferences, rawNumber: String): Boolean {
            val cleanNumber = rawNumber.replace(Regex("[^0-9+]"), "")
            val digits = rawNumber.replace(Regex("[^0-9]"), "")
            val candidates = linkedSetOf(rawNumber.trim(), cleanNumber, digits)
            if (digits.isNotEmpty()) {
                candidates.add("+$digits")
                if (digits.length >= 10) {
                    val last10 = digits.takeLast(10)
                    candidates.add(last10)
                    candidates.add("0$last10")
                    candidates.add("91$last10")
                    candidates.add("+91$last10")
                }
            }
            for (c in candidates) {
                if (c.isNotEmpty() && prefs.getBoolean("spam_number_$c", false)) {
                    return true
                }
            }

            return try {
                val flutterPrefs = context.getSharedPreferences("FlutterSharedPreferences", Context.MODE_PRIVATE)
                val cacheRaw = flutterPrefs.getString("flutter.cs_community_threat_cache_v1", null) ?: return false
                val cacheJson = JSONObject(cacheRaw)
                candidates.any { c -> c.isNotEmpty() && cacheJson.optBoolean(c, false) }
            } catch (_: Exception) {
                false
            }
        }
    }

    private val executor = Executors.newSingleThreadExecutor()

    override fun onReceive(context: Context?, intent: Intent?) {
        if (context == null || intent == null) return
        if (intent.action != TelephonyManager.ACTION_PHONE_STATE_CHANGED) return

        val state = intent.getStringExtra(TelephonyManager.EXTRA_STATE)
        if (state != TelephonyManager.EXTRA_STATE_RINGING) return

        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_PROTECTION_ENABLED, true)) return
        if (prefs.getBoolean(KEY_COMM_PAUSED, false)) return
        if (!prefs.getBoolean(KEY_MONITOR_CALLS, true)) return

        @Suppress("DEPRECATION")
        val incomingNumber = intent.getStringExtra(TelephonyManager.EXTRA_INCOMING_NUMBER)?.trim()
        if (incomingNumber.isNullOrEmpty()) return

        // Deduplicate duplicate RINGING broadcasts fired by Android for the same call
        val now = System.currentTimeMillis()
        if (incomingNumber == lastNumber && (now - lastTimestamp) < 15_000L) {
            return
        }
        lastNumber = incomingNumber
        lastTimestamp = now

        val contactName = lookupContactName(context, incomingNumber)
        val (nameScore, _) = evaluatePhoneHeuristic(incomingNumber, contactName)
        val isKnownContact = if (hasContactsPermission(context)) (contactName != null && nameScore == 0) else null

        // Always screen every incoming call (Safe OR Risky) unless CallScreeningService already handled this ring
        val pendingResult = goAsync()
        executor.execute {
            try {
                screenAndAlertCaller(context.applicationContext, prefs, incomingNumber, contactName, isKnownContact, now)
            } finally {
                try { pendingResult.finish() } catch (_: Exception) {}
            }
        }
    }

    private fun screenAndAlertCaller(
        context: Context,
        prefs: SharedPreferences,
        incomingNumber: String,
        contactName: String?,
        isKnownContact: Boolean?,
        timestamp: Long
    ) {
        val cleanNumber = incomingNumber.replace(Regex("[^0-9+]"), "")
        // Skip duplicate screening/alert if Android 10+ CallScreeningService just processed this ring within 15s
        if (CyberShieldNotificationListenerService.shouldSkipDuplicateNotificationAlert(prefs, "call_$cleanNumber", 15_000L)) {
            return
        }

        val isLocalKnownSpam = isPhoneInLocalSpamCache(context, prefs, incomingNumber)

        val (heuristicScore, heuristicReason) = evaluatePhoneHeuristic(incomingNumber, contactName)
        var spamScore = if (isLocalKnownSpam) maxOf(85, heuristicScore) else heuristicScore
        var explanation = if (isLocalKnownSpam) {
            "Matched locally cached verified spam caller."
        } else {
            heuristicReason ?: (if (isKnownContact == true) "Saved contact ($contactName) verified Safe." else "No spam reports or telecom risk patterns found.")
        }
        var classification = when {
            spamScore >= 70 -> "High Risk"
            spamScore >= 25 -> "Suspicious"
            else -> "Safe"
        }

        // Try live backend check (falls back to cloud URL if preference not yet saved)
        val apiBaseUrl = CyberShieldNotificationListenerService.resolveApiBaseUrl(prefs)
        val authToken = prefs.getString(KEY_AUTH_TOKEN, null)?.trim()
        run {
            var conn: HttpURLConnection? = null
            try {
                val url = URL("$apiBaseUrl/api/v1/calls/screen")
                conn = (url.openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = BACKEND_TIMEOUT_MS
                    readTimeout = BACKEND_TIMEOUT_MS
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json")
                    if (!authToken.isNullOrEmpty()) {
                        setRequestProperty("Authorization", "Bearer $authToken")
                    }
                }
                val payload = JSONObject().apply {
                    put("phone_number", incomingNumber)
                    if (!contactName.isNullOrEmpty()) {
                        put("caller_name", contactName)
                    }
                }
                OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(payload.toString()); it.flush() }
                if (conn.responseCode == HttpURLConnection.HTTP_OK) {
                    val body = BufferedReader(InputStreamReader(conn.inputStream)).use { it.readText() }
                    val json = JSONObject(body)
                    val remoteScore = json.optInt("spam_score", 0)
                    val remoteClass = json.optString("classification", classification)
                    val remoteExpl = json.optString("explanation", explanation)
                    if (remoteScore >= spamScore) {
                        spamScore = remoteScore
                        classification = remoteClass
                        explanation = remoteExpl
                    }
                }
            } catch (_: Exception) {
                // Fail-safe to local heuristics
            } finally {
                conn?.disconnect()
            }
        }

        val isSpam = spamScore >= 25 || isLocalKnownSpam
        val eventMap = hashMapOf<String, Any?>(
            "type" to "comm_call",
            "communicationType" to "call",
            "sourceApp" to "Phone Call",
            "sender" to incomingNumber,
            "phoneNumber" to incomingNumber,
            "callerName" to contactName,
            "isKnownContact" to (isKnownContact == true && !isSpam),
            "isKnownSpam" to isSpam,
            "spamScore" to spamScore,
            "classification" to classification,
            "explanation" to explanation,
            "callStatus" to "incoming",
            "timestamp" to timestamp
        )

        ProtectionEventBus.emitEvent(eventMap)
        enqueuePendingEvent(prefs, eventMap)

        postCallWarningAlert(context, incomingNumber, classification, spamScore, explanation, isThreat = isSpam)
    }

    private fun postCallWarningAlert(
        context: Context,
        phoneNumber: String,
        classification: String,
        spamScore: Int,
        explanation: String,
        isThreat: Boolean = true
    ) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val statusChannelId = CyberShieldNotificationListenerService.CHANNEL_STATUS_ID
        val targetChannelId = if (isThreat) CHANNEL_ID else statusChannelId

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val alertChannel = NotificationChannel(
                CHANNEL_ID,
                CHANNEL_NAME,
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "CyberShield Threat Alerts"
                enableLights(true)
                enableVibration(true)
            }
            val safeChannel = NotificationChannel(
                statusChannelId,
                CyberShieldNotificationListenerService.CHANNEL_STATUS_NAME,
                NotificationManager.IMPORTANCE_DEFAULT
            )
            manager.createNotificationChannel(alertChannel)
            manager.createNotificationChannel(safeChannel)
        }

        val launchIntent = Intent(context, MainActivity::class.java).apply {
            action = "com.example.mobile.ACTION_VIEW_THREAT"
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("extra_screen", "call_screening")
            putExtra("extra_type", "call")
            putExtra("extra_phone_number", phoneNumber)
            putExtra("extra_risk_score", spamScore)
            putExtra("extra_classification", classification)
            putExtra("extra_explanation", explanation)
            putExtra("extra_event_id", "call-${System.currentTimeMillis()}-$phoneNumber")
        }

        val pendingIntent = PendingIntent.getActivity(
            context,
            phoneNumber.hashCode(),
            launchIntent,
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
        )

        val title = if (isThreat) {
            "CyberShield RISKY Caller: $phoneNumber ($spamScore% Risk)"
        } else {
            "CyberShield Safe Call: $phoneNumber"
        }
        val body = if (isThreat) {
            "Incoming caller $phoneNumber flagged with $spamScore% spam risk ($classification). $explanation Decline or do not share OTPs."
        } else {
            "Risk Score: $spamScore/100 (Safe) • $explanation"
        }

        val builder = NotificationCompat.Builder(context, targetChannelId)
            .setSmallIcon(if (isThreat) android.R.drawable.ic_dialog_alert else android.R.drawable.ic_dialog_info)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(if (isThreat) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)

        try {
            manager.notify(phoneNumber.hashCode() + 300000, builder.build())
        } catch (_: SecurityException) {
            // Permission catch
        }
    }

    private fun hasContactsPermission(context: Context): Boolean {
        return ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.READ_CONTACTS
        ) == PackageManager.PERMISSION_GRANTED
    }

    private fun lookupContactName(context: Context, phoneNumber: String): String? {
        if (!hasContactsPermission(context)) return null
        return try {
            val uri = Uri.withAppendedPath(
                ContactsContract.PhoneLookup.CONTENT_FILTER_URI,
                Uri.encode(phoneNumber)
            )
            context.contentResolver.query(
                uri,
                arrayOf(ContactsContract.PhoneLookup.DISPLAY_NAME),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun enqueuePendingEvent(prefs: SharedPreferences, eventMap: Map<String, Any?>) {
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
            // Non-fatal queue write error
        }
    }
}

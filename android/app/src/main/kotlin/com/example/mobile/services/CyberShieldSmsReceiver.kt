package com.example.mobile.services

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.Build
import android.provider.Telephony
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
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Executors
import java.util.regex.Pattern

/**
 * Permission-based incoming SMS BroadcastReceiver.
 * Evaluates incoming SMS via FastAPI backend + instant on-device smishing heuristics,
 * posts lock-screen-safe threat alerts, and queues records for Communication History sync.
 * Never logs raw OTPs, cards, or passwords.
 */
class CyberShieldSmsReceiver : BroadcastReceiver() {

    companion object {
        const val PREFS_NAME = "cybershield_protection_prefs"
        const val KEY_PROTECTION_ENABLED = "protection_master_enabled"
        const val KEY_COMM_PAUSED = "comm_monitoring_paused"
        const val KEY_MONITOR_SMS = "comm_monitor_sms"
        const val KEY_STORE_PREVIEW = "comm_store_preview"
        const val KEY_API_BASE_URL = "api_base_url"
        const val KEY_AUTH_TOKEN = "auth_token"
        const val KEY_PENDING_COMM_EVENTS = "pending_comm_events"
        const val CHANNEL_ID = "cybershield_threat_alerts"
        private const val MAX_PENDING_EVENTS = 100
        private const val BACKEND_TIMEOUT_MS = 3500
        private val URL_PATTERN = Pattern.compile("(https?://[^\\s<>\"]+|www\\.[^\\s<>\"]+|[a-zA-Z0-9.\\-]+\\.(?:ly|gd|gy|me|co|top|xyz|tk|ml|ga|cf|gq|ru|pw|cc|vip|click|work)/[^\\s<>\"]*)")
    }

    private val executor = Executors.newSingleThreadExecutor()

    override fun onReceive(context: Context?, intent: Intent?) {
        if (context == null || intent == null) return
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return

        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_PROTECTION_ENABLED, true)) return
        if (prefs.getBoolean(KEY_COMM_PAUSED, false)) return
        // If user explicitly turned off SMS monitoring in settings, respect it; otherwise default active since Android RECEIVE_SMS was granted
        if (prefs.contains(KEY_MONITOR_SMS) && !prefs.getBoolean(KEY_MONITOR_SMS, true)) return

        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
        if (messages.isNullOrEmpty()) return

        // Group multipart SMS by originating address
        val grouped = LinkedHashMap<String, StringBuilder>()
        var latestTimestamp = System.currentTimeMillis()
        for (msg in messages) {
            val sender = msg.displayOriginatingAddress ?: msg.originatingAddress ?: "Unknown Sender"
            val body = msg.messageBody ?: ""
            grouped.getOrPut(sender) { StringBuilder() }.append(body)
            if (msg.timestampMillis > 0) {
                latestTimestamp = msg.timestampMillis
            }
        }

        val storePreview = prefs.getBoolean(KEY_STORE_PREVIEW, true)
        val appContext = context.applicationContext
        val pendingResult = goAsync()

        executor.execute {
            try {
                for ((sender, bodyBuilder) in grouped) {
                    val rawBody = bodyBuilder.toString().trim()
                    if (rawBody.isEmpty()) continue

                    val (sanitizedBody, wasRedacted) = CyberShieldNotificationListenerService.redactSensitiveText(rawBody)

                    // Extract URLs and compute instant on-device smishing assessment
                    val urls = mutableListOf<String>()
                    val m = URL_PATTERN.matcher(rawBody)
                    while (m.find()) {
                        m.group(1)?.let { if (!urls.contains(it)) urls.add(it) }
                    }
                    val (localScore, localClass, localReasons) =
                        CyberShieldNotificationListenerService.evaluateLocalMessageThreat(rawBody, urls, isEmail = false)

                    val eventMap = hashMapOf<String, Any?>(
                        "type" to "comm_sms",
                        "communicationType" to "sms",
                        "sourceApp" to "SMS",
                        "sender" to sender,
                        "content" to sanitizedBody,
                        "detectedUrls" to urls,
                        "storePreview" to storePreview,
                        "wasRedacted" to wasRedacted,
                        "riskScore" to localScore,
                        "classification" to localClass,
                        "timestamp" to latestTimestamp
                    )

                    ProtectionEventBus.emitEvent(eventMap)
                    enqueuePendingEvent(prefs, eventMap)

                    // Query backend API when reachable; fall back seamlessly to local smishing heuristics
                    var finalScore = localScore
                    var finalClass = localClass
                    var explanation = if (localReasons.isNotEmpty()) {
                        localReasons.joinToString(". ") + "."
                    } else {
                        "Suspicious smishing pattern detected in incoming SMS."
                    }

                    val apiBaseUrl = CyberShieldNotificationListenerService.resolveApiBaseUrl(prefs)
                    val authToken = prefs.getString(KEY_AUTH_TOKEN, null)?.trim()
                    run {
                        var conn: HttpURLConnection? = null
                        try {
                            val isoFormat = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
                                timeZone = TimeZone.getTimeZone("UTC")
                            }
                            val payload = JSONObject().apply {
                                put("package_name", "com.android.mms")
                                put("title", sender)
                                put("text", sanitizedBody)
                                put("posted_timestamp", isoFormat.format(Date(latestTimestamp)))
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
                            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { w ->
                                w.write(payload.toString())
                                w.flush()
                            }
                            if (conn.responseCode == HttpURLConnection.HTTP_OK) {
                                val respStr = BufferedReader(InputStreamReader(conn.inputStream)).use { it.readText() }
                                val json = JSONObject(respStr)
                                val remoteScore = if (json.has("risk_score")) json.optInt("risk_score", 0) else json.optInt("overall_risk_score", 0)
                                if (remoteScore > finalScore) {
                                    finalScore = remoteScore
                                    finalClass = json.optString("classification", finalClass)
                                    explanation = json.optString("explanation", explanation)
                                }
                            }
                        } catch (_: Exception) {
                            // Offline safe fallback already computed in localScore
                        } finally {
                            conn?.disconnect()
                        }
                    }

                    val isThreat = finalScore >= 35 ||
                        finalClass.equals("Suspicious", true) ||
                        finalClass.equals("High Risk", true) ||
                        finalClass.equals("Critical", true) ||
                        finalClass.equals("Malicious", true)

                    val smsDedupKey = "sms_${sender.lowercase()}_${sanitizedBody.take(40).lowercase()}"
                    if (!CyberShieldNotificationListenerService.shouldSkipDuplicateNotificationAlert(prefs, smsDedupKey)) {
                        postSmsThreatAlert(
                            context = appContext,
                            sender = sender,
                            sanitizedBody = sanitizedBody,
                            classification = if (isThreat) finalClass else "Safe",
                            riskScore = finalScore,
                            explanation = if (isThreat) explanation else "No smishing or malicious links found.",
                            isThreat = isThreat
                        )
                    }
                }
            } finally {
                try {
                    pendingResult.finish()
                } catch (_: Exception) {}
            }
        }
    }

    private fun postSmsThreatAlert(
        context: Context,
        sender: String,
        sanitizedBody: String,
        classification: String,
        riskScore: Int,
        explanation: String,
        isThreat: Boolean = true
    ) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val statusChannelId = CyberShieldNotificationListenerService.CHANNEL_STATUS_ID
        val targetChannelId = if (isThreat) CHANNEL_ID else statusChannelId

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val alertChannel = NotificationChannel(
                CHANNEL_ID,
                "CyberShield Threat Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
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
            putExtra("extra_screen", "sms_scanner")
            putExtra("extra_type", "sms")
            putExtra("extra_sender", sender)
            putExtra("extra_content", sanitizedBody)
            putExtra("extra_title", if (isThreat) "CyberShield: $classification SMS" else "CyberShield Safe SMS")
            putExtra("extra_risk_score", riskScore)
            putExtra("extra_classification", classification)
            putExtra("extra_explanation", explanation)
            putExtra("extra_event_id", "sms-${System.currentTimeMillis()}-${sender.hashCode()}")
        }

        val pendingIntent = PendingIntent.getActivity(
            context,
            (sender.hashCode() + 200000),
            launchIntent,
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
        )

        val publicVersion = NotificationCompat.Builder(context, targetChannelId)
            .setSmallIcon(if (isThreat) android.R.drawable.ic_dialog_alert else android.R.drawable.ic_dialog_info)
            .setContentTitle(if (isThreat) "CyberShield SMS Security Alert" else "CyberShield Safe SMS Verified")
            .setContentText("Unlock device to inspect SMS scan details.")
            .setPriority(if (isThreat) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .build()

        val title = if (isThreat) {
            "CyberShield RISKY SMS: $sender ($riskScore% $classification)"
        } else {
            "CyberShield Safe SMS: $sender"
        }
        val body = if (isThreat) {
            "$riskScore% threat risk • $explanation Tap to inspect in SMS Scanner."
        } else {
            "Risk Score: $riskScore/100 (Safe) • $explanation"
        }

        val builder = NotificationCompat.Builder(context, targetChannelId)
            .setSmallIcon(if (isThreat) android.R.drawable.ic_dialog_alert else android.R.drawable.ic_dialog_info)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(if (isThreat) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion)
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)

        try {
            manager.notify((sender.hashCode() and 0x0FFFFFFF) + 200000, builder.build())
        } catch (_: SecurityException) {
            // POST_NOTIFICATIONS runtime permission may not be granted yet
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

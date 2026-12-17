package com.traceguard.inboxshield.alerts

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.traceguard.inboxshield.MainActivity
import com.traceguard.inboxshield.data.preferences.SettingsStore
import com.traceguard.inboxshield.domain.model.Message
import com.traceguard.inboxshield.domain.model.RiskVerdict
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class ThreatAlertNotifier @Inject constructor(
    @ApplicationContext private val context: Context,
    private val cooldownStore: AlertCooldownStore,
    private val settingsStore: SettingsStore
) {
    private val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

    init {
        ensureChannels()
    }

    fun ensureChannels() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val critical = NotificationChannel(
            CHANNEL_CRITICAL,
            "Critical Threat Alerts",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "High-risk phishing, OTP theft, and prompt-injection blocks"
            enableVibration(true)
            vibrationPattern = longArrayOf(0L, 120L, 80L, 120L)
            setShowBadge(true)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }

        val suspicious = NotificationChannel(
            CHANNEL_SUSPICIOUS,
            "Suspicious Message Alerts",
            NotificationManager.IMPORTANCE_DEFAULT
        ).apply {
            description = "Medium-risk suspicious messages"
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }

        val digest = NotificationChannel(
            CHANNEL_DIGEST,
            "Threat Digest Summary",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Grouped summary of repeated threat alerts"
        }

        manager.createNotificationChannels(listOf(critical, suspicious, digest))
    }

    fun notifyIfThreat(
        message: Message,
        sbnKey: String? = null,
        updatedAfterDeepScan: Boolean = false
    ) {
        if (message.verdict == RiskVerdict.SAFE || message.verdict == RiskVerdict.CONTENT_REDACTED_BY_OS) {
            return
        }
        val settings = settingsStore.state.value
        if (message.verdict == RiskVerdict.SUSPICIOUS && !settings.mediumAlertsEnabled) {
            return
        }
        if (!hasPostPermission()) return

        val category = message.matchedRules.firstOrNull() ?: message.verdict.name
        val decision = cooldownStore.evaluate(
            canonicalSender = message.sender,
            primaryCategory = category,
            verdict = message.verdict,
            cooldownMs = settings.cooldownMinutes * 60_000L
        )
        if (!decision.shouldNotify) return

        val notifId = (message.sender.lowercase() + "|" + category).hashCode()
        val channel = if (message.verdict == RiskVerdict.BLOCKED) CHANNEL_CRITICAL else CHANNEL_SUSPICIOUS

        val notification = buildNotification(
            message = message,
            channel = channel,
            notifId = notifId,
            decision = decision,
            sbnKey = sbnKey,
            updatedAfterDeepScan = updatedAfterDeepScan,
            showDismissSource = sbnKey != null && settings.autoQuarantineEnabled
        )

        NotificationManagerCompat.from(context).notify(notifId, notification)
        postGroupSummary()
    }

    internal fun buildNotification(
        message: Message,
        channel: String,
        notifId: Int,
        decision: AlertDecision,
        sbnKey: String?,
        updatedAfterDeepScan: Boolean,
        showDismissSource: Boolean
    ): Notification {
        val inspectIntent = Intent(context, MainActivity::class.java).apply {
            setPackage(context.packageName)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_MESSAGE_ID, message.id)
        }
        val inspectPending = PendingIntent.getActivity(
            context,
            notifId,
            inspectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val topReasons = message.reasons.take(2).joinToString(" + ")
        val defangedUrls = message.extractedUrls.take(2).joinToString(", ") { defangUrl(it) }
        val prefix = if (updatedAfterDeepScan) "[Updated after deep scan] " else ""
        val burstSuffix = if (decision.hitCount > 1) " (${decision.hitCount} alerts)" else ""

        val title = "${message.verdict.name} (${message.score}/100)$burstSuffix: ${message.app}"
        val bodyText = buildString {
            append(prefix)
            append("From ${message.sender}: ")
            append(topReasons)
            if (defangedUrls.isNotBlank()) {
                append(" | Link: ").append(defangedUrls)
            }
        }

        // Redacted lock-screen version: zero OTP, sender, or URL exposure.
        val publicRedacted = NotificationCompat.Builder(context, channel)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Inbox Shield alert")
            .setContentText(
                if (message.verdict == RiskVerdict.BLOCKED) {
                    "Inbox Shield blocked a high-risk message. Unlock to review."
                } else {
                    "Inbox Shield flagged a suspicious message. Unlock to review."
                }
            )
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .build()

        val selfTag = Bundle().apply {
            putBoolean(EXTRA_SELF_ALERT, true)
        }

        val builder = NotificationCompat.Builder(context, channel)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(title)
            .setContentText(bodyText)
            .setStyle(NotificationCompat.BigTextStyle().bigText(bodyText))
            .setContentIntent(inspectPending)
            .setAutoCancel(true)
            .setGroup(GROUP_THREATS)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicRedacted)
            .setOnlyAlertOnce(!decision.shouldBuzz)
            .addExtras(selfTag)
            .addAction(0, "Inspect", inspectPending)
            .addAction(0, "Mark Safe", actionPendingIntent(ThreatAlertActionReceiver.ACTION_MARK_SAFE, notifId, message, sbnKey))
            .addAction(0, "Mute Sender", actionPendingIntent(ThreatAlertActionReceiver.ACTION_MUTE_SENDER, notifId, message, sbnKey))

        if (showDismissSource && sbnKey != null) {
            builder.addAction(0, "Dismiss Source", actionPendingIntent(ThreatAlertActionReceiver.ACTION_DISMISS_SOURCE, notifId, message, sbnKey))
        }

        return builder.build()
    }

    private fun postGroupSummary() {
        if (!hasPostPermission()) return
        val selfTag = Bundle().apply { putBoolean(EXTRA_SELF_ALERT, true) }
        val summary = NotificationCompat.Builder(context, CHANNEL_DIGEST)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Inbox Shield threats")
            .setContentText("Recent suspicious and blocked messages")
            .setGroup(GROUP_THREATS)
            .setGroupSummary(true)
            .setAutoCancel(true)
            .addExtras(selfTag)
            .build()
        NotificationManagerCompat.from(context).notify(SUMMARY_ID, summary)
    }

    private fun actionPendingIntent(
        action: String,
        notifId: Int,
        message: Message,
        sbnKey: String?
    ): PendingIntent {
        val intent = Intent(context, ThreatAlertActionReceiver::class.java).apply {
            this.action = action
            setPackage(context.packageName)
            putExtra(EXTRA_NOTIF_ID, notifId)
            putExtra(EXTRA_MESSAGE_ID, message.id)
            putExtra(EXTRA_APP_PKG, message.app)
            putExtra(EXTRA_SENDER, message.sender)
            if (sbnKey != null) putExtra(EXTRA_SBN_KEY, sbnKey)
        }
        val reqCode = (notifId.toString() + action).hashCode()
        return PendingIntent.getBroadcast(
            context,
            reqCode,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
    }

    private fun hasPostPermission(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
    }

    companion object {
        const val CHANNEL_CRITICAL = "threat_alerts_critical"
        const val CHANNEL_SUSPICIOUS = "threat_alerts_suspicious"
        const val CHANNEL_DIGEST = "threat_alerts_digest"
        const val GROUP_THREATS = "inbox_shield_threats"
        const val EXTRA_SELF_ALERT = "com.traceguard.SELF_ALERT"
        const val EXTRA_MESSAGE_ID = "extra_message_id"
        const val EXTRA_NOTIF_ID = "extra_notif_id"
        const val EXTRA_APP_PKG = "extra_app_pkg"
        const val EXTRA_SENDER = "extra_sender"
        const val EXTRA_SBN_KEY = "extra_sbn_key"
        private const val SUMMARY_ID = 900_001

        fun defangUrl(url: String): String =
            url.replaceFirst(Regex("^http://", RegexOption.IGNORE_CASE), "hxxp://")
                .replaceFirst(Regex("^https://", RegexOption.IGNORE_CASE), "hxxps://")
                .replace(".", "[.]")
    }
}

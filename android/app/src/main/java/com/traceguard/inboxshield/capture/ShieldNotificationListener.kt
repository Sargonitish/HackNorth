package com.traceguard.inboxshield.capture

import android.app.Notification
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.content.ContextCompat
import com.traceguard.inboxshield.alerts.ThreatAlertNotifier
import com.traceguard.inboxshield.data.preferences.SettingsStore
import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import com.traceguard.inboxshield.domain.usecase.IngestMessageUseCase
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import javax.inject.Inject

@AndroidEntryPoint
class ShieldNotificationListener : NotificationListenerService() {

    @Inject
    lateinit var ingestMessage: IngestMessageUseCase

    @Inject
    lateinit var settingsStore: SettingsStore

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val quarantineReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val sbnKey = intent?.getStringExtra(EXTRA_QUARANTINE_KEY) ?: return
            if (settingsStore.state.value.hardDismissSourceEnabled) {
                cancelNotification(sbnKey)
            } else {
                snoozeNotification(sbnKey, 600_000L)
            }
        }
    }

    override fun onListenerConnected() {
        super.onListenerConnected()
        ContextCompat.registerReceiver(
            this,
            quarantineReceiver,
            IntentFilter(ACTION_QUARANTINE_NOTIFICATION),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
    }

    override fun onListenerDisconnected() {
        super.onListenerDisconnected()
        try {
            unregisterReceiver(quarantineReceiver)
        } catch (_: IllegalArgumentException) {
        }
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val notification = sbn?.notification ?: return
        if (sbn.packageName == applicationContext.packageName) return
        if (notification.extras?.getBoolean(ThreatAlertNotifier.EXTRA_SELF_ALERT, false) == true) return
        if ((notification.flags and Notification.FLAG_ONGOING_EVENT) != 0) return
        if ((notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0) return

        val appLabel = resolveAppLabel(sbn.packageName)
        val ignored = settingsStore.state.value.ignoredApps
        if (ignored.any { it.equals(appLabel, ignoreCase = true) || it.equals(sbn.packageName, ignoreCase = true) }) {
            return
        }

        val messages = extractIncomingMessages(sbn, appLabel)
        if (messages.isEmpty()) return

        val osRedactedHint = isOsRedactedNotification(this, notification)
        val key = sbn.key
        serviceScope.launch {
            messages.forEach { raw ->
                ingestMessage(raw, sbnKey = key, osRedacted = osRedactedHint)
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        serviceScope.cancel()
    }

    private fun resolveAppLabel(pkg: String): String {
        return try {
            val info = packageManager.getApplicationInfo(pkg, 0)
            packageManager.getApplicationLabel(info).toString()
        } catch (_: PackageManager.NameNotFoundException) {
            pkg
        }
    }

    companion object {
        private const val ACTION_QUARANTINE_NOTIFICATION = "com.traceguard.inboxshield.ACTION_QUARANTINE_SBN"
        private const val EXTRA_QUARANTINE_KEY = "extra_quarantine_key"

        fun requestQuarantine(context: Context, sbnKey: String) {
            context.sendBroadcast(
                Intent(ACTION_QUARANTINE_NOTIFICATION).apply {
                    setPackage(context.packageName)
                    putExtra(EXTRA_QUARANTINE_KEY, sbnKey)
                }
            )
        }

        fun isOsRedactedNotification(context: Context, notification: Notification): Boolean {
            if (Build.VERSION.SDK_INT < 35) return false
            val extras = notification.extras ?: return false
            val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
            if (text.isBlank()) return false
            return try {
                val resId = context.resources.getIdentifier("redacted_notification_message", "string", "android")
                if (resId != 0 && text == context.getString(resId)) {
                    true
                } else {
                    text.contains("Sensitive notification content hidden", ignoreCase = true)
                }
            } catch (_: Exception) {
                text.contains("Sensitive notification content hidden", ignoreCase = true)
            }
        }

        fun extractIncomingMessages(
            sbn: StatusBarNotification,
            appLabel: String
        ): List<RawIncomingMessage> {
            val extras = sbn.notification?.extras ?: return emptyList()
            val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()

            // Extract MessagingStyle EXTRA_MESSAGES array (WhatsApp/Telegram/RCS grouped chats).
            val msgBundles = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                extras.getParcelableArray(Notification.EXTRA_MESSAGES, Bundle::class.java)
            } else {
                @Suppress("DEPRECATION")
                extras.getParcelableArray(Notification.EXTRA_MESSAGES)?.filterIsInstance<Bundle>()?.toTypedArray()
            }

            if (!msgBundles.isNullOrEmpty()) {
                val extracted = msgBundles.mapNotNull { b ->
                    val sender = b.getCharSequence("sender")?.toString()
                        ?: title.ifBlank { appLabel }
                    val text = b.getCharSequence("text")?.toString().orEmpty()
                    val ts = b.getLong("time", sbn.postTime).takeIf { it > 0L } ?: sbn.postTime
                    if (text.isBlank()) null
                    else RawIncomingMessage(
                        source = MessageSource.NOTIFICATION,
                        app = appLabel,
                        sender = sender,
                        title = title,
                        body = text,
                        timestampMillis = ts
                    )
                }
                if (extracted.isNotEmpty()) return extracted
            }

            val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
            val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()
            val body = (bigText ?: text).orEmpty()
            if (title.isBlank() && body.isBlank()) return emptyList()

            return listOf(
                RawIncomingMessage(
                    source = MessageSource.NOTIFICATION,
                    app = appLabel,
                    sender = title.ifBlank { appLabel },
                    title = title,
                    body = body,
                    timestampMillis = sbn.postTime
                )
            )
        }
    }
}

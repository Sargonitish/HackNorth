package com.traceguard.inboxshield.capture

import android.app.Notification
import android.content.pm.PackageManager
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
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

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val notification = sbn?.notification ?: return
        if (sbn.packageName == packageName) return
        if ((notification.flags and Notification.FLAG_ONGOING_EVENT) != 0) return
        if ((notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0) return

        val appLabel = resolveAppLabel(sbn.packageName)
        val ignored = settingsStore.state.value.ignoredApps
        if (ignored.any { it.equals(appLabel, ignoreCase = true) || it.equals(sbn.packageName, ignoreCase = true) }) {
            return
        }

        val raw = extractIncomingMessage(sbn, appLabel) ?: return
        serviceScope.launch {
            ingestMessage(raw)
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
        fun extractIncomingMessage(
            sbn: StatusBarNotification,
            appLabel: String
        ): RawIncomingMessage? {
            val extras = sbn.notification?.extras ?: return null
            val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
            val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
            val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()
            val body = (bigText ?: text).orEmpty()
            if (title.isBlank() && body.isBlank()) return null

            val sender = title.ifBlank { appLabel }
            return RawIncomingMessage(
                source = MessageSource.NOTIFICATION,
                app = appLabel,
                sender = sender,
                title = title,
                body = body,
                timestampMillis = sbn.postTime
            )
        }
    }
}

package com.traceguard.inboxshield.alerts

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationManagerCompat
import com.traceguard.inboxshield.capture.ShieldNotificationListener
import com.traceguard.inboxshield.data.repository.MessageRepository
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import javax.inject.Inject

@AndroidEntryPoint
class ThreatAlertActionReceiver : BroadcastReceiver() {

    @Inject
    lateinit var repository: MessageRepository

    @Inject
    lateinit var cooldownStore: AlertCooldownStore

    override fun onReceive(context: Context?, intent: Intent?) {
        if (context == null || intent == null) return
        val notifId = intent.getIntExtra(ThreatAlertNotifier.EXTRA_NOTIF_ID, -1)
        val messageId = intent.getStringExtra(ThreatAlertNotifier.EXTRA_MESSAGE_ID).orEmpty()
        val appPkg = intent.getStringExtra(ThreatAlertNotifier.EXTRA_APP_PKG).orEmpty()
        val sender = intent.getStringExtra(ThreatAlertNotifier.EXTRA_SENDER).orEmpty()
        val sbnKey = intent.getStringExtra(ThreatAlertNotifier.EXTRA_SBN_KEY)

        if (notifId != -1) {
            NotificationManagerCompat.from(context).cancel(notifId)
        }

        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                when (intent.action) {
                    ACTION_MARK_SAFE -> {
                        if (messageId.isNotBlank()) repository.markSafe(messageId)
                        if (sender.isNotBlank()) {
                            cooldownStore.allowlistSender(appPkg, sender)
                        }
                    }
                    ACTION_MUTE_SENDER -> {
                        if (sender.isNotBlank()) cooldownStore.muteSender24h(sender)
                    }
                    ACTION_DISMISS_SOURCE -> {
                        if (!sbnKey.isNullOrBlank()) {
                            ShieldNotificationListener.requestQuarantine(context, sbnKey)
                        }
                    }
                }
            } finally {
                pending.finish()
            }
        }
    }

    companion object {
        const val ACTION_MARK_SAFE = "com.traceguard.inboxshield.ACTION_MARK_SAFE"
        const val ACTION_MUTE_SENDER = "com.traceguard.inboxshield.ACTION_MUTE_SENDER"
        const val ACTION_DISMISS_SOURCE = "com.traceguard.inboxshield.ACTION_DISMISS_SOURCE"
    }
}

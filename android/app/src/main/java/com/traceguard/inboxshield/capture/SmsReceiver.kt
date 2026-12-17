package com.traceguard.inboxshield.capture

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import com.traceguard.inboxshield.domain.usecase.IngestMessageUseCase
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import javax.inject.Inject

@AndroidEntryPoint
class SmsReceiver : BroadcastReceiver() {

    @Inject
    lateinit var ingestMessage: IngestMessageUseCase

    override fun onReceive(context: Context?, intent: Intent?) {
        if (intent?.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val smsParts = Telephony.Sms.Intents.getMessagesFromIntent(intent)
        if (smsParts.isNullOrEmpty()) return

        val parts = smsParts.map { sms ->
            SmsPart(
                sender = sms.displayOriginatingAddress ?: sms.originatingAddress.orEmpty(),
                body = sms.displayMessageBody ?: sms.messageBody.orEmpty(),
                timestampMillis = sms.timestampMillis
            )
        }
        val messages = mergeParts(parts)
        if (messages.isEmpty()) return

        val pendingResult = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                messages.forEach { ingestMessage(it) }
            } finally {
                pendingResult.finish()
            }
        }
    }

    data class SmsPart(
        val sender: String,
        val body: String,
        val timestampMillis: Long
    )

    companion object {
        /**
         * Concatenates multi-part SMS PDUs from the same sender into one message.
         */
        fun mergeParts(parts: List<SmsPart>): List<RawIncomingMessage> {
            if (parts.isEmpty()) return emptyList()
            return parts.groupBy { it.sender.ifBlank { "Unknown" } }
                .mapNotNull { (sender, group) ->
                    val body = group.joinToString(separator = "") { it.body }
                    if (body.isBlank()) return@mapNotNull null
                    val ts = group.maxOfOrNull { it.timestampMillis }?.takeIf { it > 0L }
                        ?: System.currentTimeMillis()
                    RawIncomingMessage(
                        source = MessageSource.SMS,
                        app = "Messages",
                        sender = sender,
                        title = "",
                        body = body,
                        timestampMillis = ts
                    )
                }
        }
    }
}

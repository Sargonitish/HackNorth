package com.traceguard.inboxshield.domain.usecase

import android.content.Context
import com.google.android.gms.auth.GoogleAuthUtil
import com.google.android.gms.auth.api.signin.GoogleSignIn
import com.traceguard.inboxshield.data.preferences.SettingsStore
import com.traceguard.inboxshield.data.remote.GmailApi
import com.traceguard.inboxshield.data.remote.GmailPayloadParser
import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import retrofit2.HttpException
import javax.inject.Inject

class SyncEmailUseCase @Inject constructor(
    @ApplicationContext private val context: Context,
    private val gmailApi: GmailApi,
    private val ingestMessage: IngestMessageUseCase,
    private val settingsStore: SettingsStore
) {
    companion object {
        const val GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
    }

    suspend operator fun invoke(): Int = withContext(Dispatchers.IO) {
        val account = GoogleSignIn.getLastSignedInAccount(context)?.account ?: return@withContext 0
        val token = GoogleAuthUtil.getToken(context, account, "oauth2:$GMAIL_READONLY_SCOPE")
        val bearer = "Bearer $token"

        val lastHistoryId = settingsStore.state.value.gmailLastHistoryId
        val messageIds = if (lastHistoryId.isNotBlank()) {
            try {
                val historyResp = gmailApi.listHistory(bearer, lastHistoryId)
                historyResp.historyId?.let { settingsStore.setGmailLastHistoryId(it) }
                historyResp.history.orEmpty()
                    .flatMap { it.messagesAdded.orEmpty() }
                    .mapNotNull { it.message?.id }
                    .distinct()
            } catch (e: HttpException) {
                if (e.code() == 404) {
                    // Stale historyId recovery: bounded full inbox sync.
                    gmailApi.listInboxMessages(bearer).messages.orEmpty().map { it.id }
                } else {
                    throw e
                }
            }
        } else {
            gmailApi.listInboxMessages(bearer).messages.orEmpty().map { it.id }
        }

        var ingested = 0
        var newestHistoryId = lastHistoryId
        for (id in messageIds) {
            val detail = gmailApi.getMessage(bearer, id)
            detail.historyId?.let { newestHistoryId = it }
            val sender = GmailPayloadParser.header(detail.payload, "From").ifBlank { "Unknown Sender" }
            val subject = GmailPayloadParser.header(detail.payload, "Subject")
            val body = GmailPayloadParser.extractPlainBody(detail)
            val ts = detail.internalDate?.toLongOrNull() ?: System.currentTimeMillis()
            val saved = ingestMessage(
                RawIncomingMessage(
                    source = MessageSource.EMAIL,
                    app = "Gmail",
                    sender = sender,
                    title = subject,
                    body = body,
                    timestampMillis = ts
                )
            )
            if (saved != null) ingested++
        }
        if (newestHistoryId.isNotBlank()) {
            settingsStore.setGmailLastHistoryId(newestHistoryId)
        }
        ingested
    }
}

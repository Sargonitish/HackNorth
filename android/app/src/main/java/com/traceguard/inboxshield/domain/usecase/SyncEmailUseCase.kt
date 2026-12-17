package com.traceguard.inboxshield.domain.usecase

import android.content.Context
import com.google.android.gms.auth.GoogleAuthUtil
import com.google.android.gms.auth.api.signin.GoogleSignIn
import com.traceguard.inboxshield.data.remote.GmailApi
import com.traceguard.inboxshield.data.remote.GmailPayloadParser
import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import javax.inject.Inject

class SyncEmailUseCase @Inject constructor(
    @ApplicationContext private val context: Context,
    private val gmailApi: GmailApi,
    private val ingestMessage: IngestMessageUseCase
) {
    companion object {
        const val GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
    }

    suspend operator fun invoke(): Int = withContext(Dispatchers.IO) {
        val account = GoogleSignIn.getLastSignedInAccount(context)?.account ?: return@withContext 0
        val token = GoogleAuthUtil.getToken(context, account, "oauth2:$GMAIL_READONLY_SCOPE")
        val bearer = "Bearer $token"

        val list = gmailApi.listInboxMessages(bearer)
        val refs = list.messages.orEmpty()
        var ingested = 0
        for (ref in refs) {
            val detail = gmailApi.getMessage(bearer, ref.id)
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
        ingested
    }
}

package com.traceguard.inboxshield.data.remote

import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.Path
import retrofit2.http.Query
import java.util.Base64

data class GmailListResponseDto(
    val messages: List<GmailMessageRefDto>? = null
)

data class GmailMessageRefDto(
    val id: String
)

data class GmailHistoryResponseDto(
    val history: List<GmailHistoryRecordDto>? = null,
    val historyId: String? = null
)

data class GmailHistoryRecordDto(
    val messagesAdded: List<GmailHistoryMessageAddedDto>? = null
)

data class GmailHistoryMessageAddedDto(
    val message: GmailMessageRefDto? = null
)

data class GmailMessageDto(
    val id: String,
    val historyId: String? = null,
    val internalDate: String? = null,
    val snippet: String? = null,
    val payload: GmailPayloadDto? = null
)

data class GmailPayloadDto(
    val mimeType: String? = null,
    val filename: String? = null,
    val headers: List<GmailHeaderDto>? = null,
    val body: GmailBodyDto? = null,
    val parts: List<GmailPayloadDto>? = null
)

data class GmailHeaderDto(
    val name: String,
    val value: String
)

data class GmailBodyDto(
    val data: String? = null
)

interface GmailApi {
    @GET("https://gmail.googleapis.com/gmail/v1/users/me/messages")
    suspend fun listInboxMessages(
        @Header("Authorization") bearerToken: String,
        @Query("q") query: String = "in:inbox",
        @Query("maxResults") maxResults: Int = 15
    ): GmailListResponseDto

    @GET("https://gmail.googleapis.com/gmail/v1/users/me/history")
    suspend fun listHistory(
        @Header("Authorization") bearerToken: String,
        @Query("startHistoryId") startHistoryId: String,
        @Query("historyTypes") historyTypes: String = "messageAdded",
        @Query("labelId") labelId: String = "INBOX"
    ): GmailHistoryResponseDto

    @GET("https://gmail.googleapis.com/gmail/v1/users/me/messages/{id}")
    suspend fun getMessage(
        @Header("Authorization") bearerToken: String,
        @Path("id") messageId: String,
        @Query("format") format: String = "full"
    ): GmailMessageDto
}

object GmailPayloadParser {

    private val DANGEROUS_EXTENSIONS = listOf(".apk", ".xapk", ".iso", ".lnk", ".scr", ".hta", ".docm", ".xlsm", ".html")

    fun header(payload: GmailPayloadDto?, name: String): String =
        payload?.headers?.firstOrNull { it.name.equals(name, ignoreCase = true) }?.value.orEmpty()

    fun extractAttachments(payload: GmailPayloadDto?): List<String> {
        if (payload == null) return emptyList()
        val found = mutableListOf<String>()
        if (!payload.filename.isNullOrBlank()) {
            found += payload.filename
        }
        payload.parts?.forEach { found += extractAttachments(it) }
        return found.distinct()
    }

    fun hasDangerousAttachment(attachments: List<String>): Boolean =
        attachments.any { name ->
            val low = name.lowercase()
            DANGEROUS_EXTENSIONS.any { ext -> low.endsWith(ext) } ||
                Regex("""\.[a-z0-9]{2,4}\.(?:apk|exe|scr|lnk|js|vbs)$""").containsMatchIn(low)
        }

    fun extractPlainBody(message: GmailMessageDto): String {
        val plain = findMimePart(message.payload, "text/plain")
        val html = findMimePart(message.payload, "text/html")
        val attachments = extractAttachments(message.payload)
        val authResults = header(message.payload, "Authentication-Results")
        val replyTo = header(message.payload, "Reply-To")
        val from = header(message.payload, "From")

        return buildString {
            when {
                !plain.isNullOrBlank() -> append(plain)
                !html.isNullOrBlank() -> append(stripHtmlTags(html))
                else -> append(message.snippet.orEmpty())
            }
            if (attachments.isNotEmpty()) {
                append("\n[Attachments: ").append(attachments.joinToString(", ")).append("]")
            }
            if (replyTo.isNotBlank() && !replyTo.equals(from, ignoreCase = true)) {
                append("\n[Reply-To mismatch: ").append(replyTo).append("]")
            }
            if (authResults.contains("dkim=fail", true) || authResults.contains("spf=fail", true) || authResults.contains("dmarc=fail", true)) {
                append("\n[Auth failure: ").append(authResults.take(160)).append("]")
            }
        }.trim()
    }

    private fun findMimePart(part: GmailPayloadDto?, targetMime: String): String? {
        if (part == null) return null
        if (part.mimeType.equals(targetMime, ignoreCase = true)) {
            val decoded = decodeBase64Url(part.body?.data)
            if (decoded.isNotBlank()) return decoded
        }
        part.parts?.forEach { child ->
            val found = findMimePart(child, targetMime)
            if (!found.isNullOrBlank()) return found
        }
        return null
    }

    private fun stripHtmlTags(rawHtml: String): String =
        rawHtml
            .replace(Regex("(?is)<(script|style)[^>]*>.*?</\\1>"), " ")
            .replace(Regex("<[^>]+>"), " ")
            .replace(Regex("\\s+"), " ")
            .trim()

    fun decodeBase64Url(encoded: String?): String {
        if (encoded.isNullOrBlank()) return ""
        return try {
            val padded = encoded + "=".repeat((4 - encoded.length % 4) % 4)
            String(Base64.getUrlDecoder().decode(padded), Charsets.UTF_8)
        } catch (_: Exception) {
            ""
        }
    }
}

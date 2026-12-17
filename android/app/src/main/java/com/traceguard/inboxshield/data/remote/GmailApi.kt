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

data class GmailMessageDto(
    val id: String,
    val internalDate: String? = null,
    val snippet: String? = null,
    val payload: GmailPayloadDto? = null
)

data class GmailPayloadDto(
    val mimeType: String? = null,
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

    @GET("https://gmail.googleapis.com/gmail/v1/users/me/messages/{id}")
    suspend fun getMessage(
        @Header("Authorization") bearerToken: String,
        @Path("id") messageId: String,
        @Query("format") format: String = "full"
    ): GmailMessageDto
}

object GmailPayloadParser {

    fun header(payload: GmailPayloadDto?, name: String): String =
        payload?.headers?.firstOrNull { it.name.equals(name, ignoreCase = true) }?.value.orEmpty()

    fun extractPlainBody(message: GmailMessageDto): String {
        val plain = findPlainText(message.payload)
        if (!plain.isNullOrBlank()) return plain
        return message.snippet.orEmpty()
    }

    private fun findPlainText(part: GmailPayloadDto?): String? {
        if (part == null) return null
        if (part.mimeType.equals("text/plain", ignoreCase = true)) {
            val decoded = decodeBase64Url(part.body?.data)
            if (decoded.isNotBlank()) return decoded
        }
        part.parts?.forEach { child ->
            val found = findPlainText(child)
            if (!found.isNullOrBlank()) return found
        }
        return null
    }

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

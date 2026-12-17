package com.traceguard.inboxshield.domain.rules

import com.traceguard.inboxshield.domain.model.MessageSource
import java.security.MessageDigest

object Deduplicator {

    private const val DEFAULT_WINDOW_MS = 60_000L

    fun computeHash(
        source: MessageSource,
        sender: String,
        body: String,
        timestampMillis: Long,
        windowMs: Long = DEFAULT_WINDOW_MS
    ): String {
        val bucket = timestampMillis / windowMs
        val payload = "${source.name}|${MessageNormalizer.normalizeSender(sender)}|${MessageNormalizer.cleanText(body).lowercase()}|$bucket"
        val digest = MessageDigest.getInstance("SHA-256").digest(payload.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }
}

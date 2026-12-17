package com.traceguard.inboxshield.domain.rules

import com.traceguard.inboxshield.domain.model.MessageSource
import java.security.MessageDigest

object Deduplicator {

    const val SLIDING_WINDOW_MS = 900_000L // 15 minutes across channels

    /**
     * Tier 1: Exact cross-channel hash independent of clock minute boundaries.
     * Checked against stored records within [timestampMillis - SLIDING_WINDOW_MS, timestampMillis].
     */
    fun computeHash(
        source: MessageSource,
        sender: String,
        body: String,
        timestampMillis: Long = 0L
    ): String {
        val normSender = MessageNormalizer.normalizeSender(sender)
        val normBody = MessageNormalizer.cleanText(body).lowercase()
        val payload = "$normSender|$normBody"
        val digest = MessageDigest.getInstance("SHA-256").digest(payload.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    /**
     * Tier 2: 64-bit SimHash over 3-word shingles (masking digits and URL query params)
     * so rotating OTP/tracking tokens in spam bursts cluster together.
     */
    fun simHash(text: String): Long {
        val masked = MessageNormalizer.cleanText(text)
            .lowercase()
            .replace(Regex("""\?[^\s]+"""), "?_")
            .replace(Regex("""\d+"""), "#")
        val words = masked.split(Regex("""\s+""")).filter { it.isNotBlank() }
        if (words.isEmpty()) return 0L

        val shingles = if (words.size < 3) {
            listOf(words.joinToString(" "))
        } else {
            (0..words.size - 3).map { "${words[it]} ${words[it + 1]} ${words[it + 2]}" }
        }

        val bits = IntArray(64)
        for (shingle in shingles) {
            val hash = fnv1a64(shingle)
            for (b in 0 until 64) {
                if (((hash ushr b) and 1L) == 1L) bits[b]++ else bits[b]--
            }
        }
        var out = 0L
        for (b in 0 until 64) {
            if (bits[b] > 0) out = out or (1L shl b)
        }
        return out
    }

    fun hammingDistance(a: Long, b: Long): Int = java.lang.Long.bitCount(a xor b)

    private fun fnv1a64(input: String): Long {
        var h = -0x340d631b7bdddcdbL
        for (byte in input.toByteArray(Charsets.UTF_8)) {
            h = h xor (byte.toLong() and 0xffL)
            h *= 0x100000001b3L
        }
        return h
    }
}

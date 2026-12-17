package com.traceguard.inboxshield.domain.rules

import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import java.text.Normalizer

object MessageNormalizer {

    private val ZERO_WIDTH_CHARS = setOf('\u200B', '\u200C', '\u200D', '\u2060', '\uFEFF')
    private val URL_REGEX = Regex("""(?:https?://|www\.)[^\s<>"')\]\}]+""", RegexOption.IGNORE_CASE)

    /**
     * Strips control and zero-width characters, applies NFKC normalization,
     * and collapses redundant whitespace. Never executes or interprets content.
     */
    fun cleanText(input: String): String {
        if (input.isEmpty()) return ""
        val nfkc = Normalizer.normalize(input, Normalizer.Form.NFKC)
            .replace("\r\n", "\n")
            .replace('\r', '\n')

        val sb = StringBuilder(nfkc.length)
        for (ch in nfkc) {
            if (ch in ZERO_WIDTH_CHARS) continue
            if (ch.isISOControl() && ch != '\n' && ch != '\t') continue
            sb.append(ch)
        }
        return sb.toString()
            .replace(Regex("[ \\t]+"), " ")
            .replace(Regex("\\n{3,}"), "\n\n")
            .trim()
    }

    fun normalizeSender(sender: String): String {
        return cleanText(sender).lowercase()
    }

    fun extractUrls(text: String): List<String> {
        if (text.isBlank()) return emptyList()
        return URL_REGEX.findAll(text)
            .map { it.value.trimEnd('.', ',', ';', ':', '!', '?') }
            .distinct()
            .toList()
    }

    fun normalize(raw: RawIncomingMessage): NormalizedMessage {
        val cleanApp = cleanText(raw.app)
        val cleanSender = cleanText(raw.sender)
        val cleanTitle = cleanText(raw.title)
        val cleanBody = cleanText(raw.body)
        val urls = extractUrls("$cleanTitle\n$cleanBody")
        return NormalizedMessage(
            source = raw.source,
            app = cleanApp.ifBlank { raw.source.name },
            sender = cleanSender.ifBlank { "Unknown" },
            title = cleanTitle,
            body = cleanBody,
            timestampMillis = raw.timestampMillis,
            extractedUrls = urls
        )
    }
}

data class NormalizedMessage(
    val source: com.traceguard.inboxshield.domain.model.MessageSource,
    val app: String,
    val sender: String,
    val title: String,
    val body: String,
    val timestampMillis: Long,
    val extractedUrls: List<String>
)

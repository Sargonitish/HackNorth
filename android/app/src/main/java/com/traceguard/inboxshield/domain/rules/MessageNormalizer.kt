package com.traceguard.inboxshield.domain.rules

import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import java.net.URLDecoder
import java.text.Normalizer
import java.util.Base64

data class NormalizedMessage(
    val source: MessageSource,
    val app: String,
    val sender: String,
    val title: String,
    val body: String,
    val rawBody: String,
    val timestampMillis: Long,
    val extractedUrls: List<String>,
    val obfuscationFlags: List<String>,
    val decodedPayloads: List<String>
)

object MessageNormalizer {

    private val ZERO_WIDTH_FORMAT = setOf(
        '\u200B', '\u200C', '\u200D', '\u200E', '\u200F',
        '\u2060', '\u2061', '\u2062', '\u2063', '\u2064',
        '\uFEFF', '\u00AD', '\u034F', '\u180E'
    )
    private val BIDI_OVERRIDES = ('\u202A'..'\u202E').toSet() + ('\u2066'..'\u2069').toSet()

    private val STANDARD_URL_RE = Regex("""(?:https?|hxxps?)://[^\s<>"')\]\}]+|www\.[^\s<>"')\]\}]+""", RegexOption.IGNORE_CASE)
    private val DEEP_LINK_RE = Regex("""(?:upi|intent|market)://[^\s<>"')\]\}]+|(?:tel|sms):[^\s<>"')\]\}]+""", RegexOption.IGNORE_CASE)
    private val DEFANGED_DOMAIN_RE = Regex("""\b[a-z0-9-]+(?:\[\.\]|\(dot\)|\s+dot\s+)[a-z0-9.-]{2,}""", RegexOption.IGNORE_CASE)
    private val MARKDOWN_IMG_RE = Regex("""!\[[^\]]*\]\(([^)]+)\)""")
    private val HTML_ATTR_RE = Regex("""(?:href|src)\s*=\s*["']([^"']+)["']""", RegexOption.IGNORE_CASE)
    private val B64_CHUNK_RE = Regex("""[A-Za-z0-9+/_-]{16,}={0,2}""")
    private val HEX_RUN_RE = Regex("""(?:0x|\\x)?([0-9a-fA-F]{24,})""")

    fun analyzeAndClean(input: String): Pair<String, List<String>> {
        if (input.isEmpty()) return "" to emptyList()
        val flags = mutableSetOf<String>()
        val filtered = StringBuilder(input.length)

        var i = 0
        var consecutiveCombining = 0
        while (i < input.length) {
            val cp = input.codePointAt(i)
            val charCount = Character.charCount(cp)
            val ch = input[i]

            when {
                cp in 0xE0000..0xE007F -> {
                    flags += "HIDDEN_UNICODE_TAGS"
                }
                charCount == 1 && ch in BIDI_OVERRIDES -> {
                    flags += "BIDI_OVERRIDE"
                }
                charCount == 1 && ch in ZERO_WIDTH_FORMAT -> {
                    flags += "ZERO_WIDTH_SMUGGLING"
                }
                Character.getType(cp) == Character.NON_SPACING_MARK.toInt() -> {
                    consecutiveCombining++
                    if (consecutiveCombining > 2) {
                        flags += "EXCESSIVE_COMBINING_MARKS"
                    } else {
                        filtered.appendCodePoint(cp)
                    }
                }
                Character.isISOControl(cp) && cp != '\n'.code && cp != '\t'.code && cp != '\r'.code -> {
                    flags += "CONTROL_CHAR_STRIPPED"
                }
                else -> {
                    consecutiveCombining = 0
                    filtered.appendCodePoint(cp)
                }
            }
            i += charCount
        }

        val nfkc = Normalizer.normalize(filtered.toString(), Normalizer.Form.NFKC)
            .replace("\r\n", "\n")
            .replace('\r', '\n')
            .replace(Regex("[ \\t]+"), " ")
            .replace(Regex("\\n{3,}"), "\n\n")
            .trim()

        return nfkc to flags.toList()
    }

    fun cleanText(input: String): String = analyzeAndClean(input).first

    fun normalizeSender(sender: String): String = cleanText(sender).lowercase()

    fun extractUrls(text: String): List<String> {
        if (text.isBlank()) return emptyList()
        val found = linkedSetOf<String>()

        fun addCandidate(raw: String) {
            val refanged = raw
                .replace(Regex("^hxxps://", RegexOption.IGNORE_CASE), "https://")
                .replace(Regex("^hxxp://", RegexOption.IGNORE_CASE), "http://")
                .replace("[.]", ".")
                .replace("(dot)", ".")
                .replace(Regex("\\s+dot\\s+", RegexOption.IGNORE_CASE), ".")
                .trimEnd('.', ',', ';', ':', '!', '?')
            if (refanged.isNotBlank()) found += refanged
        }

        STANDARD_URL_RE.findAll(text).forEach { addCandidate(it.value) }
        DEEP_LINK_RE.findAll(text).forEach { addCandidate(it.value) }
        DEFANGED_DOMAIN_RE.findAll(text).forEach { addCandidate("https://${it.value}") }
        MARKDOWN_IMG_RE.findAll(text).forEach { addCandidate(it.groupValues[1]) }
        HTML_ATTR_RE.findAll(text).forEach { addCandidate(it.groupValues[1]) }

        return found.toList()
    }

    fun decodeObfuscatedLayers(text: String, maxDepth: Int = 2): List<String> {
        val results = mutableListOf<String>()
        var frontier = listOf(text)
        repeat(maxDepth) {
            val next = mutableListOf<String>()
            for (item in frontier) {
                if (item.contains('%')) {
                    try {
                        val decoded = URLDecoder.decode(item.replace("+", "%2B"), "UTF-8").take(4096)
                        if (decoded != item && isMostlyPrintable(decoded)) {
                            results += decoded
                            next += decoded
                        }
                    } catch (_: Exception) {
                    }
                }
                if (item.contains("&#")) {
                    val htmlDecoded = decodeHtmlEntities(item).take(4096)
                    if (htmlDecoded != item) {
                        results += htmlDecoded
                        next += htmlDecoded
                    }
                }
                B64_CHUNK_RE.findAll(item).forEach { m ->
                    val decoded = tryDecodeBase64(m.value)
                    if (decoded != null && isMostlyPrintable(decoded)) {
                        results += decoded
                        next += decoded
                    }
                }
                HEX_RUN_RE.findAll(item).forEach { m ->
                    val decoded = tryDecodeHex(m.groupValues[1])
                    if (decoded != null && isMostlyPrintable(decoded)) {
                        results += decoded
                        next += decoded
                    }
                }
            }
            frontier = next
            if (frontier.isEmpty()) return@repeat
        }
        return results.distinct()
    }

    private fun tryDecodeBase64(chunk: String): String? {
        return try {
            val std = chunk.replace('-', '+').replace('_', '/')
            val padded = std + "=".repeat((4 - std.length % 4) % 4)
            val bytes = Base64.getDecoder().decode(padded)
            String(bytes, Charsets.UTF_8).take(4096)
        } catch (_: Exception) {
            null
        }
    }

    private fun tryDecodeHex(hex: String): String? {
        if (hex.length % 2 != 0 || hex.length > 4096) return null
        return try {
            val bytes = ByteArray(hex.length / 2) { idx ->
                hex.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
            }
            String(bytes, Charsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }

    private fun decodeHtmlEntities(input: String): String {
        return input
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&")
            .replace(Regex("&#x([0-9a-fA-F]+);")) {
                it.groupValues[1].toIntOrNull(16)?.toChar()?.toString() ?: it.value
            }
            .replace(Regex("&#(\\d+);")) {
                it.groupValues[1].toIntOrNull()?.toChar()?.toString() ?: it.value
            }
    }

    private fun isMostlyPrintable(text: String): Boolean {
        if (text.isBlank()) return false
        val printable = text.count { !it.isISOControl() || it == '\n' || it == '\t' }
        return printable.toDouble() / text.length >= 0.85
    }

    fun normalize(raw: RawIncomingMessage): NormalizedMessage {
        val (cleanApp, _) = analyzeAndClean(raw.app)
        val (cleanSender, senderFlags) = analyzeAndClean(raw.sender)
        val (cleanTitle, titleFlags) = analyzeAndClean(raw.title)
        val (cleanBody, bodyFlags) = analyzeAndClean(raw.body)

        val flags = (senderFlags + titleFlags + bodyFlags).toMutableSet()
        if (ConfusableDetector.hasMixedScript(cleanSender)) {
            flags += "MIXED_SCRIPT_SENDER"
        }

        val decoded = decodeObfuscatedLayers("$cleanTitle\n$cleanBody")
        val allText = (listOf("$cleanTitle\n$cleanBody") + decoded).joinToString("\n")
        val urls = extractUrls(allText)

        return NormalizedMessage(
            source = raw.source,
            app = cleanApp.ifBlank { raw.source.name },
            sender = cleanSender.ifBlank { "Unknown" },
            title = cleanTitle,
            body = cleanBody,
            rawBody = raw.body,
            timestampMillis = raw.timestampMillis,
            extractedUrls = urls,
            obfuscationFlags = flags.toList(),
            decodedPayloads = decoded
        )
    }
}

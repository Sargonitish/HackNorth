package com.traceguard.inboxshield.domain.rules

import android.content.Intent
import java.net.URI

object IntentUrlExtractor {

    const val MAX_URL_LENGTH = 2048
    private val URL_IN_TEXT_RE = Regex("""https?://[^\s<>"')\]\}]+""", RegexOption.IGNORE_CASE)

    fun extractFromIntent(intent: Intent?): List<String> {
        if (intent == null) return emptyList()
        return when (intent.action) {
            Intent.ACTION_VIEW -> {
                val raw = intent.dataString?.trim().orEmpty()
                listOfNotNull(validateHttpUrl(raw))
            }
            Intent.ACTION_SEND -> {
                if (intent.type?.startsWith("text/") != true) return emptyList()
                val text = intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
                extractAllFromText(text)
            }
            else -> emptyList()
        }
    }

    fun extractAllFromText(text: String): List<String> {
        if (text.isBlank()) return emptyList()
        return URL_IN_TEXT_RE.findAll(text)
            .mapNotNull { validateHttpUrl(it.value.trimEnd('.', ',', ';', ':', '!', '?')) }
            .distinct()
            .toList()
    }

    fun validateHttpUrl(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_URL_LENGTH) return null
        val lower = trimmed.lowercase()
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) return null
        return try {
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase()
            if (scheme != "http" && scheme != "https") return null
            if (uri.host.isNullOrBlank() && !trimmed.contains("@")) return null
            trimmed
        } catch (_: Exception) {
            // Still allow non-ASCII homoglyph http/https URLs up to 2048 chars so UrlAnalyzer can flag them.
            trimmed
        }
    }

    /**
     * Strips query string and fragment before sending URLs to the optional backend
     * so password-reset tokens, magic links, and OTPs in query params never leave the phone.
     */
    fun stripQueryAndFragment(url: String): String {
        val noFrag = url.substringBefore('#')
        return noFrag.substringBefore('?')
    }
}

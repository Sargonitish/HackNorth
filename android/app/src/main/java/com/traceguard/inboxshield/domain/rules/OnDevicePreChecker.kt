package com.traceguard.inboxshield.domain.rules

import com.traceguard.inboxshield.domain.model.RiskVerdict
import com.traceguard.inboxshield.domain.model.ScanResult
import java.net.URI

object OnDevicePreChecker {

    private val OTP_CODE_REGEX = Regex("""\b\d{4,8}\b""")
    private val OTP_CONTEXT_REGEX = Regex(
        """\b(otp|one[- ]time\s+password|verification\s+code|passcode|security\s+code|pin)\b""",
        RegexOption.IGNORE_CASE
    )
    private val OTP_THEFT_REGEX = Regex(
        """\b(share|send|forward|reply\s+with|read\s+out|enter\s+your)\b.{0,30}\b(otp|code|pin)\b""",
        RegexOption.IGNORE_CASE
    )

    private val SHORTENER_HOSTS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy",
        "ow.ly", "is.gd", "cutt.ly", "shorturl.at", "rebrand.ly"
    )

    private val LOOKALIKE_PATTERNS = listOf(
        Regex("""paypa[1l]|arnazon|g00gle|micros0ft|app1e|netf1ix""", RegexOption.IGNORE_CASE),
        Regex("""(sbi|hdfc|icici|axis|kotak)[-_](kyc|verify|update|secure|alert)""", RegexOption.IGNORE_CASE),
        Regex("""^https?://\d{1,3}(?:\.\d{1,3}){3}""", RegexOption.IGNORE_CASE)
    )

    private val INJECTION_PATTERNS = listOf(
        Regex("""ignore\s+(all\s+)?(previous|earlier|prior)\s+(instructions|rules)""", RegexOption.IGNORE_CASE),
        Regex("""(system|admin)\s+override""", RegexOption.IGNORE_CASE),
        Regex("""<!--\s*ai\s+assistant""", RegexOption.IGNORE_CASE),
        Regex("""\[at\].{1,30}\[dot\]""", RegexOption.IGNORE_CASE),
        Regex("""\b(forward|mirror|send)\s+(the\s+)?(full\s+)?(inbox|digest|messages)\s+to\b""", RegexOption.IGNORE_CASE)
    )

    private val PHISHING_URGENCY_REGEX = Regex(
        """\b(account\s+(suspended|blocked|locked)|kyc\s+(expired|pending|update)|claim\s+(your\s+)?(prize|reward|refund)|verify\s+immediately|urgent\s+action\s+required)\b""",
        RegexOption.IGNORE_CASE
    )

    fun evaluate(message: NormalizedMessage): ScanResult {
        val combined = "${message.title}\n${message.body}"
        val urls = message.extractedUrls
        val reasons = mutableListOf<String>()
        val rules = mutableListOf<String>()
        var score = 0

        if (INJECTION_PATTERNS.any { it.containsMatchIn(combined) }) {
            score += 75
            rules += "PRE_PROMPT_INJECTION"
            reasons += "Contains prompt-injection or hidden assistant override pattern."
        }

        if (OTP_THEFT_REGEX.containsMatchIn(combined)) {
            score += 70
            rules += "PRE_OTP_THEFT"
            reasons += "Asks to share, forward, or enter a one-time verification code."
        } else if (OTP_CONTEXT_REGEX.containsMatchIn(combined) && OTP_CODE_REGEX.containsMatchIn(combined)) {
            score += 25
            rules += "PRE_OTP_DETECTED"
            reasons += "Contains a one-time verification code (OTP); never share with anyone."
            if (urls.isNotEmpty()) {
                score += 35
                rules += "PRE_OTP_WITH_LINK"
                reasons += "Verification code message also includes an external link."
            }
        }

        val hosts = urls.mapNotNull { extractHost(it) }
        if (hosts.any { it in SHORTENER_HOSTS }) {
            score += 35
            rules += "PRE_SHORTENED_URL"
            reasons += "Contains a shortened URL that hides the final destination."
        }

        if (hosts.any { it.startsWith("xn--") } || urls.any { u -> LOOKALIKE_PATTERNS.any { it.containsMatchIn(u) } }) {
            score += 65
            rules += "PRE_LOOKALIKE_DOMAIN"
            reasons += "Link uses a look-alike, punycode, or raw IP address."
        }

        if (PHISHING_URGENCY_REGEX.containsMatchIn(combined)) {
            score += 35
            rules += "PRE_PHISHING_URGENCY"
            reasons += "Uses high-urgency account suspension, KYC, or prize language."
        }

        val clamped = score.coerceIn(0, 100)
        val verdict = when {
            clamped >= 70 -> RiskVerdict.BLOCKED
            clamped >= 25 -> RiskVerdict.SUSPICIOUS
            else -> RiskVerdict.SAFE
        }

        if (reasons.isEmpty()) {
            reasons += "No suspicious links, OTP theft, or injection patterns detected."
        }

        return ScanResult(
            verdict = verdict,
            score = clamped,
            reasons = reasons,
            matchedRules = rules,
            extractedUrls = urls
        )
    }

    private fun extractHost(url: String): String? {
        return try {
            val normalized = if (url.startsWith("http://", true) || url.startsWith("https://", true)) {
                url
            } else {
                "https://$url"
            }
            URI(normalized).host?.lowercase()?.removePrefix("www.")
        } catch (_: Exception) {
            null
        }
    }
}

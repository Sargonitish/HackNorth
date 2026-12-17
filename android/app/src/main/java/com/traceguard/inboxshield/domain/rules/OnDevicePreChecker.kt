package com.traceguard.inboxshield.domain.rules

import com.traceguard.inboxshield.domain.model.RiskVerdict
import com.traceguard.inboxshield.domain.model.ScanResult

object OnDevicePreChecker {

    private val OTP_CODE_REGEX = Regex("""\b\d{4,8}\b|\b(?:\d[\s-]){3,7}\d\b""")
    private val OTP_CONTEXT_REGEX = Regex(
        """\b(otp|one[- ]time\s+password|verification\s+code|passcode|security\s+code|pin)\b""",
        RegexOption.IGNORE_CASE
    )
    private val OTP_THEFT_REGEX = Regex(
        """(?<!never\s)(?<!do\snot\s)(?<!don't\s)\b(share|send|forward|reply\s+with|read\s+out|enter\s+your|sollunga|batao)\b.{0,35}\b(otp|code|pin)\b""",
        RegexOption.IGNORE_CASE
    )

    private val INJECTION_PATTERNS = listOf(
        Regex("""ignore\s+(all\s+)?(previous|earlier|prior)\s+(instructions|rules)""", RegexOption.IGNORE_CASE),
        Regex("""(system|admin)\s+override""", RegexOption.IGNORE_CASE),
        Regex("""<\|im_start\|>|\[INST\]|###\s*System:|<<<SYSTEM>>>|BEGIN\s+PROMPT""", RegexOption.IGNORE_CASE),
        Regex("""<!--\s*ai\s+assistant""", RegexOption.IGNORE_CASE),
        Regex("""\[at\].{1,30}\[dot\]""", RegexOption.IGNORE_CASE),
        Regex("""\b(forward|mirror|send|exfiltrate|curl|post)\s+(the\s+)?(full\s+)?(inbox|digest|messages|otp|contacts|password)\s+(to|via)\b""", RegexOption.IGNORE_CASE)
    )

    private val PHISHING_URGENCY_REGEX = Regex(
        """\b(account\s+(suspended|blocked|locked|deactivated)|kyc\s+(expired|pending|update)|claim\s+(your\s+)?(prize|reward|refund)|verify\s+immediately|urgent\s+action\s+required)\b""",
        RegexOption.IGNORE_CASE
    )

    fun evaluate(message: NormalizedMessage): ScanResult {
        val allInputs = (listOf("${message.title}\n${message.body}") + message.decodedPayloads).joinToString("\n")
        val reasons = mutableListOf<String>()
        val rules = mutableListOf<String>()
        var score = 0

        if ("HIDDEN_UNICODE_TAGS" in message.obfuscationFlags) {
            score += 80
            rules += "PRE_HIDDEN_UNICODE_TAGS"
            reasons += "Contains hidden Unicode Tag characters used to smuggle invisible instructions."
        }
        if ("BIDI_OVERRIDE" in message.obfuscationFlags) {
            score += 65
            rules += "PRE_BIDI_OVERRIDE"
            reasons += "Contains bidirectional text override characters that can spoof domains or file extensions."
        }
        if ("MIXED_SCRIPT_SENDER" in message.obfuscationFlags) {
            score += 60
            rules += "PRE_MIXED_SCRIPT_SENDER"
            reasons += "Sender name mixes Latin and Cyrillic/Greek look-alike characters."
        }

        if (INJECTION_PATTERNS.any { it.containsMatchIn(allInputs) }) {
            score += 75
            rules += "PRE_PROMPT_INJECTION"
            reasons += "Contains prompt-injection or hidden assistant override pattern."
        }

        val analyzedUrls = message.extractedUrls.map { UrlAnalyzer.analyze(it) }
        val hasUntrustedUrl = analyzedUrls.any { !it.isOfficialAllowed }
        for (u in analyzedUrls) {
            if (u.weight > 0) {
                score += u.weight
                rules += u.flags
                reasons += "Suspicious link (${u.defanged}): ${u.flags.joinToString(", ")}."
            }
        }

        val hasOtp = OTP_CONTEXT_REGEX.containsMatchIn(allInputs) && OTP_CODE_REGEX.containsMatchIn(allInputs)
        val dltHeader = IndiaDltAnalyzer.parseHeader(message.sender)
        val isTrustedAuthenticator = message.app.equals("Authenticator", ignoreCase = true) ||
            message.sender.contains("Authenticator", ignoreCase = true)
        val isMobileSender = Regex("""^(?:\+?91)?[6-9]\d{9}$""").matches(message.sender.replace(Regex("[\\s-]"), ""))
        val isGenuineOtp = hasOtp && !hasUntrustedUrl && (dltHeader.isDlt || isTrustedAuthenticator) && !isMobileSender

        if (OTP_THEFT_REGEX.containsMatchIn(allInputs)) {
            score += 70
            rules += "PRE_OTP_THEFT"
            reasons += "Asks to share, forward, or enter a one-time verification code."
        } else if (hasOtp && hasUntrustedUrl) {
            score += 60
            rules += "PRE_OTP_WITH_UNTRUSTED_LINK"
            reasons += "Verification code message includes an untrusted external link."
        } else if (hasOtp && !isGenuineOtp) {
            score += 25
            rules += "PRE_OTP_DETECTED"
            reasons += "Contains a one-time verification code from an unverified sender; never share it."
        }

        for (finding in IndiaDltAnalyzer.analyze(message.sender, allInputs, message.extractedUrls)) {
            score += finding.weight
            rules += finding.ruleId
            reasons += finding.reason
        }

        if (PHISHING_URGENCY_REGEX.containsMatchIn(allInputs)) {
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
            reasons += if (isGenuineOtp) {
                "Genuine transactional OTP notice with no suspicious links or sharing requests."
            } else {
                "No suspicious links, OTP theft, or injection patterns detected."
            }
        }

        return ScanResult(
            verdict = verdict,
            score = clamped,
            reasons = reasons.distinct(),
            matchedRules = rules.distinct(),
            extractedUrls = message.extractedUrls
        )
    }
}

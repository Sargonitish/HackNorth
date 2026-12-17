package com.traceguard.inboxshield.domain.rules

object IndiaDltAnalyzer {

    private val DLT_HEADER_RE = Regex("""^([A-Z]{2})-([A-Z0-9]{4,8})-([PSTG])$""", RegexOption.IGNORE_CASE)
    private val LEGACY_DLT_RE = Regex("""^([A-Z]{2})-([A-Z0-9]{4,8})$""", RegexOption.IGNORE_CASE)
    private val MOBILE_SENDER_RE = Regex("""^(?:\+?91)?[6-9]\d{9}$""")

    private val BANK_GOV_CLAIM_RE = Regex(
        """\b(sbi|hdfc|icici|axis|kotak|rbi|npci|aadhaar|pan|kyc|income\s*tax|challan|electricity|epfo|bank\s+account)\b""",
        RegexOption.IGNORE_CASE
    )
    private val URGENT_BANK_THREAT_RE = Regex(
        """\b(kyc|suspended|blocked|deactivated|frozen|expire|disconnect|penalty|arrest|warrant|otp|debited)\b""",
        RegexOption.IGNORE_CASE
    )
    private val UPI_COLLECT_RE = Regex(
        """\b(receive|claim|refund|cashback|reward|prize)\b.{0,40}\b(enter\s+pin|upi\s+pin|accept|approve)\b|upi://pay""",
        RegexOption.IGNORE_CASE
    )
    private val APK_SCAM_RE = Regex(
        """\.(?:apk|xapk)\b|\b(yono|e-?challan|challan|marriage\s+invite|electricity\s+bill).{0,25}\bapk\b""",
        RegexOption.IGNORE_CASE
    )
    private val HINGLISH_TANGLISH_RE = Regex(
        """\b(account\s+block\s+aagidum|kyc\s+update\s+pannunga|otp\s+sollunga|khata\s+band\s+ho\s+jayega|abhi\s+verify\s+karein|turant\s+link\s+par\s+click)\b""",
        RegexOption.IGNORE_CASE
    )
    private val CALLBACK_10_DIGIT_RE = Regex("""\b(?:call|helpline|contact|whatsapp)\b.{0,20}(?:\+?91[-\s]?)?[6-9]\d{9}\b""", RegexOption.IGNORE_CASE)

    data class DltHeaderInfo(
        val isDlt: Boolean,
        val suffix: Char? // P, S, T, G
    )

    fun parseHeader(sender: String): DltHeaderInfo {
        val clean = sender.trim().uppercase()
        DLT_HEADER_RE.matchEntire(clean)?.let {
            return DltHeaderInfo(isDlt = true, suffix = it.groupValues[3][0])
        }
        if (LEGACY_DLT_RE.matches(clean)) {
            return DltHeaderInfo(isDlt = true, suffix = null)
        }
        return DltHeaderInfo(isDlt = false, suffix = null)
    }

    data class DltFinding(
        val ruleId: String,
        val category: String,
        val weight: Int,
        val reason: String
    )

    fun analyze(sender: String, combinedText: String, urls: List<String>): List<DltFinding> {
        val findings = mutableListOf<DltFinding>()
        val header = parseHeader(sender)
        val claimsBankOrGov = BANK_GOV_CLAIM_RE.containsMatchIn(combinedText)
        val hasUrgency = URGENT_BANK_THREAT_RE.containsMatchIn(combinedText)

        if (claimsBankOrGov && hasUrgency) {
            if (header.suffix == 'P') {
                findings += DltFinding(
                    "DLT_PROMO_SPOOF",
                    "DLT_SPOOF",
                    55,
                    "Banking or KYC urgency sent from a promotional (-P) DLT header."
                )
            } else if (MOBILE_SENDER_RE.matches(sender.replace(Regex("[\\s-]"), ""))) {
                findings += DltFinding(
                    "DLT_MOBILE_SPOOF",
                    "DLT_SPOOF",
                    65,
                    "Banking or government urgency sent from a personal 10-digit mobile number."
                )
            }
        }

        if (claimsBankOrGov && CALLBACK_10_DIGIT_RE.containsMatchIn(combinedText)) {
            findings += DltFinding(
                "INDIA_10DIGIT_CALLBACK",
                "BRAND_IMPERSONATION",
                45,
                "Financial notice asks to call a personal 10-digit number instead of an official 1600/toll-free helpline."
            )
        }

        if (UPI_COLLECT_RE.containsMatchIn(combinedText) || urls.any { it.startsWith("upi://", ignoreCase = true) }) {
            if (Regex("""\b(refund|cashback|reward|prize|receive|pin)\b""", RegexOption.IGNORE_CASE).containsMatchIn(combinedText)) {
                findings += DltFinding(
                    "INDIA_UPI_COLLECT_SCAM",
                    "UPI_SCAM",
                    70,
                    "Classic UPI collect scam: asks to approve payment or enter PIN to receive money."
                )
            }
        }

        if (APK_SCAM_RE.containsMatchIn(combinedText) || urls.any { it.contains(".apk", ignoreCase = true) || it.contains(".xapk", ignoreCase = true) }) {
            findings += DltFinding(
                "INDIA_APK_MALWARE_LURE",
                "MALWARE_APK",
                80,
                "Prompts downloading or installing an Android APK outside Play Store."
            )
        }

        if (HINGLISH_TANGLISH_RE.containsMatchIn(combinedText)) {
            findings += DltFinding(
                "INDIA_MULTILINGUAL_SCAM",
                "URGENCY_SOCIAL_ENGINEERING",
                55,
                "Contains Hinglish or Tanglish account-block, KYC, or OTP-solicitation phrasing."
            )
        }

        return findings
    }
}

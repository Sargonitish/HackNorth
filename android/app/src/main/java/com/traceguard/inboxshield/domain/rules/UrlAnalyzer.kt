package com.traceguard.inboxshield.domain.rules

import java.net.URI
import kotlin.math.min

data class AnalyzedUrlResult(
    val original: String,
    val defanged: String,
    val host: String,
    val etldPlusOne: String,
    val flags: List<String>,
    val weight: Int,
    val isOfficialAllowed: Boolean
)

object UrlAnalyzer {

    private val SHORTENER_HOSTS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy",
        "ow.ly", "is.gd", "cutt.ly", "shorturl.at", "rebrand.ly"
    )

    private val ABUSED_TLDS = setOf(
        "xyz", "top", "click", "loan", "buzz", "tk", "ml", "ga", "cf", "work", "support"
    )

    val OFFICIAL_ETLD_ALLOWLIST = setOf(
        "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
        "axisbank.com", "kotak.com", "npci.org.in", "uidai.gov.in",
        "incometax.gov.in", "github.com", "google.com", "accounts.google.com",
        "amazon.in", "amazon.com", "flipkart.com", "paytm.com", "phonepe.com",
        "zomato.com", "swiggy.com", "irctc.co.in", "razorpay.com",
        "whatsapp.com", "microsoft.com", "apple.com"
    )

    private val BRAND_STEMS = listOf(
        "paypal", "amazon", "google", "microsoft", "apple", "netflix",
        "sbi", "hdfc", "hdfcbank", "icici", "icicibank", "axis", "axisbank",
        "kotak", "paytm", "phonepe"
    )

    private val RAW_IP_RE = Regex("""^(?:\d{1,3}\.){3}\d{1,3}$|^\d{8,10}$|^0x[0-9a-f]+$|^\[.*\]$""", RegexOption.IGNORE_CASE)

    fun analyze(url: String): AnalyzedUrlResult {
        val flags = mutableListOf<String>()
        var weight = 0
        val normalized = if (url.contains("://")) url else "https://$url"
        val defanged = normalized
            .replaceFirst(Regex("^http://", RegexOption.IGNORE_CASE), "hxxp://")
            .replaceFirst(Regex("^https://", RegexOption.IGNORE_CASE), "hxxps://")
            .replace(".", "[.]")

        val uri = try { URI(normalized) } catch (_: Exception) { null }
        val rawHostFromRegex = Regex("""^[a-z]+://(?:[^/@]+@)?([^/:?#]+)""", RegexOption.IGNORE_CASE)
            .find(normalized)?.groupValues?.getOrNull(1).orEmpty()
        val host = (uri?.host ?: rawHostFromRegex).lowercase().removePrefix("www.")
        val etld = extractEtldPlusOne(host)
        val isOfficial = etld in OFFICIAL_ETLD_ALLOWLIST

        val hasUserInfo = !uri?.userInfo.isNullOrBlank() ||
            Regex("""^[a-z]+://[^/@]+@[^/]+""", RegexOption.IGNORE_CASE).containsMatchIn(normalized)
        if (hasUserInfo) {
            flags += "USERINFO_TRAP"
            weight += 65
        }
        if (host.startsWith("xn--") || host.split('.').any { it.startsWith("xn--") }) {
            flags += "PUNYCODE_IDN"
            weight += 65
        }
        if (ConfusableDetector.hasMixedScript(host)) {
            flags += "MIXED_SCRIPT_DOMAIN"
            weight += 70
        }
        if (RAW_IP_RE.matches(host)) {
            flags += "RAW_OR_ENCODED_IP"
            weight += 65
        }
        if (host in SHORTENER_HOSTS || etld in SHORTENER_HOSTS) {
            flags += "SHORTENED_URL"
            weight += 35
        }
        val lowUrl = url.lowercase()
        if (lowUrl.endsWith(".apk") || lowUrl.endsWith(".xapk") || lowUrl.contains(".apk?")) {
            flags += "APK_DOWNLOAD"
            weight += 75
        }

        val tld = host.substringAfterLast('.', "")
        if (tld in ABUSED_TLDS) {
            flags += "ABUSED_TLD"
            weight += 30
        }

        if (!isOfficial && host.isNotBlank()) {
            val sld = etld.substringBefore('.')
            val sldSkeleton = ConfusableDetector.skeleton(sld)
            val etldSkeleton = ConfusableDetector.skeleton(etld)
            val matchedBrand = BRAND_STEMS.any { brand ->
                etldSkeleton.contains(brand) ||
                    host.contains("$brand-kyc") ||
                    host.contains("$brand-verify") ||
                    (brand.length >= 5 && damerauLevenshtein(sldSkeleton, brand) in 1..2)
            }
            if (matchedBrand) {
                flags += "BRAND_LOOKALIKE_DOMAIN"
                weight += 65
            }
        }

        return AnalyzedUrlResult(
            original = url,
            defanged = defanged,
            host = host,
            etldPlusOne = etld,
            flags = flags,
            weight = weight,
            isOfficialAllowed = isOfficial
        )
    }

    fun damerauLevenshtein(a: String, b: String): Int {
        if (a == b) return 0
        if (a.isEmpty()) return b.length
        if (b.isEmpty()) return a.length
        val dp = Array(a.length + 1) { IntArray(b.length + 1) }
        for (i in 0..a.length) dp[i][0] = i
        for (j in 0..b.length) dp[0][j] = j
        for (i in 1..a.length) {
            for (j in 1..b.length) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                var best = min(min(dp[i - 1][j] + 1, dp[i][j - 1] + 1), dp[i - 1][j - 1] + cost)
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) {
                    best = min(best, dp[i - 2][j - 2] + cost)
                }
                dp[i][j] = best
            }
        }
        return dp[a.length][b.length]
    }

    fun extractEtldPlusOne(host: String): String {
        val parts = host.split('.').filter { it.isNotBlank() }
        if (parts.size <= 2) return host
        val twoPartTlds = setOf("co.in", "co.uk", "org.in", "gov.in", "ac.in", "com.au")
        val lastTwo = "${parts[parts.size - 2]}.${parts.last()}"
        return if (lastTwo in twoPartTlds && parts.size >= 3) {
            "${parts[parts.size - 3]}.$lastTwo"
        } else {
            lastTwo
        }
    }
}

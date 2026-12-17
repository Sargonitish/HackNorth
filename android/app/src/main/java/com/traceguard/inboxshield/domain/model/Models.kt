package com.traceguard.inboxshield.domain.model

enum class MessageSource {
    SMS,
    EMAIL,
    NOTIFICATION
}

enum class RiskVerdict {
    SAFE,
    SUSPICIOUS,
    BLOCKED,
    CONTENT_REDACTED_BY_OS
}

data class RawIncomingMessage(
    val source: MessageSource,
    val app: String,
    val sender: String,
    val title: String,
    val body: String,
    val timestampMillis: Long
)

data class ScanResult(
    val verdict: RiskVerdict,
    val score: Int,
    val reasons: List<String>,
    val matchedRules: List<String>,
    val extractedUrls: List<String>
)

data class Message(
    val id: String,
    val contentHash: String,
    val source: MessageSource,
    val app: String,
    val sender: String,
    val title: String,
    val body: String,
    val timestampMillis: Long,
    val verdict: RiskVerdict,
    val score: Int,
    val reasons: List<String>,
    val matchedRules: List<String>,
    val extractedUrls: List<String>,
    val archived: Boolean = false,
    val userMarkedSafe: Boolean = false,
    val reported: Boolean = false,
    val scannedByServer: Boolean = false
)

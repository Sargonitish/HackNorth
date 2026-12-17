package com.traceguard.inboxshield.domain.usecase

import com.traceguard.inboxshield.alerts.AlertCooldownStore
import com.traceguard.inboxshield.alerts.ThreatAlertNotifier
import com.traceguard.inboxshield.data.repository.MessageRepository
import com.traceguard.inboxshield.domain.model.Message
import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import com.traceguard.inboxshield.domain.model.RiskVerdict
import com.traceguard.inboxshield.domain.rules.Deduplicator
import com.traceguard.inboxshield.domain.rules.MessageNormalizer
import com.traceguard.inboxshield.domain.rules.OnDevicePreChecker
import java.util.UUID
import javax.inject.Inject

class IngestMessageUseCase @Inject constructor(
    private val repository: MessageRepository,
    private val scanMessage: ScanMessageUseCase? = null,
    private val threatAlertNotifier: ThreatAlertNotifier? = null,
    private val cooldownStore: AlertCooldownStore? = null
) {
    suspend operator fun invoke(
        raw: RawIncomingMessage,
        sbnKey: String? = null,
        osRedacted: Boolean = false
    ): Message? {
        val normalized = MessageNormalizer.normalize(raw)
        val hash = Deduplicator.computeHash(
            source = normalized.source,
            sender = normalized.sender,
            body = normalized.body,
            timestampMillis = normalized.timestampMillis
        )
        if (repository.existsByHash(hash)) {
            return null
        }

        val id = UUID.randomUUID().toString()
        if (osRedacted) {
            val redactedMsg = Message(
                id = id,
                contentHash = hash,
                source = normalized.source,
                app = normalized.app,
                sender = normalized.sender,
                title = normalized.title,
                body = normalized.body,
                timestampMillis = normalized.timestampMillis,
                verdict = RiskVerdict.CONTENT_REDACTED_BY_OS,
                score = 0,
                reasons = listOf("Notification content was redacted by Android OS (sensitive OTP protection). SMS or Gmail sync still inspects full content."),
                matchedRules = listOf("OS_REDACTED_NOTIFICATION"),
                extractedUrls = emptyList()
            )
            repository.insert(redactedMsg)
            return redactedMsg
        }

        // Fast on-device scoring first (<150 ms offline-first) and immediate local alert.
        val localScan = OnDevicePreChecker.evaluate(normalized)
        val isAllowlisted = cooldownStore?.isAllowlisted(normalized.app, normalized.sender) == true
        val initialVerdict = if (isAllowlisted && localScan.verdict != RiskVerdict.BLOCKED) {
            RiskVerdict.SAFE
        } else {
            localScan.verdict
        }

        val initialMessage = Message(
            id = id,
            contentHash = hash,
            source = normalized.source,
            app = normalized.app,
            sender = normalized.sender,
            title = normalized.title,
            body = normalized.body,
            timestampMillis = normalized.timestampMillis,
            verdict = initialVerdict,
            score = if (isAllowlisted && localScan.verdict != RiskVerdict.BLOCKED) 0 else localScan.score,
            reasons = localScan.reasons,
            matchedRules = localScan.matchedRules,
            extractedUrls = localScan.extractedUrls,
            scannedByServer = false
        )
        repository.insert(initialMessage)
        threatAlertNotifier?.notifyIfThreat(initialMessage, sbnKey = sbnKey, updatedAfterDeepScan = false)

        // Optional async backend /v1/scan enrichment; upgrade and alert if escalated to BLOCKED.
        val remoteOutcome = scanMessage?.invoke(id, normalized, localScan)
        if (remoteOutcome != null && remoteOutcome.scannedByServer) {
            val upgraded = initialMessage.copy(
                verdict = remoteOutcome.result.verdict,
                score = remoteOutcome.result.score,
                reasons = remoteOutcome.result.reasons,
                matchedRules = remoteOutcome.result.matchedRules,
                scannedByServer = true
            )
            repository.insert(upgraded)
            if (initialMessage.verdict != RiskVerdict.BLOCKED && upgraded.verdict == RiskVerdict.BLOCKED) {
                threatAlertNotifier?.notifyIfThreat(upgraded, sbnKey = sbnKey, updatedAfterDeepScan = true)
            }
            return upgraded
        }

        return initialMessage
    }
}

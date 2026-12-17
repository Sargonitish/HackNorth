package com.traceguard.inboxshield.domain.usecase

import com.traceguard.inboxshield.data.repository.MessageRepository
import com.traceguard.inboxshield.domain.model.Message
import com.traceguard.inboxshield.domain.model.RawIncomingMessage
import com.traceguard.inboxshield.domain.rules.Deduplicator
import com.traceguard.inboxshield.domain.rules.MessageNormalizer
import com.traceguard.inboxshield.domain.rules.OnDevicePreChecker
import java.util.UUID
import javax.inject.Inject

class IngestMessageUseCase @Inject constructor(
    private val repository: MessageRepository,
    private val scanMessage: ScanMessageUseCase? = null
) {
    suspend operator fun invoke(raw: RawIncomingMessage): Message? {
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
        val outcome = scanMessage?.invoke(id, normalized)
        val scan = outcome?.result ?: OnDevicePreChecker.evaluate(normalized)

        val message = Message(
            id = id,
            contentHash = hash,
            source = normalized.source,
            app = normalized.app,
            sender = normalized.sender,
            title = normalized.title,
            body = normalized.body,
            timestampMillis = normalized.timestampMillis,
            verdict = scan.verdict,
            score = scan.score,
            reasons = scan.reasons,
            matchedRules = scan.matchedRules,
            extractedUrls = scan.extractedUrls,
            scannedByServer = outcome?.scannedByServer == true
        )
        repository.insert(message)
        return message
    }
}

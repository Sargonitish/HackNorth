package com.traceguard.inboxshield.domain.usecase

import com.traceguard.inboxshield.data.preferences.SettingsStore
import com.traceguard.inboxshield.data.remote.ScanApi
import com.traceguard.inboxshield.data.remote.ScanRequestDto
import com.traceguard.inboxshield.domain.model.RiskVerdict
import com.traceguard.inboxshield.domain.model.ScanResult
import com.traceguard.inboxshield.domain.rules.NormalizedMessage
import com.traceguard.inboxshield.domain.rules.OnDevicePreChecker
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.net.URI
import javax.inject.Inject

class ScanMessageUseCase @Inject constructor(
    private val settingsStore: SettingsStore,
    private val scanApi: ScanApi,
    private val baseOkHttpClient: OkHttpClient
) {
    data class Outcome(
        val result: ScanResult,
        val scannedByServer: Boolean
    )

    suspend operator fun invoke(
        messageId: String,
        normalized: NormalizedMessage,
        local: ScanResult = OnDevicePreChecker.evaluate(normalized)
    ): Outcome {
        val settings = settingsStore.state.value
        if (!settings.scanWithServer || settings.serverApiKey.isBlank()) {
            return Outcome(result = local, scannedByServer = false)
        }
        val baseUrl = settings.serverBaseUrl.trimEnd('/')
        if (!baseUrl.startsWith("https://")) {
            return Outcome(result = local, scannedByServer = false)
        }

        return try {
            val api = if (settings.serverCertPin.isNotBlank()) {
                val host = URI(baseUrl).host
                val pinner = CertificatePinner.Builder()
                    .add(host, settings.serverCertPin.trim())
                    .build()
                val pinnedClient = baseOkHttpClient.newBuilder()
                    .certificatePinner(pinner)
                    .build()
                Retrofit.Builder()
                    .baseUrl("https://localhost/")
                    .client(pinnedClient)
                    .addConverterFactory(GsonConverterFactory.create())
                    .build()
                    .create(ScanApi::class.java)
            } else {
                scanApi
            }
            val response = api.scan(
                fullUrl = "$baseUrl/v1/scan",
                apiKey = settings.serverApiKey,
                request = ScanRequestDto(
                    id = messageId,
                    source = normalized.source.name.lowercase(),
                    app = normalized.app,
                    sender = normalized.sender,
                    title = normalized.title,
                    body = normalized.body,
                    urls = normalized.extractedUrls,
                    timestamp = normalized.timestampMillis
                )
            )
            val serverVerdict = RiskVerdict.entries.firstOrNull { it.name == response.verdict } ?: local.verdict
            Outcome(
                result = ScanResult(
                    verdict = serverVerdict,
                    score = response.score.coerceIn(0, 100),
                    reasons = response.reasons.ifEmpty { local.reasons },
                    matchedRules = (local.matchedRules + response.matched_rules).distinct(),
                    extractedUrls = local.extractedUrls
                ),
                scannedByServer = true
            )
        } catch (_: Exception) {
            // Offline-first fallback: keep the on-device verdict if the backend is unreachable.
            Outcome(result = local, scannedByServer = false)
        }
    }
}

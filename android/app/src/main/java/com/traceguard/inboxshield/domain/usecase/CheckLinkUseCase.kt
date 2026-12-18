package com.traceguard.inboxshield.domain.usecase

import com.traceguard.inboxshield.data.preferences.SettingsStore
import com.traceguard.inboxshield.data.remote.CheckUrlRequestDto
import com.traceguard.inboxshield.data.remote.ScanApi
import com.traceguard.inboxshield.domain.model.RiskVerdict
import com.traceguard.inboxshield.domain.rules.IntentUrlExtractor
import com.traceguard.inboxshield.domain.rules.UrlAnalyzer
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.net.URI
import javax.inject.Inject

data class LinkCheckResult(
    val originalUrl: String,
    val defangedUrl: String,
    val resolvedUrl: String?,
    val verdict: RiskVerdict,
    val score: Int,
    val reasons: List<String>,
    val matchedRules: List<String>,
    val checkedSources: List<String>,
    val degraded: Boolean
)

class CheckLinkUseCase @Inject constructor(
    private val settingsStore: SettingsStore,
    private val scanApi: ScanApi,
    private val baseOkHttpClient: OkHttpClient
) {
    suspend operator fun invoke(rawUrl: String): LinkCheckResult {
        val local = UrlAnalyzer.analyze(rawUrl)
        val localVerdict = when {
            local.weight >= 25 -> RiskVerdict.SUSPICIOUS
            else -> RiskVerdict.SAFE
        }
        val localReasons = if (local.flags.isEmpty()) {
            listOf("No suspicious URL heuristics detected on device.")
        } else {
            listOf("On-device URL flags: ${local.flags.joinToString(", ")}.")
        }

        val settings = settingsStore.state.value
        val baseUrl = settings.serverBaseUrl.trim().trimEnd('/')
        if (!settings.scanWithServer || settings.serverApiKey.isBlank() || !baseUrl.startsWith("https://")) {
            return LinkCheckResult(
                originalUrl = rawUrl,
                defangedUrl = local.defanged,
                resolvedUrl = null,
                verdict = localVerdict,
                score = local.weight.coerceIn(0, 100),
                reasons = localReasons,
                matchedRules = local.flags,
                checkedSources = listOf("on_device_url_analyzer"),
                degraded = false
            )
        }

        val sanitizedUrl = IntentUrlExtractor.stripQueryAndFragment(rawUrl)
        return try {
            val api = if (settings.serverCertPin.isNotBlank()) {
                val host = URI(baseUrl).host
                val pinner = CertificatePinner.Builder().add(host, settings.serverCertPin.trim()).build()
                val pinned = baseOkHttpClient.newBuilder().certificatePinner(pinner).build()
                Retrofit.Builder()
                    .baseUrl("https://localhost/")
                    .client(pinned)
                    .addConverterFactory(GsonConverterFactory.create())
                    .build()
                    .create(ScanApi::class.java)
            } else {
                scanApi
            }

            val resp = api.checkUrl(
                fullUrl = "$baseUrl/v1/check-url",
                apiKey = settings.serverApiKey,
                request = CheckUrlRequestDto(url = sanitizedUrl)
            )
            val remoteVerdict = RiskVerdict.entries.firstOrNull { it.name == resp.verdict } ?: localVerdict
            val finalVerdict = when {
                remoteVerdict == RiskVerdict.BLOCKED -> RiskVerdict.BLOCKED
                remoteVerdict == RiskVerdict.SUSPICIOUS || localVerdict == RiskVerdict.SUSPICIOUS -> RiskVerdict.SUSPICIOUS
                else -> RiskVerdict.SAFE
            }
            LinkCheckResult(
                originalUrl = rawUrl,
                defangedUrl = local.defanged,
                resolvedUrl = resp.resolved_url,
                verdict = finalVerdict,
                score = maxOf(local.weight, resp.score).coerceIn(0, 100),
                reasons = (resp.reasons + if (local.flags.isNotEmpty()) localReasons else emptyList()).distinct(),
                matchedRules = (local.flags + resp.matched_rules).distinct(),
                checkedSources = listOf("on_device_url_analyzer") + resp.checked_sources,
                degraded = resp.degraded
            )
        } catch (_: Exception) {
            LinkCheckResult(
                originalUrl = rawUrl,
                defangedUrl = local.defanged,
                resolvedUrl = null,
                verdict = localVerdict,
                score = local.weight.coerceIn(0, 100),
                reasons = localReasons + "Server lookup unreachable; offline check only.",
                matchedRules = local.flags,
                checkedSources = listOf("on_device_url_analyzer"),
                degraded = true
            )
        }
    }
}

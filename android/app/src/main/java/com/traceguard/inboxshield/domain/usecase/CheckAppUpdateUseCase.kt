package com.traceguard.inboxshield.domain.usecase

import com.traceguard.inboxshield.BuildConfig
import com.traceguard.inboxshield.data.preferences.SettingsStore
import com.traceguard.inboxshield.data.remote.ScanApi
import javax.inject.Inject

data class AvailableUpdate(
    val versionCode: Int,
    val versionName: String,
    val downloadPageUrl: String,
    val releaseNotes: String
)

class CheckAppUpdateUseCase @Inject constructor(
    private val settingsStore: SettingsStore,
    private val scanApi: ScanApi
) {
    companion object {
        const val DEFAULT_PAGES_BASE = "https://sargonitish.github.io/HackNorth"
    }

    suspend operator fun invoke(): AvailableUpdate? {
        val settings = settingsStore.state.value
        val customBase = settings.serverBaseUrl.trim().trimEnd('/')
        val manifestUrl = if (settings.scanWithServer && customBase.startsWith("https://")) {
            "$customBase/v1/app/latest"
        } else {
            "$DEFAULT_PAGES_BASE/latest.json"
        }
        val fallbackPage = if (settings.scanWithServer && customBase.startsWith("https://")) {
            "$customBase/download"
        } else {
            "$DEFAULT_PAGES_BASE/"
        }

        return try {
            val latest = scanApi.latestApp(manifestUrl)
            if (latest.version_code > BuildConfig.VERSION_CODE) {
                val pageUrl = latest.download_page_url
                    .takeIf { it.startsWith("https://") }
                    ?: fallbackPage
                AvailableUpdate(
                    versionCode = latest.version_code,
                    versionName = latest.version_name,
                    downloadPageUrl = pageUrl,
                    releaseNotes = latest.release_notes
                )
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }
    }
}

package com.traceguard.inboxshield.ui.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.google.gson.GsonBuilder
import com.traceguard.inboxshield.data.preferences.SettingsStore
import com.traceguard.inboxshield.data.preferences.ShieldSettings
import com.traceguard.inboxshield.data.repository.MessageRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class SettingsViewModel @Inject constructor(
    private val settingsStore: SettingsStore,
    private val repository: MessageRepository
) : ViewModel() {

    val settings: StateFlow<ShieldSettings> = settingsStore.state

    fun setScanWithServer(enabled: Boolean) = settingsStore.setScanWithServer(enabled)

    fun saveServerConfig(baseUrl: String, apiKey: String, certPin: String) =
        settingsStore.setServerConfig(baseUrl.trim(), apiKey.trim(), certPin.trim())

    fun setRetentionDays(days: Int) = settingsStore.setRetentionDays(days)

    fun setQuietHours(enabled: Boolean) = settingsStore.setQuietHours(enabled)

    fun toggleIgnoredApp(app: String) {
        if (app.isNotBlank()) settingsStore.toggleIgnoredApp(app.trim())
    }

    fun pruneOldMessages() {
        viewModelScope.launch {
            val days = settingsStore.state.value.retentionDays
            val cutoff = System.currentTimeMillis() - days * 86_400_000L
            repository.deleteOlderThan(cutoff)
        }
    }

    fun exportJson(onReady: (String) -> Unit) {
        viewModelScope.launch {
            val items = repository.observeActiveMessages().first().map { msg ->
                msg.copy(body = maskOtps(msg.body), title = maskOtps(msg.title))
            }
            val json = GsonBuilder().setPrettyPrinting().create().toJson(items)
            onReady(json)
        }
    }

    private fun maskOtps(text: String): String {
        if (!Regex("""\b(otp|one[- ]time\s+password|verification\s+code|passcode|pin)\b""", RegexOption.IGNORE_CASE).containsMatchIn(text)) {
            return text
        }
        return text.replace(Regex("""\b(\d{2,6})(\d{2})\b""")) { m ->
            "*".repeat(m.groupValues[1].length) + m.groupValues[2]
        }
    }

    fun deleteEverything() {
        viewModelScope.launch {
            repository.deleteAll()
            settingsStore.resetAll()
        }
    }
}

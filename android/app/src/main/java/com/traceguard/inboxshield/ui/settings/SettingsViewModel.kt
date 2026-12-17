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
            val items = repository.observeActiveMessages().first()
            val json = GsonBuilder().setPrettyPrinting().create().toJson(items)
            onReady(json)
        }
    }

    fun deleteEverything() {
        viewModelScope.launch {
            repository.deleteAll()
            settingsStore.resetAll()
        }
    }
}

package com.traceguard.inboxshield.ui.settings

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.google.gson.GsonBuilder
import com.traceguard.inboxshield.capture.GmailAuthHelper
import com.traceguard.inboxshield.capture.GmailSyncWorker
import com.traceguard.inboxshield.data.preferences.SettingsStore
import com.traceguard.inboxshield.data.preferences.ShieldSettings
import com.traceguard.inboxshield.data.repository.MessageRepository
import com.traceguard.inboxshield.domain.usecase.SyncEmailUseCase
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class SettingsViewModel @Inject constructor(
    private val settingsStore: SettingsStore,
    private val repository: MessageRepository,
    private val syncEmail: SyncEmailUseCase
) : ViewModel() {

    val settings: StateFlow<ShieldSettings> = settingsStore.state
    private val _gmailStatus = MutableStateFlow<String?>(null)
    val gmailStatus: StateFlow<String?> = _gmailStatus.asStateFlow()
    private val _gmailSyncing = MutableStateFlow(false)
    val gmailSyncing: StateFlow<Boolean> = _gmailSyncing.asStateFlow()

    fun syncGmailNow() {
        if (_gmailSyncing.value) return
        viewModelScope.launch {
            _gmailSyncing.value = true
            _gmailStatus.value = "Syncing Gmail inbox..."
            try {
                val count = syncEmail()
                _gmailStatus.value = "Synced $count new email(s)."
            } catch (e: Exception) {
                _gmailStatus.value = "Gmail sync failed: ${e.message ?: "check OAuth & internet"}"
            } finally {
                _gmailSyncing.value = false
            }
        }
    }

    fun onGmailConnected(context: Context) {
        GmailSyncWorker.schedulePeriodic(context)
        syncGmailNow()
    }

    fun disconnectGmail(context: Context) {
        GmailAuthHelper.signOut(context) {
            settingsStore.setGmailLastHistoryId("")
            _gmailStatus.value = "Gmail disconnected."
        }
    }

    fun setGmailError(message: String) {
        _gmailStatus.value = message
    }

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

package com.traceguard.inboxshield.data.preferences

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import javax.inject.Inject
import javax.inject.Singleton

data class ShieldSettings(
    val scanWithServer: Boolean = false,
    val serverBaseUrl: String = "https://10.0.2.2:8443/",
    val serverApiKey: String = "",
    val serverCertPin: String = "",
    val retentionDays: Int = 30,
    val quietHoursEnabled: Boolean = false,
    val quietStartHour: Int = 22,
    val quietEndHour: Int = 7,
    val ignoredApps: Set<String> = emptySet()
)

@Singleton
class SettingsStore @Inject constructor(
    @ApplicationContext context: Context
) {
    private val prefs = context.getSharedPreferences("inbox_shield_settings", Context.MODE_PRIVATE)
    private val _state = MutableStateFlow(load())
    val state: StateFlow<ShieldSettings> = _state.asStateFlow()

    private fun load(): ShieldSettings = ShieldSettings(
        scanWithServer = prefs.getBoolean(KEY_SCAN_WITH_SERVER, false),
        serverBaseUrl = prefs.getString(KEY_SERVER_URL, "https://10.0.2.2:8443/") ?: "https://10.0.2.2:8443/",
        serverApiKey = prefs.getString(KEY_API_KEY, "") ?: "",
        serverCertPin = prefs.getString(KEY_CERT_PIN, "") ?: "",
        retentionDays = prefs.getInt(KEY_RETENTION_DAYS, 30),
        quietHoursEnabled = prefs.getBoolean(KEY_QUIET_HOURS, false),
        quietStartHour = prefs.getInt(KEY_QUIET_START, 22),
        quietEndHour = prefs.getInt(KEY_QUIET_END, 7),
        ignoredApps = prefs.getStringSet(KEY_IGNORED_APPS, emptySet())?.toSet() ?: emptySet()
    )

    fun setScanWithServer(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_SCAN_WITH_SERVER, enabled).apply()
        _state.value = _state.value.copy(scanWithServer = enabled)
    }

    fun setServerConfig(baseUrl: String, apiKey: String, certPin: String = _state.value.serverCertPin) {
        prefs.edit()
            .putString(KEY_SERVER_URL, baseUrl)
            .putString(KEY_API_KEY, apiKey)
            .putString(KEY_CERT_PIN, certPin)
            .apply()
        _state.value = _state.value.copy(serverBaseUrl = baseUrl, serverApiKey = apiKey, serverCertPin = certPin)
    }

    fun setRetentionDays(days: Int) {
        prefs.edit().putInt(KEY_RETENTION_DAYS, days).apply()
        _state.value = _state.value.copy(retentionDays = days)
    }

    fun setQuietHours(enabled: Boolean, startHour: Int = _state.value.quietStartHour, endHour: Int = _state.value.quietEndHour) {
        prefs.edit()
            .putBoolean(KEY_QUIET_HOURS, enabled)
            .putInt(KEY_QUIET_START, startHour)
            .putInt(KEY_QUIET_END, endHour)
            .apply()
        _state.value = _state.value.copy(quietHoursEnabled = enabled, quietStartHour = startHour, quietEndHour = endHour)
    }

    fun toggleIgnoredApp(appName: String) {
        val updated = _state.value.ignoredApps.toMutableSet()
        if (!updated.add(appName)) updated.remove(appName)
        prefs.edit().putStringSet(KEY_IGNORED_APPS, updated).apply()
        _state.value = _state.value.copy(ignoredApps = updated)
    }

    fun resetAll() {
        prefs.edit().clear().apply()
        _state.value = ShieldSettings()
    }

    companion object {
        private const val KEY_SCAN_WITH_SERVER = "scan_with_server"
        private const val KEY_SERVER_URL = "server_base_url"
        private const val KEY_API_KEY = "server_api_key"
        private const val KEY_CERT_PIN = "server_cert_pin"
        private const val KEY_RETENTION_DAYS = "retention_days"
        private const val KEY_QUIET_HOURS = "quiet_hours_enabled"
        private const val KEY_QUIET_START = "quiet_start_hour"
        private const val KEY_QUIET_END = "quiet_end_hour"
        private const val KEY_IGNORED_APPS = "ignored_apps"
    }
}

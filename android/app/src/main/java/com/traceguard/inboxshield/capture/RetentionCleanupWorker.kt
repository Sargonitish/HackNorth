package com.traceguard.inboxshield.capture

import android.content.Context
import androidx.hilt.work.HiltWorker
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.traceguard.inboxshield.data.preferences.SettingsStore
import com.traceguard.inboxshield.data.repository.MessageRepository
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject
import java.util.concurrent.TimeUnit

@HiltWorker
class RetentionCleanupWorker @AssistedInject constructor(
    @Assisted appContext: Context,
    @Assisted params: WorkerParameters,
    private val repository: MessageRepository,
    private val settingsStore: SettingsStore
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val days = settingsStore.state.value.retentionDays.coerceIn(7, 90)
        val cutoff = System.currentTimeMillis() - days * 86_400_000L
        repository.deleteOlderThan(cutoff)
        return Result.success()
    }

    companion object {
        private const val WORK_NAME = "inbox_shield_retention_cleanup"

        fun scheduleDaily(context: Context) {
            val request = PeriodicWorkRequestBuilder<RetentionCleanupWorker>(1, TimeUnit.DAYS).build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request
            )
        }
    }
}

package com.traceguard.inboxshield.ui.feed

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.traceguard.inboxshield.data.demo.DemoSeedData
import com.traceguard.inboxshield.data.repository.MessageRepository
import com.traceguard.inboxshield.domain.model.Message
import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RiskVerdict
import com.traceguard.inboxshield.domain.usecase.AvailableUpdate
import com.traceguard.inboxshield.domain.usecase.CheckAppUpdateUseCase
import com.traceguard.inboxshield.domain.usecase.IngestMessageUseCase
import com.traceguard.inboxshield.domain.usecase.SyncEmailUseCase
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import javax.inject.Inject

enum class FeedFilter(val label: String) {
    ALL("All"),
    SMS("SMS"),
    EMAIL("Email"),
    NOTIFICATIONS("Notifications"),
    FLAGGED("Flagged")
}

data class DayGroup(
    val dayLabel: String,
    val messages: List<Message>
)

data class FeedUiState(
    val filter: FeedFilter = FeedFilter.ALL,
    val query: String = "",
    val groups: List<DayGroup> = emptyList(),
    val totalCount: Int = 0,
    val availableUpdate: AvailableUpdate? = null,
    val isSyncingGmail: Boolean = false,
    val syncStatus: String? = null
)

@HiltViewModel
class FeedViewModel @Inject constructor(
    private val repository: MessageRepository,
    private val ingestMessage: IngestMessageUseCase,
    private val checkAppUpdate: CheckAppUpdateUseCase,
    private val syncEmail: SyncEmailUseCase
) : ViewModel() {

    private val filterFlow = MutableStateFlow(FeedFilter.ALL)
    private val queryFlow = MutableStateFlow("")
    private val updateFlow = MutableStateFlow<AvailableUpdate?>(null)
    private val syncingFlow = MutableStateFlow(false)
    private val syncStatusFlow = MutableStateFlow<String?>(null)

    private val metaFlow = combine(updateFlow, syncingFlow, syncStatusFlow) { upd, syncing, status ->
        Triple(upd, syncing, status)
    }

    val uiState: StateFlow<FeedUiState> = combine(
        repository.observeActiveMessages(),
        filterFlow,
        queryFlow,
        metaFlow
    ) { messages, filter, query, (availableUpdate, isSyncing, syncStatus) ->
        val filtered = messages.filter { msg ->
            val matchesFilter = when (filter) {
                FeedFilter.ALL -> true
                FeedFilter.SMS -> msg.source == MessageSource.SMS
                FeedFilter.EMAIL -> msg.source == MessageSource.EMAIL
                FeedFilter.NOTIFICATIONS -> msg.source == MessageSource.NOTIFICATION
                FeedFilter.FLAGGED -> msg.verdict != RiskVerdict.SAFE
            }
            val q = query.trim().lowercase()
            val matchesQuery = q.isEmpty() ||
                msg.sender.lowercase().contains(q) ||
                msg.title.lowercase().contains(q) ||
                msg.body.lowercase().contains(q) ||
                msg.app.lowercase().contains(q)
            matchesFilter && matchesQuery
        }

        FeedUiState(
            filter = filter,
            query = query,
            groups = groupByDay(filtered),
            totalCount = messages.size,
            availableUpdate = availableUpdate,
            isSyncingGmail = isSyncing,
            syncStatus = syncStatus
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), FeedUiState())

    init {
        viewModelScope.launch {
            if (repository.countAll() == 0) {
                seedDemoMessages()
            }
            updateFlow.value = checkAppUpdate()
        }
    }

    fun dismissUpdate() {
        updateFlow.value = null
    }

    fun syncGmailNow() {
        if (syncingFlow.value) return
        viewModelScope.launch {
            syncingFlow.value = true
            syncStatusFlow.value = "Syncing Gmail..."
            try {
                val count = syncEmail()
                syncStatusFlow.value = "Synced $count new email(s)."
            } catch (e: Exception) {
                syncStatusFlow.value = "Gmail sync failed: ${e.message ?: "check connection"}"
            } finally {
                syncingFlow.value = false
            }
        }
    }

    fun setFilter(filter: FeedFilter) {
        filterFlow.value = filter
    }

    fun setQuery(query: String) {
        queryFlow.value = query
    }

    fun archive(id: String) {
        viewModelScope.launch {
            repository.archive(id)
        }
    }

    fun seedDemoMessages() {
        viewModelScope.launch {
            DemoSeedData.syntheticMessages().forEach { raw ->
                ingestMessage(raw)
            }
        }
    }

    private fun groupByDay(messages: List<Message>): List<DayGroup> {
        if (messages.isEmpty()) return emptyList()
        val now = Calendar.getInstance()
        val dateFormat = SimpleDateFormat("EEE, dd MMM", Locale.getDefault())
        return messages.groupBy { msg ->
            val cal = Calendar.getInstance().apply { timeInMillis = msg.timestampMillis }
            when {
                isSameDay(now, cal) -> "Today"
                isYesterday(now, cal) -> "Yesterday"
                else -> dateFormat.format(Date(msg.timestampMillis))
            }
        }.map { (label, items) -> DayGroup(label, items) }
    }

    private fun isSameDay(a: Calendar, b: Calendar): Boolean =
        a.get(Calendar.YEAR) == b.get(Calendar.YEAR) &&
            a.get(Calendar.DAY_OF_YEAR) == b.get(Calendar.DAY_OF_YEAR)

    private fun isYesterday(now: Calendar, target: Calendar): Boolean {
        val yesterday = (now.clone() as Calendar).apply { add(Calendar.DAY_OF_YEAR, -1) }
        return isSameDay(yesterday, target)
    }
}

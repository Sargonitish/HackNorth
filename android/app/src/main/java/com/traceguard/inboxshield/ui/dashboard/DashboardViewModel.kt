package com.traceguard.inboxshield.ui.dashboard

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.traceguard.inboxshield.data.repository.MessageRepository
import com.traceguard.inboxshield.domain.model.RiskVerdict
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import javax.inject.Inject

data class SenderRiskCount(val sender: String, val count: Int)
data class DayVolume(val label: String, val safe: Int, val flagged: Int)

data class DashboardUiState(
    val safeCount: Int = 0,
    val suspiciousCount: Int = 0,
    val blockedCount: Int = 0,
    val topRiskySenders: List<SenderRiskCount> = emptyList(),
    val last7Days: List<DayVolume> = emptyList()
)

@HiltViewModel
class DashboardViewModel @Inject constructor(
    repository: MessageRepository
) : ViewModel() {

    val uiState: StateFlow<DashboardUiState> = repository.observeActiveMessages()
        .map { messages ->
            val safe = messages.count { it.verdict == RiskVerdict.SAFE }
            val suspicious = messages.count { it.verdict == RiskVerdict.SUSPICIOUS }
            val blocked = messages.count { it.verdict == RiskVerdict.BLOCKED }

            val topRisky = messages
                .filter { it.verdict != RiskVerdict.SAFE }
                .groupingBy { it.sender }
                .eachCount()
                .entries
                .sortedByDescending { it.value }
                .take(5)
                .map { SenderRiskCount(it.key, it.value) }

            val dayFmt = SimpleDateFormat("EEE", Locale.getDefault())
            val now = Calendar.getInstance()
            val last7 = (6 downTo 0).map { daysAgo ->
                val target = (now.clone() as Calendar).apply { add(Calendar.DAY_OF_YEAR, -daysAgo) }
                val dayMessages = messages.filter { msg ->
                    val c = Calendar.getInstance().apply { timeInMillis = msg.timestampMillis }
                    c.get(Calendar.YEAR) == target.get(Calendar.YEAR) &&
                        c.get(Calendar.DAY_OF_YEAR) == target.get(Calendar.DAY_OF_YEAR)
                }
                DayVolume(
                    label = dayFmt.format(Date(target.timeInMillis)),
                    safe = dayMessages.count { it.verdict == RiskVerdict.SAFE },
                    flagged = dayMessages.count { it.verdict != RiskVerdict.SAFE }
                )
            }

            DashboardUiState(
                safeCount = safe,
                suspiciousCount = suspicious,
                blockedCount = blocked,
                topRiskySenders = topRisky,
                last7Days = last7
            )
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), DashboardUiState())
}

package com.traceguard.inboxshield.ui.detail

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.traceguard.inboxshield.data.repository.MessageRepository
import com.traceguard.inboxshield.domain.model.Message
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class DetailViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    private val repository: MessageRepository
) : ViewModel() {

    private val messageId: String = checkNotNull(savedStateHandle["messageId"])

    val message: StateFlow<Message?> = repository.observeMessage(messageId)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), null)

    fun markSafe() {
        viewModelScope.launch { repository.markSafe(messageId) }
    }

    fun report() {
        viewModelScope.launch { repository.report(messageId) }
    }

    fun delete(onDeleted: () -> Unit) {
        viewModelScope.launch {
            repository.delete(messageId)
            onDeleted()
        }
    }
}

package com.traceguard.inboxshield.data.repository

import com.traceguard.inboxshield.data.local.MessageDao
import com.traceguard.inboxshield.data.local.toDomain
import com.traceguard.inboxshield.data.local.toEntity
import com.traceguard.inboxshield.domain.model.Message
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class MessageRepository @Inject constructor(
    private val dao: MessageDao
) {
    fun observeActiveMessages(): Flow<List<Message>> =
        dao.observeActive().map { list -> list.map { it.toDomain() } }

    fun observeMessage(id: String): Flow<Message?> =
        dao.observeById(id).map { it?.toDomain() }

    suspend fun countAll(): Int = dao.countAll()

    suspend fun existsByHash(hash: String): Boolean = dao.existsByHash(hash)

    suspend fun insert(message: Message) = dao.insert(message.toEntity())

    suspend fun archive(id: String) = dao.setArchived(id, true)

    suspend fun unarchive(id: String) = dao.setArchived(id, false)

    suspend fun markSafe(id: String) = dao.markSafe(id)

    suspend fun report(id: String) = dao.markReported(id)

    suspend fun delete(id: String) = dao.deleteById(id)

    suspend fun deleteOlderThan(cutoffMillis: Long) = dao.deleteOlderThan(cutoffMillis)

    suspend fun deleteAll() = dao.deleteAll()
}

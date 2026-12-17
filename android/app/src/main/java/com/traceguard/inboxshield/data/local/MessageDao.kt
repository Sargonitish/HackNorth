package com.traceguard.inboxshield.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.traceguard.inboxshield.domain.model.RiskVerdict
import kotlinx.coroutines.flow.Flow

@Dao
interface MessageDao {

    @Query("SELECT * FROM messages WHERE archived = 0 ORDER BY timestampMillis DESC")
    fun observeActive(): Flow<List<MessageEntity>>

    @Query("SELECT * FROM messages WHERE id = :id LIMIT 1")
    fun observeById(id: String): Flow<MessageEntity?>

    @Query("SELECT COUNT(*) FROM messages")
    suspend fun countAll(): Int

    @Query("SELECT EXISTS(SELECT 1 FROM messages WHERE contentHash = :hash)")
    suspend fun existsByHash(hash: String): Boolean

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entity: MessageEntity)

    @Query("UPDATE messages SET archived = :archived WHERE id = :id")
    suspend fun setArchived(id: String, archived: Boolean)

    @Query("UPDATE messages SET verdict = :safeVerdict, userMarkedSafe = 1, score = 0 WHERE id = :id")
    suspend fun markSafe(id: String, safeVerdict: RiskVerdict = RiskVerdict.SAFE)

    @Query("UPDATE messages SET reported = 1, verdict = :blockedVerdict WHERE id = :id")
    suspend fun markReported(id: String, blockedVerdict: RiskVerdict = RiskVerdict.BLOCKED)

    @Query("DELETE FROM messages WHERE id = :id")
    suspend fun deleteById(id: String)

    @Query("DELETE FROM messages WHERE timestampMillis < :cutoffMillis")
    suspend fun deleteOlderThan(cutoffMillis: Long)

    @Query("DELETE FROM messages")
    suspend fun deleteAll()
}

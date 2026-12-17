package com.traceguard.inboxshield.data.local

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import androidx.room.TypeConverter
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import com.traceguard.inboxshield.domain.model.Message
import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RiskVerdict

@Entity(
    tableName = "messages",
    indices = [
        Index(value = ["contentHash"], unique = true),
        Index(value = ["timestampMillis"]),
        Index(value = ["verdict"])
    ]
)
data class MessageEntity(
    @PrimaryKey val id: String,
    val contentHash: String,
    val source: MessageSource,
    val app: String,
    val sender: String,
    val title: String,
    val body: String,
    val timestampMillis: Long,
    val verdict: RiskVerdict,
    val score: Int,
    val reasons: List<String>,
    val matchedRules: List<String>,
    val extractedUrls: List<String>,
    val archived: Boolean,
    val userMarkedSafe: Boolean,
    val reported: Boolean,
    val scannedByServer: Boolean
)

fun MessageEntity.toDomain() = Message(
    id = id,
    contentHash = contentHash,
    source = source,
    app = app,
    sender = sender,
    title = title,
    body = body,
    timestampMillis = timestampMillis,
    verdict = verdict,
    score = score,
    reasons = reasons,
    matchedRules = matchedRules,
    extractedUrls = extractedUrls,
    archived = archived,
    userMarkedSafe = userMarkedSafe,
    reported = reported,
    scannedByServer = scannedByServer
)

fun Message.toEntity() = MessageEntity(
    id = id,
    contentHash = contentHash,
    source = source,
    app = app,
    sender = sender,
    title = title,
    body = body,
    timestampMillis = timestampMillis,
    verdict = verdict,
    score = score,
    reasons = reasons,
    matchedRules = matchedRules,
    extractedUrls = extractedUrls,
    archived = archived,
    userMarkedSafe = userMarkedSafe,
    reported = reported,
    scannedByServer = scannedByServer
)

class RoomConverters {
    private val gson = Gson()
    private val listType = object : TypeToken<List<String>>() {}.type

    @TypeConverter
    fun fromStringList(value: List<String>): String = gson.toJson(value)

    @TypeConverter
    fun toStringList(value: String): List<String> =
        if (value.isBlank()) emptyList() else gson.fromJson(value, listType) ?: emptyList()

    @TypeConverter
    fun fromSource(source: MessageSource): String = source.name

    @TypeConverter
    fun toSource(value: String): MessageSource = MessageSource.valueOf(value)

    @TypeConverter
    fun fromVerdict(verdict: RiskVerdict): String = verdict.name

    @TypeConverter
    fun toVerdict(value: String): RiskVerdict = RiskVerdict.valueOf(value)
}

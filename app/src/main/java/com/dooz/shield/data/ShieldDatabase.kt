package com.dooz.shield.data

import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.RoomDatabase
import androidx.room.withTransaction
import com.dooz.shield.common.AgentId
import com.dooz.shield.common.EventType
import com.dooz.shield.common.Severity
import com.dooz.shield.common.TimelineEntry
import com.dooz.shield.common.TimelineSink
import com.dooz.shield.common.Verdict
import kotlinx.coroutines.flow.Flow
import javax.inject.Inject
import javax.inject.Singleton

@Entity(tableName = "timeline")
data class TimelineEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val eventId: String,
    val eventType: String,
    val agentId: String,
    val verdict: String,
    val severity: String,
    val action: String,
    val durationMs: Long,
    val timestampMs: Long,
    val source: String,
    val evidence: String,
) {
    fun toEntry(): TimelineEntry = TimelineEntry(
        id = id,
        eventId = eventId,
        eventType = EventType.valueOf(eventType),
        agentId = AgentId.valueOf(agentId),
        verdict = Verdict.valueOf(verdict),
        severity = Severity.valueOf(severity),
        action = action,
        durationMs = durationMs,
        timestampMs = timestampMs,
        source = source,
        evidence = if (evidence.isBlank()) emptyList() else evidence.split('|'),
    )

    companion object {
        fun from(entry: TimelineEntry) = TimelineEntity(
            id = entry.id,
            eventId = entry.eventId,
            eventType = entry.eventType.name,
            agentId = entry.agentId.name,
            verdict = entry.verdict.name,
            severity = entry.severity.name,
            action = entry.action,
            durationMs = entry.durationMs,
            timestampMs = entry.timestampMs,
            source = entry.source,
            evidence = entry.evidence.joinToString("|"),
        )
    }
}

@Entity(tableName = "rule_packs")
data class RulePackEntity(
    @PrimaryKey val version: Int,
    val envelope: ByteArray,
    val signature: ByteArray,
    val payloadSize: Int,
    val createdAtMs: Long,
)

@Dao
interface TimelineDao {
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insert(entry: TimelineEntity): Long

    @Query("SELECT * FROM timeline ORDER BY timestampMs DESC, id DESC LIMIT :limit")
    fun observe(limit: Int = 200): Flow<List<TimelineEntity>>

    @Query("SELECT * FROM timeline ORDER BY timestampMs DESC, id DESC LIMIT :limit")
    suspend fun recent(limit: Int): List<TimelineEntity>

    @Query("DELETE FROM timeline WHERE id NOT IN (SELECT id FROM timeline ORDER BY timestampMs DESC, id DESC LIMIT :limit)")
    suspend fun trim(limit: Int)
}

@Dao
interface RulePackDao {
    @Query("SELECT * FROM rule_packs ORDER BY version DESC LIMIT 1")
    suspend fun current(): RulePackEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(pack: RulePackEntity)

    @Query("DELETE FROM rule_packs")
    suspend fun clear()
}

@Database(
    entities = [TimelineEntity::class, RulePackEntity::class],
    version = 1,
    exportSchema = true,
)
abstract class ShieldDatabase : RoomDatabase() {
    abstract fun timelineDao(): TimelineDao
    abstract fun rulePackDao(): RulePackDao
}

@Singleton
class RoomTimelineSink @Inject constructor(
    private val database: ShieldDatabase,
) : TimelineSink {
    override suspend fun append(entry: TimelineEntry) {
        database.withTransaction {
            database.timelineDao().insert(TimelineEntity.from(entry))
            database.timelineDao().trim(200)
        }
    }

    override suspend fun recent(limit: Int): List<TimelineEntry> =
        database.timelineDao().recent(limit.coerceIn(1, 200)).map { it.toEntry() }
}

@Singleton
class RoomRulePackStore @Inject constructor(
    private val database: ShieldDatabase,
) : RulePackStore {
    override suspend fun currentVersion(): Int =
        database.rulePackDao().current()?.version ?: 0

    override suspend fun apply(pack: VerifiedRulePack, signature: ByteArray) {
        database.withTransaction {
            database.rulePackDao().clear()
            database.rulePackDao().insert(
                RulePackEntity(
                    version = pack.version,
                    envelope = pack.envelope,
                    signature = signature,
                    payloadSize = pack.payloadSize,
                    createdAtMs = System.currentTimeMillis(),
                ),
            )
        }
    }
}

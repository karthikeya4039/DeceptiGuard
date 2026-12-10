package com.example.myapplication.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverter
import androidx.room.TypeConverters
import org.json.JSONArray

@Entity(
    tableName = "threat_events",
    indices = [
        Index(value = ["contentHash"], unique = true),
        Index(value = ["sender"])
    ]
)
data class ThreatEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Int = 0,
    val contentHash: String,
    val title: String,
    val modality: String,
    val score: Int,
    val severity: String,
    val reasons: List<String>,
    val time: String,
    val sourceType: String,
    val sender: String,
    val occurrenceCount: Int = 1,
    val isUserOverride: Boolean = false
)

@Entity(
    tableName = "whitelist_entries",
    indices = [Index(value = ["entryKey"], unique = true)]
)
data class WhitelistEntryEntity(
    @PrimaryKey(autoGenerate = true) val id: Int = 0,
    val entryKey: String
)

class Converters {
    @TypeConverter
    fun fromStringList(list: List<String>): String {
        val arr = JSONArray()
        list.forEach { arr.put(it) }
        return arr.toString()
    }

    @TypeConverter
    fun toStringList(raw: String): List<String> {
        return try {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    add(arr.optString(i, ""))
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }
}

@Dao
interface ThreatDao {
    @Query("SELECT * FROM threat_events ORDER BY id DESC")
    suspend fun getAllEvents(): List<ThreatEventEntity>

    @Query("SELECT * FROM threat_events WHERE contentHash = :hash LIMIT 1")
    suspend fun findByHash(hash: String): ThreatEventEntity?

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertIgnore(entity: ThreatEventEntity): Long

    @Query(
        "UPDATE threat_events SET " +
            "title = :title, " +
            "score = :score, " +
            "severity = :severity, " +
            "reasons = :reasons, " +
            "time = :time, " +
            "occurrenceCount = :occurrenceCount, " +
            "isUserOverride = :isUserOverride " +
            "WHERE contentHash = :contentHash"
    )
    suspend fun updateByHash(
        contentHash: String,
        title: String,
        score: Int,
        severity: String,
        reasons: List<String>,
        time: String,
        occurrenceCount: Int,
        isUserOverride: Boolean
    )

    @Query("DELETE FROM threat_events")
    suspend fun clearAllEvents()

    @Query("SELECT entryKey FROM whitelist_entries")
    suspend fun getWhitelistKeys(): List<String>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertWhitelistKey(entry: WhitelistEntryEntity)
}

@Database(
    entities = [ThreatEventEntity::class, WhitelistEntryEntity::class],
    version = 1,
    exportSchema = false
)
@TypeConverters(Converters::class)
abstract class DeceptiGuardDatabase : RoomDatabase() {
    abstract fun threatDao(): ThreatDao

    companion object {
        @Volatile
        private var INSTANCE: DeceptiGuardDatabase? = null

        fun getInstance(context: Context): DeceptiGuardDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    DeceptiGuardDatabase::class.java,
                    "deceptiguard.db"
                ).build().also { INSTANCE = it }
            }
        }
    }
}

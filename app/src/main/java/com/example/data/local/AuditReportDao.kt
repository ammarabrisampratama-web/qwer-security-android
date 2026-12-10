package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface AuditReportDao {
    @Query("SELECT * FROM audit_reports ORDER BY timestampMillis DESC")
    fun observeAllReports(): Flow<List<AuditReportEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertReport(report: AuditReportEntity)

    @Query("DELETE FROM audit_reports WHERE id = :id")
    suspend fun deleteReportById(id: Long)

    @Query("DELETE FROM audit_reports")
    suspend fun clearAll()
}

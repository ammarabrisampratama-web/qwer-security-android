package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "audit_reports")
data class AuditReportEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val targetHost: String,
    val targetUrl: String,
    val scanType: String,
    val score: Int,
    val grade: String,
    val tlsProtocol: String,
    val summary: String,
    val detailedMarkdown: String,
    val timestampMillis: Long = System.currentTimeMillis()
)

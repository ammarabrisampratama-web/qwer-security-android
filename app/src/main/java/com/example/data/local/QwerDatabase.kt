package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(entities = [AuditReportEntity::class], version = 1, exportSchema = false)
abstract class QwerDatabase : RoomDatabase() {
    abstract fun auditReportDao(): AuditReportDao

    companion object {
        @Volatile
        private var INSTANCE: QwerDatabase? = null

        fun getInstance(context: Context): QwerDatabase {
            return INSTANCE ?: synchronized(this) {
                val instance = Room.databaseBuilder(
                    context.applicationContext,
                    QwerDatabase::class.java,
                    "qwer_security_vault.db"
                ).build()
                INSTANCE = instance
                instance
            }
        }
    }
}

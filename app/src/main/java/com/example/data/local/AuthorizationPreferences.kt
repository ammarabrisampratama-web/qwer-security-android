package com.example.data.local

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.qwerDataStore: DataStore<Preferences> by preferencesDataStore(name = "qwer_roe_prefs")

class AuthorizationPreferences(private val context: Context) {

    private val keyRoeConfirmed = booleanPreferencesKey("roe_confirmed")
    private val keyLastTarget = stringPreferencesKey("last_target")
    private val keyCustomTargets = stringSetPreferencesKey("custom_targets")
    private val keySolvedCtf = stringSetPreferencesKey("solved_ctf_ids")
    private val keyCheckedHygiene = stringSetPreferencesKey("checked_hygiene_ids")

    val isRoeConfirmed: Flow<Boolean> = context.qwerDataStore.data.map { prefs ->
        prefs[keyRoeConfirmed] ?: false
    }

    val lastTarget: Flow<String> = context.qwerDataStore.data.map { prefs ->
        prefs[keyLastTarget] ?: "qwer.dev"
    }

    val customTargets: Flow<List<String>> = context.qwerDataStore.data.map { prefs ->
        prefs[keyCustomTargets]?.sorted() ?: emptyList()
    }

    val solvedCtfIds: Flow<Set<String>> = context.qwerDataStore.data.map { prefs ->
        prefs[keySolvedCtf] ?: emptySet()
    }

    val checkedHygieneIds: Flow<Set<String>> = context.qwerDataStore.data.map { prefs ->
        prefs[keyCheckedHygiene] ?: emptySet()
    }

    suspend fun setRoeConfirmed(confirmed: Boolean) {
        context.qwerDataStore.edit { prefs ->
            prefs[keyRoeConfirmed] = confirmed
        }
    }

    suspend fun setLastTarget(target: String) {
        context.qwerDataStore.edit { prefs ->
            prefs[keyLastTarget] = target
        }
    }

    suspend fun addCustomTarget(target: String) {
        val cleaned = target.trim().lowercase()
        if (cleaned.isBlank()) return
        context.qwerDataStore.edit { prefs ->
            val current = prefs[keyCustomTargets] ?: emptySet()
            prefs[keyCustomTargets] = current + cleaned
        }
    }

    suspend fun removeCustomTarget(target: String) {
        context.qwerDataStore.edit { prefs ->
            val current = prefs[keyCustomTargets] ?: emptySet()
            prefs[keyCustomTargets] = current - target.trim().lowercase()
        }
    }

    suspend fun markCtfSolved(missionId: String) {
        context.qwerDataStore.edit { prefs ->
            val current = prefs[keySolvedCtf] ?: emptySet()
            prefs[keySolvedCtf] = current + missionId
        }
    }

    suspend fun toggleHygieneItem(itemId: String) {
        context.qwerDataStore.edit { prefs ->
            val current = prefs[keyCheckedHygiene] ?: emptySet()
            prefs[keyCheckedHygiene] = if (itemId in current) current - itemId else current + itemId
        }
    }
}

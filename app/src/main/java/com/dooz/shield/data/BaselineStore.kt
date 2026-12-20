package com.dooz.shield.data

import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import javax.inject.Inject
import javax.inject.Singleton

private val Context.baselineDataStore by preferencesDataStore(name = "dooz_shield_baseline")
private val expectedSignatureKey = stringPreferencesKey("expected_signature_sha256")

@Singleton
class BaselineStore @Inject constructor(
    @ApplicationContext context: Context,
) {
    private val dataStore = context.baselineDataStore

    val expectedSignature: Flow<String> = dataStore.data.map { preferences ->
        preferences[expectedSignatureKey].orEmpty()
    }

    suspend fun setExpectedSignature(value: String) {
        dataStore.edit { preferences -> preferences[expectedSignatureKey] = value }
    }
}

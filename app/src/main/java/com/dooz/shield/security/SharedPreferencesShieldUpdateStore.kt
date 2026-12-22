package com.dooz.shield.security

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import org.json.JSONArray
import javax.inject.Inject
import javax.inject.Singleton

/** Stores update metadata only; no app key, URL probe, file, or threat content. */
@Singleton
class SharedPreferencesShieldUpdateStore @Inject constructor(
    @ApplicationContext context: Context,
) : ShieldUpdateStore {
    private val preferences = context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)

    override suspend fun get(): ShieldUpdateSnapshot = ShieldUpdateSnapshot(
        lastCheckAt = preferences.getLong(KEY_LAST_CHECK, 0L),
        knownVersion = preferences.getString(KEY_KNOWN_VERSION, "").orEmpty(),
        knownPublishedAt = preferences.getString(KEY_KNOWN_PUBLISHED, "").orEmpty(),
        dismissedVersion = preferences.getString(KEY_DISMISSED_VERSION, "").orEmpty(),
        dismissedPublishedAt = preferences.getString(KEY_DISMISSED_PUBLISHED, "").orEmpty(),
        updateAvailable = preferences.getBoolean(KEY_UPDATE_AVAILABLE, false),
        appVersion = preferences.getString(KEY_APP_VERSION, "").orEmpty(),
        appPublishedAt = preferences.getString(KEY_APP_PUBLISHED, "").orEmpty(),
        apkUrl = preferences.getString(KEY_APK_URL, "").orEmpty(),
        brainVersion = preferences.getString(KEY_BRAIN_VERSION, "").orEmpty(),
        brainUpdatedAt = preferences.getString(KEY_BRAIN_UPDATED, "").orEmpty(),
        brainNotesAr = readList(KEY_NOTES_AR),
        brainNotesEn = readList(KEY_NOTES_EN),
    )

    override suspend fun put(value: ShieldUpdateSnapshot) {
        preferences.edit()
            .putLong(KEY_LAST_CHECK, value.lastCheckAt)
            .putString(KEY_KNOWN_VERSION, value.knownVersion)
            .putString(KEY_KNOWN_PUBLISHED, value.knownPublishedAt)
            .putString(KEY_DISMISSED_VERSION, value.dismissedVersion)
            .putString(KEY_DISMISSED_PUBLISHED, value.dismissedPublishedAt)
            .putBoolean(KEY_UPDATE_AVAILABLE, value.updateAvailable)
            .putString(KEY_APP_VERSION, value.appVersion)
            .putString(KEY_APP_PUBLISHED, value.appPublishedAt)
            .putString(KEY_APK_URL, value.apkUrl)
            .putString(KEY_BRAIN_VERSION, value.brainVersion)
            .putString(KEY_BRAIN_UPDATED, value.brainUpdatedAt)
            .putString(KEY_NOTES_AR, writeList(value.brainNotesAr))
            .putString(KEY_NOTES_EN, writeList(value.brainNotesEn))
            .apply()
    }

    private fun readList(key: String): List<String> {
        val value = preferences.getString(key, "[]").orEmpty()
        return try {
            val array = JSONArray(value)
            (0 until array.length()).mapNotNull { index -> array.optString(index).takeIf { it.isNotBlank() } }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun writeList(values: List<String>): String =
        JSONArray(values.take(20).map { it.take(1000) }).toString()

    companion object {
        private const val PREFERENCES_NAME = "dooz_shield_update_metadata"
        private const val KEY_LAST_CHECK = "last_check_at"
        private const val KEY_KNOWN_VERSION = "known_version"
        private const val KEY_KNOWN_PUBLISHED = "known_published_at"
        private const val KEY_DISMISSED_VERSION = "dismissed_version"
        private const val KEY_DISMISSED_PUBLISHED = "dismissed_published_at"
        private const val KEY_UPDATE_AVAILABLE = "update_available"
        private const val KEY_APP_VERSION = "app_version"
        private const val KEY_APP_PUBLISHED = "app_published_at"
        private const val KEY_APK_URL = "apk_url"
        private const val KEY_BRAIN_VERSION = "brain_version"
        private const val KEY_BRAIN_UPDATED = "brain_updated_at"
        private const val KEY_NOTES_AR = "brain_notes_ar"
        private const val KEY_NOTES_EN = "brain_notes_en"
    }
}

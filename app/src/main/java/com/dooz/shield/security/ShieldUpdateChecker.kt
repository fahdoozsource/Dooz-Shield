package com.dooz.shield.security

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.URI

data class ShieldUpdateSnapshot(
    val lastCheckAt: Long = 0L,
    val knownVersion: String = "",
    val knownPublishedAt: String = "",
    val dismissedVersion: String = "",
    val dismissedPublishedAt: String = "",
    val updateAvailable: Boolean = false,
    val appVersion: String = "",
    val appPublishedAt: String = "",
    val apkUrl: String = "",
    val brainVersion: String = "",
    val brainUpdatedAt: String = "",
    val brainNotesAr: List<String> = emptyList(),
    val brainNotesEn: List<String> = emptyList(),
)

interface ShieldUpdateStore {
    suspend fun get(): ShieldUpdateSnapshot
    suspend fun put(value: ShieldUpdateSnapshot)
}

/** Best-effort update policy. An explicit base URL is required; failures stay silent. */
class ShieldUpdateChecker(
    private val client: ShieldVersionClient,
    private val store: ShieldUpdateStore,
    private val baseUrl: String = "",
    private val currentVersion: String = "",
    private val currentPublishedAt: String = "",
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    private val mutex = Mutex()

    suspend fun check(
        baseUrl: String = this.baseUrl,
        appKey: String? = null,
    ): ShieldUpdateSnapshot = mutex.withLock {
        val previous = try {
            store.get()
        } catch (_: Exception) {
            ShieldUpdateSnapshot()
        }
        val requestedBaseUrl = baseUrl.trim().trimEnd('/')
        if (requestedBaseUrl.isEmpty()) return@withLock previous
        val now = clock()
        if (previous.lastCheckAt > 0L) {
            val elapsed = now - previous.lastCheckAt
            // A backwards clock is treated as not ready rather than bypassing
            // the one-request-per-hour safety guard.
            // Repeated opens are limited to one network attempt per hour. The
            // ViewModel's daily loop supplies the routine background refresh.
            if (elapsed < ONE_HOUR_MS) return@withLock previous
        }
        val attempted = previous.copy(lastCheckAt = now)
        try {
            store.put(attempted)
        } catch (_: Exception) {
            return@withLock previous
        }
        return@withLock try {
            val info = client.fetchVersion(requestedBaseUrl, appKey)
            val app = info.app ?: return@withLock attempted
            if (!safeApkUrl(app.apkUrl)) return@withLock attempted
            val update = isUpdateAvailable(app, previous)
            val next = attempted.copy(
                knownVersion = app.version,
                knownPublishedAt = app.publishedAt,
                updateAvailable = update,
                appVersion = app.version,
                appPublishedAt = app.publishedAt,
                apkUrl = app.apkUrl,
                brainVersion = info.brainVersion,
                brainUpdatedAt = info.brainUpdatedAt,
                brainNotesAr = info.brainNotesAr,
                brainNotesEn = info.brainNotesEn,
            )
            store.put(next)
            next
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            // Offline and malformed responses are intentionally silent.
            attempted
        }
    }

    suspend fun dismiss(): ShieldUpdateSnapshot = mutex.withLock {
        val previous = store.get()
        val next = previous.copy(
            updateAvailable = false,
            dismissedVersion = previous.appVersion,
            dismissedPublishedAt = previous.appPublishedAt,
        )
        store.put(next)
        next
    }

    private fun isUpdateAvailable(app: ShieldAppVersion, previous: ShieldUpdateSnapshot): Boolean {
        if (app.version == previous.dismissedVersion && app.publishedAt == previous.dismissedPublishedAt) {
            return false
        }
        val currentMatches = currentVersion.isNotBlank() && normalizeVersion(app.version) == normalizeVersion(currentVersion) &&
            (currentPublishedAt.isBlank() || app.publishedAt == currentPublishedAt)
        if (currentMatches) return false
        val versionNewer = compareVersions(app.version, currentVersion) > 0
        val knownVersionNewer = previous.knownVersion.isNotBlank() && compareVersions(app.version, previous.knownVersion) > 0
        val publishedNewer = previous.knownPublishedAt.isNotBlank() && app.publishedAt > previous.knownPublishedAt
        val currentPublishedNewer = currentPublishedAt.isNotBlank() && app.publishedAt > currentPublishedAt
        return versionNewer || knownVersionNewer || publishedNewer || currentPublishedNewer || previous.updateAvailable
    }

    private fun safeApkUrl(value: String): Boolean = try {
        val uri = URI(value)
        uri.scheme.equals("https", ignoreCase = true) && uri.host.equals("github.com", ignoreCase = true)
    } catch (_: Exception) {
        false
    }

    private fun normalizeVersion(value: String): String = value.trim().removePrefix("v").substringBefore('-').substringBefore('+')

    private fun compareVersions(left: String, right: String): Int {
        if (right.isBlank()) return 0
        val a = versionParts(left)
        val b = versionParts(right)
        if (a == null || b == null) return if (left == right) 0 else 1
        for (index in 0 until 3) {
            if (a[index] != b[index]) return a[index].compareTo(b[index])
        }
        return 0
    }

    private fun versionParts(value: String): IntArray? {
        val match = Regex("^v?(\\d+)\\.(\\d+)\\.(\\d+)(?:[-+].*)?$", RegexOption.IGNORE_CASE)
            .matchEntire(value.trim()) ?: return null
        val values = match.groupValues.drop(1).map { it.toIntOrNull() ?: return null }
        return intArrayOf(values[0], values[1], values[2])
    }

    companion object {
        const val ONE_HOUR_MS = 60L * 60L * 1000L
        const val ONE_DAY_MS = 24L * ONE_HOUR_MS
    }
}

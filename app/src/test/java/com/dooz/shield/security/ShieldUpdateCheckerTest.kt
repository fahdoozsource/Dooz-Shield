package com.dooz.shield.security

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShieldUpdateCheckerTest {
    @Test
    fun checksOnOpenAndDailyButNeverMoreThanOnceAnHour() = runBlocking {
        var now = 1_000_000L
        val client = FakeVersionClient(versionInfo())
        val store = MemoryStore()
        val checker = ShieldUpdateChecker(
            client = client,
            store = store,
            currentVersion = "1.0.0",
            clock = { now },
        )
        assertTrue(checker.check("https://brain.test").updateAvailable)
        assertEquals(1, client.calls)
        checker.check("https://brain.test")
        assertEquals(1, client.calls)
        now += ShieldUpdateChecker.ONE_HOUR_MS + 1
        checker.check("https://brain.test")
        assertEquals(2, client.calls)
        checker.check("https://brain.test")
        assertEquals(2, client.calls)
        now += ShieldUpdateChecker.ONE_DAY_MS
        checker.check("https://brain.test")
        assertEquals(3, client.calls)
    }

    @Test
    fun blankBaseUrlDoesNotContactNetwork() = runBlocking {
        val client = FakeVersionClient(versionInfo())
        val checker = ShieldUpdateChecker(client, MemoryStore())
        val snapshot = checker.check()
        assertFalse(snapshot.updateAvailable)
        assertEquals(0, client.calls)
    }

    @Test
    fun offlineFailureIsSilentAndDoesNotBypassHourlyGuard() = runBlocking {
        var now = 5_000_000L
        val client = FakeVersionClient(versionInfo(), fail = true)
        val checker = ShieldUpdateChecker(client, MemoryStore(), clock = { now })
        val first = checker.check("https://brain.test")
        assertFalse(first.updateAvailable)
        assertEquals(1, client.calls)
        now += 1000
        checker.check("https://brain.test")
        assertEquals(1, client.calls)
    }

    @Test
    fun publishedAtCanIndicateAnUpdateAndDismissSuppressesSameRelease() = runBlocking {
        var now = 10_000_000L
        val client = FakeVersionClient(
            versionInfo(publishedAt = "2026-12-21T00:00:00Z"),
        )
        val store = MemoryStore()
        val checker = ShieldUpdateChecker(
            client = client,
            store = store,
            currentVersion = "2.0.0",
            currentPublishedAt = "2026-12-20T00:00:00Z",
            clock = { now },
        )
        assertTrue(checker.check("https://brain.test").updateAvailable)
        checker.dismiss()
        now += ShieldUpdateChecker.ONE_DAY_MS
        assertFalse(checker.check("https://brain.test").updateAvailable)
    }

    private fun versionInfo(
        publishedAt: String = "2026-12-20T00:00:00Z",
    ) = ShieldVersionInfo(
        brainVersion = "2.1.0",
        brainUpdatedAt = "2026-12-21",
        brainNotesAr = listOf("تحديث"),
        brainNotesEn = listOf("Update"),
        app = ShieldAppVersion(
            version = "2.0.0",
            publishedAt = publishedAt,
            apkUrl = "https://github.com/fahdoozsource/app-fix-phone/releases/download/apk-latest/app-debug.apk",
        ),
    )

    private class MemoryStore : ShieldUpdateStore {
        private var value = ShieldUpdateSnapshot()
        override suspend fun get(): ShieldUpdateSnapshot = value
        override suspend fun put(value: ShieldUpdateSnapshot) {
            this.value = value
        }
    }

    private class FakeVersionClient(
        private val info: ShieldVersionInfo,
        private val fail: Boolean = false,
    ) : ShieldVersionClient {
        var calls = 0
            private set

        override suspend fun fetchVersion(baseUrl: String, appKey: String?): ShieldVersionInfo {
            calls += 1
            if (fail) throw ShieldBrainException("BRAIN_NETWORK_ERROR")
            return info
        }
    }
}

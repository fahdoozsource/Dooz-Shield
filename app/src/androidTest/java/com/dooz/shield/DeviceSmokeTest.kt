package com.dooz.shield

import android.app.LocaleManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.LocaleList
import android.view.View
import androidx.annotation.RequiresApi
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.dooz.shield.agents.DerAgent
import com.dooz.shield.agents.SaqrAgent
import com.dooz.shield.data.BaselineStore
import com.dooz.shield.security.AndroidSecurityScanner
import com.dooz.shield.security.ApkInspector
import com.dooz.shield.security.SecurityReviewRepository
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Locale

@RunWith(AndroidJUnit4::class)
class DeviceSmokeTest {
    @Test
    fun mainActivityLaunches() {
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            scenario.onActivity { activity ->
                assertEquals("com.dooz.shield", activity.packageName)
            }
        } finally {
            scenario.close()
        }
    }

    @Test
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun englishAndArabicLocalesConfigureActivityCorrectly() {
        assumeTrue(Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
        val context = ApplicationProvider.getApplicationContext<Context>()
        val localeManager = context.getSystemService(LocaleManager::class.java)
        val previousLocales = localeManager.applicationLocales
        try {
            verifyLocale(
                localeManager = localeManager,
                locales = LocaleList(Locale.ENGLISH),
                expectedDirection = View.LAYOUT_DIRECTION_LTR,
                expectedTitle = "Review your phone, step by step.",
            )
            verifyLocale(
                localeManager = localeManager,
                locales = LocaleList(Locale.forLanguageTag("ar-EG")),
                expectedDirection = View.LAYOUT_DIRECTION_RTL,
                expectedTitle = "افحص هاتفك، بخطوات واضحة.",
            )
        } finally {
            localeManager.applicationLocales = previousLocales
        }
    }

    @Test
    fun baselineStorePersistsLocally() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val store = BaselineStore(context)
        val previous = store.expectedSignature.first()
        val testValue = "device-test-${System.nanoTime()}"
        try {
            store.setExpectedSignature(testValue)
            assertEquals(testValue, store.expectedSignature.first())
        } finally {
            store.setExpectedSignature(previous)
        }
    }

    @Test
    fun selectedApkCanBeInspectedOnDevice() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val installedApk = context.packageManager.getPackageInfo(
            context.packageName,
            0,
        ).applicationInfo?.sourceDir
        val apkPath = requireNotNull(installedApk) { "Installed APK path is unavailable" }
        val selectedApk = android.net.Uri.fromFile(java.io.File(apkPath))
        val result = runBlocking {
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                val input = requireNotNull(context.contentResolver.openInputStream(selectedApk))
                input.use { ApkInspector().inspect(it, apkPath) }
            }
        }

        assertTrue(result.sha256.isNotBlank())
        assertTrue(result.sizeBytes > 0)
        assertTrue(result.structureValid)
        assertTrue(result.hasManifest)
        assertTrue(result.entryCount > 0)

        @Suppress("DEPRECATION")
        val packageInfo = context.packageManager.getPackageArchiveInfo(
            apkPath,
            PackageManager.GET_PERMISSIONS,
        )
        assertEquals(context.packageName, packageInfo?.packageName)
    }

    @Test
    fun repositoryExposesConcreteLinkFacts() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val repository = SecurityReviewRepository(
            context = context,
            derAgent = DerAgent(),
            saqrAgent = SaqrAgent(),
            apkInspector = ApkInspector(),
            androidScanner = AndroidSecurityScanner(context),
        )

        val result = runBlocking { repository.checkLink("https://example.com/path") }

        assertTrue(result.details.any { it.value == "example.com" })
        assertTrue(result.details.any { it.value == "https" })
    }

    @Test
    fun repositoryExposesConcreteApkFacts() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val apkPath = requireNotNull(
            context.packageManager.getPackageInfo(context.packageName, 0).applicationInfo?.sourceDir,
        )
        val selectedApk = android.net.Uri.fromFile(java.io.File(apkPath))
        val repository = SecurityReviewRepository(
            context = context,
            derAgent = DerAgent(),
            saqrAgent = SaqrAgent(),
            apkInspector = ApkInspector(),
            androidScanner = AndroidSecurityScanner(context),
        )

        val result = runBlocking { repository.scanApk(selectedApk) }

        assertTrue(result.details.any { it.value == context.packageName })
        assertTrue(result.details.any { it.value.length == 64 })
    }

    @Test
    fun installedAppReviewIncludesVisiblePackage() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val scan = AndroidSecurityScanner(context).scanInstalledApps()

        assertEquals(null, scan.error)
        assertTrue(scan.scannedCount > 0)
        assertTrue(scan.apps.any { it.packageName == context.packageName })
    }

    @Test
    fun invalidLinkDoesNotAttemptNetworkWhenConsentIsRequested() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val repository = SecurityReviewRepository(
            context = context,
            derAgent = DerAgent(),
            saqrAgent = SaqrAgent(),
            apkInspector = ApkInspector(),
            androidScanner = AndroidSecurityScanner(context),
        )

        val result = runBlocking { repository.checkLink("not a url", inspectNetwork = true) }

        assertTrue(result.report.evidence.contains("LINK_NETWORK_NOT_ATTEMPTED"))
    }

    private fun verifyLocale(
        localeManager: LocaleManager,
        locales: LocaleList,
        expectedDirection: Int,
        expectedTitle: String,
    ) {
        localeManager.applicationLocales = locales
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            scenario.onActivity { activity ->
                assertEquals(expectedDirection, activity.resources.configuration.layoutDirection)
                assertEquals(expectedTitle, activity.getString(R.string.hero_title))
            }
        } finally {
            scenario.close()
        }
    }
}

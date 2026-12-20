package com.dooz.shield

import android.app.LocaleManager
import android.content.Context
import android.os.Build
import android.os.LocaleList
import android.view.View
import androidx.annotation.RequiresApi
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.dooz.shield.data.BaselineStore
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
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
            onView(withText(R.string.app_name)).check(matches(isDisplayed()))
        } finally {
            scenario.close()
        }
    }

    @Test
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun englishAndArabicLocalesRenderCorrectly() {
        assumeTrue(Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
        val context = ApplicationProvider.getApplicationContext<Context>()
        val localeManager = context.getSystemService(LocaleManager::class.java)
        val previousLocales = localeManager.applicationLocales
        try {
            verifyLocale(
                localeManager = localeManager,
                locales = LocaleList(Locale.ENGLISH),
                expectedDirection = View.LAYOUT_DIRECTION_LTR,
                expectedTitle = "Your phone. Clear decisions.",
            )
            verifyLocale(
                localeManager = localeManager,
                locales = LocaleList(Locale.forLanguageTag("ar-EG")),
                expectedDirection = View.LAYOUT_DIRECTION_RTL,
                expectedTitle = "تليفوني. قرارات واضحة.",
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
            onView(withText(expectedTitle)).check(matches(isDisplayed()))
        } finally {
            scenario.close()
        }
    }
}

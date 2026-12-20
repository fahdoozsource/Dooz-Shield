package com.dooz.shield.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkNetworkInspectorTest {
    @Test
    fun contentIndicatorsAreReviewHintsNotVerdicts() {
        val inspector = LinkNetworkInspector()

        val indicators = inspector.analyzeContent(
            "<script>eval('x')</script><input type='password'><a href='demo.apk'>download</a>",
        )

        assertTrue(indicators.contains("LINK_SCRIPT_CONTENT"))
        assertTrue(indicators.contains("LINK_CREDENTIAL_FIELDS"))
        assertTrue(indicators.contains("LINK_EXECUTABLE_DOWNLOAD"))
    }

    @Test
    fun ordinaryContentDoesNotInventAnIndicator() {
        val indicators = LinkNetworkInspector().analyzeContent(
            "<html><body><h1>Welcome</h1><p>Contact us</p></body></html>",
        )

        assertTrue(indicators.isEmpty())
    }

    @Test
    fun invalidLinkIsRejectedWithoutAttemptingNetwork() {
        val result = LinkNetworkInspector().inspect("not a valid URL")

        assertFalse(result.attempted)
        assertEquals("LINK_INVALID_URL", result.error)
    }
}

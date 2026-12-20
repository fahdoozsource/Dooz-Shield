package com.dooz.shield.agents

import com.dooz.shield.common.EventType
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.common.Verdict
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

class AgentsTest {
    @Test
    fun derChecksSyntaxWithoutOpeningDestination() = runTest {
        val agent = DerAgent()
        val valid = agent.process(event("https://example.com/path"))
        val invalid = agent.process(event("not a url"))

        assertEquals(Verdict.SAFE, valid.verdict)
        assertEquals(Verdict.SUSPICIOUS, invalid.verdict)
    }

    @Test
    fun kashefRequiresForegroundPurposeForSensitivePermission() = runTest {
        val agent = KashefAgent()
        val background = agent.process(
            ShieldEvent(
                EventType.PERMISSION_ACCESSED,
                "test",
                "permission",
                payload = mapOf("permission" to "CAMERA", "purpose" to "background"),
            ),
        )

        assertEquals(Verdict.SUSPICIOUS, background.verdict)
    }

    @Test
    fun purifierDefersWhenBaselineEvidenceIsMissing() = runTest {
        val report = PurifierAgent().process(
            ShieldEvent(EventType.BASELINE, "test", "baseline"),
        )

        assertEquals(Verdict.DEFERRED, report.verdict)
    }

    private fun event(url: String) = ShieldEvent(
        EventType.LINK_CLICKED,
        "test",
        url,
        payload = mapOf("url" to url),
    )
}

package com.dooz.shield.agents

import com.dooz.shield.common.Agent
import com.dooz.shield.common.AgentId
import com.dooz.shield.common.AgentReport
import com.dooz.shield.common.EventType
import com.dooz.shield.common.Severity
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.common.Verdict
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Verifies only explicitly supplied baseline evidence. It never deletes or
 * quarantines another application's files.
 */
@Singleton
class PurifierAgent @Inject constructor() : Agent {
    override val id: AgentId = AgentId.PURIFIER
    override val handles: Set<EventType> = setOf(
        EventType.BASELINE,
        EventType.PACKAGE_CHANGED,
        EventType.PURIFIER_ESCALATION,
    )

    override suspend fun process(event: ShieldEvent): AgentReport {
        val actual = event.payload["signatureSha256"]?.trim()
        val expected = event.payload["expectedSignatureSha256"]?.trim()
        if (actual.isNullOrBlank() || expected.isNullOrBlank()) {
            return report(
                Verdict.DEFERRED,
                Severity.INFO,
                "VERIFY_BASELINE",
                listOf("BASELINE_INPUT_REQUIRED"),
            )
        }
        val matches = actual.equals(expected, ignoreCase = true)
        val established = event.payload["baselineEstablished"] == "true"
        return if (matches) {
            report(
                Verdict.CLEAN,
                Severity.INFO,
                "NONE",
                listOf(
                    if (established) "BASELINE_ESTABLISHED_LOCAL" else "SIGNATURE_MATCH_LOCAL",
                ),
                1f,
            )
        } else {
            report(
                Verdict.SUSPICIOUS,
                Severity.HIGH,
                "GUIDE",
                listOf("SIGNATURE_MISMATCH"),
                1f,
            )
        }
    }

    private fun report(
        verdict: Verdict,
        severity: Severity,
        action: String,
        evidence: List<String>,
        confidence: Float = 0f,
    ) = AgentReport(
        agentId = id,
        verdict = verdict,
        severity = severity,
        action = action,
        confidence = confidence,
        evidence = evidence,
    )
}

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

/** Compares a supplied permission purpose with a conservative local policy. */
@Singleton
class KashefAgent @Inject constructor() : Agent {
    override val id: AgentId = AgentId.KASHEF
    override val handles: Set<EventType> = setOf(EventType.PERMISSION_ACCESSED)

    private val sensitivePermissions = setOf(
        "CAMERA",
        "RECORD_AUDIO",
        "ACCESS_FINE_LOCATION",
        "ACCESS_COARSE_LOCATION",
        "READ_CONTACTS",
        "READ_SMS",
        "READ_EXTERNAL_STORAGE",
    )

    override suspend fun process(event: ShieldEvent): AgentReport {
        val permission = event.payload["permission"]?.trim()?.uppercase().orEmpty()
        val purpose = event.payload["purpose"]?.trim()?.lowercase().orEmpty()
        if (permission.isBlank() || purpose.isBlank()) {
            return report(Verdict.DEFERRED, "GUIDE", listOf("PERMISSION_CONTEXT_REQUIRED"))
        }
        if (permission in sensitivePermissions && purpose !in setOf("foreground", "user_initiated")) {
            return report(
                Verdict.SUSPICIOUS,
                "GUIDE",
                listOf("PERMISSION_PURPOSE_MISMATCH"),
                Severity.HIGH,
                0.75f,
            )
        }
        return report(
            Verdict.SAFE,
            "NONE",
            listOf("PERMISSION_PURPOSE_LOCAL_CHECK"),
            confidence = 0.25f,
        )
    }

    private fun report(
        verdict: Verdict,
        action: String,
        evidence: List<String>,
        severity: Severity = Severity.INFO,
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

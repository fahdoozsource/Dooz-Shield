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

/** Performs local, non-destructive artifact checks supplied by an adapter. */
@Singleton
class SaqrAgent @Inject constructor() : Agent {
    private var knownBadHashes: Set<String> = emptySet()

    fun setKnownBadHashes(hashes: Set<String>) {
        knownBadHashes = hashes.map { it.lowercase() }.toSet()
    }
    override val id: AgentId = AgentId.SAQR
    override val handles: Set<EventType> = setOf(
        EventType.FILE_SCAN,
        EventType.DOWNLOAD_STARTED,
    )

    override suspend fun process(event: ShieldEvent): AgentReport {
        val hash = event.payload["sha256"]?.trim()?.lowercase()
        val size = event.payload["size"]?.trim()?.toLongOrNull()
        val entropy = event.payload["entropy"]?.trim()?.toFloatOrNull()
        if (hash.isNullOrBlank() || size == null || size <= 0L) {
            return report(Verdict.DEFERRED, "INSPECT_ARTIFACT", listOf("ARTIFACT_INPUT_REQUIRED"))
        }
        if (hash in knownBadHashes) {
            return report(
                Verdict.MALICIOUS,
                "WARN",
                listOf("KNOWN_BAD_HASH_MATCH"),
                severity = Severity.HIGH,
                confidence = 1f,
            )
        }
        if (entropy != null && entropy !in 0f..8f) {
            return report(
                Verdict.SUSPICIOUS,
                "REVIEW",
                listOf("INVALID_ENTROPY_MEASUREMENT"),
                severity = Severity.MEDIUM,
            )
        }
        return report(
            Verdict.SAFE,
            "NONE",
            listOf("LOCAL_HASH_CHECK_ONLY"),
            confidence = 0.5f,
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

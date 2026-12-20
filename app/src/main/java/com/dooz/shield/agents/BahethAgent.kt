package com.dooz.shield.agents

import com.dooz.shield.common.Agent
import com.dooz.shield.common.AgentId
import com.dooz.shield.common.AgentReport
import com.dooz.shield.common.EventType
import com.dooz.shield.common.Severity
import com.dooz.shield.common.ShieldEvent
import com.dooz.shield.common.Verdict
import com.dooz.shield.data.RulePackStore
import com.dooz.shield.data.RulePackVerifier
import com.dooz.shield.data.RulePackVerifierProvider
import java.security.GeneralSecurityException
import java.util.Base64
import javax.inject.Inject
import javax.inject.Singleton

/** Verifies and atomically stores data-only rule packs; never executes them. */
@Singleton
class BahethAgent @Inject constructor(
    private val verifierProvider: RulePackVerifierProvider,
    private val store: RulePackStore,
) : Agent {
    override val id: AgentId = AgentId.BAHETH
    override val handles: Set<EventType> = setOf(EventType.DELTA_REFRESH)

    override suspend fun process(event: ShieldEvent): AgentReport {
        val envelopeText = event.payload["envelopeBase64"]?.trim().orEmpty()
        val signatureText = event.payload["signatureBase64"]?.trim().orEmpty()
        if (envelopeText.isBlank() || signatureText.isBlank()) {
            return report(Verdict.DEFERRED, "UPDATE_REQUIRED", listOf("SIGNED_RULE_PACK_REQUIRED"))
        }
        val envelope = decode(envelopeText) ?: return invalidEncoding()
        val signature = decode(signatureText) ?: return invalidEncoding()
        val pack = try {
            RulePackVerifier(verifierProvider.publicKey()).verify(envelope, signature)
        } catch (_: IllegalArgumentException) {
            return report(
                Verdict.SUSPICIOUS,
                "REVIEW_UPDATE",
                listOf("RULE_PACK_VERIFICATION_FAILED"),
                Severity.HIGH,
            )
        } catch (_: GeneralSecurityException) {
            return report(
                Verdict.SUSPICIOUS,
                "REVIEW_UPDATE",
                listOf("RULE_PACK_VERIFICATION_FAILED"),
                Severity.HIGH,
            )
        }
        val expectedVersion = event.payload["expectedVersion"]?.toIntOrNull()
        if (expectedVersion != null && expectedVersion != pack.version) {
            return report(
                Verdict.SUSPICIOUS,
                "REVIEW_UPDATE",
                listOf("RULE_PACK_VERSION_MISMATCH"),
                Severity.HIGH,
            )
        }
        if (pack.version <= store.currentVersion()) {
            return report(Verdict.DEFERRED, "NONE", listOf("RULE_PACK_ALREADY_CURRENT"))
        }
        store.apply(pack, signature)
        return report(
            Verdict.CLEAN,
            "RULES_APPLIED",
            listOf("SIGNED_RULE_PACK_VERIFIED"),
            confidence = 1f,
        )
    }

    private fun decode(value: String) = runCatching { Base64.getDecoder().decode(value) }.getOrNull()

    private fun invalidEncoding() = report(
        Verdict.SUSPICIOUS,
        "REVIEW_UPDATE",
        listOf("INVALID_RULE_PACK_ENCODING"),
        Severity.HIGH,
    )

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
